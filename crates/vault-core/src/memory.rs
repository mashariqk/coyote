// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Page-isolated physical RAM pinning and deterministic zeroization for long-lived keys.
//!
//! Every [`LockedBuffer`] allocates a dedicated 64 KiB-aligned (`#[repr(C, align(65536))]`) heap
//! page and pins it into physical memory via `region::lock` (`mlock` / `VirtualLock`). Isolating
//! each secret on its own 64 KiB boundary guarantees that unlocking and dropping a short-lived
//! derived buffer (such as a `KEK`) never unpins an adjacent active `DEK` or hybrid identity seed
//! on systems with 4 KiB, 16 KiB (Apple Silicon), or 64 KiB OS pages.
//!
//! On [`Drop`], secret bytes are zeroized *before* releasing `region::LockGuard` and before `Box`
//! deallocation so secret plaintext is never exposed to swap or freed-heap reuse.

use std::fmt;

use zeroize::Zeroize;

use crate::VaultError;

/// Alignment quantum (`64 KiB`) covering 4 KiB, 16 KiB, and 64 KiB OS virtual memory pages.
pub const ISOLATED_PAGE_ALIGN: usize = 65_536;

/// Heap-allocated 64 KiB-aligned page backing a single [`LockedBuffer`].
#[repr(C, align(65536))]
struct IsolatedPage<const N: usize> {
    data: [u8; N],
}

/// Page-isolated, physical-RAM-pinned secret buffer that zeroizes before unlocking on [`Drop`].
pub struct LockedBuffer<const N: usize> {
    page: Box<IsolatedPage<N>>,
    _guard: Option<region::LockGuard>,
}

/// 256-bit symmetric key (`DEK`, `FEK`, factor subkey, or IPC session key) pinned in physical RAM.
pub type LockedKey = LockedBuffer<32>;
/// 96-byte hybrid post-quantum seed (`32B` X25519 + `64B` ML-KEM-1024 `d||z`) pinned in RAM.
pub type LockedHybridSeed = LockedBuffer<96>;

impl<const N: usize> LockedBuffer<N> {
    /// Allocates a fresh pinned 64 KiB page and fills the `N`-byte secret directly from OS CSPRNG.
    pub fn generate() -> Result<Self, VaultError> {
        const {
            assert!(N > 0 && N <= ISOLATED_PAGE_ALIGN);
        }
        let mut page = Box::new(IsolatedPage { data: [0u8; N] });
        let guard = match region::lock(page.data.as_ptr(), N) {
            Ok(guard) => guard,
            Err(error) => {
                page.data.zeroize();
                return Err(VaultError::MemoryLock(error.to_string()));
            }
        };
        if getrandom::fill(page.data.as_mut_slice()).is_err() {
            page.data.zeroize();
            drop(guard);
            return Err(VaultError::Rng);
        }
        Ok(Self {
            page,
            _guard: Some(guard),
        })
    }

    /// Moves secret bytes from `source` into a newly pinned 64 KiB page and immediately zeroizes
    /// both `source` and staging memory.
    pub fn from_mut_array(source: &mut [u8; N]) -> Result<Self, VaultError> {
        const {
            assert!(N > 0 && N <= ISOLATED_PAGE_ALIGN);
        }
        let mut staged = zeroize::Zeroizing::new(*source);
        source.zeroize();
        let mut page = Box::new(IsolatedPage { data: [0u8; N] });
        let guard = match region::lock(page.data.as_ptr(), N) {
            Ok(guard) => guard,
            Err(error) => {
                page.data.zeroize();
                staged.zeroize();
                return Err(VaultError::MemoryLock(error.to_string()));
            }
        };
        page.data.copy_from_slice(staged.as_slice());
        staged.zeroize();
        Ok(Self {
            page,
            _guard: Some(guard),
        })
    }

    /// Borrows the pinned secret bytes without copying them out of locked memory.
    pub fn expose(&self) -> &[u8; N] {
        &self.page.data
    }
}

impl<const N: usize> Drop for LockedBuffer<N> {
    fn drop(&mut self) {
        self.page.data.zeroize();
        let _ = self._guard.take();
    }
}

impl<const N: usize> fmt::Debug for LockedBuffer<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LockedBuffer([REDACTED])")
    }
}
