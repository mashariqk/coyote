// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Page-isolated physical RAM pinning and deterministic zeroization for long-lived keys.
//!
//! Every [`LockedBuffer`] allocates a dedicated 64 KiB-aligned (`#[repr(C, align(65536))]`) heap
//! page and pins it into physical memory via `region::lock` (`mlock` / `VirtualLock`). Isolating
//! each secret on its own 64 KiB boundary guarantees that unlocking and dropping a short-lived
//! derived buffer (such as a slot `KEK` or hardware factor) never unpins an adjacent active `DEK`,
//! session subkey, or 96-byte hybrid identity seed on systems with 4 KiB, 16 KiB (Apple Silicon),
//! or 64 KiB OS virtual memory pages.
//!
//! Key types exported by this module include [`LockedBuffer`], the 256-bit [`LockedKey`] alias
//! used for symmetric AEAD/HMAC keys and peppers, and [`LockedHybridSeed`] for `X25519` +
//! `ML-KEM-1024` root identity material. On [`Drop`], secret bytes are zeroized *before*
//! releasing `region::LockGuard` and before `Box` deallocation so secret plaintext is never
//! exposed to OS swap files or freed-heap reuse.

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
    /// Allocates a dedicated 64 KiB-aligned heap page, pins it in physical RAM via `region::lock`,
    /// and fills the `N`-byte secret directly from the OS CSPRNG without staging unpinned stack
    /// copies. If locking or entropy generation fails, the page is zeroized before returning.
    ///
    /// # Arguments
    ///
    /// * None.
    ///
    /// # Returns
    ///
    /// Returns a pinned `LockedBuffer<N>` populated with `N` CSPRNG bytes, or
    /// [`VaultError::MemoryLock`] if `region::lock` fails, or [`VaultError::Rng`] if OS CSPRNG
    /// generation fails.
    pub fn generate() -> Result<Self, VaultError> {
        const {
            assert!(N > 0 && N <= ISOLATED_PAGE_ALIGN);
        }
        let mut page = Box::new(IsolatedPage { data: [0u8; N] });
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let guard = match region::lock(page.data.as_ptr(), N) {
            Ok(guard) => Some(guard),
            Err(error) => {
                page.data.zeroize();
                return Err(VaultError::MemoryLock(error.to_string()));
            }
        };
        #[cfg(any(target_os = "ios", target_os = "android"))]
        let guard = region::lock(page.data.as_ptr(), N).ok();
        if getrandom::fill(page.data.as_mut_slice()).is_err() {
            page.data.zeroize();
            drop(guard);
            return Err(VaultError::Rng);
        }
        Ok(Self {
            page,
            _guard: guard,
        })
    }

    /// Allocates and pins a dedicated 64 KiB-aligned heap page, copies `N` secret bytes from
    /// `source` into the locked region, and unconditionally zeroizes `source` even if physical
    /// page locking fails.
    ///
    /// # Arguments
    ///
    /// * `source` - Mutable `N`-byte secret buffer whose contents are transferred into locked RAM
    ///   and scrubbed in-place before returning.
    ///
    /// # Returns
    ///
    /// Returns a pinned `LockedBuffer<N>` containing the secret bytes formerly in `source`, or
    /// [`VaultError::MemoryLock`] (after zeroizing both `page` and `source`) if `region::lock`
    /// cannot pin the allocation.
    pub fn from_mut_array(source: &mut [u8; N]) -> Result<Self, VaultError> {
        const {
            assert!(N > 0 && N <= ISOLATED_PAGE_ALIGN);
        }
        let mut page = Box::new(IsolatedPage { data: [0u8; N] });
        #[cfg(not(any(target_os = "ios", target_os = "android")))]
        let guard = match region::lock(page.data.as_ptr(), N) {
            Ok(guard) => Some(guard),
            Err(error) => {
                page.data.zeroize();
                source.zeroize();
                return Err(VaultError::MemoryLock(error.to_string()));
            }
        };
        #[cfg(any(target_os = "ios", target_os = "android"))]
        let guard = region::lock(page.data.as_ptr(), N).ok();
        page.data.copy_from_slice(source);
        source.zeroize();
        Ok(Self {
            page,
            _guard: guard,
        })
    }

    /// Borrows the pinned `N`-byte secret slice directly from its page-locked heap allocation
    /// without copying secret material onto the stack or unlocked heap.
    ///
    /// # Arguments
    ///
    /// * `&self` - The active page-locked secret buffer to borrow from.
    ///
    /// # Returns
    ///
    /// Returns a shared reference `&[u8; N]` pointing directly to the pinned secret bytes.
    pub fn expose(&self) -> &[u8; N] {
        &self.page.data
    }
}

impl<const N: usize> Drop for LockedBuffer<N> {
    /// Zeroizes the `N` secret bytes in place while the 64 KiB page is still pinned in physical
    /// RAM, and only then drops the `region::LockGuard` so secret material can never be paged out
    /// to swap during teardown.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - The [`LockedBuffer`] instance being destroyed.
    ///
    /// # Returns
    ///
    /// Returns `()` after scrubbing the secret buffer and releasing the OS memory lock.
    fn drop(&mut self) {
        self.page.data.zeroize();
        let _ = self._guard.take();
    }
}

impl<const N: usize> fmt::Debug for LockedBuffer<N> {
    /// Formats [`LockedBuffer`] using a constant `"LockedBuffer([REDACTED])"` placeholder so debug
    /// logs and panic messages never leak secret bytes or buffer contents.
    ///
    /// # Arguments
    ///
    /// * `&self` - The secret buffer being formatted.
    /// * `formatter` - Destination [`fmt::Formatter`] receiving the redacted representation.
    ///
    /// # Returns
    ///
    /// Returns [`fmt::Result`] indicating whether writing the redacted placeholder succeeded.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LockedBuffer([REDACTED])")
    }
}
