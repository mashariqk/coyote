// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use zeroize::Zeroize;

use crate::VaultError;

pub const ISOLATED_PAGE_ALIGN: usize = 65_536;

#[repr(C, align(65536))]
struct IsolatedPage<const N: usize> {
    data: [u8; N],
}

pub struct LockedBuffer<const N: usize> {
    page: Box<IsolatedPage<N>>,
    _guard: Option<region::LockGuard>,
}

pub type LockedKey = LockedBuffer<32>;
pub type LockedHybridSeed = LockedBuffer<96>;

impl<const N: usize> LockedBuffer<N> {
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
