// Copyright 2026 Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::fmt;

use zeroize::Zeroize;

use crate::VaultError;

pub struct LockedBuffer<const N: usize> {
    bytes: Box<[u8; N]>,
    _guard: region::LockGuard,
}

pub type LockedKey = LockedBuffer<32>;
pub type LockedHybridSeed = LockedBuffer<96>;

impl<const N: usize> LockedBuffer<N> {
    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = Box::new([0u8; N]);
        let guard = region::lock(bytes.as_ptr(), N)
            .map_err(|error| VaultError::MemoryLock(error.to_string()))?;
        if getrandom::fill(bytes.as_mut_slice()).is_err() {
            bytes.zeroize();
            return Err(VaultError::Rng);
        }
        Ok(Self {
            bytes,
            _guard: guard,
        })
    }

    pub fn from_mut_array(source: &mut [u8; N]) -> Result<Self, VaultError> {
        let mut bytes = Box::new([0u8; N]);
        let guard = match region::lock(bytes.as_ptr(), N) {
            Ok(guard) => guard,
            Err(error) => {
                bytes.zeroize();
                source.zeroize();
                return Err(VaultError::MemoryLock(error.to_string()));
            }
        };
        bytes.as_mut_slice().copy_from_slice(source);
        source.zeroize();
        Ok(Self {
            bytes,
            _guard: guard,
        })
    }

    pub fn expose(&self) -> &[u8; N] {
        &self.bytes
    }
}

impl<const N: usize> Drop for LockedBuffer<N> {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl<const N: usize> fmt::Debug for LockedBuffer<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LockedBuffer([REDACTED])")
    }
}
