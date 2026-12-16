// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::error::ChallengeResponseError;
use crate::sec::{CRC_RESIDUAL_OK, crc16};
use aes::Aes128;
use aes::cipher::{Block, BlockCipherDecrypt, KeyInit};
use rand::{Rng, RngExt};

#[repr(C)]
#[repr(packed)]
#[derive(Default)]
pub struct Otp {
    pub uid: [u8; 6],
    pub use_counter: u16,
    pub timestamp: [u8; 3],
    pub session_counter: u8,
    pub random_number: u16,
    pub crc: u16,
}

#[derive(Debug)]
pub struct Aes128Key(pub [u8; 16]);
impl Drop for Aes128Key {
    fn drop(&mut self) {
        for i in self.0.iter_mut() {
            *i = 0;
        }
    }
}

impl Aes128Key {
    pub fn from_slice(s: &[u8]) -> Self {
        let mut key = Aes128Key([0; 16]);
        key.0.clone_from_slice(s);
        key
    }

    pub fn generate<R: Rng>(mut rng: R) -> Self {
        let mut key = Aes128Key([0; 16]);
        for i in key.0.iter_mut() {
            *i = rng.random()
        }
        key
    }
}

#[derive(Debug)]
pub struct Aes128Block {
    pub block: Block<Aes128>,
}

impl Drop for Aes128Block {
    fn drop(&mut self) {
        for i in self.block.iter_mut() {
            *i = 0;
        }
    }
}

impl std::ops::Deref for Aes128Block {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.block
    }
}

fn read_u16(bytes: &[u8], start: usize) -> Result<u16, ChallengeResponseError> {
    let end = start.checked_add(2).ok_or(ChallengeResponseError::WrongCRC)?;
    let value = bytes.get(start..end).ok_or(ChallengeResponseError::WrongCRC)?;
    let array = <[u8; 2]>::try_from(value).map_err(|_| ChallengeResponseError::WrongCRC)?;
    Ok(u16::from_le_bytes(array))
}

impl Aes128Block {
    pub fn check(&self, key: &Aes128Key, challenge: &[u8]) -> Result<Otp, ChallengeResponseError> {
        let aes_dec = Aes128::new(&key.0.into());
        let mut block = self.block.clone();
        aes_dec.decrypt_block(&mut block);
        if crc16(block.as_slice()) != CRC_RESIDUAL_OK {
            return Err(ChallengeResponseError::WrongCRC);
        }
        let bytes = block.as_slice();
        let mut tmp = Otp::default();
        tmp.uid
            .copy_from_slice(bytes.get(..6).ok_or(ChallengeResponseError::WrongCRC)?);
        tmp.use_counter = read_u16(bytes, 6)?;
        tmp.timestamp
            .copy_from_slice(bytes.get(8..11).ok_or(ChallengeResponseError::WrongCRC)?);
        tmp.session_counter = *bytes.get(11).ok_or(ChallengeResponseError::WrongCRC)?;
        tmp.random_number = read_u16(bytes, 12)?;
        tmp.crc = read_u16(bytes, 14)?;

        for (uid, challenge_byte) in tmp.uid.iter_mut().zip(challenge.iter()) {
            *uid ^= challenge_byte;
        }
        Ok(tmp)
    }
}
