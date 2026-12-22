// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-knowledge local security audit report types (`Lookout`).
//!
//! Summarizes reused passwords, weak entropy, missing TOTP two-factor authentication, and expired
//! or expiring credentials computed entirely in local RAM without network requests or telemetry.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::ItemType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum LookoutIssue {
    ReusedPassword,
    WeakPassword,
    MissingTwoFactor,
    Expired,
    ExpiringSoon,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LookoutItem {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub title: String,
    #[zeroize(skip)]
    pub item_type: ItemType,
    pub issues: Vec<LookoutIssue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct LookoutReport {
    pub health_score: u8,
    pub reused_passwords: usize,
    pub weak_passwords: usize,
    pub missing_two_factor: usize,
    pub expiring_or_expired: usize,
    pub items: Vec<LookoutItem>,
}

impl Default for LookoutReport {
    fn default() -> Self {
        Self {
            health_score: 100,
            reused_passwords: 0,
            weak_passwords: 0,
            missing_two_factor: 0,
            expiring_or_expired: 0,
            items: Vec::new(),
        }
    }
}
