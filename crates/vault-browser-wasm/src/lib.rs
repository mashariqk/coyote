// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust WebAssembly form classifier and honeypot trap filter for Coyote's Chrome and Firefox
//! browser extensions (`coyote_vault_browser_wasm`).
//!
//! Architectural & memory-safety boundaries:
//! - Contains **zero** vault encryption logic, key derivation, SQLite parsing, or secret storage.
//! - Uses a fixed 64 KiB `Mutex`-guarded linear-memory scratch buffer (`WASM_SCRATCH_CAP = 65536`)
//!   with checked slice bounds (`.get(..)` / `.get_mut(..)`) and **zero unsafe blocks**
//!   so JavaScript callers cannot trigger out-of-bounds reads, writes, or allocator corruption.

#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![cfg_attr(target_arch = "wasm32", deny(unsafe_code))]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
    )
)]

#[forbid(unsafe_code)]
pub mod classifier;

use std::sync::Mutex;

pub use classifier::{
    ClassifiedField, DomInputDescriptor, FieldRole, FormFillPlan, MAX_PAGE_INPUT_DESCRIPTORS,
    PageClassificationRequest, PageClassificationResult, classify_page_inputs,
    inspect_autofill_tab_url,
};

/// Fixed byte capacity (`64 KiB`) of the shared WASM JSON exchange scratch buffer.
pub const WASM_SCRATCH_CAP: usize = 65_536;

static WASM_SCRATCH: Mutex<[u8; WASM_SCRATCH_CAP]> = Mutex::new([0u8; WASM_SCRATCH_CAP]);

/// Classifies a UTF-8 JSON [`PageClassificationRequest`] byte slice into UTF-8 JSON
/// [`PageClassificationResult`] bytes without panicking.
///
/// # Arguments
/// * `request_json` - UTF-8 JSON bytes encoding a [`PageClassificationRequest`].
///
/// # Returns
/// * `Ok(Vec<u8>)` UTF-8 JSON bytes of [`PageClassificationResult`], or `Err(&'static str)` if
///   `request_json` exceeds [`WASM_SCRATCH_CAP`] or fails JSON schema deserialization.
pub fn classify_page_inputs_json(request_json: &[u8]) -> Result<Vec<u8>, &'static str> {
    if request_json.is_empty() || request_json.len() > WASM_SCRATCH_CAP {
        return Err("classification request exceeds 64 KiB scratch boundary");
    }
    let parsed: PageClassificationRequest =
        serde_json::from_slice(request_json).map_err(|_| "invalid classification request JSON")?;
    let result = classify_page_inputs(&parsed);
    serde_json::to_vec(&result).map_err(|_| "classification serialization failed")
}

/// Returns the linear-memory byte offset of the 64 KiB `WASM_SCRATCH` buffer for JavaScript callers.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * Linear-memory byte offset (`u32`) of `WASM_SCRATCH`, or `0` if poisoned.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code), unsafe(no_mangle))]
pub extern "C" fn coyote_wasm_scratch_ptr() -> u32 {
    match WASM_SCRATCH.lock() {
        Ok(mut guard) => u32::try_from(guard.as_mut_ptr() as usize).unwrap_or(0),
        Err(_) => 0,
    }
}

/// Returns the fixed byte capacity (`65,536`) of `WASM_SCRATCH`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * `65536` (`u32`).
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code), unsafe(no_mangle))]
pub extern "C" fn coyote_wasm_scratch_cap() -> u32 {
    u32::try_from(WASM_SCRATCH_CAP).unwrap_or(65_536)
}

/// Evaluates a JSON [`PageClassificationRequest`] written into `WASM_SCRATCH[..input_len]`, writes
/// the resulting JSON [`PageClassificationResult`] back into `WASM_SCRATCH[..out_len]`, scrubs any
/// trailing request bytes, and returns `out_len` (`0` on error).
///
/// # Arguments
/// * `input_len` - Number of UTF-8 request bytes written at the start of `WASM_SCRATCH`.
///
/// # Returns
/// * Byte length (`u32`) of the JSON response written to `WASM_SCRATCH[..out_len]`, or `0` on invalid input.
#[cfg_attr(target_arch = "wasm32", allow(unsafe_code), unsafe(no_mangle))]
pub extern "C" fn coyote_wasm_classify_forms(input_len: u32) -> u32 {
    let Ok(len) = usize::try_from(input_len) else {
        return 0;
    };
    if len == 0 || len > WASM_SCRATCH_CAP {
        return 0;
    }
    let Ok(mut guard) = WASM_SCRATCH.lock() else {
        return 0;
    };
    let Some(input_slice) = guard.get(..len) else {
        return 0;
    };
    let response = match classify_page_inputs_json(input_slice) {
        Ok(bytes) if bytes.len() <= WASM_SCRATCH_CAP => bytes,
        _ => {
            if let Some(wipe) = guard.get_mut(..len) {
                wipe.fill(0);
            }
            return 0;
        }
    };
    let out_len = response.len();
    let max_touched = len.max(out_len);
    if let Some(dest) = guard.get_mut(..out_len) {
        dest.copy_from_slice(&response);
    }
    if out_len < max_touched
        && let Some(tail) = guard.get_mut(out_len..max_touched)
    {
        tail.fill(0);
    }
    u32::try_from(out_len).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input(index: u32, input_type: &str, name: &str) -> DomInputDescriptor {
        DomInputDescriptor {
            index,
            form_key: Some("login-form".to_owned()),
            input_type: input_type.to_owned(),
            autocomplete: String::new(),
            name: name.to_owned(),
            id_attr: String::new(),
            placeholder: String::new(),
            aria_label: String::new(),
            label_text: String::new(),
            max_length: None,
            visible: true,
            opacity_milli: 1000,
            width_px: 260,
            height_px: 38,
            left_px: 120,
            top_px: 220,
            readonly_or_disabled: false,
        }
    }

    #[test]
    fn blocks_invisible_tiny_and_offscreen_honeypots_while_classifying_real_login_and_2fa_fields() {
        let mut hidden_trap = sample_input(0, "password", "trap_password");
        hidden_trap.opacity_milli = 0;

        let mut offscreen_trap = sample_input(1, "text", "username");
        offscreen_trap.left_px = -9999;

        let mut tiny_trap = sample_input(2, "password", "password");
        tiny_trap.width_px = 1;
        tiny_trap.height_px = 1;

        let real_email = sample_input(3, "email", "user_email");
        let real_pw = sample_input(4, "password", "user_password");
        let mut real_totp = sample_input(5, "text", "totp_code");
        real_totp.max_length = Some(6);

        let req = PageClassificationRequest {
            tab_url: "https://app.example.com/login".to_owned(),
            focused_index: Some(4),
            inputs: vec![
                hidden_trap,
                offscreen_trap,
                tiny_trap,
                real_email,
                real_pw,
                real_totp,
            ],
        };
        let res = classify_page_inputs(&req);
        assert!(res.origin_eligible);
        assert_eq!(
            res.canonical_origin.as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(res.fields[0].role, FieldRole::BlockedHoneypot);
        assert_eq!(res.fields[1].role, FieldRole::BlockedHoneypot);
        assert_eq!(res.fields[2].role, FieldRole::BlockedHoneypot);
        assert!(!res.fields[0].show_badge);
        assert_eq!(res.fields[3].role, FieldRole::Email);
        assert!(res.fields[3].supports_alias);
        assert_eq!(res.fields[4].role, FieldRole::CurrentPassword);
        assert_eq!(res.fields[5].role, FieldRole::Totp);

        // Active fill plan skips all 3 honeypot traps and selects indices 3, 4, and 5!
        assert_eq!(res.active_plan.username_index, Some(3));
        assert_eq!(res.active_plan.current_password_index, Some(4));
        assert_eq!(res.active_plan.totp_index, Some(5));
    }

    #[test]
    fn rejects_non_loopback_http_and_roundtrips_wasm_scratch_abi() {
        let insecure = PageClassificationRequest {
            tab_url: "http://login.example.com/".to_owned(),
            focused_index: None,
            inputs: vec![sample_input(0, "password", "pw")],
        };
        let encoded = serde_json::to_vec(&insecure).unwrap();
        {
            let mut guard = WASM_SCRATCH.lock().unwrap();
            guard[..encoded.len()].copy_from_slice(&encoded);
        }
        let out_len = coyote_wasm_classify_forms(u32::try_from(encoded.len()).unwrap()) as usize;
        assert!(out_len > 0);
        let decoded: PageClassificationResult = {
            let guard = WASM_SCRATCH.lock().unwrap();
            serde_json::from_slice(&guard[..out_len]).unwrap()
        };
        assert!(!decoded.origin_eligible);
        assert!(!decoded.fields[0].show_badge);
    }
}
