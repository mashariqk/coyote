// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust, `#![forbid(unsafe_code)]` DOM input classifier, invisible honeypot trap detector,
//! and tab-origin eligibility validator for Coyote's Chrome and Firefox extensions.
//!
//! Security boundaries:
//! - Contains zero vault cryptography (`Vault`, `DEK`, `XChaCha20-Poly1305`, `Argon2id`, `ML-KEM`),
//!   zero SQLite logic, and zero secret storage.
//! - Rejects invisible, 1x1-pixel, zero-opacity, and off-screen honeypot inputs (`BlockedHoneypot`)
//!   so third-party page scripts cannot trick autofill into populating hidden exfiltration fields.

use serde::{Deserialize, Serialize};

/// Maximum DOM input descriptors inspected in a single page classification pass.
pub const MAX_PAGE_INPUT_DESCRIPTORS: usize = 128;

/// Detached DOM input descriptor extracted by the extension content script.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomInputDescriptor {
    pub index: u32,
    #[serde(default)]
    pub form_key: Option<String>,
    #[serde(default)]
    pub input_type: String,
    #[serde(default)]
    pub autocomplete: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub id_attr: String,
    #[serde(default)]
    pub placeholder: String,
    #[serde(default)]
    pub aria_label: String,
    #[serde(default)]
    pub max_length: Option<u32>,
    pub visible: bool,
    pub opacity_milli: u16,
    pub width_px: i32,
    pub height_px: i32,
    pub left_px: i32,
    pub top_px: i32,
    #[serde(default)]
    pub readonly_or_disabled: bool,
}

/// Semantic autofill role assigned to a [`DomInputDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldRole {
    /// Hidden, tiny, transparent, disabled, or off-screen input rejected as a honeypot trap.
    BlockedHoneypot,
    /// Non-credential field (search box, promo code, address, etc.).
    Ignore,
    /// Login username or account handle input.
    Username,
    /// Email input (eligible for both login username autofill and SimpleLogin alias insertion).
    Email,
    /// Existing-account password input (`current-password`).
    CurrentPassword,
    /// Registration or password-change input (`new-password`).
    NewPassword,
    /// 6–8 digit one-time verification code input (`one-time-code` / 2FA / TOTP).
    Totp,
}

/// Per-input classification emitted by [`classify_page_inputs`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassifiedField {
    pub index: u32,
    pub role: FieldRole,
    pub show_badge: bool,
    pub supports_alias: bool,
    pub supports_generator: bool,
}

/// Resolved target indices for a user-initiated fill operation anchored on an active form or input.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormFillPlan {
    pub form_key: Option<String>,
    pub username_index: Option<u32>,
    pub current_password_index: Option<u32>,
    pub new_password_index: Option<u32>,
    pub confirm_password_index: Option<u32>,
    pub totp_index: Option<u32>,
}

/// Complete page classification and tab-origin eligibility result returned across the WASM boundary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageClassificationResult {
    pub origin_eligible: bool,
    pub canonical_origin: Option<String>,
    pub display_host: Option<String>,
    pub fields: Vec<ClassifiedField>,
    pub active_plan: FormFillPlan,
}

/// Request payload passed into the WASM classifier from the browser extension.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageClassificationRequest {
    pub tab_url: String,
    #[serde(default)]
    pub focused_index: Option<u32>,
    #[serde(default)]
    pub inputs: Vec<DomInputDescriptor>,
}

/// Validates whether `tab_url` is an autofill-eligible `https://` or loopback `http://` web URL,
/// returning `(canonical_origin, display_host)` when eligible.
///
/// # Arguments
/// * `tab_url` - Full browser tab URL or origin string.
///
/// # Returns
/// * `Some((canonical_origin, display_host))` for valid `https://` or loopback `http://` origins;
///   `None` for cleartext non-loopback `http://`, browser-internal schemes, or malformed authorities.
pub fn inspect_autofill_tab_url(tab_url: &str) -> Option<(String, String)> {
    let trimmed = tab_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return None;
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let (raw_scheme, rest) = trimmed.split_once("://")?;
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port_opt) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (ipv6, tail) = bracketed.split_once(']')?;
        if ipv6.is_empty() || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':')?;
            Some(parse_port(p_str)?)
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if p_str.contains(':') {
            return None;
        }
        (validate_host(h)?, Some(parse_port(p_str)?))
    } else {
        (validate_host(authority)?, None)
    };

    let is_loopback = host == "localhost"
        || host == "127.0.0.1"
        || host == "[::1]"
        || host == "[0:0:0:0:0:0:0:1]";
    if scheme == "http" && !is_loopback {
        return None;
    }
    let default_port = if scheme == "https" { 443u16 } else { 80u16 };
    let effective_port = port_opt.unwrap_or(default_port);
    let canonical = if effective_port != default_port {
        format!("{scheme}://{host}:{effective_port}")
    } else {
        format!("{scheme}://{host}")
    };
    Some((canonical, host))
}

/// Classifies up to [`MAX_PAGE_INPUT_DESCRIPTORS`] detached DOM inputs, rejecting invisible
/// honeypot fields and resolving the safe [`FormFillPlan`] for `focused_index`.
///
/// # Arguments
/// * `request` - [`PageClassificationRequest`] carrying `tab_url`, `focused_index`, and `inputs`.
///
/// # Returns
/// * [`PageClassificationResult`] describing origin eligibility, per-field roles, and fill targets.
pub fn classify_page_inputs(request: &PageClassificationRequest) -> PageClassificationResult {
    let origin_info = inspect_autofill_tab_url(&request.tab_url);
    let origin_eligible = origin_info.is_some();
    let (canonical_origin, display_host) = match origin_info {
        Some((orig, host)) => (Some(orig), Some(host)),
        None => (None, None),
    };

    let bounded = request
        .inputs
        .get(..MAX_PAGE_INPUT_DESCRIPTORS)
        .unwrap_or(request.inputs.as_slice());

    // First pass: detect which forms (or page fallback) contain at least one visible password input
    // so generic text fields next to a password box can be recognized as login usernames.
    let mut forms_with_password: Vec<Option<&str>> = Vec::new();
    for item in bounded {
        if !is_honeypot_or_non_fillable(item) && is_password_like(item) {
            let key = item.form_key.as_deref();
            if !forms_with_password.contains(&key) {
                forms_with_password.push(key);
            }
        }
    }

    let mut fields = Vec::with_capacity(bounded.len());
    for item in bounded {
        let has_sibling_pw = forms_with_password.contains(&item.form_key.as_deref());
        let role = classify_single_input(item, has_sibling_pw);
        let show_badge = origin_eligible
            && matches!(
                role,
                FieldRole::Username
                    | FieldRole::Email
                    | FieldRole::CurrentPassword
                    | FieldRole::NewPassword
                    | FieldRole::Totp
            );
        fields.push(ClassifiedField {
            index: item.index,
            role,
            show_badge,
            supports_alias: origin_eligible && role == FieldRole::Email,
            supports_generator: origin_eligible
                && matches!(role, FieldRole::NewPassword | FieldRole::CurrentPassword),
        });
    }

    let active_plan = if origin_eligible {
        build_fill_plan(bounded, &fields, request.focused_index)
    } else {
        FormFillPlan::default()
    };

    PageClassificationResult {
        origin_eligible,
        canonical_origin,
        display_host,
        fields,
        active_plan,
    }
}

/// Evaluates whether `item` is hidden, disabled, transparent, sub-threshold (`< 24x10 px`),
/// off-screen, or a non-text control type that must never receive autofilled secrets.
///
/// # Arguments
/// * `item` - Detached [`DomInputDescriptor`].
///
/// # Returns
/// * `true` when `item` must be blocked from autofill; `false` when visually interactive.
fn is_honeypot_or_non_fillable(item: &DomInputDescriptor) -> bool {
    let kind = item.input_type.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "hidden"
            | "submit"
            | "button"
            | "checkbox"
            | "radio"
            | "file"
            | "image"
            | "reset"
            | "range"
            | "color"
            | "date"
            | "time"
    ) {
        return true;
    }
    if !item.visible || item.readonly_or_disabled {
        return true;
    }
    if item.opacity_milli < 50 || item.width_px < 24 || item.height_px < 10 {
        return true;
    }
    if item.left_px < -2000 || item.top_px < -2000 || item.left_px > 20_000 || item.top_px > 20_000
    {
        return true;
    }
    if item.left_px.saturating_add(item.width_px) <= 0
        || item.top_px.saturating_add(item.height_px) <= 0
    {
        return true;
    }
    false
}

/// Checks whether `item` is a password-type or password-autocomplete field.
///
/// # Arguments
/// * `item` - Detached [`DomInputDescriptor`].
///
/// # Returns
/// * `true` if `input_type == "password"` or `autocomplete` names a password token.
fn is_password_like(item: &DomInputDescriptor) -> bool {
    let kind = item.input_type.trim().to_ascii_lowercase();
    if kind == "password" {
        return true;
    }
    let ac = item.autocomplete.to_ascii_lowercase();
    ac.split_ascii_whitespace()
        .any(|tok| tok == "current-password" || tok == "new-password")
}

/// Assigns a [`FieldRole`] to a single [`DomInputDescriptor`].
///
/// # Arguments
/// * `item` - Detached [`DomInputDescriptor`].
/// * `has_sibling_password` - Whether the enclosing form also contains a visible password input.
///
/// # Returns
/// * Classified [`FieldRole`].
fn classify_single_input(item: &DomInputDescriptor, has_sibling_password: bool) -> FieldRole {
    let kind = item.input_type.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "submit" | "button" | "checkbox" | "radio" | "file" | "image" | "reset" | "range" | "color"
    ) {
        return FieldRole::Ignore;
    }
    if is_honeypot_or_non_fillable(item) {
        // Flag hidden/tiny/offscreen credential-looking fields explicitly as `BlockedHoneypot`.
        return FieldRole::BlockedHoneypot;
    }
    if kind == "search" {
        return FieldRole::Ignore;
    }

    let ac_lower = item.autocomplete.trim().to_ascii_lowercase();
    let ac_tokens: Vec<&str> = ac_lower.split_ascii_whitespace().collect();
    if ac_tokens.contains(&"one-time-code") {
        return FieldRole::Totp;
    }
    if ac_tokens.contains(&"new-password") {
        return FieldRole::NewPassword;
    }
    if ac_tokens.contains(&"current-password") {
        return FieldRole::CurrentPassword;
    }
    if ac_tokens.contains(&"email") || kind == "email" {
        return FieldRole::Email;
    }
    if ac_tokens.contains(&"username") {
        return FieldRole::Username;
    }

    let combined = format!(
        "{} {} {} {}",
        item.name.to_ascii_lowercase(),
        item.id_attr.to_ascii_lowercase(),
        item.placeholder.to_ascii_lowercase(),
        item.aria_label.to_ascii_lowercase()
    );

    if contains_any_keyword(
        &combined,
        &[
            "search",
            "coupon",
            "promo",
            "voucher",
            "postal",
            "zipcode",
            "first_name",
            "firstname",
            "last_name",
            "lastname",
            "comment",
        ],
    ) && kind != "password"
    {
        return FieldRole::Ignore;
    }

    if kind != "password"
        && (contains_any_keyword(
            &combined,
            &[
                "totp",
                "2fa",
                "mfa",
                "twofactor",
                "two-factor",
                "two_factor",
                "otp",
                "verification_code",
                "verification-code",
                "authenticator",
                "security_code",
                "passcode",
            ],
        ) && item.max_length.is_none_or(|m| m <= 10))
    {
        return FieldRole::Totp;
    }

    if kind == "password" {
        if contains_any_keyword(
            &combined,
            &[
                "new-password",
                "new_password",
                "newpassword",
                "confirm",
                "repeat",
                "retype",
                "create_password",
                "signup_password",
            ],
        ) {
            return FieldRole::NewPassword;
        }
        return FieldRole::CurrentPassword;
    }

    if contains_any_keyword(&combined, &["email", "e-mail", "mail_address"]) {
        return FieldRole::Email;
    }

    if contains_any_keyword(
        &combined,
        &[
            "username",
            "user_name",
            "user-name",
            "userid",
            "user_id",
            "login",
            "account",
            "identifier",
            "handle",
        ],
    ) {
        return FieldRole::Username;
    }

    if has_sibling_password && matches!(kind.as_str(), "" | "text" | "tel") {
        return FieldRole::Username;
    }

    FieldRole::Ignore
}

/// Builds a [`FormFillPlan`] scoped strictly to the form owning `focused_index` (or the first
/// credential-bearing form on the page when `focused_index` is `None`).
///
/// # Arguments
/// * `inputs` - Slice of raw [`DomInputDescriptor`] entries.
/// * `classified` - Slice of aligned [`ClassifiedField`] entries.
/// * `focused_index` - Optional `DomInputDescriptor::index` currently focused by the user.
///
/// # Returns
/// * [`FormFillPlan`] containing only visible, non-honeypot target field indices in the same form.
fn build_fill_plan(
    inputs: &[DomInputDescriptor],
    classified: &[ClassifiedField],
    focused_index: Option<u32>,
) -> FormFillPlan {
    let target_form: Option<Option<&str>> = focused_index
        .and_then(|focus| inputs.iter().find(|inp| inp.index == focus))
        .map(|inp| inp.form_key.as_deref())
        .or_else(|| {
            classified
                .iter()
                .zip(inputs.iter())
                .find(|(cf, _)| {
                    matches!(
                        cf.role,
                        FieldRole::CurrentPassword
                            | FieldRole::NewPassword
                            | FieldRole::Username
                            | FieldRole::Email
                            | FieldRole::Totp
                    )
                })
                .map(|(_, inp)| inp.form_key.as_deref())
        });

    let Some(selected_form_key) = target_form else {
        return FormFillPlan::default();
    };

    let mut plan = FormFillPlan {
        form_key: selected_form_key.map(str::to_owned),
        ..FormFillPlan::default()
    };

    for (cf, inp) in classified.iter().zip(inputs.iter()) {
        if inp.form_key.as_deref() != selected_form_key {
            continue;
        }
        match cf.role {
            FieldRole::Username | FieldRole::Email => {
                if plan.username_index.is_none() || focused_index == Some(cf.index) {
                    plan.username_index = Some(cf.index);
                }
            }
            FieldRole::CurrentPassword => {
                if plan.current_password_index.is_none() || focused_index == Some(cf.index) {
                    plan.current_password_index = Some(cf.index);
                }
            }
            FieldRole::NewPassword => {
                if plan.new_password_index.is_none() {
                    plan.new_password_index = Some(cf.index);
                } else if plan.confirm_password_index.is_none() {
                    plan.confirm_password_index = Some(cf.index);
                }
            }
            FieldRole::Totp => {
                if plan.totp_index.is_none() || focused_index == Some(cf.index) {
                    plan.totp_index = Some(cf.index);
                }
            }
            FieldRole::BlockedHoneypot | FieldRole::Ignore => {}
        }
    }
    plan
}

/// Checks whether `haystack` contains any keyword in `keywords`.
///
/// # Arguments
/// * `haystack` - Lowercased combined attribute text.
/// * `keywords` - Slice of lowercase keyword substrings.
///
/// # Returns
/// * `true` if any keyword appears in `haystack`; `false` otherwise.
fn contains_any_keyword(haystack: &str, keywords: &[&str]) -> bool {
    keywords.iter().any(|kw| haystack.contains(kw))
}

/// Validates and lowercases a DNS hostname or 4-octet decimal IPv4 literal.
///
/// # Arguments
/// * `raw` - Raw authority hostname.
///
/// # Returns
/// * `Some(String)` normalized lowercase hostname, or `None` if malformed or hex/octal IPv4 alias.
fn validate_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    let mut labels = 0usize;
    let mut last_label = "";
    for label in raw.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        labels = labels.saturating_add(1);
        last_label = label;
    }
    let lower = raw.to_ascii_lowercase();
    let last_lower = last_label.to_ascii_lowercase();
    if let Some(hex_tail) = last_lower.strip_prefix("0x")
        && (hex_tail.is_empty() || hex_tail.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    if !last_lower.bytes().any(|b| b.is_ascii_alphabetic()) {
        if labels != 4 {
            return None;
        }
        for part in lower.split('.') {
            if part.is_empty()
                || part.len() > 3
                || (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|b| b.is_ascii_digit())
                || part.parse::<u8>().is_err()
            {
                return None;
            }
        }
    }
    Some(lower)
}

/// Parses a strict non-zero decimal TCP port (`1..=65535`).
///
/// # Arguments
/// * `raw` - Port digits following `':'`.
///
/// # Returns
/// * `Some(u16)` when valid; `None` otherwise.
fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty()
        || raw.len() > 5
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    raw.parse::<u16>().ok().filter(|p| *p > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input(
        index: u32,
        left_px: i32,
        top_px: i32,
        width_px: i32,
        height_px: i32,
    ) -> DomInputDescriptor {
        DomInputDescriptor {
            index,
            form_key: Some("f1".to_owned()),
            input_type: "password".to_owned(),
            autocomplete: "current-password".to_owned(),
            name: "password".to_owned(),
            id_attr: "pw".to_owned(),
            placeholder: String::new(),
            aria_label: String::new(),
            max_length: None,
            visible: true,
            opacity_milli: 1000,
            width_px,
            height_px,
            left_px,
            top_px,
            readonly_or_disabled: false,
        }
    }

    #[test]
    fn negative_offscreen_right_or_bottom_edges_are_blocked_as_honeypots() {
        let result = classify_page_inputs(&PageClassificationRequest {
            tab_url: "https://login.example.com/auth".to_owned(),
            focused_index: Some(2),
            inputs: vec![
                // Completely left of document (left=-300, width=200 -> right=-100 <= 0)
                sample_input(0, -300, 120, 200, 36),
                // Completely above document (top=-40, height=40 -> bottom=0 <= 0)
                sample_input(1, 40, -40, 200, 40),
                // Visible interactive password input
                sample_input(2, 40, 120, 240, 36),
            ],
        });
        assert!(result.origin_eligible);
        assert_eq!(result.fields[0].role, FieldRole::BlockedHoneypot);
        assert!(!result.fields[0].show_badge);
        assert_eq!(result.fields[1].role, FieldRole::BlockedHoneypot);
        assert!(!result.fields[1].show_badge);
        assert_eq!(result.fields[2].role, FieldRole::CurrentPassword);
        assert!(result.fields[2].show_badge);
        assert_eq!(result.active_plan.current_password_index, Some(2));
    }
}
