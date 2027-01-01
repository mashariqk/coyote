// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust, `#![forbid(unsafe_code)]` DOM input classifier, invisible honeypot trap detector,
//! and tab-origin eligibility validator for Coyote's Chrome and Firefox extensions.
//!
//! Security boundaries:
//! - Contains zero vault cryptography (`Vault`, `DEK`, `XChaCha20-Poly1305`, `Argon2id`, `ML-KEM`),
//!   zero SQLite logic, and zero secret storage.
//! - Rejects invisible, 1x1-pixel, zero-opacity, and extreme off-canvas honeypot inputs
//!   (`BlockedHoneypot`) while using viewport-relative coordinates so forms scrolled down tall
//!   pages remain eligible.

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
    pub label_text: String,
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
    /// Hidden, tiny, transparent, disabled, or off-canvas input rejected as a honeypot trap.
    BlockedHoneypot,
    /// Non-credential field (search box, promo code, bank account number, address, etc.).
    Ignore,
    /// Login username or account handle input.
    Username,
    /// Email input (eligible for both login username autofill and SimpleLogin alias insertion).
    Email,
    /// Existing-account password input (`current-password`).
    CurrentPassword,
    /// Registration or password-change input (`new-password`).
    NewPassword,
    /// Single-field or split-box 4–8 digit one-time verification code input (`one-time-code` / 2FA / TOTP).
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
    #[serde(default)]
    pub totp_indices: Vec<usize>,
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
/// returning `(canonical_origin, display_host)` with RFC 5952 IPv6 canonicalization when eligible.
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
    if trimmed.chars().any(|ch| {
        ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    }) {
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
        if ipv6.is_empty()
            || ipv6.contains('.')
            || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
        {
            return None;
        }
        let addr = ipv6.parse::<std::net::Ipv6Addr>().ok()?;
        if addr.to_ipv4_mapped().is_some() {
            return None;
        }
        let segs = addr.segments();
        let canonical_v6 = if segs == [0, 0, 0, 0, 0, 0, 0, 1] {
            "::1".to_owned()
        } else if segs == [0; 8] {
            "::".to_owned()
        } else {
            let [h0, h1, h2, h3, h4, h5, h6, h7] = segs;
            format!("{h0:x}:{h1:x}:{h2:x}:{h3:x}:{h4:x}:{h5:x}:{h6:x}:{h7:x}")
        };
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':')?;
            Some(parse_port(p_str)?)
        };
        (format!("[{canonical_v6}]"), port)
    } else if let Some((h, p_str)) = authority.split_once(':') {
        if p_str.contains(':') {
            return None;
        }
        (validate_host(h)?, Some(parse_port(p_str)?))
    } else {
        (validate_host(authority)?, None)
    };

    let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "[::1]";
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
/// honeypot fields, promoting multi-password signup/change-password forms and 4–8 box split OTP
/// runs, and resolving the safe [`FormFillPlan`] for `focused_index`.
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
    let mut tokenized_inputs: Vec<Vec<String>> = Vec::with_capacity(bounded.len());
    for item in bounded {
        if !is_honeypot_or_non_fillable(item) && is_password_like(item) {
            let key = item.form_key.as_deref();
            if !forms_with_password.contains(&key) {
                forms_with_password.push(key);
            }
        }
        tokenized_inputs.push(extract_attribute_tokens(item));
    }

    let mut fields = Vec::with_capacity(bounded.len());
    for (item, tokens) in bounded.iter().zip(tokenized_inputs.iter()) {
        let has_sibling_pw = forms_with_password.contains(&item.form_key.as_deref());
        let role = classify_single_input(item, tokens, has_sibling_pw);
        fields.push(make_classified_field(item.index, role, origin_eligible));
    }

    // Second pass: promote 2-password Signup forms (`password` + `confirm_password`) and
    // 3-password Change-Password forms (`current` + `new` + `confirm`) within each form group.
    promote_multi_password_forms(bounded, &tokenized_inputs, &mut fields, origin_eligible);

    // Third pass: detect 4..=8 consecutive visible `max_length == Some(1)` OTP/digit inputs in the
    // same form and promote all boxes in each valid run to `FieldRole::Totp`.
    let split_otp_runs =
        promote_split_otp_runs(bounded, &tokenized_inputs, &mut fields, origin_eligible);

    let active_plan = if origin_eligible {
        build_fill_plan(bounded, &fields, &split_otp_runs, request.focused_index)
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

/// Builds a [`ClassifiedField`] with consistent badge, alias, and generator capability flags.
///
/// # Arguments
/// * `index` - Descriptor `index` (`u32`).
/// * `role` - Assigned [`FieldRole`].
/// * `origin_eligible` - Whether the enclosing tab URL is eligible for autofill.
///
/// # Returns
/// * Populated [`ClassifiedField`].
fn make_classified_field(index: u32, role: FieldRole, origin_eligible: bool) -> ClassifiedField {
    let show_badge = origin_eligible
        && matches!(
            role,
            FieldRole::Username
                | FieldRole::Email
                | FieldRole::CurrentPassword
                | FieldRole::NewPassword
                | FieldRole::Totp
        );
    ClassifiedField {
        index,
        role,
        show_badge,
        supports_alias: origin_eligible && role == FieldRole::Email,
        supports_generator: origin_eligible
            && matches!(role, FieldRole::NewPassword | FieldRole::CurrentPassword),
    }
}

/// Evaluates whether `item` is hidden, disabled, transparent, sub-threshold (`< 24x10 px`),
/// extreme negative off-canvas, or a non-text control type that must never receive secrets.
///
/// Coordinates `left_px` and `top_px` are viewport-relative (`getBoundingClientRect()`), ensuring
/// forms scrolled down long pages (`scrollY > 20,000 px`) are never falsely rejected.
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
            | "month"
            | "week"
            | "datetime-local"
    ) {
        return true;
    }
    if !item.visible || item.readonly_or_disabled {
        return true;
    }
    if item.opacity_milli < 50 || item.width_px < 24 || item.height_px < 10 {
        return true;
    }
    if item.left_px.saturating_add(item.width_px) <= 0
        || item.left_px < -4096
        || item.top_px < -4096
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

/// Checks whether `tokens` explicitly identifies a non-credential input (search, promo/coupon,
/// postal/address, personal name, or financial bank/card/routing account number).
///
/// # Arguments
/// * `tokens` - Attribute word tokens with empty-string boundary sentinels.
///
/// # Returns
/// * `true` if the field matches an explicit non-credential token or phrase.
fn is_explicit_non_credential_ignore(tokens: &[String]) -> bool {
    has_token_or_phrase(
        tokens,
        &[
            "search",
            "coupon",
            "promo",
            "voucher",
            "postal",
            "zipcode",
            "postcode",
            "firstname",
            "lastname",
            "middlename",
            "comment",
            "iban",
            "cvv",
            "cvc",
            "ssn",
        ],
        &[
            &["first", "name"],
            &["last", "name"],
            &["middle", "name"],
            &["given", "name"],
            &["family", "name"],
            &["bank", "account"],
            &["account", "number"],
            &["account", "num"],
            &["account", "no"],
            &["account", "type"],
            &["account", "balance"],
            &["account", "holder"],
            &["savings", "account"],
            &["checking", "account"],
            &["routing", "number"],
            &["card", "number"],
            &["street", "address"],
            &["billing", "address"],
            &["shipping", "address"],
            &["postal", "code"],
            &["zip", "code"],
        ],
    )
}

/// Checks whether a password field's attributes or `<label>` text mark it as a confirm/repeat box.
///
/// # Arguments
/// * `tokens` - Tokenized field attributes and label words.
///
/// # Returns
/// * `true` when the password field represents a confirmation/repeat password input.
fn is_confirm_password_tokens(tokens: &[String]) -> bool {
    has_token_or_phrase(
        tokens,
        &[
            "confirm",
            "confirmation",
            "confirmed",
            "repeat",
            "retype",
            "reenter",
            "again",
            "password2",
            "pass2",
            "pwd2",
            "pw2",
        ],
        &[
            &["verify", "password"],
            &["password", "match"],
            &["re", "enter"],
            &["re", "type"],
        ],
    )
}

/// Assigns an initial [`FieldRole`] to a single [`DomInputDescriptor`].
///
/// # Arguments
/// * `item` - Detached [`DomInputDescriptor`].
/// * `tokens` - Delimiter- and camelCase-split word tokens across `name`, `id_attr`,
///   `placeholder`, `aria_label`, and `label_text`.
/// * `has_sibling_password` - Whether the enclosing form also contains a visible password input.
///
/// # Returns
/// * Classified [`FieldRole`].
fn classify_single_input(
    item: &DomInputDescriptor,
    tokens: &[String],
    has_sibling_password: bool,
) -> FieldRole {
    let kind = item.input_type.trim().to_ascii_lowercase();
    if matches!(
        kind.as_str(),
        "submit"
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
            | "month"
            | "week"
            | "datetime-local"
    ) {
        return FieldRole::Ignore;
    }
    if is_honeypot_or_non_fillable(item) {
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
    if kind != "password"
        && ac_tokens.iter().any(|tok| {
            tok.starts_with("cc-")
                || matches!(
                    *tok,
                    "postal-code" | "street-address" | "given-name" | "family-name"
                )
        })
    {
        return FieldRole::Ignore;
    }

    if kind != "password" && is_explicit_non_credential_ignore(tokens) {
        return FieldRole::Ignore;
    }

    if kind != "password"
        && item.max_length.is_none_or(|m| m <= 10)
        && has_token_or_phrase(
            tokens,
            &[
                "totp",
                "2fa",
                "mfa",
                "twofactor",
                "otp",
                "authenticator",
                "passcode",
            ],
            &[
                &["two", "factor"],
                &["one", "time"],
                &["verification", "code"],
                &["security", "code"],
                &["auth", "code"],
                &["authentication", "code"],
            ],
        )
    {
        return FieldRole::Totp;
    }

    if kind == "password" {
        if is_confirm_password_tokens(tokens)
            || has_token_or_phrase(
                tokens,
                &["newpassword"],
                &[
                    &["new", "password"],
                    &["new", "pass"],
                    &["create", "password"],
                    &["signup", "password"],
                    &["register", "password"],
                ],
            )
        {
            return FieldRole::NewPassword;
        }
        return FieldRole::CurrentPassword;
    }

    if has_token_or_phrase(tokens, &["email"], &[&["e", "mail"], &["mail", "address"]]) {
        return FieldRole::Email;
    }

    if has_token_or_phrase(
        tokens,
        &[
            "username",
            "userid",
            "login",
            "account",
            "identifier",
            "handle",
        ],
        &[
            &["user", "name"],
            &["user", "id"],
            &["sign", "in"],
            &["log", "in"],
        ],
    ) {
        return FieldRole::Username;
    }

    if has_sibling_password
        && matches!(kind.as_str(), "" | "text" | "tel")
        && item.max_length.is_none_or(|m| m > 1)
    {
        return FieldRole::Username;
    }

    FieldRole::Ignore
}

/// Promotes 2-password Signup forms (`password` + `confirm_password` without `autocomplete`) to
/// `(NewPassword, NewPassword)` and normalizes 3-password Change-Password forms to
/// `(CurrentPassword, NewPassword, NewPassword)`.
///
/// # Arguments
/// * `inputs` - Bounded slice of [`DomInputDescriptor`] items.
/// * `tokenized` - Aligned per-input token vectors.
/// * `fields` - Mutable slice of [`ClassifiedField`] items to refine.
/// * `origin_eligible` - Whether the page origin is eligible for autofill.
///
/// # Returns
/// * `()`.
fn promote_multi_password_forms(
    inputs: &[DomInputDescriptor],
    tokenized: &[Vec<String>],
    fields: &mut [ClassifiedField],
    origin_eligible: bool,
) {
    let mut visited_forms: Vec<Option<&str>> = Vec::new();
    for item in inputs {
        let key = item.form_key.as_deref();
        if visited_forms.contains(&key) {
            continue;
        }
        visited_forms.push(key);

        let mut pw_positions: Vec<usize> = Vec::new();
        for (pos, (inp, cf)) in inputs.iter().zip(fields.iter()).enumerate() {
            if inp.form_key.as_deref() == key
                && matches!(cf.role, FieldRole::CurrentPassword | FieldRole::NewPassword)
            {
                pw_positions.push(pos);
            }
        }

        if let [p0, p1] = pw_positions.as_slice() {
            let second_is_confirm = tokenized
                .get(*p1)
                .is_some_and(|toks| is_confirm_password_tokens(toks));
            let first_is_new = fields
                .get(*p0)
                .is_some_and(|cf| cf.role == FieldRole::NewPassword);
            let second_is_new = fields
                .get(*p1)
                .is_some_and(|cf| cf.role == FieldRole::NewPassword);
            if second_is_confirm || (first_is_new && second_is_new) {
                if let (Some(inp0), Some(cf0)) = (inputs.get(*p0), fields.get_mut(*p0)) {
                    *cf0 =
                        make_classified_field(inp0.index, FieldRole::NewPassword, origin_eligible);
                }
                if let (Some(inp1), Some(cf1)) = (inputs.get(*p1), fields.get_mut(*p1)) {
                    *cf1 =
                        make_classified_field(inp1.index, FieldRole::NewPassword, origin_eligible);
                }
            }
        } else if let [p0, p1, p2] = pw_positions.as_slice() {
            if let (Some(inp0), Some(cf0)) = (inputs.get(*p0), fields.get_mut(*p0)) {
                *cf0 =
                    make_classified_field(inp0.index, FieldRole::CurrentPassword, origin_eligible);
            }
            if let (Some(inp1), Some(cf1)) = (inputs.get(*p1), fields.get_mut(*p1)) {
                *cf1 = make_classified_field(inp1.index, FieldRole::NewPassword, origin_eligible);
            }
            if let (Some(inp2), Some(cf2)) = (inputs.get(*p2), fields.get_mut(*p2)) {
                *cf2 = make_classified_field(inp2.index, FieldRole::NewPassword, origin_eligible);
            }
        }
    }
}

/// Recorded split-OTP box run (`4..=8` consecutive `max_length == Some(1)` inputs in one form).
struct SplitOtpRun<'a> {
    form_key: Option<&'a str>,
    descriptor_indices: Vec<usize>,
}

/// Detects runs of `4..=8` consecutive visible `max_length == Some(1)` digit/OTP inputs within the
/// same form, promotes each participating box to [`FieldRole::Totp`], and returns the runs.
///
/// # Arguments
/// * `inputs` - Bounded slice of [`DomInputDescriptor`] items.
/// * `tokenized` - Aligned per-input token vectors.
/// * `fields` - Mutable slice of [`ClassifiedField`] items to refine.
/// * `origin_eligible` - Whether the page origin is eligible for autofill.
///
/// # Returns
/// * Vector of detected `SplitOtpRun` sequences.
fn promote_split_otp_runs<'a>(
    inputs: &'a [DomInputDescriptor],
    tokenized: &[Vec<String>],
    fields: &mut [ClassifiedField],
    origin_eligible: bool,
) -> Vec<SplitOtpRun<'a>> {
    let mut runs: Vec<SplitOtpRun<'a>> = Vec::new();
    let mut pos = 0usize;
    while pos < inputs.len() {
        let Some(start_inp) = inputs.get(pos) else {
            break;
        };
        if !is_split_otp_box_candidate(start_inp, tokenized.get(pos), fields.get(pos)) {
            pos = pos.saturating_add(1);
            continue;
        }
        let group_form = start_inp.form_key.as_deref();
        let mut end = pos.saturating_add(1);
        while let Some(next_inp) = inputs.get(end) {
            if next_inp.form_key.as_deref() == group_form
                && is_split_otp_box_candidate(next_inp, tokenized.get(end), fields.get(end))
            {
                end = end.saturating_add(1);
            } else {
                break;
            }
        }
        let run_len = end.saturating_sub(pos);
        if (4..=8).contains(&run_len) {
            let mut descriptor_indices = Vec::with_capacity(run_len);
            for slot in pos..end {
                if let (Some(inp), Some(cf)) = (inputs.get(slot), fields.get_mut(slot)) {
                    *cf = make_classified_field(inp.index, FieldRole::Totp, origin_eligible);
                    if let Ok(idx_usize) = usize::try_from(inp.index) {
                        descriptor_indices.push(idx_usize);
                    }
                }
            }
            if descriptor_indices.len() == run_len {
                runs.push(SplitOtpRun {
                    form_key: group_form,
                    descriptor_indices,
                });
            }
        }
        pos = end;
    }
    runs
}

/// Checks whether `item` can participate in a `4..=8` consecutive `max_length == Some(1)` OTP run.
///
/// # Arguments
/// * `item` - Candidate [`DomInputDescriptor`].
/// * `tokens_opt` - Optional tokenized word slice for `item`.
/// * `classified_opt` - Optional initial [`ClassifiedField`] for `item`.
///
/// # Returns
/// * `true` if `item` is a visible, non-honeypot, single-character text/tel/number box.
fn is_split_otp_box_candidate(
    item: &DomInputDescriptor,
    tokens_opt: Option<&Vec<String>>,
    classified_opt: Option<&ClassifiedField>,
) -> bool {
    if is_honeypot_or_non_fillable(item) || item.max_length != Some(1) {
        return false;
    }
    let kind = item.input_type.trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "" | "text" | "tel" | "number") {
        return false;
    }
    if let Some(cf) = classified_opt
        && matches!(
            cf.role,
            FieldRole::BlockedHoneypot
                | FieldRole::CurrentPassword
                | FieldRole::NewPassword
                | FieldRole::Email
        )
    {
        return false;
    }
    if let Some(tokens) = tokens_opt
        && is_explicit_non_credential_ignore(tokens)
    {
        return false;
    }
    true
}

/// Builds a [`FormFillPlan`] scoped strictly to the form owning `focused_index` (or the first
/// credential-bearing form on the page when `focused_index` is `None`).
///
/// # Arguments
/// * `inputs` - Slice of raw [`DomInputDescriptor`] entries.
/// * `classified` - Slice of aligned [`ClassifiedField`] entries.
/// * `split_otp_runs` - Detected `4..=8` box split-OTP runs.
/// * `focused_index` - Optional `DomInputDescriptor::index` currently focused by the user.
///
/// # Returns
/// * [`FormFillPlan`] containing only visible, non-honeypot target field indices in the same form.
fn build_fill_plan(
    inputs: &[DomInputDescriptor],
    classified: &[ClassifiedField],
    split_otp_runs: &[SplitOtpRun<'_>],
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

    let focused_usize = focused_index.and_then(|idx| usize::try_from(idx).ok());
    let chosen_split_run = split_otp_runs
        .iter()
        .find(|run| {
            run.form_key == selected_form_key
                && focused_usize.is_some_and(|f| run.descriptor_indices.contains(&f))
        })
        .or_else(|| {
            split_otp_runs
                .iter()
                .find(|run| run.form_key == selected_form_key)
        });
    if let Some(run) = chosen_split_run {
        plan.totp_indices.clone_from(&run.descriptor_indices);
    }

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

/// Tokenizes `name`, `id_attr`, `placeholder`, `aria_label`, and `label_text` into lowercase
/// delimiter- and camelCase-aware words separated by `""` attribute-boundary sentinels.
///
/// # Arguments
/// * `item` - Detached [`DomInputDescriptor`].
///
/// # Returns
/// * Vector of lowercase word tokens with `""` sentinels between distinct attributes.
fn extract_attribute_tokens(item: &DomInputDescriptor) -> Vec<String> {
    let mut out = Vec::new();
    for attr in [
        item.name.as_str(),
        item.id_attr.as_str(),
        item.placeholder.as_str(),
        item.aria_label.as_str(),
        item.label_text.as_str(),
    ] {
        if !attr.is_empty() {
            append_tokenized_words(attr, &mut out);
            out.push(String::new());
        }
    }
    out
}

/// Splits `raw` on non-alphanumeric delimiters and ASCII `camelCase` / `ACRONYMWord` transitions,
/// pushing lowercased tokens into `out`.
///
/// # Arguments
/// * `raw` - Single attribute or label string.
/// * `out` - Destination token vector.
///
/// # Returns
/// * `()`.
fn append_tokenized_words(raw: &str, out: &mut Vec<String>) {
    let mut chars = raw.chars().peekable();
    let mut current = String::new();
    let mut prev_char: Option<char> = None;

    while let Some(ch) = chars.next() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            prev_char = None;
            continue;
        }
        let next_is_lower = chars.peek().is_some_and(|next| next.is_ascii_lowercase());
        let split_camel = ch.is_ascii_uppercase()
            && prev_char.is_some_and(|prev| {
                prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower)
            });
        if split_camel && !current.is_empty() {
            out.push(std::mem::take(&mut current));
        }
        for lower_ch in ch.to_lowercase() {
            current.push(lower_ch);
        }
        prev_char = Some(ch);
    }
    if !current.is_empty() {
        out.push(current);
    }
}

/// Evaluates whether a single word `token` equals `target` or equals `target` followed strictly
/// by ASCII digits (e.g., `"otp1"` matches `"otp"` while `"rootpath"` and `"research"` do not).
///
/// # Arguments
/// * `token` - Single lowercased word token (or `""` boundary sentinel).
/// * `target` - Lowercase target keyword.
///
/// # Returns
/// * `true` on exact or trailing-digit word match; `false` otherwise.
fn token_matches(token: &str, target: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if token == target {
        return true;
    }
    if target.bytes().all(|b| b.is_ascii_alphabetic())
        && let Some(suffix) = token.strip_prefix(target)
    {
        return !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Checks whether `tokens` contains any standalone keyword in `single_tokens` or any contiguous
/// multi-word sequence in `phrases`.
///
/// # Arguments
/// * `tokens` - Lowercased token slice with `""` attribute-boundary sentinels.
/// * `single_tokens` - Single-word keywords to match.
/// * `phrases` - Multi-word contiguous keyword slices to match within a single attribute.
///
/// # Returns
/// * `true` if any single token or contiguous phrase matches; `false` otherwise.
fn has_token_or_phrase(tokens: &[String], single_tokens: &[&str], phrases: &[&[&str]]) -> bool {
    if tokens
        .iter()
        .any(|tok| single_tokens.iter().any(|kw| token_matches(tok, kw)))
    {
        return true;
    }
    for phrase in phrases {
        if !phrase.is_empty()
            && tokens.windows(phrase.len()).any(|window| {
                window
                    .iter()
                    .zip(phrase.iter())
                    .all(|(tok, kw)| token_matches(tok, kw))
            })
        {
            return true;
        }
    }
    false
}

/// Checks whether an ASCII hostname contains an `xn--` punycode prefix (case-insensitively).
///
/// # Arguments
/// * `ascii_host` - Pure-ASCII candidate hostname slice.
///
/// # Returns
/// * `true` if `ascii_host` contains `"xn--"` in any ASCII letter casing; `false` otherwise.
fn contains_ascii_punycode_prefix(ascii_host: &str) -> bool {
    ascii_host
        .as_bytes()
        .windows(4)
        .any(|window| window.eq_ignore_ascii_case(b"xn--"))
}

/// Validates and lowercases a DNS hostname (via UTS #46 IDNA2008 punycode normalization) or strict
/// 4-octet decimal IPv4 literal, matching `coyote-vault-core::autofill`.
///
/// # Arguments
/// * `raw` - Raw authority hostname.
///
/// # Returns
/// * `Some(String)` normalized lowercase ASCII hostname, or `None` if malformed, non-canonical
///   IDNA, trailing-dot, all-numeric TLD, or hex/octal/shorthand IPv4 alias.
fn validate_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 2048 || raw.ends_with('.') || raw.contains('@') {
        return None;
    }
    let lower = if raw.is_ascii() && !contains_ascii_punycode_prefix(raw) {
        if raw.len() > 253 {
            return None;
        }
        raw.to_ascii_lowercase()
    } else {
        let ascii = idna::uts46::Uts46::new()
            .to_ascii(
                raw.as_bytes(),
                idna::uts46::AsciiDenyList::STD3,
                idna::uts46::Hyphens::CheckFirstLast,
                idna::uts46::DnsLength::Verify,
            )
            .ok()?
            .into_owned();
        if ascii.bytes().any(|b| b.is_ascii_uppercase()) {
            ascii.to_ascii_lowercase()
        } else {
            ascii
        }
    };
    if lower.is_empty() || lower.len() > 253 || lower.ends_with('.') {
        return None;
    }
    let mut labels = 0usize;
    let mut last_label = "";
    for label in lower.split('.') {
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
    if let Some(hex_tail) = last_label.strip_prefix("0x")
        && (hex_tail.is_empty() || hex_tail.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    if !last_label.bytes().any(|b| b.is_ascii_alphabetic()) {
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
            label_text: String::new(),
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
    fn negative_offcanvas_coordinates_are_blocked_while_scrolled_viewport_coordinates_pass() {
        let result = classify_page_inputs(&PageClassificationRequest {
            tab_url: "https://login.example.com/auth".to_owned(),
            focused_index: Some(2),
            inputs: vec![
                // Completely left of viewport (left=-300, width=200 -> right=-100 <= 0)
                sample_input(0, -300, 120, 200, 36),
                // Extreme negative top off-canvas honeypot (top=-5000 < -4096)
                sample_input(1, 40, -5000, 200, 40),
                // Form on a tall page or below fold (viewport top_px=420 or even 25_000)
                sample_input(2, 40, 25_000, 240, 36),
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

    #[test]
    fn delimiter_aware_tokens_prevent_research_rootpath_and_bank_account_false_positives() {
        let mk_text = |index: u32, name: &str, label: &str| DomInputDescriptor {
            index,
            form_key: Some("f-tokens".to_owned()),
            input_type: "text".to_owned(),
            autocomplete: String::new(),
            name: name.to_owned(),
            id_attr: String::new(),
            placeholder: String::new(),
            aria_label: String::new(),
            label_text: label.to_owned(),
            max_length: None,
            visible: true,
            opacity_milli: 1000,
            width_px: 260,
            height_px: 38,
            left_px: 40,
            top_px: 100,
            readonly_or_disabled: false,
        };

        // Standalone without sibling password:
        let standalone = classify_page_inputs(&PageClassificationRequest {
            tab_url: "https://portal.example.com/profile".to_owned(),
            focused_index: Some(0),
            inputs: vec![
                mk_text(0, "research_email", "Research Institution Email"),
                mk_text(1, "rootpath", "Project Rootpath"),
                mk_text(2, "bank_account_number", "Bank Account Number"),
                mk_text(3, "fld_x", "One-Time Verification Code"),
            ],
        });
        // "research" does NOT trigger "search" ignore; "email" matches cleanly:
        assert_eq!(standalone.fields[0].role, FieldRole::Email);
        // "rootpath" does NOT falsely match "otp":
        assert_eq!(standalone.fields[1].role, FieldRole::Ignore);
        // "bank_account_number" does NOT falsely match "account" as a login username:
        assert_eq!(standalone.fields[2].role, FieldRole::Ignore);
        // `<label>` text classifies unlabelled `fld_x` as `Totp`:
        assert_eq!(standalone.fields[3].role, FieldRole::Totp);
    }

    #[test]
    fn promotes_two_password_signup_and_three_password_change_forms_and_six_box_split_otp() {
        let mk_pw = |index: u32, form: &str, name: &str, label: &str| DomInputDescriptor {
            index,
            form_key: Some(form.to_owned()),
            input_type: "password".to_owned(),
            autocomplete: String::new(),
            name: name.to_owned(),
            id_attr: String::new(),
            placeholder: String::new(),
            aria_label: String::new(),
            label_text: label.to_owned(),
            max_length: None,
            visible: true,
            opacity_milli: 1000,
            width_px: 260,
            height_px: 38,
            left_px: 40,
            top_px: 120,
            readonly_or_disabled: false,
        };

        // 1. Two-password signup without `autocomplete="new-password"`:
        let signup = classify_page_inputs(&PageClassificationRequest {
            tab_url: "https://app.example.com/signup".to_owned(),
            focused_index: Some(0),
            inputs: vec![
                mk_pw(0, "signup-form", "password", "Password"),
                mk_pw(1, "signup-form", "confirm_password", "Confirm password"),
            ],
        });
        assert_eq!(signup.fields[0].role, FieldRole::NewPassword);
        assert_eq!(signup.fields[1].role, FieldRole::NewPassword);
        assert_eq!(signup.active_plan.current_password_index, None);
        assert_eq!(signup.active_plan.new_password_index, Some(0));
        assert_eq!(signup.active_plan.confirm_password_index, Some(1));

        // 2. Three-password Change-Password form:
        let change_pw = classify_page_inputs(&PageClassificationRequest {
            tab_url: "https://app.example.com/settings/security".to_owned(),
            focused_index: Some(1),
            inputs: vec![
                mk_pw(0, "change-form", "old_password", "Current password"),
                mk_pw(1, "change-form", "password", "New password"),
                mk_pw(2, "change-form", "password_confirmation", "Repeat password"),
            ],
        });
        assert_eq!(change_pw.fields[0].role, FieldRole::CurrentPassword);
        assert_eq!(change_pw.fields[1].role, FieldRole::NewPassword);
        assert_eq!(change_pw.fields[2].role, FieldRole::NewPassword);
        assert_eq!(change_pw.active_plan.current_password_index, Some(0));
        assert_eq!(change_pw.active_plan.new_password_index, Some(1));
        assert_eq!(change_pw.active_plan.confirm_password_index, Some(2));

        // 3. Six-box split OTP form (`max_length == Some(1)`):
        let otp_boxes: Vec<DomInputDescriptor> = (0..6u32)
            .map(|i| DomInputDescriptor {
                index: i,
                form_key: Some("otp-form".to_owned()),
                input_type: "text".to_owned(),
                autocomplete: if i == 0 {
                    "one-time-code".to_owned()
                } else {
                    String::new()
                },
                name: String::new(),
                id_attr: String::new(),
                placeholder: String::new(),
                aria_label: format!("Digit {}", i + 1),
                label_text: String::new(),
                max_length: Some(1),
                visible: true,
                opacity_milli: 1000,
                width_px: 42,
                height_px: 48,
                left_px: 40 + (i as i32) * 50,
                top_px: 180,
                readonly_or_disabled: false,
            })
            .collect();
        let split_otp = classify_page_inputs(&PageClassificationRequest {
            tab_url: "https://app.example.com/2fa".to_owned(),
            focused_index: Some(0),
            inputs: otp_boxes,
        });
        for field in &split_otp.fields {
            assert_eq!(field.role, FieldRole::Totp);
            assert!(field.show_badge);
        }
        assert_eq!(split_otp.active_plan.totp_indices, vec![0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn canonicalizes_rfc5952_ipv6_authorities_and_rejects_malformed_or_mapped_ipv6() {
        assert_eq!(
            inspect_autofill_tab_url("http://[0:0:0:0:0:0:0:1]:8080/login"),
            Some(("http://[::1]:8080".to_owned(), "[::1]".to_owned()))
        );
        assert_eq!(
            inspect_autofill_tab_url("http://[0000:0000:0000:0000:0000:0000:0000:0001]:80/"),
            Some(("http://[::1]".to_owned(), "[::1]".to_owned()))
        );
        assert_eq!(
            inspect_autofill_tab_url("https://[2001:0DB8:0000:0000:0000:0000:0000:0001]:8443/auth"),
            Some((
                "https://[2001:db8:0:0:0:0:0:1]:8443".to_owned(),
                "[2001:db8:0:0:0:0:0:1]".to_owned()
            ))
        );

        for invalid in [
            "https://[deadbeef]/",
            "https://[:::1]/",
            "https://[1:2:3:4:5:6:7:]/",
            "https://[:1::2]/",
            "https://[1:2:3:4:5:6:7::8]/",
            "https://[::ffff:127.0.0.1]/",
            "https://[::ffff:7f00:1]/",
            "http://[2001:db8::1]:8080/",
        ] {
            assert_eq!(
                inspect_autofill_tab_url(invalid),
                None,
                "expected {invalid} to be rejected"
            );
        }
    }

    #[test]
    fn canonicalizes_unicode_idn_hostnames_via_uts46() {
        assert_eq!(
            inspect_autofill_tab_url("https://münchen.de/login"),
            Some((
                "https://xn--mnchen-3ya.de".to_owned(),
                "xn--mnchen-3ya.de".to_owned()
            ))
        );
        assert_eq!(
            inspect_autofill_tab_url("https://例え.jp:8443/"),
            Some((
                "https://xn--r8jz45g.jp:8443".to_owned(),
                "xn--r8jz45g.jp".to_owned()
            ))
        );
        assert_eq!(
            inspect_autofill_tab_url("https://XN--MNCHEN-3YA.DE/"),
            Some((
                "https://xn--mnchen-3ya.de".to_owned(),
                "xn--mnchen-3ya.de".to_owned()
            ))
        );
        assert_eq!(inspect_autofill_tab_url("https://münchen.de./"), None);
        assert_eq!(inspect_autofill_tab_url("http://münchen.de/"), None);
        assert_eq!(inspect_autofill_tab_url("https://127.1/"), None);
        assert_eq!(inspect_autofill_tab_url("https://0x7f000001/"), None);
    }
}
