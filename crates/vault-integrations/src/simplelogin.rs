// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! SimpleLogin BYOK (and Managed-Relay-compatible) email alias provider.
//!
//! Implements [`EmailAliasProvider`] over SimpleLogin's REST endpoints (`/api/v5/alias/options`,
//! `/api/v2/mailboxes`, `/api/alias/random/new`, and `/api/v3/alias/custom/new`).
//!
//! # Privacy & Security Invariants
//!
//! - **Default Hostname Redaction:** When `share_hostname` is `false` (the default), `?hostname=`
//!   is omitted on the wire while `prefix_suggestion` is still derived locally from the login
//!   item's registrable domain; when opted in, only the registrable eTLD+1 domain is sent.
//! - **SSRF-Hardened Self-Hosted Origins:** Custom SimpleLogin base URLs pass through
//!   [`normalize_custom_https_base_url`] and [`HardenedHttpClient`]'s DNS-level public-IP guard.
//! - **Verified Mailbox & Input Sanitization:** Retains only `verified == true` destination
//!   mailboxes, normalizes both `signed-suffix` and `signed_suffix` wire keys, rejects control or
//!   bidirectional-override characters in notes/display names, and zeroizes auth headers and JSON bodies.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    AliasMailboxOption, AliasOptions, AliasRecommendation, AliasSuffixOption, CreatedAlias,
    CustomAliasRequest, EmailAliasProvider, IntegrationError, RandomAliasKind,
    domain::{extract_registrable_domain, percent_encode_component, sanitize_alias_prefix},
    http_client::{HardenedHttpClient, normalize_custom_https_base_url},
};

/// Default public SimpleLogin HTTPS API origin when no custom self-hosted base URL is configured.
pub const DEFAULT_SIMPLELOGIN_BASE_URL: &str = "https://app.simplelogin.io";

/// Authentication header wire convention used by SimpleLogin-compatible REST endpoints.
#[derive(Clone)]
pub enum AliasAuthHeader {
    /// BYOK SimpleLogin API key (`Authentication: <api_key>`).
    SimpleLoginApiKey(Zeroizing<String>),
    /// Bearer token (`Authorization: Bearer <token>`) for composition-root Managed Relay providers.
    BearerToken(Zeroizing<String>),
}

impl AliasAuthHeader {
    /// Formats the authentication credential as an HTTP `(header_name, zeroizing_header_value)` pair.
    ///
    /// # Arguments
    /// * `self` - Authentication variant (`SimpleLoginApiKey` or `BearerToken`).
    ///
    /// # Returns
    /// Tuple of static header name (`"Authentication"` or `"Authorization"`) and zeroizing header value.
    fn to_header_pair(&self) -> (&'static str, Zeroizing<String>) {
        match self {
            Self::SimpleLoginApiKey(key) => ("Authentication", key.clone()),
            Self::BearerToken(token) => (
                "Authorization",
                Zeroizing::new(format!("Bearer {}", token.as_str())),
            ),
        }
    }
}

/// Hardened SimpleLogin REST client implementing [`EmailAliasProvider`].
pub struct SimpleLoginAliasProvider {
    client: Arc<HardenedHttpClient>,
    auth: AliasAuthHeader,
    base_url: String,
    share_hostname: bool,
    default_mailbox_ids: Vec<u64>,
}

impl SimpleLoginAliasProvider {
    /// Constructs a BYOK SimpleLogin provider authenticating via `Authentication: <api_key>` and
    /// validating any custom self-hosted `https://` base URL against SSRF rules.
    ///
    /// # Arguments
    /// * `client` - Shared SSRF-guarded [`HardenedHttpClient`].
    /// * `api_key` - Zeroizing SimpleLogin API key string.
    /// * `custom_base_url` - Optional self-hosted SimpleLogin HTTPS origin (`None` defaults to [`DEFAULT_SIMPLELOGIN_BASE_URL`]).
    /// * `share_hostname` - Whether to send the registrable eTLD+1 domain as `?hostname=` during `fetch_options`.
    /// * `default_mailbox_ids` - Preferred verified mailbox IDs used when a custom alias request omits `mailbox_ids`.
    ///
    /// # Returns
    /// Configured [`SimpleLoginAliasProvider`], or [`IntegrationError`] if `custom_base_url` fails HTTPS/SSRF validation.
    pub fn new_byok(
        client: Arc<HardenedHttpClient>,
        api_key: Zeroizing<String>,
        custom_base_url: Option<&str>,
        share_hostname: bool,
        default_mailbox_ids: Vec<u64>,
    ) -> Result<Self, IntegrationError> {
        Self::new_with_auth(
            client,
            AliasAuthHeader::SimpleLoginApiKey(api_key),
            custom_base_url,
            share_hostname,
            default_mailbox_ids,
        )
    }

    /// Constructs a SimpleLogin-compatible provider using an explicit [`AliasAuthHeader`] scheme
    /// (supporting both BYOK API keys and Managed Relay bearer tokens).
    ///
    /// # Arguments
    /// * `client` - Shared SSRF-guarded [`HardenedHttpClient`].
    /// * `auth` - Authentication header credential ([`AliasAuthHeader`]).
    /// * `custom_base_url` - Optional custom HTTPS base URL (`None` or blank uses [`DEFAULT_SIMPLELOGIN_BASE_URL`]).
    /// * `share_hostname` - Whether to include `?hostname=<registrable_domain>` on `/api/v5/alias/options`.
    /// * `default_mailbox_ids` - Default destination mailbox IDs for custom alias creation.
    ///
    /// # Returns
    /// Configured [`SimpleLoginAliasProvider`], or [`IntegrationError`] if `custom_base_url` is invalid or SSRF-blocked.
    pub fn new_with_auth(
        client: Arc<HardenedHttpClient>,
        auth: AliasAuthHeader,
        custom_base_url: Option<&str>,
        share_hostname: bool,
        default_mailbox_ids: Vec<u64>,
    ) -> Result<Self, IntegrationError> {
        let base_url = match custom_base_url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(custom) => normalize_custom_https_base_url(custom)?,
            None => DEFAULT_SIMPLELOGIN_BASE_URL.to_owned(),
        };
        Ok(Self {
            client,
            auth,
            base_url,
            share_hostname,
            default_mailbox_ids,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_test_origin(
        client: Arc<HardenedHttpClient>,
        api_key: Zeroizing<String>,
        base_url: String,
        share_hostname: bool,
        default_mailbox_ids: Vec<u64>,
    ) -> Self {
        Self {
            client,
            auth: AliasAuthHeader::SimpleLoginApiKey(api_key),
            base_url,
            share_hostname,
            default_mailbox_ids,
        }
    }

    /// Queries `GET /api/v2/mailboxes` when `/api/v5/alias/options` omits destination mailboxes
    /// (as seen on some self-hosted SimpleLogin versions), filtering out unverified mailboxes.
    ///
    /// # Arguments
    /// * `self` - Provider instance supplying the base URL, auth header, and HTTP client.
    ///
    /// # Returns
    /// Vector of verified [`AliasMailboxOption`] entries (empty on non-`200` non-auth responses), or
    /// [`IntegrationError::Unauthorized`] / [`IntegrationError::Transport`] on auth or network failure.
    fn fetch_mailboxes_fallback(&self) -> Result<Vec<AliasMailboxOption>, IntegrationError> {
        #[derive(Deserialize)]
        struct MailboxesEnvelope {
            #[serde(default)]
            mailboxes: Vec<RawMailbox>,
        }
        #[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
        struct RawMailbox {
            #[zeroize(skip)]
            id: u64,
            email: String,
            #[serde(default)]
            #[zeroize(skip)]
            default: bool,
            #[serde(default = "super_true")]
            #[zeroize(skip)]
            verified: bool,
        }
        /// Serde default helper treating omitted `verified` fields on `/api/v2/mailboxes` rows as `true`.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// Always returns `true`.
        fn super_true() -> bool {
            true
        }

        let (h_name, h_val) = self.auth.to_header_pair();
        let url = format!("{}/api/v2/mailboxes", self.base_url);
        let resp = self.client.get(
            &url,
            &[(h_name, h_val.as_str()), ("Accept", "application/json")],
        )?;
        if resp.status == 401 || resp.status == 403 {
            return Err(IntegrationError::Unauthorized);
        }
        if resp.status != 200 {
            return Ok(Vec::new());
        }
        let parsed: MailboxesEnvelope =
            serde_json::from_slice(resp.body.as_slice()).unwrap_or(MailboxesEnvelope {
                mailboxes: Vec::new(),
            });
        let mut out = Vec::with_capacity(parsed.mailboxes.len());
        for mut m in parsed.mailboxes {
            if m.verified {
                out.push(AliasMailboxOption {
                    id: m.id,
                    email: std::mem::take(&mut m.email),
                    is_default: m.default,
                    verified: m.verified,
                });
            }
        }
        Ok(out)
    }
}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct RawOptionsResponse {
    #[zeroize(skip)]
    can_create: bool,
    #[serde(default)]
    prefix_suggestion: Option<String>,
    #[serde(default)]
    suffixes: Vec<AliasSuffixOption>,
    #[serde(default)]
    mailboxes: Vec<AliasMailboxOption>,
    #[serde(default)]
    recommendation: Option<AliasRecommendation>,
}

#[derive(Serialize)]
struct NoteBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
}

#[derive(Serialize)]
struct CustomCreateBody<'a> {
    alias_prefix: &'a str,
    signed_suffix: &'a str,
    mailbox_ids: &'a [u64],
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct RawCreatedAlias {
    alias: String,
    #[serde(default)]
    #[zeroize(skip)]
    id: Option<u64>,
}

#[derive(Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
struct RawErrorMessage {
    #[serde(default)]
    error: Option<String>,
}

impl EmailAliasProvider for SimpleLoginAliasProvider {
    /// Fetches `/api/v5/alias/options` (redacting `hostname_hint` on the wire unless
    /// `self.share_hostname` is `true`), retains only verified mailboxes with `/api/v2/mailboxes`
    /// fallback, and fills any missing `prefix_suggestion` locally.
    ///
    /// # Arguments
    /// * `hostname_hint` - Optional login item URL or hostname from which a registrable domain is extracted locally.
    ///
    /// # Returns
    /// [`AliasOptions`] containing quota state, signed suffixes, verified mailboxes, and prefix suggestion,
    /// or [`IntegrationError`] on `401`/`403` auth rejection, `429` rate limiting, or malformed JSON.
    fn fetch_options(&self, hostname_hint: Option<&str>) -> Result<AliasOptions, IntegrationError> {
        let local_domain = hostname_hint
            .and_then(extract_registrable_domain)
            .map(Zeroizing::new);
        let url = Zeroizing::new(
            if self.share_hostname
                && let Some(ref domain) = local_domain
            {
                let encoded = percent_encode_component(domain.as_str());
                format!(
                    "{}/api/v5/alias/options?hostname={}",
                    self.base_url,
                    encoded.as_str()
                )
            } else {
                format!("{}/api/v5/alias/options", self.base_url)
            },
        );

        let (h_name, h_val) = self.auth.to_header_pair();
        let response = self.client.get(
            url.as_str(),
            &[(h_name, h_val.as_str()), ("Accept", "application/json")],
        )?;
        match response.status {
            401 | 403 => return Err(IntegrationError::Unauthorized),
            429 => {
                return Err(IntegrationError::RateLimited {
                    retry_after_ms: response
                        .retry_after_secs
                        .unwrap_or(5)
                        .saturating_mul(1000)
                        .clamp(1_000, 300_000),
                });
            }
            200 => {}
            status => {
                return Err(IntegrationError::Transport(format!(
                    "SimpleLogin options returned HTTP {status}"
                )));
            }
        }
        crate::hibp::ensure_json_content_type_or_shape(
            &response.content_type,
            response.body.as_slice(),
        )?;
        let mut parsed: RawOptionsResponse = serde_json::from_slice(response.body.as_slice())
            .map_err(|_| {
                IntegrationError::MalformedResponse("invalid SimpleLogin options JSON".into())
            })?;

        parsed.mailboxes.retain(|mailbox| mailbox.verified);
        if parsed.mailboxes.is_empty() {
            parsed.mailboxes = self.fetch_mailboxes_fallback().unwrap_or_default();
        }
        // Populate a local registrable-domain prefix suggestion when hostname sharing is disabled.
        let prefix_suggestion = parsed
            .prefix_suggestion
            .take()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                local_domain
                    .as_deref()
                    .map(String::as_str)
                    .and_then(|d| d.split('.').next())
                    .and_then(sanitize_alias_prefix)
            });

        Ok(AliasOptions {
            can_create: parsed.can_create,
            prefix_suggestion,
            suffixes: std::mem::take(&mut parsed.suffixes),
            mailboxes: std::mem::take(&mut parsed.mailboxes),
            recommendation: parsed.recommendation.take(),
        })
    }

    /// Creates a random SimpleLogin alias via `POST /api/alias/random/new?mode=word|uuid` with an
    /// optional sanitized note serialized in a `Zeroizing` JSON body.
    ///
    /// # Arguments
    /// * `kind` - Random alias mode ([`RandomAliasKind::Word`] or [`RandomAliasKind::Uuid`]).
    /// * `note` - Optional note (`<= 512` chars, free of control/bidi characters) stored with the alias.
    ///
    /// # Returns
    /// [`CreatedAlias`] parsed from HTTP `200`/`201`, or [`IntegrationError`] on invalid note,
    /// quota exhaustion, unauthorized credentials, rate limiting, or transport error.
    fn create_random(
        &self,
        kind: RandomAliasKind,
        note: Option<&str>,
    ) -> Result<CreatedAlias, IntegrationError> {
        let url = format!(
            "{}/api/alias/random/new?mode={}",
            self.base_url,
            kind.as_query_str()
        );
        let clean_note = sanitize_optional_note(note)?;
        let body = Zeroizing::new(
            serde_json::to_vec(&NoteBody {
                note: clean_note.as_ref().map(|s| s.as_str()),
            })
            .map_err(|_| {
                IntegrationError::InvalidConfig("failed encoding random alias body".into())
            })?,
        );
        let (h_name, h_val) = self.auth.to_header_pair();
        let response = self.client.post_json(
            &url,
            &[(h_name, h_val.as_str()), ("Accept", "application/json")],
            Some(body.as_slice()),
        )?;
        parse_created_alias_response(
            &response.content_type,
            response.status,
            response.retry_after_secs,
            response.body.as_slice(),
        )
    }

    /// Creates a custom SimpleLogin alias via `POST /api/v3/alias/custom/new` using a sanitized
    /// lowercase `alias_prefix`, a `signed_suffix`, and deduplicated verified destination `mailbox_ids`.
    ///
    /// # Arguments
    /// * `req` - [`CustomAliasRequest`] specifying prefix, signed suffix, explicit or default mailbox IDs, note, and display name.
    ///
    /// # Returns
    /// [`CreatedAlias`] parsed from HTTP `200`/`201`, or [`IntegrationError`] if prefix/suffix/mailbox
    /// validation fails or SimpleLogin rejects the request.
    fn create_custom(&self, req: &CustomAliasRequest) -> Result<CreatedAlias, IntegrationError> {
        let clean_prefix = sanitize_single_line_prefix(&req.alias_prefix)?;
        if req.signed_suffix.trim().is_empty() || req.signed_suffix.len() > 4096 {
            return Err(IntegrationError::InvalidConfig(
                "signed alias suffix is required".into(),
            ));
        }
        let raw_mailbox_ids: Vec<u64> = if !req.mailbox_ids.is_empty() {
            req.mailbox_ids.clone()
        } else if !self.default_mailbox_ids.is_empty() {
            self.default_mailbox_ids.clone()
        } else {
            let options = self.fetch_options(None)?;
            options
                .mailboxes
                .iter()
                .find(|m| m.is_default)
                .or_else(|| options.mailboxes.first())
                .map(|m| vec![m.id])
                .unwrap_or_default()
        };
        let mut mailbox_ids = Vec::with_capacity(raw_mailbox_ids.len().min(32));
        for id in raw_mailbox_ids {
            if id > 0 && !mailbox_ids.contains(&id) && mailbox_ids.len() < 32 {
                mailbox_ids.push(id);
            }
        }
        if mailbox_ids.is_empty() {
            return Err(IntegrationError::InvalidConfig(
                "at least one SimpleLogin destination mailbox is required for custom aliases"
                    .into(),
            ));
        }
        let clean_note = sanitize_optional_note(req.note.as_deref())?;
        let clean_name = sanitize_optional_sender_name(req.name.as_deref())?;
        let payload = Zeroizing::new(
            serde_json::to_vec(&CustomCreateBody {
                alias_prefix: clean_prefix.as_str(),
                signed_suffix: req.signed_suffix.trim(),
                mailbox_ids: &mailbox_ids,
                note: clean_note.as_ref().map(|s| s.as_str()),
                name: clean_name.as_ref().map(|s| s.as_str()),
            })
            .map_err(|_| {
                IntegrationError::InvalidConfig("failed encoding custom alias body".into())
            })?,
        );
        let url = format!("{}/api/v3/alias/custom/new", self.base_url);
        let (h_name, h_val) = self.auth.to_header_pair();
        let response = self.client.post_json(
            &url,
            &[(h_name, h_val.as_str()), ("Accept", "application/json")],
            Some(payload.as_slice()),
        )?;
        parse_created_alias_response(
            &response.content_type,
            response.status,
            response.retry_after_secs,
            response.body.as_slice(),
        )
    }
}

/// Strips ASCII tabs/CR/LF, trims whitespace, validates `1..=64` characters in `[A-Za-z0-9._-]`,
/// and normalizes a custom SimpleLogin `alias_prefix` to lowercase ASCII.
///
/// # Arguments
/// * `raw` - User-entered custom alias prefix string.
///
/// # Returns
/// Sanitized lowercase prefix string (`1..=64` bytes), or [`IntegrationError::InvalidConfig`] when
/// empty, longer than 64 bytes, or containing disallowed characters.
fn sanitize_single_line_prefix(raw: &str) -> Result<Zeroizing<String>, IntegrationError> {
    let stripped = Zeroizing::new(
        raw.chars()
            .filter(|ch| !matches!(*ch, '\t' | '\r' | '\n'))
            .collect::<String>(),
    );
    let trimmed = stripped.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed.bytes().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_uppercase()
                || b.is_ascii_digit()
                || matches!(b, b'-' | b'_' | b'.')
        })
    {
        return Err(IntegrationError::InvalidConfig(
            "alias prefix must contain 1..=64 letters, digits, '.', '-', or '_'".into(),
        ));
    }
    Ok(Zeroizing::new(trimmed.to_ascii_lowercase()))
}

/// Validates and trims an optional alias note (`<= 512` Unicode scalar values, permitting `\n`
/// while rejecting other control and bidirectional-override characters).
///
/// # Arguments
/// * `note` - Optional note text attached to a random or custom alias request.
///
/// # Returns
/// `Ok(None)` when absent or blank, `Ok(Some(Zeroizing<String>))` when valid, or
/// [`IntegrationError::InvalidConfig`] when exceeding 512 characters or containing forbidden control characters.
fn sanitize_optional_note(
    note: Option<&str>,
) -> Result<Option<Zeroizing<String>>, IntegrationError> {
    let Some(raw) = note.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().count() > 512
        || raw.chars().any(|ch| {
            (ch.is_control() && ch != '\n') || coyote_vault_core::envelope::is_bidi_control(ch)
        })
    {
        return Err(IntegrationError::InvalidConfig(
            "alias note exceeds 512 characters or contains control characters".into(),
        ));
    }
    Ok(Some(Zeroizing::new(raw.to_owned())))
}

/// Validates and trims an optional single-line alias sender display name (`<= 128` characters,
/// rejecting all control and bidirectional-override characters).
///
/// # Arguments
/// * `name` - Optional sender display name associated with a custom alias.
///
/// # Returns
/// `Ok(None)` when absent or blank, `Ok(Some(Zeroizing<String>))` when valid, or
/// [`IntegrationError::InvalidConfig`] when exceeding 128 characters or containing control/bidi characters.
fn sanitize_optional_sender_name(
    name: Option<&str>,
) -> Result<Option<Zeroizing<String>>, IntegrationError> {
    let Some(raw) = name.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.chars().count() > 128
        || raw
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(IntegrationError::InvalidConfig(
            "alias display name exceeds 128 characters or contains control characters".into(),
        ));
    }
    Ok(Some(Zeroizing::new(raw.to_owned())))
}

/// Parses a SimpleLogin alias creation HTTP response (`200`/`201`, `400`, `401`/`403`, `429`),
/// distinguishing plan/quota exhaustion errors from invalid credentials and malformed JSON.
///
/// # Arguments
/// * `content_type` - Optional HTTP `Content-Type` response header.
/// * `status` - HTTP status code returned by SimpleLogin.
/// * `retry_after_secs` - Optional clamped `Retry-After` seconds header value.
/// * `body` - Raw HTTP response body bytes.
///
/// # Returns
/// Validated [`CreatedAlias`] containing an `@`-bearing email address on `200`/`201`, or
/// [`IntegrationError`] (`QuotaExceeded`, `Unauthorized`, `InvalidConfig`, `RateLimited`, `MalformedResponse`, or `Transport`).
fn parse_created_alias_response(
    content_type: &Option<String>,
    status: u16,
    retry_after_secs: Option<u64>,
    body: &[u8],
) -> Result<CreatedAlias, IntegrationError> {
    match status {
        200 | 201 => {
            crate::hibp::ensure_json_content_type_or_shape(content_type, body)?;
            let mut created: RawCreatedAlias = serde_json::from_slice(body).map_err(|_| {
                IntegrationError::MalformedResponse("invalid SimpleLogin alias JSON".into())
            })?;
            if created.alias.trim().is_empty() || !created.alias.contains('@') {
                return Err(IntegrationError::MalformedResponse(
                    "SimpleLogin returned an invalid alias address".into(),
                ));
            }
            Ok(CreatedAlias {
                alias: std::mem::take(&mut created.alias),
                id: created.id,
            })
        }
        401 | 403 => {
            if let Ok(mut err_obj) = serde_json::from_slice::<RawErrorMessage>(body)
                && let Some(msg) = err_obj.error.take()
                && (msg.to_ascii_lowercase().contains("quota")
                    || msg.to_ascii_lowercase().contains("upgrade")
                    || msg.to_ascii_lowercase().contains("limit")
                    || msg.to_ascii_lowercase().contains("can not create"))
            {
                return Err(IntegrationError::QuotaExceeded(msg));
            }
            Err(IntegrationError::Unauthorized)
        }
        400 => {
            let detail = serde_json::from_slice::<RawErrorMessage>(body)
                .ok()
                .and_then(|mut e| e.error.take())
                .unwrap_or_else(|| "SimpleLogin rejected the alias request".into());
            if detail.to_ascii_lowercase().contains("quota")
                || detail.to_ascii_lowercase().contains("exceed")
            {
                return Err(IntegrationError::QuotaExceeded(detail));
            }
            Err(IntegrationError::InvalidConfig(detail))
        }
        429 => Err(IntegrationError::RateLimited {
            retry_after_ms: retry_after_secs
                .unwrap_or(5)
                .saturating_mul(1000)
                .clamp(1_000, 300_000),
        }),
        other => Err(IntegrationError::Transport(format!(
            "SimpleLogin returned HTTP {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        net::TcpListener,
        sync::{Arc, Mutex},
        thread,
    };

    use zeroize::Zeroizing;

    use super::SimpleLoginAliasProvider;
    use crate::{
        CustomAliasRequest, EmailAliasProvider, RandomAliasKind,
        http_client::{HardenedHttpClient, read_test_http_request},
    };

    #[test]
    fn simplelogin_redacts_hostname_by_default_parses_hyphenated_signed_suffix_and_posts_underscore_key()
     {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec_clone = Arc::clone(&recorded);

        let server = thread::spawn(move || {
            for _ in 0..4 {
                let Some(mut stream) = crate::http_client::accept_test_stream(
                    &listener,
                    std::time::Duration::from_secs(5),
                ) else {
                    break;
                };
                let req = read_test_http_request(&mut stream);
                rec_clone.lock().unwrap().push(req.clone());
                let first_line = req.lines().next().unwrap_or("");
                let resp = if first_line.contains("/api/v5/alias/options") {
                    let body = r#"{"can_create":true,"suffixes":[{"suffix":".abc@simplelogin.co","signed-suffix":"tok_123","is_custom":false,"is_premium":false}],"mailboxes":[{"id":7,"email":"me@proton.me","is_default":true,"verified":true}],"recommendation":{"alias":"github.prev@simplelogin.co","hostname":"github.com"}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first_line.contains("/api/alias/random/new?mode=word") {
                    let body = r#"{"alias":"calm.coyote@simplelogin.co","id":101}"#;
                    format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = r#"{"alias":"github.abc@simplelogin.co","id":102}"#;
                    format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let client = Arc::new(HardenedHttpClient::new_loopback_for_test(addr));
        let base = format!("http://127.0.0.1:{}", addr.port());

        // 1. Default `share_hostname = false`: `?hostname=` must NOT appear on wire, while local
        // prefix suggestion ("github") is still computed locally!
        let private_provider = SimpleLoginAliasProvider::with_test_origin(
            Arc::clone(&client),
            Zeroizing::new("sl-test-key".into()),
            base.clone(),
            false,
            vec![7],
        );
        let opts = private_provider
            .fetch_options(Some("https://gist.github.com/login"))
            .unwrap();
        assert!(opts.can_create);
        assert_eq!(opts.prefix_suggestion.as_deref(), Some("github"));
        assert_eq!(opts.suffixes[0].signed_suffix, "tok_123");

        let rnd = private_provider
            .create_random(RandomAliasKind::Word, Some("GitHub"))
            .unwrap();
        assert_eq!(rnd.alias, "calm.coyote@simplelogin.co");

        let custom = private_provider
            .create_custom(&CustomAliasRequest {
                alias_prefix: "github\t\n".into(),
                signed_suffix: opts.suffixes[0].signed_suffix.clone(),
                mailbox_ids: vec![7, 11, 7],
                note: Some("Created by Coyote".into()),
                name: Some("Mashariq Ops".into()),
            })
            .unwrap();
        assert_eq!(custom.alias, "github.abc@simplelogin.co");

        // 2. Opt-in `share_hostname = true`: sends only registrable domain `github.com`.
        let opt_in_provider = SimpleLoginAliasProvider::with_test_origin(
            client,
            Zeroizing::new("sl-test-key".into()),
            base,
            true,
            vec![7],
        );
        let _ = opt_in_provider
            .fetch_options(Some("https://gist.github.com/secret-path?token=xyz"))
            .unwrap();

        let _ = server.join();
        let logs = recorded.lock().unwrap();
        assert!(!logs[0].contains("hostname="));
        assert!(
            logs[0]
                .to_ascii_lowercase()
                .contains("authentication: sl-test-key")
        );
        assert!(logs[2].contains("\"signed_suffix\":\"tok_123\""));
        assert!(logs[2].contains("\"alias_prefix\":\"github\""));
        assert!(logs[2].contains("\"mailbox_ids\":[7,11]"));
        assert!(logs[2].contains("\"name\":\"Mashariq Ops\""));
        assert!(logs[3].contains("/api/v5/alias/options?hostname=github.com "));
        assert!(!logs[3].contains("secret-path"));
    }

    #[test]
    fn fetch_options_filters_unverified_mailboxes_before_default_fallback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let Some(mut stream) = crate::http_client::accept_test_stream(
                &listener,
                std::time::Duration::from_secs(5),
            ) else {
                return;
            };
            let _ = read_test_http_request(&mut stream);
            let body = r#"{
                "can_create": true,
                "prefix_suggestion": "coyote",
                "suffixes": [{"suffix": ".abc@simplelogin.co", "signed_suffix": "tok_verified"}],
                "mailboxes": [
                    {"id": 5, "email": "unverified@example.org", "is_default": true, "verified": false},
                    {"id": 9, "email": "verified@example.org", "is_default": false, "verified": true}
                ]
            }"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        let client = Arc::new(HardenedHttpClient::new_loopback_for_test(addr));
        let base = format!("http://127.0.0.1:{}", addr.port());
        let provider = SimpleLoginAliasProvider::with_test_origin(
            client,
            Zeroizing::new("sl-test-key".into()),
            base,
            false,
            vec![5],
        );
        let options = provider.fetch_options(None).unwrap();
        let _ = server.join();
        assert_eq!(options.mailboxes.len(), 1);
        assert_eq!(options.mailboxes[0].id, 9);
        assert!(options.mailboxes[0].verified);
    }
}
