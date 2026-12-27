// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! SimpleLogin BYOK (and Managed-Relay-compatible) email alias provider with default hostname
//! redaction, SSRF-hardened `https://` custom base URL validation, and `signed-suffix` /
//! `signed_suffix` dual-key normalization.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    AliasMailboxOption, AliasOptions, AliasRecommendation, AliasSuffixOption, CreatedAlias,
    CustomAliasRequest, EmailAliasProvider, IntegrationError, RandomAliasKind,
    domain::{extract_registrable_domain, percent_encode_component, sanitize_alias_prefix},
    http_client::{HardenedHttpClient, normalize_custom_https_base_url},
};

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

    fn fetch_mailboxes_fallback(&self) -> Result<Vec<AliasMailboxOption>, IntegrationError> {
        #[derive(Deserialize)]
        struct MailboxesEnvelope {
            #[serde(default)]
            mailboxes: Vec<RawMailbox>,
        }
        #[derive(Deserialize)]
        struct RawMailbox {
            id: u64,
            email: String,
            #[serde(default)]
            default: bool,
            #[serde(default = "super_true")]
            verified: bool,
        }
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
        Ok(parsed
            .mailboxes
            .into_iter()
            .filter(|m| m.verified)
            .map(|m| AliasMailboxOption {
                id: m.id,
                email: m.email,
                is_default: m.default,
                verified: m.verified,
            })
            .collect())
    }
}

#[derive(Deserialize)]
struct RawOptionsResponse {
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

#[derive(Deserialize)]
struct RawCreatedAlias {
    alias: String,
    #[serde(default)]
    id: Option<u64>,
}

#[derive(Deserialize)]
struct RawErrorMessage {
    #[serde(default)]
    error: Option<String>,
}

impl EmailAliasProvider for SimpleLoginAliasProvider {
    fn fetch_options(&self, hostname_hint: Option<&str>) -> Result<AliasOptions, IntegrationError> {
        let local_domain = hostname_hint.and_then(extract_registrable_domain);
        let url = if self.share_hostname
            && let Some(ref domain) = local_domain
        {
            format!(
                "{}/api/v5/alias/options?hostname={}",
                self.base_url,
                percent_encode_component(domain)
            )
        } else {
            format!("{}/api/v5/alias/options", self.base_url)
        };

        let (h_name, h_val) = self.auth.to_header_pair();
        let response = self.client.get(
            &url,
            &[(h_name, h_val.as_str()), ("Accept", "application/json")],
        )?;
        match response.status {
            401 | 403 => return Err(IntegrationError::Unauthorized),
            429 => {
                return Err(IntegrationError::RateLimited {
                    retry_after_ms: response.retry_after_secs.unwrap_or(5) * 1000,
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
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                local_domain
                    .as_deref()
                    .and_then(|d| d.split('.').next())
                    .and_then(sanitize_alias_prefix)
            });

        Ok(AliasOptions {
            can_create: parsed.can_create,
            prefix_suggestion,
            suffixes: parsed.suffixes,
            mailboxes: parsed.mailboxes,
            recommendation: parsed.recommendation,
        })
    }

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
                note: clean_note.as_deref(),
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
                alias_prefix: &clean_prefix,
                signed_suffix: req.signed_suffix.trim(),
                mailbox_ids: &mailbox_ids,
                note: clean_note.as_deref(),
                name: clean_name.as_deref(),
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

fn sanitize_single_line_prefix(raw: &str) -> Result<String, IntegrationError> {
    let stripped: String = raw
        .chars()
        .filter(|ch| !matches!(*ch, '\t' | '\r' | '\n'))
        .collect();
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
    Ok(trimmed.to_ascii_lowercase())
}

fn sanitize_optional_note(note: Option<&str>) -> Result<Option<String>, IntegrationError> {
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
    Ok(Some(raw.to_owned()))
}

fn sanitize_optional_sender_name(name: Option<&str>) -> Result<Option<String>, IntegrationError> {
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
    Ok(Some(raw.to_owned()))
}

fn parse_created_alias_response(
    content_type: &Option<String>,
    status: u16,
    retry_after_secs: Option<u64>,
    body: &[u8],
) -> Result<CreatedAlias, IntegrationError> {
    match status {
        200 | 201 => {
            crate::hibp::ensure_json_content_type_or_shape(content_type, body)?;
            let created: RawCreatedAlias = serde_json::from_slice(body).map_err(|_| {
                IntegrationError::MalformedResponse("invalid SimpleLogin alias JSON".into())
            })?;
            if created.alias.trim().is_empty() || !created.alias.contains('@') {
                return Err(IntegrationError::MalformedResponse(
                    "SimpleLogin returned an invalid alias address".into(),
                ));
            }
            Ok(CreatedAlias {
                alias: created.alias,
                id: created.id,
            })
        }
        401 | 403 => {
            if let Ok(err_obj) = serde_json::from_slice::<RawErrorMessage>(body)
                && let Some(msg) = err_obj.error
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
                .and_then(|e| e.error)
                .unwrap_or_else(|| "SimpleLogin rejected the alias request".into());
            if detail.to_ascii_lowercase().contains("quota")
                || detail.to_ascii_lowercase().contains("exceed")
            {
                return Err(IntegrationError::QuotaExceeded(detail));
            }
            Err(IntegrationError::InvalidConfig(detail))
        }
        429 => Err(IntegrationError::RateLimited {
            retry_after_ms: retry_after_secs.unwrap_or(5) * 1000,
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
