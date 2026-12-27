// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Open-core breach intelligence, offline HIBP raw-dump engine, and email alias providers.
//!
//! `coyote-vault-integrations` defines Coyote's declarative integration traits, capability
//! projection, and hardened open-source provider implementations:
//! - [`PasswordBreachProvider`]: Online HIBP `k`-anonymity range checks with padded decoy
//!   filtering and CSPRNG Fisher-Yates prefix shuffling, plus a zero-`mmap`, zero-`unsafe`
//!   positioned-read engine (`read_at` / `seek_read`) for monolithic and split raw HIBP dumps.
//! - [`AccountBreachProvider`]: Free public HIBP site breach catalog matching and BYOK paced
//!   per-email breach lookups.
//! - [`EmailAliasProvider`]: BYOK SimpleLogin REST client (`v5` options, random `word`/`uuid`, and
//!   custom signed-suffix aliases) with SSRF-hardened `https://` origin validation and default
//!   hostname redaction.
//! - [`ProviderRegistry`]: Composition-root registry eliminating `if is_paid` branching across
//!   core, daemon, Tauri, and WebView layers.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    forbid(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

pub mod domain;
pub mod hibp;
pub mod http_client;
pub mod raw_dump;
pub mod simplelogin;

use std::{path::Path, sync::Arc};

use coyote_vault_core::envelope::{IntegrationSettingsRecord, ProviderMode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors produced by breach, raw-dump, or email-alias integration providers.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IntegrationError {
    #[error("invalid integration configuration: {0}")]
    InvalidConfig(String),
    #[error("blocked integration origin: {0}")]
    BlockedOrigin(String),
    #[error("integration transport failed: {0}")]
    Transport(String),
    #[error("integration provider rate limit reached")]
    RateLimited { retry_after_ms: u64 },
    #[error("alias creation quota reached: {0}")]
    QuotaExceeded(String),
    #[error("integration credentials were rejected")]
    Unauthorized,
    #[error("malformed integration provider response: {0}")]
    MalformedResponse(String),
    #[error("offline raw dump error: {0}")]
    RawDump(String),
    #[error("integration request was cancelled")]
    Cancelled,
}

/// Active login item domain checked against the public site breach catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainCheck {
    pub item_id: Uuid,
    pub domain: String,
    pub password_updated_at_unix: i64,
}

/// Site-level breach catalog match newer than an item's `password_updated_at_unix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct SiteBreachHit {
    #[zeroize(skip)]
    pub item_id: Uuid,
    pub domain: String,
    pub breach_name: String,
    pub breach_title: String,
    pub breach_date: String,
    pub pwn_count: u64,
}

/// Account-level email breach match returned by an account breach provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AccountBreachHit {
    pub breach_name: String,
    pub breach_title: String,
    pub domain: String,
    pub breach_date: String,
    pub data_classes: Vec<String>,
}

/// Signed alias suffix choice returned by SimpleLogin `/api/v5/alias/options`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AliasSuffixOption {
    pub suffix: String,
    #[serde(alias = "signed-suffix", alias = "signed_suffix")]
    pub signed_suffix: String,
    #[serde(default)]
    pub is_custom: bool,
    #[serde(default)]
    pub is_premium: bool,
}

/// Verified destination mailbox returned for alias routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AliasMailboxOption {
    pub id: u64,
    pub email: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default = "default_true")]
    pub verified: bool,
}

fn default_true() -> bool {
    true
}

/// Existing alias suggestion returned by SimpleLogin when hostname sharing is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AliasRecommendation {
    pub alias: String,
    #[serde(default)]
    pub hostname: String,
}

/// Alias creation options, quota status, suffixes, and mailboxes for the Login Composer popover.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct AliasOptions {
    pub can_create: bool,
    pub prefix_suggestion: Option<String>,
    pub suffixes: Vec<AliasSuffixOption>,
    pub mailboxes: Vec<AliasMailboxOption>,
    pub recommendation: Option<AliasRecommendation>,
}

/// Random alias generation mode (`POST /api/alias/random/new?mode=word|uuid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(rename_all = "snake_case")]
pub enum RandomAliasKind {
    Word,
    Uuid,
}

impl RandomAliasKind {
    pub fn as_query_str(self) -> &'static str {
        match self {
            Self::Word => "word",
            Self::Uuid => "uuid",
        }
    }
}

/// Custom prefix + signed-suffix alias creation request (`POST /api/v3/alias/custom/new`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CustomAliasRequest {
    pub alias_prefix: String,
    pub signed_suffix: String,
    pub mailbox_ids: Vec<u64>,
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Newly created email alias returned by an [`EmailAliasProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct CreatedAlias {
    pub alias: String,
    pub id: Option<u64>,
}

/// Checks sorted, deduplicated 20-byte SHA-1 password digests and returns exact pwned occurrence
/// counts aligned 1:1 with `digests`.
pub trait PasswordBreachProvider: Send + Sync {
    fn check_sorted_sha1(&self, digests: &[[u8; 20]]) -> Result<Vec<u64>, IntegrationError>;
}

/// Checks login domains against a public breach catalog and (when configured) checks email
/// addresses against an account breach provider.
pub trait AccountBreachProvider: Send + Sync {
    fn check_site_catalog(
        &self,
        domains: &[DomainCheck],
    ) -> Result<Vec<SiteBreachHit>, IntegrationError>;

    fn check_email(&self, email: &str) -> Result<Vec<AccountBreachHit>, IntegrationError>;
}

/// Lists alias creation options and mints random or custom email aliases.
pub trait EmailAliasProvider: Send + Sync {
    fn fetch_options(&self, hostname_hint: Option<&str>) -> Result<AliasOptions, IntegrationError>;

    fn create_random(
        &self,
        kind: RandomAliasKind,
        note: Option<&str>,
    ) -> Result<CreatedAlias, IntegrationError>;

    fn create_custom(&self, req: &CustomAliasRequest) -> Result<CreatedAlias, IntegrationError>;
}

/// Read-only declarative capability manifest projected over IPC without exposing raw API keys or
/// relay tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationCapabilities {
    pub password_breach_mode: ProviderMode,
    pub account_breach_mode: ProviderMode,
    pub email_alias_mode: ProviderMode,
    pub can_generate_aliases: bool,
    pub has_simplelogin_key: bool,
    pub has_hibp_key: bool,
    pub local_raw_dump_configured: bool,
    pub supported_alias_modes: Vec<ProviderMode>,
    pub supported_account_modes: Vec<ProviderMode>,
    pub simplelogin_base_url: Option<String>,
    pub simplelogin_default_mailbox_ids: Vec<u64>,
    pub simplelogin_share_hostname: bool,
    pub hibp_rpm_limit: u16,
    pub hibp_raw_dump_path: Option<String>,
}

impl Default for IntegrationCapabilities {
    fn default() -> Self {
        Self {
            password_breach_mode: ProviderMode::PublicDefault,
            account_breach_mode: ProviderMode::PublicDefault,
            email_alias_mode: ProviderMode::Disabled,
            can_generate_aliases: false,
            has_simplelogin_key: false,
            has_hibp_key: false,
            local_raw_dump_configured: false,
            supported_alias_modes: vec![ProviderMode::Disabled, ProviderMode::Byok],
            supported_account_modes: vec![
                ProviderMode::Disabled,
                ProviderMode::PublicDefault,
                ProviderMode::Byok,
            ],
            simplelogin_base_url: None,
            simplelogin_default_mailbox_ids: Vec::new(),
            simplelogin_share_hostname: false,
            hibp_rpm_limit: 10,
            hibp_raw_dump_path: None,
        }
    }
}

pub type ManagedAliasFactory = Arc<
    dyn Fn(&IntegrationSettingsRecord) -> Result<Box<dyn EmailAliasProvider>, IntegrationError>
        + Send
        + Sync,
>;
pub type ManagedAccountFactory = Arc<
    dyn Fn(&IntegrationSettingsRecord) -> Result<Box<dyn AccountBreachProvider>, IntegrationError>
        + Send
        + Sync,
>;

/// Composition-root provider factory registry constructed once at daemon startup.
#[derive(Clone)]
pub struct ProviderRegistry {
    http_client: Arc<http_client::HardenedHttpClient>,
    catalog_cache: Arc<hibp::SiteCatalogCache>,
    managed_alias_factory: Option<ManagedAliasFactory>,
    managed_account_factory: Option<ManagedAccountFactory>,
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::open_source_defaults()
    }
}

impl ProviderRegistry {
    /// Constructs the default open-source provider registry (`HIBP` online `k`-anonymity + offline
    /// raw dump, free `HIBP` site breach catalog + BYOK `HIBP` account checks, and BYOK
    /// `SimpleLogin` aliases).
    pub fn open_source_defaults() -> Self {
        Self::with_http_client(Arc::new(http_client::HardenedHttpClient::new()))
    }

    /// Constructs a [`ProviderRegistry`] using a caller-supplied [`http_client::HardenedHttpClient`].
    pub fn with_http_client(http_client: Arc<http_client::HardenedHttpClient>) -> Self {
        Self {
            http_client,
            catalog_cache: Arc::new(hibp::SiteCatalogCache::default()),
            managed_alias_factory: None,
            managed_account_factory: None,
        }
    }

    /// Returns the total number of outbound HTTP requests attempted by this registry's client.
    pub fn outbound_request_count(&self) -> usize {
        self.http_client.outbound_request_count()
    }

    /// Injects an optional commercial managed-relay alias provider factory at the binary
    /// composition root without changing library, daemon, or UI code.
    pub fn with_managed_alias_factory(mut self, factory: ManagedAliasFactory) -> Self {
        self.managed_alias_factory = Some(factory);
        self
    }

    /// Injects an optional commercial managed-relay account-breach provider factory at the binary
    /// composition root without changing library, daemon, or UI code.
    pub fn with_managed_account_factory(mut self, factory: ManagedAccountFactory) -> Self {
        self.managed_account_factory = Some(factory);
        self
    }

    /// Projects non-secret [`IntegrationCapabilities`] from synced vault settings and machine-local
    /// raw-dump configuration.
    pub fn capabilities(
        &self,
        settings: &IntegrationSettingsRecord,
        local_raw_dump_path: Option<&Path>,
    ) -> IntegrationCapabilities {
        let mut supported_alias_modes = vec![ProviderMode::Disabled, ProviderMode::Byok];
        if self.managed_alias_factory.is_some() {
            supported_alias_modes.push(ProviderMode::ManagedRelay);
        }

        let mut supported_account_modes = vec![
            ProviderMode::Disabled,
            ProviderMode::PublicDefault,
            ProviderMode::Byok,
        ];
        if self.managed_account_factory.is_some() {
            supported_account_modes.push(ProviderMode::ManagedRelay);
        }

        let has_simplelogin_key = settings
            .simplelogin_api_key
            .as_ref()
            .is_some_and(|key| !key.is_empty());
        let has_hibp_key = settings
            .hibp_api_key
            .as_ref()
            .is_some_and(|key| !key.is_empty());
        let has_managed_token = settings
            .managed_relay_token
            .as_ref()
            .is_some_and(|tok| !tok.is_empty());
        let local_raw_dump_configured = local_raw_dump_path.is_some();

        let password_breach_mode = if local_raw_dump_configured {
            ProviderMode::LocalRawDump
        } else {
            ProviderMode::PublicDefault
        };

        let email_alias_mode = match settings.simplelogin_mode {
            ProviderMode::ManagedRelay
                if self.managed_alias_factory.is_some() && has_managed_token =>
            {
                ProviderMode::ManagedRelay
            }
            ProviderMode::Byok if has_simplelogin_key => ProviderMode::Byok,
            _ => ProviderMode::Disabled,
        };
        let can_generate_aliases = matches!(
            email_alias_mode,
            ProviderMode::Byok | ProviderMode::ManagedRelay
        );

        let account_breach_mode = match settings.hibp_account_mode {
            ProviderMode::Disabled => ProviderMode::Disabled,
            ProviderMode::ManagedRelay
                if self.managed_account_factory.is_some() && has_managed_token =>
            {
                ProviderMode::ManagedRelay
            }
            ProviderMode::Byok if has_hibp_key => ProviderMode::Byok,
            _ => ProviderMode::PublicDefault,
        };

        IntegrationCapabilities {
            password_breach_mode,
            account_breach_mode,
            email_alias_mode,
            can_generate_aliases,
            has_simplelogin_key,
            has_hibp_key,
            local_raw_dump_configured,
            supported_alias_modes,
            supported_account_modes,
            simplelogin_base_url: settings.simplelogin_base_url.clone(),
            simplelogin_default_mailbox_ids: settings.simplelogin_default_mailbox_ids.clone(),
            simplelogin_share_hostname: settings.simplelogin_share_hostname,
            hibp_rpm_limit: settings.hibp_rpm_limit.clamp(1, 6000),
            hibp_raw_dump_path: local_raw_dump_path.map(|path| path.to_string_lossy().into_owned()),
        }
    }

    /// Resolves the active [`PasswordBreachProvider`] (offline raw dump when configured on this
    /// machine, otherwise online HIBP `k`-anonymity range queries).
    pub fn password_provider(
        &self,
        local_raw_dump_path: Option<&Path>,
        forbidden_roots: &[std::path::PathBuf],
    ) -> Result<Box<dyn PasswordBreachProvider>, IntegrationError> {
        if let Some(raw_path) = local_raw_dump_path {
            let engine = raw_dump::RawDumpPasswordProvider::open(raw_path, forbidden_roots)?;
            return Ok(Box::new(engine));
        }
        Ok(Box::new(hibp::HibpOnlinePasswordProvider::new(Arc::clone(
            &self.http_client,
        ))))
    }

    /// Resolves the active [`AccountBreachProvider`] from `settings`.
    pub fn account_provider(
        &self,
        settings: &IntegrationSettingsRecord,
    ) -> Result<Option<Box<dyn AccountBreachProvider>>, IntegrationError> {
        match settings.hibp_account_mode {
            ProviderMode::Disabled => Ok(None),
            ProviderMode::ManagedRelay => {
                if let Some(factory) = &self.managed_account_factory {
                    return factory(settings).map(Some);
                }
                Ok(Some(Box::new(hibp::HibpAccountProvider::new(
                    Arc::clone(&self.http_client),
                    Arc::clone(&self.catalog_cache),
                    None,
                ))))
            }
            ProviderMode::Byok => Ok(Some(Box::new(hibp::HibpAccountProvider::new(
                Arc::clone(&self.http_client),
                Arc::clone(&self.catalog_cache),
                settings.hibp_api_key.clone(),
            )))),
            ProviderMode::PublicDefault | ProviderMode::LocalRawDump => {
                Ok(Some(Box::new(hibp::HibpAccountProvider::new(
                    Arc::clone(&self.http_client),
                    Arc::clone(&self.catalog_cache),
                    None,
                ))))
            }
        }
    }

    /// Resolves the active [`EmailAliasProvider`] from `settings`.
    pub fn alias_provider(
        &self,
        settings: &IntegrationSettingsRecord,
    ) -> Result<Box<dyn EmailAliasProvider>, IntegrationError> {
        match settings.simplelogin_mode {
            ProviderMode::ManagedRelay => {
                let factory = self.managed_alias_factory.as_ref().ok_or_else(|| {
                    IntegrationError::InvalidConfig(
                        "managed relay alias provider is not available in this build".into(),
                    )
                })?;
                factory(settings)
            }
            ProviderMode::Byok => {
                let api_key = settings
                    .simplelogin_api_key
                    .clone()
                    .filter(|key| !key.is_empty())
                    .ok_or_else(|| {
                        IntegrationError::InvalidConfig(
                            "SimpleLogin API key is not configured".into(),
                        )
                    })?;
                let provider = simplelogin::SimpleLoginAliasProvider::new_byok(
                    Arc::clone(&self.http_client),
                    api_key,
                    settings.simplelogin_base_url.as_deref(),
                    settings.simplelogin_share_hostname,
                    settings.simplelogin_default_mailbox_ids.clone(),
                )?;
                Ok(Box::new(provider))
            }
            _ => Err(IntegrationError::InvalidConfig(
                "email alias provider is disabled".into(),
            )),
        }
    }
}
