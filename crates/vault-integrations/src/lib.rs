// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Open-core breach intelligence, offline HIBP raw-dump engine, and email alias providers.
//!
//! `coyote-vault-integrations` defines Coyote's declarative integration traits, non-secret
//! capability projection, and `#![forbid(unsafe_code)]` open-source provider implementations.
//! It sits outside `coyote-vault-core` (which remains strictly headless and network-free) while
//! keeping raw API keys, relay tokens, and zeroizing HTTP payloads inside the daemon trust
//! boundary (`coyoted`) and out of WebView or CLI arguments.
//!
//! # Architecture & Security Invariants
//!
//! - **Trait-Driven Composition Root ([`ProviderRegistry`]):** Constructed once at daemon startup
//!   so core, daemon IPC, Tauri bridge, and WebView code never branch on paid vs. open-source
//!   builds; optional managed-relay factories plug into the binary composition root.
//! - **Zero Secret Leakage in Capability Projection ([`IntegrationCapabilities`]):** Projects
//!   boolean availability flags, active [`ProviderMode`]s, and non-secret routing defaults over
//!   IPC without exposing `simplelogin_api_key`, `hibp_api_key`, or `managed_relay_token`.
//! - **`k`-Anonymity & Padded Range Queries ([`PasswordBreachProvider`]):** Online HIBP password
//!   checks send only 5-hex (`20`-bit) SHA-1 prefixes with `Add-Padding: true`, shuffle prefix
//!   order with a CSPRNG Fisher-Yates permutation, ignore `:0` decoy rows, and compare 35-hex
//!   suffixes in constant time inside `Zeroizing` buffers.
//! - **Zero-`mmap` Offline Raw-Dump Search ([`raw_dump::RawDumpPasswordProvider`]):** Uses
//!   cross-platform positioned reads (`read_at` / `seek_read`) with a `4 KiB` stack window, a
//!   64-step binary-search cap, and raw + canonical path policy guards rejecting symlinks,
//!   pseudo-filesystems, `.vault`/`.key` extensions, and active `data_dir` / `state_dir` roots.
//! - **SSRF-Hardened `rustls` Transport & Hostname Privacy ([`http_client`], [`simplelogin`]):**
//!   Enforces `https://`, zero redirects, bounded `2 MiB` zeroizing body reads, DNS-resolution
//!   public-unicast IP filtering, and default SimpleLogin hostname redaction.
//!
//! # Modules
//!
//! | Module | Responsibility |
//! | --- | --- |
//! | [`domain`] | Offline hostname validation, registrable eTLD+1 extraction, alias prefix sanitization, and RFC 3986 percent-encoding. |
//! | [`hibp`] | Online HIBP `k`-anonymity password range checker, cached public site breach catalog, and BYOK per-email breach lookups. |
//! | [`http_client`] | SSRF-guarded `rustls` (TLS 1.2/1.3) HTTP client with bounded DNS deadlines, disabled redirects, and `2 MiB` body caps. |
//! | [`raw_dump`] | Offline positioned-read binary-search engine for monolithic and split `haveibeenpwned-downloader` SHA-1 text dumps. |
//! | [`simplelogin`] | BYOK and Managed-Relay-compatible SimpleLogin REST alias client with default hostname redaction. |
//!
//! # Example
//!
//! ```no_run
//! use coyote_vault_core::envelope::IntegrationSettingsRecord;
//! use coyote_vault_integrations::{IntegrationError, ProviderRegistry};
//!
//! fn main() -> Result<(), IntegrationError> {
//!     let registry = ProviderRegistry::open_source_defaults();
//!     let settings = IntegrationSettingsRecord::default();
//!     let capabilities = registry.capabilities(&settings, None);
//!     assert!(!capabilities.can_generate_aliases);
//!
//!     let password_provider = registry.password_provider(None, &[])?;
//!     let digest = [0u8; 20];
//!     let counts = password_provider.check_sorted_sha1(&[digest])?;
//!     assert_eq!(counts.len(), 1);
//!     Ok(())
//! }
//! ```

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
    /// Caller or vault settings supplied malformed parameters or disabled provider configuration.
    #[error("invalid integration configuration: {0}")]
    InvalidConfig(String),
    /// Target URL or DNS-resolved IP violated HTTPS-only, redirect, or SSRF public-IP guards.
    #[error("blocked integration origin: {0}")]
    BlockedOrigin(String),
    /// Network connection, DNS lookup, TLS handshake, or HTTP status failed.
    #[error("integration transport failed: {0}")]
    Transport(String),
    /// Upstream provider returned HTTP `429 Too Many Requests` with an optional backoff window.
    #[error("integration provider rate limit reached")]
    RateLimited { retry_after_ms: u64 },
    /// Upstream alias provider rejected alias creation due to account plan or quota limits.
    #[error("alias creation quota reached: {0}")]
    QuotaExceeded(String),
    /// Upstream provider rejected the configured API key or bearer token (`401` / `403`).
    #[error("integration credentials were rejected")]
    Unauthorized,
    /// Upstream provider returned non-JSON, oversized (`> 2 MiB`), or schema-invalid data.
    #[error("malformed integration provider response: {0}")]
    MalformedResponse(String),
    /// Offline HIBP raw-dump path validation, file descriptor verification, or binary search failed.
    #[error("offline raw dump error: {0}")]
    RawDump(String),
    /// Long-running integration audit was cancelled before completion.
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

/// Serde default helper marking omitted SimpleLogin mailbox `verified` flags as `true`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// Always returns `true` for backward-compatible mailbox payload deserialization.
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
    /// Human-readable dictionary word alias (`mode=word`).
    Word,
    /// Opaque UUID-based random alias (`mode=uuid`).
    Uuid,
}

impl RandomAliasKind {
    /// Returns the SimpleLogin `mode` query parameter value corresponding to this random alias kind.
    ///
    /// # Arguments
    /// * `self` - Random alias generation variant (`Word` or `Uuid`).
    ///
    /// # Returns
    /// Static lowercase query token (`"word"` or `"uuid"`).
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
    /// Looks up each ascending-sorted 20-byte SHA-1 password digest while invoking `on_step`
    /// cooperatively before prefix or batch I/O so callers can report live progress and abort
    /// mid-flight on cancellation or vault lock.
    ///
    /// # Arguments
    /// * `digests` - Slice of 20-byte raw SHA-1 password digests sorted in ascending lexicographical order.
    /// * `on_step` - Cooperative progress and cancellation callback invoked with `(completed_units, total_units)`.
    ///
    /// # Returns
    /// A vector of pwned occurrence counts (`0` when unbreached) aligned 1:1 with `digests`, or an
    /// [`IntegrationError`] (including [`IntegrationError::Cancelled`]) on cancellation, unsorted input, or lookup failure.
    fn check_sorted_sha1_cancellable(
        &self,
        digests: &[[u8; 20]],
        on_step: &mut dyn FnMut(usize, usize) -> Result<(), IntegrationError>,
    ) -> Result<Vec<u64>, IntegrationError>;

    /// Looks up each ascending-sorted 20-byte SHA-1 password digest against an online `k`-anonymity
    /// range service or an offline raw HIBP dump without an external cancellation hook.
    ///
    /// # Arguments
    /// * `digests` - Slice of 20-byte raw SHA-1 password digests sorted in ascending lexicographical order.
    ///
    /// # Returns
    /// A vector of pwned occurrence counts (`0` when unbreached) aligned 1:1 with `digests`, or an
    /// [`IntegrationError`] if `digests` is unsorted or the underlying lookup fails.
    fn check_sorted_sha1(&self, digests: &[[u8; 20]]) -> Result<Vec<u64>, IntegrationError> {
        self.check_sorted_sha1_cancellable(digests, &mut |_, _| Ok(()))
    }
}

/// Checks login domains against a public breach catalog and (when configured) checks email
/// addresses against an account breach provider.
pub trait AccountBreachProvider: Send + Sync {
    /// Matches login item domains against the public site breach catalog for breaches newer than
    /// each item's `password_updated_at_unix` timestamp.
    ///
    /// # Arguments
    /// * `domains` - Slice of [`DomainCheck`] entries identifying login items, URLs/domains, and password update timestamps.
    ///
    /// # Returns
    /// Matching [`SiteBreachHit`] records for non-retired, non-spam site breaches occurring after
    /// the item's last password update, or [`IntegrationError`] on transport/parse failure.
    fn check_site_catalog(
        &self,
        domains: &[DomainCheck],
    ) -> Result<Vec<SiteBreachHit>, IntegrationError>;

    /// Queries an account breach provider for known data breaches affecting `email`.
    ///
    /// # Arguments
    /// * `email` - Email address string to check for historical breach exposure.
    ///
    /// # Returns
    /// Vector of [`AccountBreachHit`] entries (empty when unbreached or `404`), or an
    /// [`IntegrationError`] if credentials are missing/unauthorized, rate-limited, or malformed.
    fn check_email(&self, email: &str) -> Result<Vec<AccountBreachHit>, IntegrationError>;
}

/// Lists alias creation options and mints random or custom email aliases.
pub trait EmailAliasProvider: Send + Sync {
    /// Retrieves available signed suffixes, verified destination mailboxes, quota status, and
    /// prefix suggestions for creating a new email alias.
    ///
    /// # Arguments
    /// * `hostname_hint` - Optional login URL or hostname used locally for prefix suggestion (and sent as a registrable domain only when hostname sharing is explicitly enabled).
    ///
    /// # Returns
    /// [`AliasOptions`] populated with verified mailboxes, signed suffixes, and prefix suggestions,
    /// or [`IntegrationError`] on authentication, rate-limit, or transport failure.
    fn fetch_options(&self, hostname_hint: Option<&str>) -> Result<AliasOptions, IntegrationError>;

    /// Mints a new random email alias using the selected word or UUID generation mode.
    ///
    /// # Arguments
    /// * `kind` - Random alias format ([`RandomAliasKind::Word`] or [`RandomAliasKind::Uuid`]).
    /// * `note` - Optional human-readable note attached to the newly created alias.
    ///
    /// # Returns
    /// [`CreatedAlias`] containing the newly minted alias address and optional provider ID, or
    /// [`IntegrationError`] on quota exhaustion, invalid input, or transport failure.
    fn create_random(
        &self,
        kind: RandomAliasKind,
        note: Option<&str>,
    ) -> Result<CreatedAlias, IntegrationError>;

    /// Mints a custom email alias combining a caller-chosen prefix, a provider-issued signed suffix,
    /// and one or more verified destination mailbox IDs.
    ///
    /// # Arguments
    /// * `req` - [`CustomAliasRequest`] specifying prefix, signed suffix, mailbox IDs, and optional metadata.
    ///
    /// # Returns
    /// [`CreatedAlias`] containing the newly minted alias address and optional provider ID, or
    /// [`IntegrationError`] if validation, authentication, quota, or transport fails.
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
    /// Builds conservative open-source default capabilities with online public breach checks enabled
    /// and email alias generation disabled until configured.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Default [`IntegrationCapabilities`] manifest with no API keys or raw dump configured.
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

/// Thread-safe composition-root factory building a managed-relay [`EmailAliasProvider`] from vault settings.
pub type ManagedAliasFactory = Arc<
    dyn Fn(&IntegrationSettingsRecord) -> Result<Box<dyn EmailAliasProvider>, IntegrationError>
        + Send
        + Sync,
>;
/// Thread-safe composition-root factory building a managed-relay [`AccountBreachProvider`] from vault settings.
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
    /// Constructs a [`ProviderRegistry`] configured with open-source default providers and a hardened HTTP client.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Default [`ProviderRegistry`] via [`Self::open_source_defaults`].
    fn default() -> Self {
        Self::open_source_defaults()
    }
}

impl ProviderRegistry {
    /// Constructs the default open-source provider registry (`HIBP` online `k`-anonymity + offline
    /// raw dump, free `HIBP` site breach catalog + BYOK `HIBP` account checks, and BYOK
    /// `SimpleLogin` aliases).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// A new [`ProviderRegistry`] backed by a fresh [`http_client::HardenedHttpClient`] and shared site catalog cache.
    pub fn open_source_defaults() -> Self {
        Self::with_http_client(Arc::new(http_client::HardenedHttpClient::new()))
    }

    /// Constructs a [`ProviderRegistry`] using a caller-supplied [`http_client::HardenedHttpClient`].
    ///
    /// # Arguments
    /// * `http_client` - Shared SSRF-guarded HTTP client (or hook-backed test client) used by all online providers.
    ///
    /// # Returns
    /// A [`ProviderRegistry`] sharing `http_client` and an empty in-memory HIBP site catalog cache.
    pub fn with_http_client(http_client: Arc<http_client::HardenedHttpClient>) -> Self {
        Self {
            http_client,
            catalog_cache: Arc::new(hibp::SiteCatalogCache::default()),
            managed_alias_factory: None,
            managed_account_factory: None,
        }
    }

    /// Returns the total number of outbound HTTP requests attempted by this registry's client.
    ///
    /// # Arguments
    /// * `self` - Shared provider registry to inspect.
    ///
    /// # Returns
    /// Monotonic count of HTTP `GET` and `POST` calls attempted through the underlying [`http_client::HardenedHttpClient`].
    pub fn outbound_request_count(&self) -> usize {
        self.http_client.outbound_request_count()
    }

    /// Injects an optional commercial managed-relay alias provider factory at the binary
    /// composition root without changing library, daemon, or UI code.
    ///
    /// # Arguments
    /// * `self` - Registry builder value to augment.
    /// * `factory` - Thread-safe closure constructing a managed [`EmailAliasProvider`] from [`IntegrationSettingsRecord`].
    ///
    /// # Returns
    /// Updated [`ProviderRegistry`] advertising `ProviderMode::ManagedRelay` in `supported_alias_modes`.
    pub fn with_managed_alias_factory(mut self, factory: ManagedAliasFactory) -> Self {
        self.managed_alias_factory = Some(factory);
        self
    }

    /// Injects an optional commercial managed-relay account-breach provider factory at the binary
    /// composition root without changing library, daemon, or UI code.
    ///
    /// # Arguments
    /// * `self` - Registry builder value to augment.
    /// * `factory` - Thread-safe closure constructing a managed [`AccountBreachProvider`] from [`IntegrationSettingsRecord`].
    ///
    /// # Returns
    /// Updated [`ProviderRegistry`] advertising `ProviderMode::ManagedRelay` in `supported_account_modes`.
    pub fn with_managed_account_factory(mut self, factory: ManagedAccountFactory) -> Self {
        self.managed_account_factory = Some(factory);
        self
    }

    /// Projects non-secret [`IntegrationCapabilities`] from synced vault settings and machine-local
    /// raw-dump configuration.
    ///
    /// # Arguments
    /// * `settings` - Decrypted [`IntegrationSettingsRecord`] stored inside the unlocked vault.
    /// * `local_raw_dump_path` - Optional machine-local filesystem path to a monolithic or split HIBP SHA-1 dump.
    ///
    /// # Returns
    /// Non-secret [`IntegrationCapabilities`] safe to serialize over daemon IPC to CLI and WebView clients.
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
    ///
    /// # Arguments
    /// * `local_raw_dump_path` - Optional machine-local path to a monolithic SHA-1 dump file or split 5-hex range directory.
    /// * `forbidden_roots` - Protected Coyote `state_dir`, runtime, and `data_dir` roots that a raw dump path must never overlap.
    ///
    /// # Returns
    /// Boxed [`PasswordBreachProvider`] ready to check ascending SHA-1 slices, or [`IntegrationError::RawDump`]
    /// if `local_raw_dump_path` fails symlink, extension, or path-overlap validation.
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
    ///
    /// # Arguments
    /// * `settings` - Decrypted [`IntegrationSettingsRecord`] selecting disabled, public catalog, BYOK HIBP, or managed relay mode.
    ///
    /// # Returns
    /// `Ok(None)` when account breach checks are disabled, `Ok(Some(provider))` for active modes, or
    /// [`IntegrationError`] if a managed-relay factory rejects `settings`.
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
    ///
    /// # Arguments
    /// * `settings` - Decrypted [`IntegrationSettingsRecord`] containing the selected alias mode, API key, base URL, and mailbox defaults.
    ///
    /// # Returns
    /// Boxed [`EmailAliasProvider`] configured for BYOK SimpleLogin or an injected managed relay, or
    /// [`IntegrationError::InvalidConfig`] / [`IntegrationError::BlockedOrigin`] when disabled, unconfigured, or given a blocked base URL.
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
