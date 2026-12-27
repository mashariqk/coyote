// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Daemon integration orchestration: machine-local `0600` host preferences, transient
//! [`IntegrationSettingsRecord`] projection, SimpleLogin alias commands, and cancellable
//! background Lookout data-breach audits.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use coyote_vault_core::{
    VaultError,
    envelope::{IntegrationSettingsRecord, ProviderMode},
    lookout::{BreachAuditCandidate, PersistedBreachEntry},
};
use coyote_vault_integrations::{
    AliasOptions, CreatedAlias, CustomAliasRequest, DomainCheck, IntegrationCapabilities,
    IntegrationError, ProviderRegistry, RandomAliasKind,
    domain::{extract_registrable_domain, suggest_alias_prefix},
    http_client::normalize_custom_https_base_url,
    raw_dump::validate_raw_dump_target,
};
use hmac::{Hmac, Mac, digest::KeyInit};
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    biometrics::create_private_directory,
    profiles::VaultProfileRegistry,
    protocol::{BreachAuditPhase, BreachAuditStatusView, ItemBreachFindingView, SensitiveString},
};

/// Machine-local integration and background preferences stored at `state_dir/preferences.json`
/// (`0600` on Unix via atomic temp-file write + rename) so host-specific paths never sync into the
/// cross-platform SQLite vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HostIntegrationPreferences {
    pub hibp_raw_dump_path: Option<PathBuf>,
    pub keep_in_background: bool,
}

impl Default for HostIntegrationPreferences {
    fn default() -> Self {
        Self {
            hibp_raw_dump_path: None,
            keep_in_background: true,
        }
    }
}

pub fn host_preferences_path(state_dir: &Path) -> PathBuf {
    state_dir.join("preferences.json")
}

pub fn load_host_preferences(state_dir: &Path) -> HostIntegrationPreferences {
    let path = host_preferences_path(state_dir);
    if path
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink() || !meta.is_file())
    {
        return HostIntegrationPreferences::default();
    }
    std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<HostIntegrationPreferences>(&bytes).ok())
        .unwrap_or_default()
}

pub fn save_host_preferences(
    state_dir: &Path,
    prefs: &HostIntegrationPreferences,
) -> Result<(), VaultError> {
    create_private_directory(state_dir)?;
    let destination = host_preferences_path(state_dir);
    if destination
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return Err(VaultError::Crypto(
            "host preferences path must not be a symlink",
        ));
    }
    let temp_path = state_dir.join(format!(".preferences.{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> Result<(), VaultError> {
        let encoded = serde_json::to_vec(prefs).map_err(|_| VaultError::Serialization)?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp_path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        crate::atomic_fs::replace_file(&temp_path, &destination)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    write_res
}

/// Collects protected daemon and vault directories that an offline HIBP raw dump must never alias.
pub fn collect_forbidden_raw_dump_roots(state_dir: &Path, runtime_dir: &Path) -> Vec<PathBuf> {
    let mut roots = vec![state_dir.to_path_buf(), runtime_dir.to_path_buf()];
    if let Ok(registry) = VaultProfileRegistry::load(state_dir) {
        for entry in registry.ordered() {
            roots.push(entry.data_dir.clone());
            roots.push(entry.cache_vault_path.clone());
        }
    }
    roots
}

pub fn map_integration_error(err: IntegrationError) -> VaultError {
    match err {
        IntegrationError::InvalidConfig(_) => {
            VaultError::Crypto("invalid integration configuration")
        }
        IntegrationError::BlockedOrigin(_) => {
            VaultError::Crypto("blocked non-public or disallowed integration URL")
        }
        IntegrationError::Transport(_) => {
            VaultError::Crypto("unable to reach integration provider")
        }
        IntegrationError::RateLimited { .. } => {
            VaultError::Crypto("integration provider rate limit reached; try again shortly")
        }
        IntegrationError::QuotaExceeded(_) => {
            VaultError::Crypto("email alias creation quota reached on provider account")
        }
        IntegrationError::Unauthorized => {
            VaultError::Crypto("integration API key was rejected by provider")
        }
        IntegrationError::MalformedResponse(_) => {
            VaultError::Crypto("integration provider returned an unexpected response")
        }
        IntegrationError::RawDump(_) => {
            VaultError::Crypto("offline HIBP raw dump validation or lookup failed")
        }
        IntegrationError::Cancelled => VaultError::Crypto("breach check was cancelled"),
    }
}

/// Coordinates at most one cancellable background Lookout data-breach audit worker.
#[derive(Default)]
pub struct BreachAuditCoordinator {
    state: Mutex<CoordinatorState>,
}

struct CoordinatorState {
    profile_id: Option<Uuid>,
    running: bool,
    phase: BreachAuditPhase,
    completed_steps: usize,
    total_steps: usize,
    error_message: Option<String>,
    cancel_flag: Option<Arc<AtomicBool>>,
    worker: Option<JoinHandle<()>>,
}

impl Default for CoordinatorState {
    fn default() -> Self {
        Self {
            profile_id: None,
            running: false,
            phase: BreachAuditPhase::Idle,
            completed_steps: 0,
            total_steps: 0,
            error_message: None,
            cancel_flag: None,
            worker: None,
        }
    }
}

impl BreachAuditCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals any active breach audit worker to abort immediately without waiting on network I/O.
    pub fn request_cancel(&self) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(flag) = &guard.cancel_flag {
                flag.store(true, Ordering::SeqCst);
            }
            if guard.running {
                guard.running = false;
                guard.phase = BreachAuditPhase::Cancelled;
            }
        }
    }

    /// Signals cancellation and joins the worker thread during daemon shutdown.
    pub fn stop_and_join(&self) {
        let handle = if let Ok(mut guard) = self.state.lock() {
            if let Some(flag) = &guard.cancel_flag {
                flag.store(true, Ordering::SeqCst);
            }
            guard.running = false;
            guard.worker.take()
        } else {
            None
        };
        if let Some(worker) = handle {
            let _ = worker.join();
        }
    }

    pub(crate) fn snapshot_progress(
        &self,
        active_profile_id: Uuid,
    ) -> (bool, BreachAuditPhase, usize, usize, Option<String>) {
        let Ok(guard) = self.state.lock() else {
            return (false, BreachAuditPhase::Idle, 0, 0, None);
        };
        if guard.profile_id != Some(active_profile_id) {
            return (false, BreachAuditPhase::Idle, 0, 0, None);
        }
        (
            guard.running,
            guard.phase,
            guard.completed_steps,
            guard.total_steps,
            guard.error_message.clone(),
        )
    }

    pub(crate) fn update_progress(
        &self,
        profile_id: Uuid,
        cancel_flag: &Arc<AtomicBool>,
        phase: BreachAuditPhase,
        completed_steps: usize,
        total_steps: usize,
    ) {
        if let Ok(mut guard) = self.state.lock()
            && guard.profile_id == Some(profile_id)
            && guard
                .cancel_flag
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, cancel_flag))
        {
            guard.phase = phase;
            guard.completed_steps = completed_steps;
            guard.total_steps = total_steps;
        }
    }

    pub(crate) fn finish_job(
        &self,
        profile_id: Uuid,
        cancel_flag: &Arc<AtomicBool>,
        phase: BreachAuditPhase,
        completed_steps: usize,
        total_steps: usize,
        error_message: Option<String>,
    ) {
        if let Ok(mut guard) = self.state.lock()
            && guard.profile_id == Some(profile_id)
            && guard
                .cancel_flag
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, cancel_flag))
        {
            guard.running = false;
            guard.phase = phase;
            guard.completed_steps = completed_steps;
            guard.total_steps = total_steps;
            guard.error_message = error_message;
        }
    }

    pub(crate) fn prepare_job(&self, profile_id: Uuid) -> Result<Arc<AtomicBool>, VaultError> {
        let prev_handle = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| VaultError::Crypto("breach audit coordinator lock poisoned"))?;
            if let Some(prev_flag) = guard.cancel_flag.take() {
                prev_flag.store(true, Ordering::SeqCst);
            }
            guard.worker.take()
        };
        if let Some(prev) = prev_handle {
            let _ = prev.join();
        }
        let flag = Arc::new(AtomicBool::new(false));
        let mut guard = self
            .state
            .lock()
            .map_err(|_| VaultError::Crypto("breach audit coordinator lock poisoned"))?;
        guard.profile_id = Some(profile_id);
        guard.running = true;
        guard.phase = BreachAuditPhase::CheckingPasswords;
        guard.completed_steps = 0;
        guard.total_steps = 2;
        guard.error_message = None;
        guard.cancel_flag = Some(Arc::clone(&flag));
        Ok(flag)
    }

    pub(crate) fn attach_worker(&self, cancel_flag: &Arc<AtomicBool>, handle: JoinHandle<()>) {
        if let Ok(mut guard) = self.state.lock()
            && guard
                .cancel_flag
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, cancel_flag))
        {
            guard.worker = Some(handle);
        }
    }
}

/// Projects cached non-secret breach findings aligned against active (non-trashed) items whose
/// `password_hmac_tag` still matches the item's current password.
pub fn project_breach_findings(
    candidates: &[BreachAuditCandidate],
    cache: &[PersistedBreachEntry],
    last_checked_at_unix: Option<i64>,
    progress: (bool, BreachAuditPhase, usize, usize, Option<String>),
) -> BreachAuditStatusView {
    let cache_by_id: BTreeMap<Uuid, &PersistedBreachEntry> =
        cache.iter().map(|entry| (entry.item_id, entry)).collect();

    let mut findings = Vec::new();
    let mut compromised_passwords = 0usize;
    let mut breached_sites = 0usize;
    let mut breached_accounts = 0usize;

    for candidate in candidates {
        let Some(cached) = cache_by_id.get(&candidate.item_id) else {
            continue;
        };
        if cached.password_hmac_tag != candidate.password_hmac_tag {
            continue;
        }
        let account_names = if cached.email_hmac_tag.is_some()
            && cached.email_hmac_tag == candidate.email_hmac_tag
        {
            cached.account_breach_names.clone()
        } else {
            Vec::new()
        };
        if cached.pwned_count > 0 {
            compromised_passwords = compromised_passwords.saturating_add(1);
        }
        if !cached.site_breach_names.is_empty() {
            breached_sites = breached_sites.saturating_add(1);
        }
        if !account_names.is_empty() {
            breached_accounts = breached_accounts.saturating_add(1);
        }
        if cached.pwned_count > 0
            || !cached.site_breach_names.is_empty()
            || !account_names.is_empty()
        {
            findings.push(ItemBreachFindingView {
                item_id: candidate.item_id,
                pwned_password_count: cached.pwned_count,
                site_breach_names: cached.site_breach_names.clone(),
                account_breach_names: account_names,
                checked_at_unix: cached.checked_at_unix,
            });
        }
    }

    let (running, mut phase, completed_steps, total_steps, error_message) = progress;
    if !running && phase == BreachAuditPhase::Idle && last_checked_at_unix.is_some() {
        phase = BreachAuditPhase::Completed;
    }

    BreachAuditStatusView {
        running,
        phase,
        completed_steps,
        total_steps,
        checked_at_unix: last_checked_at_unix,
        compromised_passwords,
        breached_sites,
        breached_accounts,
        error_message,
        findings,
    }
}

/// Validates and merges an [`IntegrationSettingsRecord`] update plus machine-local raw-dump path.
#[allow(clippy::too_many_arguments)]
pub fn build_updated_settings_and_prefs(
    existing: &IntegrationSettingsRecord,
    mut host_prefs: HostIntegrationPreferences,
    state_dir: &Path,
    runtime_dir: &Path,
    simplelogin_mode: ProviderMode,
    simplelogin_api_key: Option<&SensitiveString>,
    clear_simplelogin_key: bool,
    simplelogin_base_url: Option<&str>,
    simplelogin_default_mailbox_ids: Vec<u64>,
    simplelogin_share_hostname: bool,
    hibp_account_mode: ProviderMode,
    hibp_api_key: Option<&SensitiveString>,
    clear_hibp_key: bool,
    hibp_rpm_limit: u16,
    hibp_raw_dump_path: Option<&Path>,
    clear_hibp_raw_dump_path: bool,
) -> Result<(IntegrationSettingsRecord, HostIntegrationPreferences), VaultError> {
    if !matches!(
        simplelogin_mode,
        ProviderMode::Disabled | ProviderMode::Byok | ProviderMode::ManagedRelay
    ) {
        return Err(VaultError::Crypto("unsupported email alias provider mode"));
    }
    if !matches!(
        hibp_account_mode,
        ProviderMode::Disabled
            | ProviderMode::PublicDefault
            | ProviderMode::Byok
            | ProviderMode::ManagedRelay
    ) {
        return Err(VaultError::Crypto(
            "unsupported account breach provider mode",
        ));
    }

    let normalized_base_url = match simplelogin_base_url.map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(normalize_custom_https_base_url(raw).map_err(map_integration_error)?),
    };

    let next_sl_key = if clear_simplelogin_key {
        None
    } else if let Some(provided) = simplelogin_api_key {
        let trimmed = Zeroizing::new(provided.as_str().trim().to_owned());
        if trimmed.is_empty() {
            existing.simplelogin_api_key.clone()
        } else {
            Some(trimmed)
        }
    } else {
        existing.simplelogin_api_key.clone()
    };

    let next_hibp_key = if clear_hibp_key {
        None
    } else if let Some(provided) = hibp_api_key {
        let trimmed = Zeroizing::new(provided.as_str().trim().to_owned());
        if trimmed.is_empty() {
            existing.hibp_api_key.clone()
        } else {
            Some(trimmed)
        }
    } else {
        existing.hibp_api_key.clone()
    };

    let mut dedup_mailboxes = Vec::new();
    for id in simplelogin_default_mailbox_ids {
        if id > 0 && !dedup_mailboxes.contains(&id) && dedup_mailboxes.len() < 32 {
            dedup_mailboxes.push(id);
        }
    }

    if clear_hibp_raw_dump_path {
        host_prefs.hibp_raw_dump_path = None;
    } else if let Some(raw_path) = hibp_raw_dump_path {
        if raw_path.as_os_str().is_empty() {
            host_prefs.hibp_raw_dump_path = None;
        } else {
            let forbidden = collect_forbidden_raw_dump_roots(state_dir, runtime_dir);
            let canonical =
                validate_raw_dump_target(raw_path, &forbidden).map_err(map_integration_error)?;
            host_prefs.hibp_raw_dump_path = Some(canonical);
        }
    }

    let updated = IntegrationSettingsRecord {
        simplelogin_mode,
        simplelogin_api_key: next_sl_key,
        simplelogin_base_url: normalized_base_url,
        simplelogin_default_mailbox_ids: dedup_mailboxes,
        simplelogin_share_hostname,
        hibp_account_mode,
        hibp_api_key: next_hibp_key,
        hibp_rpm_limit: hibp_rpm_limit.clamp(1, 6000),
        managed_relay_token: existing.managed_relay_token.clone(),
        managed_relay_base_url: existing.managed_relay_base_url.clone(),
    };
    updated.validate()?;
    Ok((updated, host_prefs))
}

/// Executes an alias options lookup using transiently decrypted `settings`.
pub fn execute_fetch_alias_options(
    registry: &ProviderRegistry,
    settings: &IntegrationSettingsRecord,
    url_or_host: Option<&str>,
    title: Option<&str>,
) -> Result<AliasOptions, VaultError> {
    let provider = registry
        .alias_provider(settings)
        .map_err(map_integration_error)?;
    let local_prefix = suggest_alias_prefix(url_or_host, title);
    let wire_hostname = if settings.simplelogin_share_hostname {
        url_or_host.and_then(extract_registrable_domain)
    } else {
        None
    };
    let mut options = provider
        .fetch_options(wire_hostname.as_deref())
        .map_err(map_integration_error)?;
    if options.prefix_suggestion.is_none() {
        options.prefix_suggestion = local_prefix;
    }
    Ok(options)
}

/// Executes a random (`word` or `uuid`) alias creation call using transiently decrypted `settings`.
pub fn execute_create_random_alias(
    registry: &ProviderRegistry,
    settings: &IntegrationSettingsRecord,
    kind: RandomAliasKind,
    note: Option<&str>,
) -> Result<CreatedAlias, VaultError> {
    let provider = registry
        .alias_provider(settings)
        .map_err(map_integration_error)?;
    provider
        .create_random(kind, note)
        .map_err(map_integration_error)
}

/// Executes a custom prefix + signed-suffix alias creation call using transiently decrypted `settings`.
pub fn execute_create_custom_alias(
    registry: &ProviderRegistry,
    settings: &IntegrationSettingsRecord,
    alias_prefix: String,
    signed_suffix: String,
    mailbox_ids: Vec<u64>,
    note: Option<String>,
    name: Option<String>,
) -> Result<CreatedAlias, VaultError> {
    let provider = registry
        .alias_provider(settings)
        .map_err(map_integration_error)?;
    let effective_mailboxes = if mailbox_ids.is_empty() {
        settings.simplelogin_default_mailbox_ids.clone()
    } else {
        mailbox_ids
    };
    let req = CustomAliasRequest {
        alias_prefix,
        signed_suffix,
        mailbox_ids: effective_mailboxes,
        note,
        name,
    };
    provider.create_custom(&req).map_err(map_integration_error)
}

/// Prepared non-plaintext work batch extracted from an unlocked vault before dropping `Vault` lock
/// for network / disk breach queries.
pub(crate) struct PreparedBreachJob {
    pub profile_id: Uuid,
    pub settings: IntegrationSettingsRecord,
    pub local_raw_dump_path: Option<PathBuf>,
    pub forbidden_roots: Vec<PathBuf>,
    pub force_refresh: bool,
    pub items: Vec<PreparedItemDigest>,
    pub existing_cache: BTreeMap<Uuid, PersistedBreachEntry>,
}

pub(crate) struct PreparedItemDigest {
    pub item_id: Uuid,
    pub sha1_digest: Option<Zeroizing<[u8; 20]>>,
    pub password_hmac_tag: Option<[u8; 32]>,
    pub password_updated_at_unix: i64,
    pub domain: Option<String>,
    pub normalized_email: Option<Zeroizing<String>>,
    pub email_hmac_tag: Option<[u8; 32]>,
}

pub(crate) fn prepare_breach_items(
    candidates: Vec<BreachAuditCandidate>,
) -> Vec<PreparedItemDigest> {
    let mut out = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let domain = candidate
            .url
            .as_deref()
            .and_then(extract_registrable_domain);
        out.push(PreparedItemDigest {
            item_id: candidate.item_id,
            sha1_digest: candidate.password_sha1.clone(),
            password_hmac_tag: candidate.password_hmac_tag,
            password_updated_at_unix: candidate.password_updated_at_unix,
            domain,
            normalized_email: candidate.email.clone(),
            email_hmac_tag: candidate.email_hmac_tag,
        });
    }
    out
}

fn current_unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

fn cancellable_sleep(
    total_ms: u64,
    cancel_flag: &AtomicBool,
    still_unlocked: &dyn Fn() -> bool,
) -> bool {
    let deadline = Instant::now() + Duration::from_millis(total_ms);
    while Instant::now() < deadline {
        if cancel_flag.load(Ordering::SeqCst) || !still_unlocked() {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
    !cancel_flag.load(Ordering::SeqCst) && still_unlocked()
}

fn ephemeral_email_correlation_tag(key: &[u8; 32], email: &[u8]) -> [u8; 32] {
    let mut tag = [0u8; 32];
    if let Ok(mut mac) = <Hmac<Sha384> as KeyInit>::new_from_slice(key) {
        mac.update(b"coyote.breach.email.v1\0");
        mac.update(email);
        let digest = mac.finalize().into_bytes();
        if let Some(prefix) = digest.get(..32) {
            tag.copy_from_slice(prefix);
        }
    }
    tag
}

fn sort_and_dedup_digests_zeroizing(digests: &mut Vec<[u8; 20]>) {
    digests.sort_unstable();
    if digests.len() <= 1 {
        return;
    }
    let mut write = 1usize;
    for read in 1..digests.len() {
        let is_distinct = digests.get(read) != digests.get(write.saturating_sub(1));
        if is_distinct {
            if write != read
                && let Some(value) = digests.get(read).copied()
                && let Some(slot) = digests.get_mut(write)
            {
                *slot = value;
            }
            write = write.saturating_add(1);
        }
    }
    if let Some(tail) = digests.get_mut(write..) {
        for duplicate in tail {
            duplicate.zeroize();
        }
    }
    digests.truncate(write);
}

/// Runs the full password + site-catalog + paced account-email breach check and returns updated
/// [`PersistedBreachEntry`] records to persist if the session remained unlocked and uncancelled.
pub(crate) fn run_breach_job_checks(
    registry: &ProviderRegistry,
    coordinator: &BreachAuditCoordinator,
    job: PreparedBreachJob,
    cancel_flag: &Arc<AtomicBool>,
    still_unlocked: impl Fn() -> bool,
) -> Result<(Vec<PersistedBreachEntry>, i64), IntegrationError> {
    let check_alive = || -> Result<(), IntegrationError> {
        if cancel_flag.load(Ordering::SeqCst) || !still_unlocked() {
            Err(IntegrationError::Cancelled)
        } else {
            Ok(())
        }
    };
    check_alive()?;

    let mut job_tag_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(job_tag_key.as_mut_slice())
        .map_err(|_| IntegrationError::Transport("CSPRNG unavailable".into()))?;

    let caps: IntegrationCapabilities =
        registry.capabilities(&job.settings, job.local_raw_dump_path.as_deref());
    let check_accounts = matches!(
        caps.account_breach_mode,
        ProviderMode::Byok | ProviderMode::ManagedRelay
    );

    // Collect unique emails needing account check using keyed BLAKE3 correlation tags so raw
    // email addresses never populate non-zeroizing tree keys.
    let mut unique_emails_to_query: Vec<([u8; 32], Zeroizing<String>)> = Vec::new();
    let mut seen_email_tags: BTreeSet<[u8; 32]> = BTreeSet::new();
    if check_accounts {
        for item in &job.items {
            if let Some(email) = &item.normalized_email {
                let cached_valid = !job.force_refresh
                    && job.existing_cache.get(&item.item_id).is_some_and(|cached| {
                        cached.password_hmac_tag == item.password_hmac_tag
                            && cached.email_hmac_tag.is_some()
                            && cached.email_hmac_tag == item.email_hmac_tag
                    });
                if !cached_valid {
                    let tag = ephemeral_email_correlation_tag(&job_tag_key, email.as_bytes());
                    if seen_email_tags.insert(tag) {
                        unique_emails_to_query.push((tag, email.clone()));
                    }
                }
            }
        }
    }
    let total_steps = 2usize.saturating_add(unique_emails_to_query.len());
    coordinator.update_progress(
        job.profile_id,
        cancel_flag,
        BreachAuditPhase::CheckingPasswords,
        0,
        total_steps,
    );

    // Step 1: Deduplicated sorted SHA-1 password breach lookup inside one contiguous Zeroizing<Vec>
    // with 1:1 index-aligned counts (zero raw SHA-1 BTreeSet or BTreeMap allocations).
    let mut sorted_digests: Zeroizing<Vec<[u8; 20]>> =
        Zeroizing::new(Vec::with_capacity(job.items.len()));
    for item in &job.items {
        let needs_pwd_check = job.force_refresh
            || !job
                .existing_cache
                .get(&item.item_id)
                .is_some_and(|cached| cached.password_hmac_tag == item.password_hmac_tag);
        if needs_pwd_check && let Some(digest) = &item.sha1_digest {
            sorted_digests.push(**digest);
        }
    }
    sort_and_dedup_digests_zeroizing(&mut sorted_digests);
    let aligned_pwned_counts: Vec<u64> = if !sorted_digests.is_empty() {
        let pwd_provider =
            registry.password_provider(job.local_raw_dump_path.as_deref(), &job.forbidden_roots)?;
        let counts = pwd_provider.check_sorted_sha1(&sorted_digests)?;
        if counts.len() != sorted_digests.len() {
            return Err(IntegrationError::MalformedResponse(
                "password breach provider returned misaligned digest count".into(),
            ));
        }
        counts
    } else {
        Vec::new()
    };
    check_alive()?;
    coordinator.update_progress(
        job.profile_id,
        cancel_flag,
        BreachAuditPhase::CheckingSiteCatalog,
        1,
        total_steps,
    );

    // Step 2: Public site breach catalog check for active login domains (skipped completely when
    // `hibp_account_mode == ProviderMode::Disabled`, keeping local raw-dump audits 100% offline).
    let account_provider = registry.account_provider(&job.settings)?;
    let mut site_hits_by_item: BTreeMap<Uuid, Vec<String>> = BTreeMap::new();
    if let Some(ref provider) = account_provider {
        let domain_checks: Vec<DomainCheck> = job
            .items
            .iter()
            .filter_map(|item| {
                item.domain.as_ref().map(|domain| DomainCheck {
                    item_id: item.item_id,
                    domain: domain.clone(),
                    password_updated_at_unix: item.password_updated_at_unix,
                })
            })
            .collect();
        if !domain_checks.is_empty() {
            let hits = provider.check_site_catalog(&domain_checks)?;
            for hit in hits {
                let list = site_hits_by_item.entry(hit.item_id).or_default();
                if !list.contains(&hit.breach_title) {
                    list.push(hit.breach_title.clone());
                }
            }
        }
    }
    check_alive()?;
    coordinator.update_progress(
        job.profile_id,
        cancel_flag,
        if unique_emails_to_query.is_empty() {
            BreachAuditPhase::Completed
        } else {
            BreachAuditPhase::CheckingAccounts
        },
        2,
        total_steps,
    );

    // Step 3: Paced BYOK / ManagedRelay account email breach lookups keyed by BLAKE3 correlation tag.
    let mut account_hits_by_email_tag: BTreeMap<[u8; 32], Vec<String>> = BTreeMap::new();
    if check_accounts
        && let Some(ref provider) = account_provider
        && !unique_emails_to_query.is_empty()
    {
        let rpm = u64::from(job.settings.hibp_rpm_limit.clamp(1, 6000));
        let pace_ms = (60_000 / rpm).max(10);
        for (idx, (email_tag, email)) in unique_emails_to_query.iter().enumerate() {
            check_alive()?;
            if idx > 0 && !cancellable_sleep(pace_ms, cancel_flag, &still_unlocked) {
                return Err(IntegrationError::Cancelled);
            }
            let hits = match provider.check_email(email.as_str()) {
                Ok(hits) => hits,
                Err(IntegrationError::RateLimited { retry_after_ms }) => {
                    let wait_ms = retry_after_ms.clamp(250, 60_000);
                    if !cancellable_sleep(wait_ms, cancel_flag, &still_unlocked) {
                        return Err(IntegrationError::Cancelled);
                    }
                    provider.check_email(email.as_str())?
                }
                Err(other) => return Err(other),
            };
            let mut names = Vec::new();
            for hit in hits {
                if !names.contains(&hit.breach_title) {
                    names.push(hit.breach_title.clone());
                }
            }
            account_hits_by_email_tag.insert(*email_tag, names);
            coordinator.update_progress(
                job.profile_id,
                cancel_flag,
                BreachAuditPhase::CheckingAccounts,
                2 + idx + 1,
                total_steps,
            );
        }
    }
    check_alive()?;

    let now_unix = current_unix_now();
    let mut persisted = Vec::with_capacity(job.items.len());
    for item in &job.items {
        let prev = job
            .existing_cache
            .get(&item.item_id)
            .filter(|cached| cached.password_hmac_tag == item.password_hmac_tag);

        let pwned_count = match &item.sha1_digest {
            Some(digest) => sorted_digests
                .binary_search(&**digest)
                .ok()
                .and_then(|idx| aligned_pwned_counts.get(idx).copied())
                .or_else(|| prev.map(|c| c.pwned_count))
                .unwrap_or(0),
            None => 0,
        };

        let site_breach_names = if account_provider.is_some() {
            site_hits_by_item.remove(&item.item_id).unwrap_or_default()
        } else {
            prev.map(|c| c.site_breach_names.clone())
                .unwrap_or_default()
        };

        let account_breach_names = if let Some(email) = &item.normalized_email {
            let email_tag = ephemeral_email_correlation_tag(&job_tag_key, email.as_bytes());
            if let Some(fresh_names) = account_hits_by_email_tag.get(&email_tag) {
                fresh_names.clone()
            } else if check_accounts
                && let Some(c) = prev
                && c.email_hmac_tag == item.email_hmac_tag
            {
                c.account_breach_names.clone()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        persisted.push(PersistedBreachEntry {
            item_id: item.item_id,
            password_hmac_tag: item.password_hmac_tag,
            email_hmac_tag: item.email_hmac_tag,
            checked_at_unix: now_unix,
            pwned_count,
            site_breach_names,
            account_breach_names,
        });
    }

    Ok((persisted, now_unix))
}
