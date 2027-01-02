// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-disk developer CLI secret injection (`coyote run` and `coyote inject`).
//!
//! Security invariants:
//! - Resolves `coyote://<profile_or_current>/<item_uuid_or_title>/<field>` references strictly in
//!   `Zeroizing` memory via unlocked `coyoted` IPC (honoring `HarvestMonitor`, `require_step_up`,
//!   and 2-second secret-access cues) or standalone unlock (cold-locking any soft-locked daemon
//!   session and capping distinct standalone secret targets at `9`).
//! - Fails closed on ambiguous item titles (`>= 2` active matches) or duplicate custom field
//!   labels rather than silently selecting the first record.
//! - Rejects dangerous loader/runtime environment variables (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`,
//!   `PATH`, `RUSTFLAGS`, etc.) in `coyote run`, drops all parent-side env copies immediately after
//!   `Command::spawn()`, and pipes child `stdout`/`stderr` through an exact prefix-holdback
//!   streaming multi-secret redactor (`[REDACTED BY COYOTE]`) covering raw, standard Base64, and
//!   URL-safe Base64 encodings (`>= 6` bytes) across arbitrary chunk boundaries.
//! - Performs strictly single-pass non-recursive `{{ coyote://... }}` template substitution in
//!   `coyote inject`, refusing `--in` symlinks, inputs `> 4 MiB`, outputs `> 16 MiB`, protected
//!   path overlaps, and unintended `stdout` dumps without explicit `--stdout`.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fmt, fs,
    io::{self, Read, Write},
    path::Path,
    process::{Command as ProcessCommand, Stdio},
    sync::Arc,
    thread,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, anyhow, bail};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use coyote_vault_core::{
    envelope::{ItemDetails, ItemType, VaultRecord, is_bidi_control},
    totp::TotpConfig,
};
use coyote_vault_daemon::{
    DaemonClient, DaemonRequest, DaemonResponse, VaultProfileRegistry,
    biometrics::create_new_external_user_file_sync,
    protocol::{ItemDetailsView, ItemQueryParams, ItemQueryScope, ItemView, MAX_QUERY_ITEMS_LIMIT},
};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::{
    Cli, cli_sync_state_dir, cold_lock_soft_locked_daemon_for_cli_profile,
    probe_unlocked_daemon_for_cli_profile, reject_protected_cli_path,
    request_with_item_step_up_retry, resolve_cli_profile, unlock_session, validate_new_cli_output,
};

/// Maximum UTF-8 byte length of a single `coyote://` URI reference (`1 KiB`).
const MAX_COYOTE_URI_BYTES: usize = 1024;
/// Maximum number of secret references permitted in one `coyote run` or `coyote inject` call.
const MAX_INJECT_REFS: usize = 64;
/// Maximum distinct secret items allowed during standalone offline resolution (matching Velocity Guard `< 10`).
const MAX_STANDALONE_DISTINCT_ITEMS: usize = 9;
/// Maximum `--in` template file size accepted by `coyote inject` (`4 MiB`).
const MAX_TEMPLATE_INPUT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum rendered output byte size produced by `coyote inject` (`16 MiB`).
const MAX_TEMPLATE_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Minimum secret byte length (`6` bytes) eligible for output stream redaction so trivial values
/// like `"1"` or `"root"` do not corrupt unrelated output.
const MIN_REDACT_SECRET_BYTES: usize = 6;
/// Replacement marker emitted by the `coyote run` streaming redactor.
const REDACTED_MARKER: &[u8] = b"[REDACTED BY COYOTE]";

/// Loader, shell, interpreter, and runtime override variables rejected as `coyote run --env` targets
/// (in addition to rejecting every `LD_*` and `DYLD_*` prefixed variable name).
const FORBIDDEN_RUN_ENV_VARS: &[&str] = &[
    "PATH",
    "GCONV_PATH",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "IFS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "PERL5DB",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
];

/// Carrier error returned when a `coyote run` child process exits with a non-zero status code so
/// all stack-allocated `Zeroizing` buffers unwind and scrub before `main()` exits with `code`.
#[derive(Debug)]
pub(super) struct ChildExitCode(pub(super) i32);

impl fmt::Display for ChildExitCode {
    /// Formats [`ChildExitCode`] with the child process exit status without echoing secrets.
    ///
    /// # Arguments
    /// * `&self` - Exit code carrier.
    /// * `f` - Destination [`fmt::Formatter`].
    ///
    /// # Returns
    /// [`fmt::Result`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "child process exited with status {}", self.0)
    }
}

impl std::error::Error for ChildExitCode {}

/// Parsed `coyote://<profile_or_current>/<item_uuid_or_title>/<field>` secret reference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CoyoteSecretUri {
    /// Target profile selector (`None` for `"current"` / `"_"`).
    pub(super) profile: Option<String>,
    /// Target item selector (either parsed [`Uuid`] or exact active item title).
    pub(super) item: ItemSelector,
    /// Target field selector on the resolved item.
    pub(super) field: String,
}

/// Identifies a vault item either by canonical UUID or by exact active (non-trashed) title.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ItemSelector {
    /// Explicit item UUID.
    Id(Uuid),
    /// Exact active (non-trashed) item title (fails closed if `!= 1` active item matches).
    Title(String),
}

/// Resolved environment variable assignment scrubbed automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
struct ResolvedEnvBinding {
    name: String,
    value: String,
}

/// Validates a `coyote run --env` target variable name against ASCII identifier syntax and the
/// forbidden loader/runtime override denylist.
///
/// # Arguments
/// * `name` - Candidate environment variable name before `=`.
///
/// # Returns
/// `Ok(())` if `name` is a valid non-forbidden environment variable identifier, or an `anyhow::Error`.
pub(super) fn validate_env_var_name(name: &str) -> anyhow::Result<()> {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        bail!("environment variable name cannot be empty");
    };
    if bytes.len() > 128
        || !(first.is_ascii_alphabetic() || first == b'_')
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        bail!("invalid environment variable name `{name}`");
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_")
        || upper.starts_with("DYLD_")
        || FORBIDDEN_RUN_ENV_VARS.contains(&upper.as_str())
    {
        bail!("refusing to inject secret into protected runtime variable `{name}`");
    }
    Ok(())
}

/// Parses a `coyote://<profile_or_current>/<item_uuid_or_title>/<field>` URI into a validated
/// [`CoyoteSecretUri`].
///
/// # Arguments
/// * `raw` - Raw URI string (e.g. `coyote://current/GitHub/password`).
///
/// # Returns
/// `Ok(CoyoteSecretUri)` when well-formed and free of control/BiDi scalars, or an `anyhow::Error`.
pub(super) fn parse_coyote_secret_uri(raw: &str) -> anyhow::Result<CoyoteSecretUri> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_COYOTE_URI_BYTES {
        bail!("coyote:// secret reference is empty or exceeds {MAX_COYOTE_URI_BYTES} bytes");
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() || is_bidi_control(ch))
    {
        bail!("coyote:// secret reference contains disallowed control or BiDi characters");
    }
    let Some(rest) = trimmed.strip_prefix("coyote://") else {
        bail!("secret reference must start with `coyote://`");
    };
    let mut parts = rest.splitn(3, '/');
    let profile_raw = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("coyote:// reference missing profile segment"))?;
    let item_raw = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("coyote:// reference missing item segment"))?;
    let field_raw = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("coyote:// reference missing field segment"))?;
    if field_raw.contains('/') {
        bail!("coyote:// field segment cannot contain `/`");
    }

    let profile = if profile_raw == "current" || profile_raw == "_" {
        None
    } else {
        Some(profile_raw.to_owned())
    };
    let item = match Uuid::parse_str(item_raw) {
        Ok(id) => ItemSelector::Id(id),
        Err(_) => ItemSelector::Title(item_raw.to_owned()),
    };
    Ok(CoyoteSecretUri {
        profile,
        item,
        field: field_raw.to_owned(),
    })
}

/// Verifies that every URI in `uris` targets the same active CLI profile (`display_name` or
/// `profile_id`), failing closed on profile mismatch or duplicate profile display names.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `uris` - Slice of parsed [`CoyoteSecretUri`] references.
///
/// # Returns
/// `Ok(Uuid)` of the single verified target profile ID, or an `anyhow::Error`.
fn verify_target_profile_for_uris(cli: &Cli, uris: &[CoyoteSecretUri]) -> anyhow::Result<Uuid> {
    let target = resolve_cli_profile(cli)?;
    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    for uri in uris {
        let Some(spec) = uri.profile.as_deref() else {
            continue;
        };
        if let Ok(explicit_id) = Uuid::parse_str(spec) {
            if explicit_id != target.profile_id {
                bail!(
                    "secret reference targets profile {explicit_id}, which differs from selected profile {} (pass --profile {explicit_id})",
                    target.profile_id
                );
            }
            continue;
        }
        let matches = registry
            .profiles
            .iter()
            .filter(|entry| entry.display_name == spec)
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [] => bail!("profile `{spec}` in coyote:// reference was not found"),
            [single] => {
                if single.profile_id != target.profile_id {
                    bail!(
                        "secret reference targets profile `{spec}` ({}), which differs from selected profile `{}` (pass --profile {})",
                        single.profile_id,
                        target.display_name,
                        single.profile_id
                    );
                }
            }
            _ => bail!("profile display name `{spec}` is ambiguous; specify the profile UUID"),
        }
    }
    Ok(target.profile_id)
}

/// Resolves an active non-trashed item title through unlocked `coyoted`'s `QueryItems` index,
/// failing closed if zero or multiple active items match `title`.
///
/// # Arguments
/// * `client` - Authenticated [`DaemonClient`] connected to unlocked `coyoted`.
/// * `title` - Exact active item title to resolve.
/// * `now_unix` - Current Unix timestamp in seconds.
///
/// # Returns
/// `Ok(Uuid)` when exactly one active item has `item.title == title`, or an `anyhow::Error`.
fn resolve_daemon_title_unique(
    client: &DaemonClient,
    title: &str,
    now_unix: i64,
) -> anyhow::Result<Uuid> {
    // Avoid operator tokenization (`tag:`, `type:`, `folder:`, `is:`, `has:`, `#tag`) and
    // Unicode `Final_Sigma` (`Σ` -> `ς` vs `σ`) case-folding mismatches in `QueryItems`.
    let search_query = if title.contains([':', '#', 'Σ']) {
        String::new()
    } else {
        title.to_owned()
    };
    let mut offset = 0usize;
    let mut matched: Option<Uuid> = None;
    loop {
        let page = match client.request_detailed(&DaemonRequest::QueryItems {
            query: Box::new(ItemQueryParams {
                scope: ItemQueryScope::All,
                search_query: search_query.clone(),
                sort_by: "title_asc".to_owned(),
                now_unix,
                offset,
                limit: MAX_QUERY_ITEMS_LIMIT,
                include_sidebar_metrics: false,
                ..ItemQueryParams::default()
            }),
        })? {
            DaemonResponse::QueriedItems { ref page } => (**page).clone(),
            _ => bail!("unexpected daemon response while resolving item title"),
        };
        for summary in &page.items {
            if summary.title == title {
                if matched.is_some() {
                    bail!("ambiguous item title `{title}`; specify the item UUID in coyote://");
                }
                matched = Some(summary.id);
            }
        }
        let next_offset = offset.saturating_add(page.items.len());
        if page.items.is_empty() || next_offset >= page.total_matched {
            break;
        }
        offset = next_offset;
    }
    matched.ok_or_else(|| anyhow!("active item titled `{title}` was not found"))
}

/// Extracts the requested field value from a revealed daemon [`ItemView`], computing a live TOTP
/// code when `field == "totp"` and failing closed on missing or duplicate custom labels.
///
/// # Arguments
/// * `item` - Revealed [`ItemView`] returned by `DaemonRequest::GetItem`.
/// * `field` - Requested canonical field name or `custom:<label>`.
/// * `now_unix` - Current Unix timestamp for TOTP calculation.
///
/// # Returns
/// `Ok(Zeroizing<String>)` holding the field value, or an `anyhow::Error`.
fn extract_field_from_item_view(
    item: &ItemView,
    field: &str,
    now_unix: u64,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(custom_label) = field.strip_prefix("custom:") {
        return extract_custom_field_from_view(item, custom_label);
    }
    let val = match field {
        "username" => Some(Zeroizing::new(item.username.clone())),
        "password" => item
            .password
            .as_ref()
            .map(|s| Zeroizing::new(s.as_str().to_owned())),
        "url" => item.url.as_ref().map(|u| Zeroizing::new(u.clone())),
        "notes" => item.notes.as_ref().map(|n| Zeroizing::new(n.clone())),
        "totp" => {
            let raw = item
                .totp
                .as_ref()
                .map(|s| s.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("item {} has no TOTP configured", item.id))?;
            let cfg = TotpConfig::parse(raw)?;
            let snap = cfg.generate_at(now_unix)?;
            Some(Zeroizing::new(snap.code.as_str().to_owned()))
        }
        "cardholder_name" => match item.details.as_ref() {
            Some(ItemDetailsView::PaymentCard(c)) => {
                Some(Zeroizing::new(c.cardholder_name.clone()))
            }
            _ => None,
        },
        "card_number" => match item.details.as_ref() {
            Some(ItemDetailsView::PaymentCard(c)) => c
                .card_number
                .as_ref()
                .map(|s| Zeroizing::new(s.as_str().to_owned())),
            _ => None,
        },
        "card_cvv" => match item.details.as_ref() {
            Some(ItemDetailsView::PaymentCard(c)) => c
                .cvv
                .as_ref()
                .map(|s| Zeroizing::new(s.as_str().to_owned())),
            _ => None,
        },
        "card_pin" => match item.details.as_ref() {
            Some(ItemDetailsView::PaymentCard(c)) => c
                .pin
                .as_ref()
                .map(|s| Zeroizing::new(s.as_str().to_owned())),
            _ => None,
        },
        "id_number" => match item.details.as_ref() {
            Some(ItemDetailsView::Identity(id)) => id
                .id_number
                .as_ref()
                .map(|s| Zeroizing::new(s.as_str().to_owned())),
            _ => None,
        },
        "ssh_private_key" => match item.details.as_ref() {
            Some(ItemDetailsView::SshKey(ssh)) => ssh
                .private_key
                .as_ref()
                .map(|s| Zeroizing::new(s.as_str().to_owned())),
            _ => None,
        },
        "ssh_public_key" => match item.details.as_ref() {
            Some(ItemDetailsView::SshKey(ssh)) => Some(Zeroizing::new(ssh.public_key.clone())),
            _ => None,
        },
        "access_key_id" | "api_key" => match item.details.as_ref() {
            Some(ItemDetailsView::ApiCredential(api)) => {
                Some(Zeroizing::new(api.access_key_id.clone()))
            }
            _ if item.item_type == ItemType::ApiCredential && !item.username.is_empty() => {
                Some(Zeroizing::new(item.username.clone()))
            }
            _ => None,
        },
        "api_secret" => item
            .password
            .as_ref()
            .map(|s| Zeroizing::new(s.as_str().to_owned())),
        _ => return extract_custom_field_from_view(item, field),
    };
    val.ok_or_else(|| anyhow!("field `{field}` is missing on item {}", item.id))
}

/// Resolves a unique custom field by exact label on a daemon [`ItemView`].
///
/// # Arguments
/// * `item` - Revealed [`ItemView`].
/// * `label` - Exact custom field label.
///
/// # Returns
/// `Ok(Zeroizing<String>)` if exactly one custom field matches `label`, or an `anyhow::Error`.
fn extract_custom_field_from_view(
    item: &ItemView,
    label: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let matches = item
        .custom_fields
        .iter()
        .filter(|cf| cf.label == label)
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => bail!("field `{label}` not found on item {}", item.id),
        [single] => single
            .value
            .as_ref()
            .map(|v| Zeroizing::new(v.as_str().to_owned()))
            .ok_or_else(|| anyhow!("custom field `{label}` on item {} has no value", item.id)),
        _ => bail!(
            "custom field label `{label}` is duplicated on item {}; disambiguate labels first",
            item.id
        ),
    }
}

/// Extracts the requested field value from a standalone [`VaultRecord`].
///
/// # Arguments
/// * `id` - Item UUID for non-secret diagnostics.
/// * `record` - Decrypted [`VaultRecord`].
/// * `field` - Canonical field selector or `custom:<label>`.
/// * `now_unix` - Current Unix timestamp for TOTP generation.
///
/// # Returns
/// `Ok(Zeroizing<String>)` holding the field value, or an `anyhow::Error`.
fn extract_field_from_record(
    id: Uuid,
    record: &VaultRecord,
    field: &str,
    now_unix: u64,
) -> anyhow::Result<Zeroizing<String>> {
    if let Some(custom_label) = field.strip_prefix("custom:") {
        return extract_custom_field_from_record(id, record, custom_label);
    }
    let val = match field {
        "username" => Some(Zeroizing::new(record.username.clone())),
        "password" => Some(Zeroizing::new(record.password.clone())),
        "url" => record.url.as_ref().map(|u| Zeroizing::new(u.clone())),
        "notes" => record.notes.as_ref().map(|n| Zeroizing::new(n.clone())),
        "totp" => {
            let raw = record
                .totp
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow!("item {id} has no TOTP configured"))?;
            let cfg = TotpConfig::parse(raw)?;
            let snap = cfg.generate_at(now_unix)?;
            Some(Zeroizing::new(snap.code.as_str().to_owned()))
        }
        "cardholder_name" => match record.details.as_ref() {
            Some(ItemDetails::PaymentCard(c)) => Some(Zeroizing::new(c.cardholder_name.clone())),
            _ => None,
        },
        "card_number" => match record.details.as_ref() {
            Some(ItemDetails::PaymentCard(c)) => Some(Zeroizing::new(c.card_number.clone())),
            _ => None,
        },
        "card_cvv" => match record.details.as_ref() {
            Some(ItemDetails::PaymentCard(c)) => c.cvv.as_ref().map(|s| Zeroizing::new(s.clone())),
            _ => None,
        },
        "card_pin" => match record.details.as_ref() {
            Some(ItemDetails::PaymentCard(c)) => c.pin.as_ref().map(|s| Zeroizing::new(s.clone())),
            _ => None,
        },
        "id_number" => match record.details.as_ref() {
            Some(ItemDetails::Identity(ident)) => {
                ident.id_number.as_ref().map(|s| Zeroizing::new(s.clone()))
            }
            _ => None,
        },
        "ssh_private_key" => match record.details.as_ref() {
            Some(ItemDetails::SshKey(ssh)) => Some(Zeroizing::new(ssh.private_key.clone())),
            _ => None,
        },
        "ssh_public_key" => match record.details.as_ref() {
            Some(ItemDetails::SshKey(ssh)) => Some(Zeroizing::new(ssh.public_key.clone())),
            _ => None,
        },
        "access_key_id" | "api_key" => match record.details.as_ref() {
            Some(ItemDetails::ApiCredential(api)) => {
                Some(Zeroizing::new(api.access_key_id.clone()))
            }
            _ if record.item_type == ItemType::ApiCredential && !record.username.is_empty() => {
                Some(Zeroizing::new(record.username.clone()))
            }
            _ => None,
        },
        "api_secret" => Some(Zeroizing::new(record.password.clone())),
        _ => return extract_custom_field_from_record(id, record, field),
    };
    val.ok_or_else(|| anyhow!("field `{field}` is missing on item {id}"))
}

/// Resolves a unique custom field by exact label on a standalone [`VaultRecord`].
///
/// # Arguments
/// * `id` - Item UUID for diagnostics.
/// * `record` - Decrypted [`VaultRecord`].
/// * `label` - Exact custom field label.
///
/// # Returns
/// `Ok(Zeroizing<String>)` if exactly one custom field matches `label`, or an `anyhow::Error`.
fn extract_custom_field_from_record(
    id: Uuid,
    record: &VaultRecord,
    label: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let matches = record
        .custom_fields
        .iter()
        .filter(|cf| cf.label == label)
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => bail!("field `{label}` not found on item {id}"),
        [single] => Ok(Zeroizing::new(single.value.clone())),
        _ => bail!(
            "custom field label `{label}` is duplicated on item {id}; disambiguate labels first"
        ),
    }
}

/// Resolves all `uris` via unlocked `coyoted` IPC (or standalone unlock fallback), deduplicating
/// item reads by `item_id` so multi-field lookups on one item count as a single `HarvestMonitor`
/// target.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `uris` - Ordered slice of parsed [`CoyoteSecretUri`] references (`<= MAX_INJECT_REFS`).
///
/// # Returns
/// `Ok(Vec<Zeroizing<String>>)` aligned 1:1 with `uris`, or an `anyhow::Error`.
fn resolve_secret_uris(
    cli: &Cli,
    uris: &[CoyoteSecretUri],
) -> anyhow::Result<Vec<Zeroizing<String>>> {
    if uris.is_empty() {
        return Ok(Vec::new());
    }
    if uris.len() > MAX_INJECT_REFS {
        bail!("too many secret references (maximum {MAX_INJECT_REFS})");
    }
    let _target_profile_id = verify_target_profile_for_uris(cli, uris)?;
    let now_unix_u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock predates Unix epoch"))?
        .as_secs();
    let now_unix_i64 = i64::try_from(now_unix_u64).unwrap_or(i64::MAX);

    if let Some((client, _profile)) = probe_unlocked_daemon_for_cli_profile(cli)? {
        let mut title_cache: BTreeMap<String, Uuid> = BTreeMap::new();
        let mut resolved_ids = Vec::with_capacity(uris.len());
        let mut distinct_ids = BTreeSet::new();
        for uri in uris {
            let item_id = match &uri.item {
                ItemSelector::Id(id) => *id,
                ItemSelector::Title(title) => {
                    if let Some(cached) = title_cache.get(title) {
                        *cached
                    } else {
                        let id = resolve_daemon_title_unique(&client, title, now_unix_i64)?;
                        title_cache.insert(title.clone(), id);
                        id
                    }
                }
            };
            distinct_ids.insert(item_id);
            resolved_ids.push(item_id);
        }

        let mut fetched_items: BTreeMap<Uuid, ItemView> = BTreeMap::new();
        for item_id in distinct_ids {
            let item_view = match request_with_item_step_up_retry(cli, &client, |step_up_auth| {
                DaemonRequest::GetItem {
                    id: item_id,
                    reveal: true,
                    step_up_auth,
                }
            })? {
                DaemonResponse::Item { ref item } => item.clone(),
                _ => bail!("unexpected daemon response while fetching item {item_id}"),
            };
            if item_view.trashed_at_unix.is_some() {
                bail!("refusing to inject secret from trashed item {item_id}");
            }
            fetched_items.insert(item_id, *item_view);
        }

        let mut values = Vec::with_capacity(uris.len());
        for (uri, item_id) in uris.iter().zip(resolved_ids.iter()) {
            let item = fetched_items
                .get(item_id)
                .ok_or_else(|| anyhow!("item {item_id} missing from resolved batch"))?;
            values.push(extract_field_from_item_view(
                item,
                &uri.field,
                now_unix_u64,
            )?);
        }
        return Ok(values);
    }

    let session = unlock_session(cli)?;
    cold_lock_soft_locked_daemon_for_cli_profile(cli, session.profile.profile_id)?;

    let needs_title_scan = uris
        .iter()
        .any(|uri| matches!(uri.item, ItemSelector::Title(_)));
    let summaries = if needs_title_scan {
        Some(session.vault.list_summaries()?)
    } else {
        None
    };

    let mut resolved_ids = Vec::with_capacity(uris.len());
    let mut distinct_ids = BTreeSet::new();
    for uri in uris {
        let item_id = match &uri.item {
            ItemSelector::Id(id) => *id,
            ItemSelector::Title(title) => {
                let list = summaries
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing vault summary list"))?;
                let matches = list
                    .iter()
                    .filter(|s| s.trashed_at_unix.is_none() && s.title == *title)
                    .collect::<Vec<_>>();
                match matches.as_slice() {
                    [] => bail!("active item titled `{title}` was not found"),
                    [single] => single.id,
                    _ => {
                        bail!("ambiguous item title `{title}`; specify the item UUID in coyote://")
                    }
                }
            }
        };
        distinct_ids.insert(item_id);
        resolved_ids.push(item_id);
    }
    if distinct_ids.len() > MAX_STANDALONE_DISTINCT_ITEMS {
        bail!(
            "refusing to resolve {} distinct items in one standalone invocation (maximum {MAX_STANDALONE_DISTINCT_ITEMS})",
            distinct_ids.len()
        );
    }

    let mut fetched_records: BTreeMap<Uuid, VaultRecord> = BTreeMap::new();
    for item_id in distinct_ids {
        let record = session.vault.get_item(&item_id)?;
        if record.trashed_at_unix.is_some() {
            bail!("refusing to inject secret from trashed item {item_id}");
        }
        fetched_records.insert(item_id, record);
    }

    let mut values = Vec::with_capacity(uris.len());
    for (uri, item_id) in uris.iter().zip(resolved_ids.iter()) {
        let record = fetched_records
            .get(item_id)
            .ok_or_else(|| anyhow!("item {item_id} missing from resolved batch"))?;
        values.push(extract_field_from_record(
            *item_id,
            record,
            &uri.field,
            now_unix_u64,
        )?);
    }
    Ok(values)
}

/// Builds deduplicated longest-first byte needles (raw, standard Base64, and URL-safe Base64)
/// for all resolved secrets meeting [`MIN_REDACT_SECRET_BYTES`].
///
/// # Arguments
/// * `secrets` - Slice of resolved secret values.
///
/// # Returns
/// `Vec<Zeroizing<Vec<u8>>>` sorted descending by byte length and deduplicated.
pub(super) fn build_redaction_needles(secrets: &[Zeroizing<String>]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut needles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for secret in secrets {
        let bytes = secret.as_bytes();
        if bytes.len() < MIN_REDACT_SECRET_BYTES {
            continue;
        }
        needles.push(Zeroizing::new(bytes.to_vec()));
        let b64_std = Zeroizing::new(STANDARD.encode(bytes));
        if b64_std.len() >= MIN_REDACT_SECRET_BYTES {
            needles.push(Zeroizing::new(b64_std.as_bytes().to_vec()));
        }
        let b64_url = Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes));
        if b64_url.len() >= MIN_REDACT_SECRET_BYTES {
            needles.push(Zeroizing::new(b64_url.as_bytes().to_vec()));
        }
    }
    needles.sort_by(|a, b| {
        b.len()
            .cmp(&a.len())
            .then_with(|| a.as_slice().cmp(b.as_slice()))
    });
    needles.dedup_by(|a, b| a.as_slice() == b.as_slice());
    needles
}

/// Builds a zeroize-on-drop Knuth-Morris-Pratt longest-prefix-suffix (`LPS`) failure table for
/// linear-time matching and suffix-prefix holdback against arbitrary periodic secrets.
///
/// # Arguments
/// * `needle` - Byte slice representing a single secret needle.
///
/// # Returns
/// `Zeroizing<Vec<usize>>` of length `needle.len()`.
fn build_kmp_lps(needle: &[u8]) -> Zeroizing<Vec<usize>> {
    let mut lps = Zeroizing::new(vec![0usize; needle.len()]);
    let mut len = 0usize;
    let mut i = 1usize;
    while i < needle.len() {
        if needle.get(i) == needle.get(len) {
            len = len.saturating_add(1);
            if let Some(slot) = lps.get_mut(i) {
                *slot = len;
            }
            i = i.saturating_add(1);
        } else if len > 0 {
            len = lps.get(len.saturating_sub(1)).copied().unwrap_or(0);
        } else {
            i = i.saturating_add(1);
        }
    }
    lps
}

/// Advances each needle's streaming KMP proper-prefix holdback state across newly read bytes so
/// `hold_j[k]` remains the longest strictly proper prefix (`< needle.len()`) matching a suffix of
/// `pending` in strictly linear `O(M * slice.len())` time.
///
/// # Arguments
/// * `slice` - Newly read bytes appended to `pending`.
/// * `needles` - Deduplicated redaction needles.
/// * `lps_tables` - Precomputed KMP `LPS` tables aligned 1:1 with `needles`.
/// * `hold_j` - Mutable per-needle proper-prefix lengths aligned 1:1 with `needles`.
///
/// # Returns
/// Maximum proper-prefix holdback length across all needles.
fn advance_hold_states(
    slice: &[u8],
    needles: &[Zeroizing<Vec<u8>>],
    lps_tables: &[Zeroizing<Vec<usize>>],
    hold_j: &mut [usize],
) -> usize {
    let mut max_hold = 0usize;
    for ((needle, lps), state) in needles.iter().zip(lps_tables.iter()).zip(hold_j.iter_mut()) {
        let n = needle.as_slice();
        if n.len() <= 1 {
            *state = 0;
            continue;
        }
        let mut j = *state;
        for &b in slice {
            while j > 0 && n.get(j).copied() != Some(b) {
                j = lps.get(j.saturating_sub(1)).copied().unwrap_or(0);
            }
            if n.get(j).copied() == Some(b) {
                j = j.saturating_add(1);
                if j == n.len() {
                    j = lps.get(j.saturating_sub(1)).copied().unwrap_or(0);
                }
            }
        }
        *state = j;
        if j > max_hold {
            max_hold = j;
        }
    }
    max_hold
}

/// Clamps every needle's proper-prefix holdback state along its KMP `LPS` border chain so
/// `hold_j[k] <= max_len`, preserving the exact longest proper-prefix match over the trimmed
/// suffix of length `max_len` in amortized `O(1)` time per stream byte.
///
/// # Arguments
/// * `max_len` - Remaining buffer length after advancing `cursor` or trimming `pending`.
/// * `lps_tables` - Precomputed KMP `LPS` tables aligned 1:1 with `hold_j`.
/// * `hold_j` - Mutable per-needle proper-prefix lengths.
///
/// # Returns
/// Maximum proper-prefix holdback length across all needles (`<= max_len`).
fn clamp_hold_states(
    max_len: usize,
    lps_tables: &[Zeroizing<Vec<usize>>],
    hold_j: &mut [usize],
) -> usize {
    let mut max_hold = 0usize;
    for (lps, state) in lps_tables.iter().zip(hold_j.iter_mut()) {
        let mut j = *state;
        while j > max_len {
            j = lps.get(j.saturating_sub(1)).copied().unwrap_or(0);
        }
        *state = j;
        if j > max_hold {
            max_hold = j;
        }
    }
    max_hold
}

/// Finds the earliest occurrence of any needle in `pending[cursor..]` (breaking ties by longest
/// needle) using persistent monotone per-needle KMP `(scan_i, state_j)` cursors so total work
/// across all match iterations and EOF flushing is strictly `O(M * stream_bytes)`.
///
/// # Arguments
/// * `pending` - Active redaction buffer.
/// * `cursor` - Current unconsumed byte offset into `pending`.
/// * `needles` - Deduplicated longest-first redaction needles.
/// * `lps_tables` - Precomputed KMP `LPS` tables aligned 1:1 with `needles`.
/// * `scan_i` - Persistent per-needle scan positions in `pending`.
/// * `state_j` - Persistent per-needle KMP matched-prefix lengths.
///
/// # Returns
/// `Some((abs_match_start, match_len))` with `abs_match_start >= cursor`, or `None`.
fn find_earliest_needle_stateful(
    pending: &[u8],
    cursor: usize,
    needles: &[Zeroizing<Vec<u8>>],
    lps_tables: &[Zeroizing<Vec<usize>>],
    scan_i: &mut [usize],
    state_j: &mut [usize],
) -> Option<(usize, usize)> {
    let rem_len = pending.len().saturating_sub(cursor);
    let mut best: Option<(usize, usize)> = None;
    for (((needle, lps), si_slot), sj_slot) in needles
        .iter()
        .zip(lps_tables.iter())
        .zip(scan_i.iter_mut())
        .zip(state_j.iter_mut())
    {
        let n = needle.as_slice();
        if n.is_empty() || n.len() > rem_len {
            continue;
        }
        let mut si = *si_slot;
        let mut sj = *sj_slot;
        if si <= cursor {
            si = cursor;
            sj = 0;
        } else {
            let span = si.saturating_sub(cursor);
            while sj > span {
                sj = lps.get(sj.saturating_sub(1)).copied().unwrap_or(0);
            }
        }
        if sj == n.len() {
            let pos = si.saturating_sub(n.len());
            let replace = match best {
                None => true,
                Some((best_pos, best_len)) => {
                    pos < best_pos || (pos == best_pos && n.len() > best_len)
                }
            };
            if replace {
                best = Some((pos, n.len()));
            }
            *si_slot = si;
            *sj_slot = sj;
            continue;
        }

        let end_idx = match best {
            Some((best_pos, best_len)) if n.len() > best_len => {
                best_pos.saturating_add(n.len()).min(pending.len())
            }
            Some((best_pos, _)) => {
                if best_pos <= cursor {
                    *si_slot = si;
                    *sj_slot = sj;
                    continue;
                }
                best_pos
                    .saturating_sub(1)
                    .saturating_add(n.len())
                    .min(pending.len())
            }
            None => pending.len(),
        };

        while si < end_idx {
            let hb = pending.get(si).copied();
            while sj > 0 && hb != n.get(sj).copied() {
                sj = lps.get(sj.saturating_sub(1)).copied().unwrap_or(0);
            }
            if hb == n.get(sj).copied() {
                sj = sj.saturating_add(1);
            }
            si = si.saturating_add(1);
            if sj == n.len() {
                let pos = si.saturating_sub(n.len());
                let replace = match best {
                    None => true,
                    Some((best_pos, best_len)) => {
                        pos < best_pos || (pos == best_pos && n.len() > best_len)
                    }
                };
                if replace {
                    best = Some((pos, n.len()));
                }
                break;
            }
        }
        *si_slot = si;
        *sj_slot = sj;
    }
    best
}

/// Shifts persistent per-needle KMP `(scan_i, state_j)` cursors left by `dropped` bytes after
/// trimming `pending[..dropped]`, clamping `state_j` along each `LPS` chain so invariants hold
/// across chunk trims in amortized `O(1)` time per byte.
///
/// # Arguments
/// * `dropped` - Number of leading bytes removed from `pending`.
/// * `lps_tables` - Precomputed KMP `LPS` tables aligned 1:1 with `scan_i`/`state_j`.
/// * `scan_i` - Persistent per-needle scan positions in `pending`.
/// * `state_j` - Persistent per-needle KMP matched-prefix lengths.
///
/// # Returns
/// `()` after updating all cursors in place.
fn shift_scan_states(
    dropped: usize,
    lps_tables: &[Zeroizing<Vec<usize>>],
    scan_i: &mut [usize],
    state_j: &mut [usize],
) {
    for ((lps, si_slot), sj_slot) in lps_tables
        .iter()
        .zip(scan_i.iter_mut())
        .zip(state_j.iter_mut())
    {
        if *si_slot <= dropped {
            *si_slot = 0;
            *sj_slot = 0;
        } else {
            *si_slot = si_slot.saturating_sub(dropped);
            let limit = *si_slot;
            let mut sj = *sj_slot;
            while sj > limit {
                sj = lps.get(sj.saturating_sub(1)).copied().unwrap_or(0);
            }
            *sj_slot = sj;
        }
    }
}

/// Writes `bytes` to `writer`, returning `Ok(false)` on `ErrorKind::BrokenPipe` so downstream
/// pipeline truncation (`coyote run ... | head`) lets the child receive `SIGPIPE` cleanly without
/// aborting reaping in the parent process.
///
/// # Arguments
/// * `writer` - Destination output stream.
/// * `bytes` - Slice to write.
///
/// # Returns
/// `Ok(true)` if written, `Ok(false)` on `BrokenPipe`, or `Err(io::Error)` on other failures.
fn write_all_or_broken_pipe<W: Write>(writer: &mut W, bytes: &[u8]) -> io::Result<bool> {
    if bytes.is_empty() {
        return Ok(true);
    }
    match writer.write_all(bytes) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

/// Flushes `writer`, treating `ErrorKind::BrokenPipe` as a clean downstream close (`Ok(false)`).
///
/// # Arguments
/// * `writer` - Destination output stream.
///
/// # Returns
/// `Ok(true)` if flushed, `Ok(false)` on `BrokenPipe`, or `Err(io::Error)` on other failures.
fn flush_or_broken_pipe<W: Write>(writer: &mut W) -> io::Result<bool> {
    match writer.flush() {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(err),
    }
}

/// Streams all bytes from `reader` into `writer`, replacing every occurrence of `needles` (even
/// when split across arbitrary `read()` chunk boundaries or overlapping needle prefixes) with
/// [`REDACTED_MARKER`].
///
/// # Arguments
/// * `reader` - Source byte stream (e.g. child `stdout` or `stderr` pipe).
/// * `writer` - Destination byte stream.
/// * `needles` - Deduplicated longest-first secret byte needles.
///
/// # Returns
/// `io::Result<()>` once `reader` reaches EOF (or downstream closes with `BrokenPipe`) and all
/// remaining buffered bytes are flushed and scrubbed.
pub(super) fn stream_redact<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    needles: &[Zeroizing<Vec<u8>>],
) -> io::Result<()> {
    let lps_tables: Vec<Zeroizing<Vec<usize>>> = needles
        .iter()
        .map(|n| build_kmp_lps(n.as_slice()))
        .collect();
    let mut hold_j = Zeroizing::new(vec![0usize; needles.len()]);
    let mut scan_i = Zeroizing::new(vec![0usize; needles.len()]);
    let mut state_j = Zeroizing::new(vec![0usize; needles.len()]);
    let mut chunk = Zeroizing::new(vec![0u8; 4096]);
    let max_hold_cap = needles
        .iter()
        .map(|n| n.len().saturating_sub(1))
        .max()
        .unwrap_or(0);
    let pending_cap = if needles.is_empty() {
        0
    } else {
        max_hold_cap.saturating_mul(2).saturating_add(4096)
    };
    let mut pending = Zeroizing::new(Vec::<u8>::with_capacity(pending_cap));
    let mut head = 0usize;
    loop {
        let read_len = loop {
            match reader.read(&mut chunk) {
                Ok(n) => break n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        };
        if read_len == 0 {
            break;
        }
        let Some(slice) = chunk.get(..read_len) else {
            break;
        };
        if needles.is_empty() {
            if !write_all_or_broken_pipe(&mut writer, slice)? || !flush_or_broken_pipe(&mut writer)?
            {
                return Ok(());
            }
            continue;
        }
        pending.extend_from_slice(slice);
        let initial_hold = advance_hold_states(slice, needles, &lps_tables, hold_j.as_mut_slice());

        let mut cursor = head;
        let mut held_prefix_match = false;
        let mut abs_hold_start = pending.len().saturating_sub(initial_hold);
        while cursor < pending.len() {
            let Some((abs_pos, match_len)) = find_earliest_needle_stateful(
                pending.as_slice(),
                cursor,
                needles,
                &lps_tables,
                scan_i.as_mut_slice(),
                state_j.as_mut_slice(),
            ) else {
                break;
            };
            if cursor > abs_hold_start {
                let rem_len = pending.len().saturating_sub(cursor);
                let hold = clamp_hold_states(rem_len, &lps_tables, hold_j.as_mut_slice());
                abs_hold_start = pending.len().saturating_sub(hold);
            }
            // Hold back whenever any trailing proper prefix of a needle starts at or before
            // `abs_pos` (subsuming both same-start longer prefixes like `TOKEN` vs `TOKEN_FULL`
            // / unpadded vs padded Base64 AND earlier-start enclosing needles like `DB_PASS`
            // inside `DB_URL` split across chunk boundaries).
            if abs_pos >= abs_hold_start {
                if let Some(before) = pending.get(cursor..abs_hold_start)
                    && !write_all_or_broken_pipe(&mut writer, before)?
                {
                    return Ok(());
                }
                cursor = abs_hold_start;
                held_prefix_match = true;
                break;
            }
            if let Some(before) = pending.get(cursor..abs_pos)
                && !write_all_or_broken_pipe(&mut writer, before)?
            {
                return Ok(());
            }
            if !write_all_or_broken_pipe(&mut writer, REDACTED_MARKER)? {
                return Ok(());
            }
            cursor = abs_pos.saturating_add(match_len);
        }

        let remaining_len = pending.len().saturating_sub(cursor);
        let hold = if held_prefix_match {
            remaining_len
        } else if cursor <= abs_hold_start {
            pending.len().saturating_sub(abs_hold_start)
        } else {
            clamp_hold_states(remaining_len, &lps_tables, hold_j.as_mut_slice())
        };
        let flush_len = remaining_len.saturating_sub(hold);
        if let Some(safe_prefix) = pending.get(cursor..cursor.saturating_add(flush_len))
            && !write_all_or_broken_pipe(&mut writer, safe_prefix)?
        {
            return Ok(());
        }
        let new_head = cursor.saturating_add(flush_len);
        if new_head > head {
            if !flush_or_broken_pipe(&mut writer)? {
                return Ok(());
            }
            if let Some(consumed) = pending.get_mut(head..new_head) {
                consumed.zeroize();
            }
            head = new_head;
            let active_len = pending.len().saturating_sub(head);
            let _ = clamp_hold_states(active_len, &lps_tables, hold_j.as_mut_slice());
            if head >= active_len {
                if active_len > 0
                    && let Some((front, tail)) = pending.split_at_mut_checked(head)
                    && let Some(dst) = front.get_mut(..tail.len())
                {
                    dst.copy_from_slice(tail);
                }
                if let Some(stale) = pending.get_mut(active_len..) {
                    stale.zeroize();
                }
                pending.truncate(active_len);
                shift_scan_states(
                    head,
                    &lps_tables,
                    scan_i.as_mut_slice(),
                    state_j.as_mut_slice(),
                );
                head = 0;
            }
        }
    }

    // Final EOF pass: no more bytes can arrive, so emit every remaining needle match greedily.
    let mut cursor = head;
    while cursor < pending.len() {
        let Some((abs_pos, match_len)) = find_earliest_needle_stateful(
            pending.as_slice(),
            cursor,
            needles,
            &lps_tables,
            scan_i.as_mut_slice(),
            state_j.as_mut_slice(),
        ) else {
            break;
        };
        if let Some(before) = pending.get(cursor..abs_pos)
            && !write_all_or_broken_pipe(&mut writer, before)?
        {
            return Ok(());
        }
        if !write_all_or_broken_pipe(&mut writer, REDACTED_MARKER)? {
            return Ok(());
        }
        cursor = abs_pos.saturating_add(match_len);
    }
    if let Some(tail) = pending.get(cursor..)
        && !tail.is_empty()
    {
        let _ = write_all_or_broken_pipe(&mut writer, tail)?;
    }
    let _ = flush_or_broken_pipe(&mut writer)?;
    pending.zeroize();
    Ok(())
}

/// Validates and parses `--env VAR=coyote://...` specifications, rejecting duplicate variable
/// names using ASCII case-insensitive matching when `case_insensitive` is `true` (Windows
/// environment blocks) and exact matching on POSIX.
///
/// # Arguments
/// * `env_specs` - Raw `VAR=coyote://...` CLI arguments (`1..=64`).
/// * `case_insensitive` - When `true`, normalizes deduplication keys via `to_ascii_uppercase()`.
///
/// # Returns
/// `Ok((env_names, uris))` in declaration order, or an `anyhow::Error` on invalid syntax,
/// forbidden variable name, duplicate variable collision, or invalid `coyote://` URI.
fn validate_and_parse_env_specs(
    env_specs: &[String],
    case_insensitive: bool,
) -> anyhow::Result<(Vec<String>, Vec<CoyoteSecretUri>)> {
    if env_specs.is_empty() {
        bail!("coyote run requires at least one --env VAR=coyote://... mapping");
    }
    if env_specs.len() > MAX_INJECT_REFS {
        bail!("coyote run supports at most {MAX_INJECT_REFS} --env mappings");
    }
    let mut env_names = Vec::with_capacity(env_specs.len());
    let mut uris = Vec::with_capacity(env_specs.len());
    let mut seen_names = BTreeSet::new();
    for spec in env_specs {
        let Some((name, uri_raw)) = spec.split_once('=') else {
            bail!("invalid --env specification (expected VAR=coyote://...)");
        };
        validate_env_var_name(name)?;
        let dedup_key = if case_insensitive {
            name.to_ascii_uppercase()
        } else {
            name.to_owned()
        };
        if !seen_names.insert(dedup_key) {
            bail!("duplicate --env variable `{name}`");
        }
        let uri = parse_coyote_secret_uri(uri_raw)?;
        env_names.push(name.to_owned());
        uris.push(uri);
    }
    Ok((env_names, uris))
}

/// Executes `coyote run --env VAR=coyote://... [--no-redact] -- <command> [args...]`, injecting
/// secrets solely into the spawned child environment and streaming child output through the
/// chunk-boundary-safe multi-secret redactor by default.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `env_specs` - `VAR=coyote://...` bindings (`1..=64`).
/// * `no_redact` - Disables `stdout`/`stderr` redaction when `true`.
/// * `command` - Child executable followed by its arguments.
///
/// # Returns
/// `Ok(())` when the child exits with status `0`, `Err(ChildExitCode)` on non-zero exit (after
/// all `Zeroizing` secret buffers have been dropped), or an `anyhow::Error` on validation/I/O error.
pub(super) fn run_secret_command(
    cli: &Cli,
    env_specs: &[String],
    no_redact: bool,
    command: &[OsString],
) -> anyhow::Result<()> {
    let Some((program, args)) = command.split_first() else {
        bail!("coyote run requires a command after `--`");
    };
    let (env_names, uris) = validate_and_parse_env_specs(env_specs, cfg!(windows))?;

    let resolved_values = resolve_secret_uris(cli, &uris)?;
    let needles = if no_redact {
        Arc::new(Vec::new())
    } else {
        Arc::new(build_redaction_needles(&resolved_values))
    };

    let mut bindings = env_names
        .into_iter()
        .zip(resolved_values)
        .map(|(name, value)| ResolvedEnvBinding {
            name,
            value: value.as_str().to_owned(),
        })
        .collect::<Vec<_>>();

    let mut cmd = ProcessCommand::new(program);
    cmd.args(args).stdin(Stdio::inherit());
    if no_redact {
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
    } else {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    for binding in &bindings {
        cmd.env(&binding.name, &binding.value);
    }

    let mut child = cmd.spawn().with_context(|| {
        format!(
            "failed to spawn child command `{}`",
            program.to_string_lossy()
        )
    })?;
    // Immediately clear and drop parent-side copies of injected environment bindings in `cmd` and `bindings`.
    cmd.env_clear();
    drop(cmd);
    bindings.zeroize();
    drop(bindings);

    let mut io_failure: Option<anyhow::Error> = None;
    if !no_redact {
        let child_stdout = child.stdout.take();
        let child_stderr = child.stderr.take();
        let out_needles = Arc::clone(&needles);
        let err_needles = Arc::clone(&needles);
        let out_thread = thread::spawn(move || -> io::Result<()> {
            if let Some(reader) = child_stdout {
                stream_redact(reader, io::stdout(), &out_needles)?;
            }
            Ok(())
        });
        let err_thread = thread::spawn(move || -> io::Result<()> {
            if let Some(reader) = child_stderr {
                stream_redact(reader, io::stderr(), &err_needles)?;
            }
            Ok(())
        });
        match out_thread.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                io_failure.get_or_insert_with(|| anyhow!("stdout redactor failed: {err}"));
            }
            Err(_) => {
                io_failure.get_or_insert_with(|| anyhow!("stdout redactor thread panicked"));
            }
        }
        match err_thread.join() {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                io_failure.get_or_insert_with(|| anyhow!("stderr redactor failed: {err}"));
            }
            Err(_) => {
                io_failure.get_or_insert_with(|| anyhow!("stderr redactor thread panicked"));
            }
        }
    }

    if io_failure.is_some() {
        let _ = child.kill();
    }
    let status = child.wait().context("failed waiting for child process")?;
    drop(needles);
    if let Some(err) = io_failure {
        return Err(err);
    }

    if status.success() {
        return Ok(());
    }
    #[cfg(unix)]
    let code = {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|sig| 128i32.saturating_add(sig)))
            .unwrap_or(1)
    };
    #[cfg(not(unix))]
    let code = status.code().unwrap_or(1);
    Err(anyhow::Error::new(ChildExitCode(code)))
}

/// Renders `template` in a single left-to-right non-recursive pass substituting every
/// `{{ coyote://... }}` placeholder via `resolve_fn`.
///
/// # Arguments
/// * `template` - Raw UTF-8 template source (`<= MAX_TEMPLATE_INPUT_BYTES`).
/// * `resolve_fn` - Closure resolving the ordered slice of parsed [`CoyoteSecretUri`]s.
///
/// # Returns
/// `Ok(Zeroizing<String>)` containing the rendered output (`<= MAX_TEMPLATE_OUTPUT_BYTES`), or an
/// `anyhow::Error` on syntax error, placeholder overflow, or allocation limit breach.
pub(super) fn render_template_single_pass<F>(
    template: &str,
    resolve_fn: F,
) -> anyhow::Result<Zeroizing<String>>
where
    F: FnOnce(&[CoyoteSecretUri]) -> anyhow::Result<Vec<Zeroizing<String>>>,
{
    if template.len() > MAX_TEMPLATE_INPUT_BYTES {
        bail!("template exceeds maximum size ({MAX_TEMPLATE_INPUT_BYTES} bytes)");
    }

    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut uris: Vec<CoyoteSecretUri> = Vec::new();
    let mut cursor = 0usize;

    while let Some(rest) = template.get(cursor..) {
        let Some(open_rel) = rest.find("{{") else {
            break;
        };
        let open_idx = cursor.saturating_add(open_rel);
        let after_open = open_idx.saturating_add(2);
        let Some(tail) = template.get(after_open..) else {
            break;
        };
        let Some(close_rel) = tail.find("}}") else {
            bail!("unterminated `{{{{` template placeholder at byte offset {open_idx}");
        };
        let close_idx = after_open.saturating_add(close_rel);
        let inner = template.get(after_open..close_idx).unwrap_or("").trim();
        if inner.starts_with("coyote://") {
            if uris.len() >= MAX_INJECT_REFS {
                bail!("template exceeds maximum {MAX_INJECT_REFS} coyote:// placeholders");
            }
            let parsed = parse_coyote_secret_uri(inner)?;
            spans.push((open_idx, close_idx.saturating_add(2)));
            uris.push(parsed);
        }
        cursor = close_idx.saturating_add(2);
    }

    let resolved = resolve_fn(&uris)?;
    if resolved.len() != uris.len() {
        bail!("resolved secret count mismatch");
    }

    let mut total_len = template.len();
    for ((start, end), secret) in spans.iter().zip(resolved.iter()) {
        let placeholder_len = end.saturating_sub(*start);
        total_len = total_len
            .saturating_sub(placeholder_len)
            .checked_add(secret.len())
            .ok_or_else(|| anyhow!("rendered template size overflow"))?;
        if total_len > MAX_TEMPLATE_OUTPUT_BYTES {
            bail!(
                "rendered template exceeds maximum output size ({MAX_TEMPLATE_OUTPUT_BYTES} bytes)"
            );
        }
    }

    let mut out = Zeroizing::new(String::new());
    out.try_reserve_exact(total_len)
        .map_err(|_| anyhow!("unable to allocate rendered template buffer"))?;
    let mut emit_cursor = 0usize;
    for ((start, end), secret) in spans.iter().zip(resolved.iter()) {
        if let Some(literal) = template.get(emit_cursor..*start) {
            out.push_str(literal);
        }
        out.push_str(secret.as_str());
        emit_cursor = *end;
    }
    if let Some(tail) = template.get(emit_cursor..) {
        out.push_str(tail);
    }
    Ok(out)
}

/// Executes `coyote inject --in <template_path> (--out <path> | --stdout)`, substituting
/// `{{ coyote://... }}` placeholders in a single non-recursive pass and writing either to a new
/// Zone-3 `0600` file or explicitly requested `stdout`.
///
/// # Arguments
/// * `cli` - Parsed global CLI options.
/// * `input_path` - Path to the UTF-8 template file (`<= 4 MiB`, non-symlink).
/// * `output_path` - Optional new output file path (`0600` / restricted user DACL).
/// * `to_stdout` - Explicit opt-in flag authorizing emission to `stdout`.
///
/// # Returns
/// `Ok(())` once rendered and written cleanly, or an `anyhow::Error`.
pub(super) fn run_inject_command(
    cli: &Cli,
    input_path: &Path,
    output_path: Option<&Path>,
    to_stdout: bool,
) -> anyhow::Result<()> {
    match (output_path.is_some(), to_stdout) {
        (false, false) => {
            bail!("specify either --out <path> or explicit --stdout to receive injected secrets")
        }
        (true, true) => bail!("--out and --stdout are mutually exclusive"),
        _ => {}
    }

    let state_dir = cli_sync_state_dir(cli)?;
    let registry = VaultProfileRegistry::load(&state_dir)?;
    reject_protected_cli_path(cli, input_path, &registry, true)?;

    let meta = fs::symlink_metadata(input_path)
        .with_context(|| format!("failed to inspect template {}", input_path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        bail!(
            "template path must be a regular non-symlink file: {}",
            input_path.display()
        );
    }
    if meta.len() > u64::try_from(MAX_TEMPLATE_INPUT_BYTES).unwrap_or(u64::MAX) {
        bail!("template file exceeds maximum size ({MAX_TEMPLATE_INPUT_BYTES} bytes)");
    }

    let validated_out = if let Some(out) = output_path {
        let resolved = validate_new_cli_output(out)?;
        reject_protected_cli_path(cli, out, &registry, true)?;
        reject_protected_cli_path(cli, &resolved, &registry, true)?;
        Some(resolved)
    } else {
        None
    };

    let mut raw_bytes = Zeroizing::new(Vec::new());
    let file = fs::File::open(input_path)
        .with_context(|| format!("failed to open template {}", input_path.display()))?;
    let opened_meta = file
        .metadata()
        .with_context(|| format!("failed to inspect opened template {}", input_path.display()))?;
    if !opened_meta.is_file()
        || opened_meta.len() > u64::try_from(MAX_TEMPLATE_INPUT_BYTES).unwrap_or(u64::MAX)
    {
        bail!("template file must be a regular file within {MAX_TEMPLATE_INPUT_BYTES} bytes");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            bail!(
                "template file changed during open (possible symlink/FIFO swap): {}",
                input_path.display()
            );
        }
    }
    file.take(
        u64::try_from(MAX_TEMPLATE_INPUT_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1),
    )
    .read_to_end(&mut raw_bytes)?;
    if raw_bytes.len() > MAX_TEMPLATE_INPUT_BYTES {
        bail!("template file exceeds maximum size ({MAX_TEMPLATE_INPUT_BYTES} bytes)");
    }
    let template = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *raw_bytes))
            .map_err(|_| anyhow!("template file must be valid UTF-8"))?,
    );

    let rendered = render_template_single_pass(&template, |uris| resolve_secret_uris(cli, uris))?;

    if let Some(out_path) = validated_out {
        create_new_external_user_file_sync(&out_path, rendered.as_bytes())
            .with_context(|| format!("failed to write injected file {}", out_path.display()))?;
    } else {
        let mut stdout = io::stdout();
        stdout.write_all(rendered.as_bytes())?;
        stdout.flush()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_malformed_coyote_uris() {
        let u = parse_coyote_secret_uri("coyote://current/GitHub Prod/password").unwrap();
        assert_eq!(u.profile, None);
        assert_eq!(u.item, ItemSelector::Title("GitHub Prod".into()));
        assert_eq!(u.field, "password");

        let id = Uuid::new_v4();
        let u2 = parse_coyote_secret_uri(&format!("coyote://Work/{id}/custom:API Token")).unwrap();
        assert_eq!(u2.profile.as_deref(), Some("Work"));
        assert_eq!(u2.item, ItemSelector::Id(id));
        assert_eq!(u2.field, "custom:API Token");

        assert!(parse_coyote_secret_uri("https://example.com/a/b").is_err());
        assert!(parse_coyote_secret_uri("coyote://current/item/a/b").is_err());
        assert!(parse_coyote_secret_uri("coyote://current/item/\u{202e}password").is_err());
        assert!(parse_coyote_secret_uri("coyote://current//password").is_err());
    }

    #[test]
    fn env_var_validation_blocks_loader_hijacks() {
        assert!(validate_env_var_name("DB_PASSWORD").is_ok());
        assert!(validate_env_var_name("_MY_TOKEN_2").is_ok());
        assert!(validate_env_var_name("LD_PRELOAD").is_err());
        assert!(validate_env_var_name("dyld_insert_libraries").is_err());
        assert!(validate_env_var_name("PATH").is_err());
        assert!(validate_env_var_name("1BAD").is_err());
        assert!(validate_env_var_name("BAD-NAME").is_err());
    }

    #[test]
    fn stream_redactor_catches_chunk_split_and_base64_variants() {
        struct ChunkedReader<'a> {
            chunks: &'a [&'a [u8]],
            idx: usize,
            off: usize,
        }
        impl Read for ChunkedReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let Some(chunk) = self.chunks.get(self.idx) else {
                    return Ok(0);
                };
                let rem = &chunk[self.off..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.off += n;
                if self.off >= chunk.len() {
                    self.idx += 1;
                    self.off = 0;
                }
                Ok(n)
            }
        }

        let secret = Zeroizing::new("Sup3rS3cretToken!".to_owned());
        let b64 = STANDARD.encode(secret.as_bytes());
        let needles = build_redaction_needles(&[secret]);
        let line_b64 = format!(" b64={b64}\n");
        let chunks: &[&[u8]] = &[
            b"hello Sup3rS3",
            b"cretTo",
            b"ken! world",
            line_b64.as_bytes(),
        ];
        let mut out = Vec::new();
        stream_redact(
            ChunkedReader {
                chunks,
                idx: 0,
                off: 0,
            },
            &mut out,
            &needles,
        )
        .unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert_eq!(
            rendered,
            "hello [REDACTED BY COYOTE] world b64=[REDACTED BY COYOTE]\n"
        );
    }

    #[test]
    fn template_renderer_is_single_pass_non_recursive() {
        let out = render_template_single_pass(
            "A={{ coyote://current/Item1/password }} B={{not_coyote}} C={{coyote://current/Item1/username}}",
            |uris| {
                assert_eq!(uris.len(), 2);
                Ok(vec![
                    Zeroizing::new("{{ coyote://current/Evil/password }}".to_owned()),
                    Zeroizing::new("alice".to_owned()),
                ])
            },
        )
        .unwrap();
        assert_eq!(
            out.as_str(),
            "A={{ coyote://current/Evil/password }} B={{not_coyote}} C=alice"
        );
    }

    #[test]
    fn streaming_redactor_holds_back_overlapping_needle_prefixes_across_chunks() {
        struct Chunked<'a> {
            chunks: &'a [&'a [u8]],
            idx: usize,
            off: usize,
        }
        impl<'a> Chunked<'a> {
            fn new(chunks: &'a [&'a [u8]]) -> Self {
                Self {
                    chunks,
                    idx: 0,
                    off: 0,
                }
            }
        }
        impl Read for Chunked<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let Some(chunk) = self.chunks.get(self.idx) else {
                    return Ok(0);
                };
                let rem = &chunk[self.off..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.off += n;
                if self.off >= chunk.len() {
                    self.idx += 1;
                    self.off = 0;
                }
                Ok(n)
            }
        }

        // Case 1: Two secrets where short is a prefix of long, split right after short!
        let short_s = Zeroizing::new("abcdef".to_owned());
        let long_s = Zeroizing::new("abcdef_s3cr3t99".to_owned());
        let needles = build_redaction_needles(&[short_s, long_s]);
        let chunks: &[&[u8]] = &[b"tok=abcdef", b"_s3cr3t99 end=abcdef"];
        let mut out = Vec::new();
        stream_redact(Chunked::new(chunks), &mut out, &needles).unwrap();
        let rendered = String::from_utf8(out).unwrap();
        assert_eq!(
            rendered,
            "tok=[REDACTED BY COYOTE] end=[REDACTED BY COYOTE]"
        );

        // Case 2: Single secret whose URL_SAFE_NO_PAD Base64 is a prefix of padded STANDARD Base64!
        let single = Zeroizing::new("abcdefg".to_owned()); // STANDARD = "YWJjZGVmZw==", URL_SAFE_NO_PAD = "YWJjZGVmZw"
        let single_needles = build_redaction_needles(&[single]);
        let b64_chunks: &[&[u8]] = &[b"b64=YWJjZGVmZw", b"== ok"];
        let mut out2 = Vec::new();
        stream_redact(Chunked::new(b64_chunks), &mut out2, &single_needles).unwrap();
        assert_eq!(
            String::from_utf8(out2).unwrap(),
            "b64=[REDACTED BY COYOTE] ok"
        );

        // Case 3: Shorter secret contained at a non-zero offset inside a longer secret split across chunks!
        let inner = Zeroizing::new("s3cr3t".to_owned());
        let outer = Zeroizing::new("Bearer s3cr3t_live_99999999".to_owned());
        let nested_needles = build_redaction_needles(&[inner, outer]);
        let nested_chunks: &[&[u8]] = &[b"hdr=Bearer s3cr3t_", b"live_99999999 ok"];
        let mut out3 = Vec::new();
        stream_redact(Chunked::new(nested_chunks), &mut out3, &nested_needles).unwrap();
        assert_eq!(
            String::from_utf8(out3).unwrap(),
            "hdr=[REDACTED BY COYOTE] ok"
        );
        // When the next chunk does NOT complete the outer needle, still redact the inner needle cleanly.
        let fallback_chunks: &[&[u8]] = &[b"hdr=Bearer s3cr3t_", b"other ok"];
        let mut out4 = Vec::new();
        stream_redact(Chunked::new(fallback_chunks), &mut out4, &nested_needles).unwrap();
        assert_eq!(
            String::from_utf8(out4).unwrap(),
            "hdr=Bearer [REDACTED BY COYOTE]_other ok"
        );

        // Case 4: Periodic long secret + short prefix secret + 10 decoy secrets across >4 KiB chunks
        // and EOF flush must run in strict linear O(M * N) time with exact output parity.
        let mut periodic_secrets = vec![
            Zeroizing::new("aaaaaa".to_owned()),
            Zeroizing::new(format!("{}b", "a".repeat(32_768))),
        ];
        for idx in 0..10 {
            periodic_secrets.push(Zeroizing::new(format!("decoy_secret_{idx:02}_zzzzzz")));
        }
        let periodic_needles = build_redaction_needles(&periodic_secrets);
        let periodic_payload = format!("{}c", "a".repeat(32_768));
        let periodic_chunks: &[&[u8]] = &[
            &periodic_payload.as_bytes()[..32_768],
            &periodic_payload.as_bytes()[32_768..],
        ];
        let mut out5 = Vec::new();
        stream_redact(Chunked::new(periodic_chunks), &mut out5, &periodic_needles).unwrap();
        let out5_str = String::from_utf8(out5).unwrap();
        assert_eq!(
            out5_str,
            format!("{}aac", "[REDACTED BY COYOTE]".repeat(32_768 / 6))
        );
        // Pure-holdback EOF flush (no trailing 'c'): must also run in linear time and match exact output.
        let eof_payload = "a".repeat(32_768);
        let eof_chunks: &[&[u8]] = &[eof_payload.as_bytes()];
        let mut out6 = Vec::new();
        stream_redact(Chunked::new(eof_chunks), &mut out6, &periodic_needles).unwrap();
        assert_eq!(
            String::from_utf8(out6).unwrap(),
            format!("{}aa", "[REDACTED BY COYOTE]".repeat(32_768 / 6))
        );

        // Case 5: 1-byte streaming chunks over 2 * 32 KiB periodic stream (with and without short
        // needle) must remain linear-time with amortized compaction and zero reallocations.
        struct OneByteReader<'a> {
            data: &'a [u8],
            pos: usize,
        }
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.data.len() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.data[self.pos];
                self.pos += 1;
                Ok(1)
            }
        }
        let long_only_needles =
            build_redaction_needles(&[Zeroizing::new(format!("{}b", "a".repeat(32_768)))]);
        let two_l = "a".repeat(65_536);
        let mut out7 = Vec::new();
        stream_redact(
            OneByteReader {
                data: two_l.as_bytes(),
                pos: 0,
            },
            &mut out7,
            &long_only_needles,
        )
        .unwrap();
        assert_eq!(out7.len(), 65_536);
        assert!(out7.iter().all(|&b| b == b'a'));

        let short_and_long_needles = build_redaction_needles(&[
            Zeroizing::new("aaaaaa".to_owned()),
            Zeroizing::new(format!("{}b", "a".repeat(32_768))),
        ]);
        let mut out8 = Vec::new();
        stream_redact(
            OneByteReader {
                data: two_l.as_bytes(),
                pos: 0,
            },
            &mut out8,
            &short_and_long_needles,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out8).unwrap(),
            format!("{}aaaa", "[REDACTED BY COYOTE]".repeat(65_536 / 6))
        );

        // Case 6: Extended loader/runtime hijack denylist blocks LD_*, DYLD_*, and shell/interpreter hooks.
        for bad in [
            "LD_DYNAMIC_WEAK",
            "DYLD_IMAGE_SUFFIX",
            "BASH_ENV",
            "PYTHONSTARTUP",
            "PERL5LIB",
            "_JAVA_OPTIONS",
            "COMSPEC",
        ] {
            assert!(
                validate_env_var_name(bad).is_err(),
                "{bad} must be rejected"
            );
        }

        // Case 7 (SEC-INJECT-01): Windows case-insensitive --env duplicate detection rejects
        // case-colliding variable names while preserving POSIX case-sensitive distinct names.
        let colliding = vec![
            "Api_Key=coyote://current/11111111-1111-1111-1111-111111111111/password".to_owned(),
            "API_KEY=coyote://current/22222222-2222-2222-2222-222222222222/password".to_owned(),
        ];
        let win_err = validate_and_parse_env_specs(&colliding, true).unwrap_err();
        assert!(
            win_err.to_string().contains("duplicate --env variable"),
            "unexpected error: {win_err}"
        );
        let posix_ok = validate_and_parse_env_specs(&colliding, false).unwrap();
        assert_eq!(posix_ok.0, vec!["Api_Key", "API_KEY"]);
        let exact_dup = vec![
            "API_KEY=coyote://current/11111111-1111-1111-1111-111111111111/password".to_owned(),
            "API_KEY=coyote://current/22222222-2222-2222-2222-222222222222/password".to_owned(),
        ];
        assert!(validate_and_parse_env_specs(&exact_dup, false).is_err());
    }
}
