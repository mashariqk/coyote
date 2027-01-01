// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Unlocked-only, zeroize-on-drop non-secret item summary, facet, backlink, and conjunctive
//! search/sort engine for `coyoted`.
//!
//! Security boundary & scalability invariants:
//! - Holds strictly non-secret [`ItemSummaryView`] metadata (`title`, `username`, `subtitle`,
//!   `url`, `tags`, `custom_field_labels`, folder IDs, timestamps, byte sizes, and outgoing
//!   `ItemLink` UUIDs). Zero passwords, notes, TOTP secrets, card numbers/CVVs/PINs, SSH private
//!   keys, or custom-field secret values ever enter this index.
//! - Dropped and explicitly zeroized whenever `Session` leaves `State::Unlocked` (soft-lock,
//!   cold-lock, anti-harvest velocity lock, periodic Master Password cadence lock, or shutdown).
//! - Bound to `(mutation_epoch, sqlite_data_version)` with `O(1)` single-item `upsert_item` and
//!   `remove_item` updates plus cached natural-order sort permutations so `50,000+`-item vaults
//!   paginate, search, and mutate without full-table decryptions or stale summaries.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
};

use coyote_vault_core::{
    VaultError,
    envelope::ItemType,
    sharing::SharedFolderSummary,
    storage::{ItemSummary, PersonalFolderSummary, Vault},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::protocol::{
    BrowserAutofillCandidateView, CategoryCountView, ItemQueryPageView, ItemQueryParams,
    ItemQueryScope, ItemSummaryView, LinkedItemEdgeView, PersonalFolderCountView,
    SidebarMetricsView, TagCountView,
};

/// Maximum page size returned by a single [`ItemQueryParams`] request.
pub const MAX_QUERY_ITEMS_LIMIT: usize = 500;
/// Maximum UTF-8 byte length accepted for [`ItemQueryParams::search_query`].
pub const MAX_SEARCH_QUERY_BYTES: usize = 1024;
/// Maximum UTF-8 byte length accepted for [`ItemQueryParams::sort_by`].
pub const MAX_SORT_BY_BYTES: usize = 64;
/// Maximum conjunctive search tokens/filters evaluated per [`ItemQueryParams`] request.
pub const MAX_SEARCH_QUERY_TOKENS: usize = 24;
/// Maximum item UUIDs accepted in a single `DaemonRequest::GetItemSummaries` request.
pub const MAX_GET_ITEM_SUMMARIES_IDS: usize = 512;
/// Maximum combined outgoing + incoming linked items returned by `DaemonRequest::GetLinkedItems`.
pub const MAX_LINKED_ITEMS_RETURNED: usize = 256;
/// Maximum autofill candidate login items returned for a single browser or OS autofill origin query.
pub const MAX_AUTOFILL_CANDIDATES: usize = 64;
/// Maximum item count returned in a single unpaged `DaemonRequest::ListItems` IPC response (`131,072`).
pub const MAX_LIST_ITEMS_SINGLE_FRAME_COUNT: usize = 131_072;
/// Maximum estimated raw JSON payload bytes (`90 MiB`) allowed for unpaged `DaemonRequest::ListItems`
/// so Base64-AEAD framing stays safely within the `128 MiB` `MAX_IPC_FRAME_BYTES` ceiling.
pub const MAX_LIST_ITEMS_ESTIMATED_JSON_BYTES: usize = 90 * 1024 * 1024;
/// Default page size applied when [`ItemQueryParams::limit`] is `0`.
const DEFAULT_QUERY_ITEMS_LIMIT: usize = 160;
/// Minimum item count at which [`VaultSummaryIndex::from_parts`] parallelizes [`IndexedEntry::build`] across worker threads.
const PARALLEL_SUMMARY_BUILD_THRESHOLD: usize = 2_048;
/// Maximum worker threads spawned during parallel summary index construction.
const MAX_SUMMARY_BUILD_WORKERS: usize = 8;

/// Estimates the serialized UTF-8 JSON byte footprint of a single [`ItemSummaryView`] without allocating.
///
/// # Arguments
/// * `summary` - Borrowed item summary view whose JSON field lengths are summed.
///
/// # Returns
/// * Conservative `usize` upper-bound byte estimate for framing `summary` in `DaemonResponse::Items`.
fn estimate_summary_json_bytes(summary: &ItemSummaryView) -> usize {
    let base = 420usize
        .saturating_add(summary.title.len())
        .saturating_add(summary.username.len())
        .saturating_add(summary.subtitle.len())
        .saturating_add(summary.url.as_deref().map_or(0, str::len))
        .saturating_add(summary.linked_item_ids.len().saturating_mul(40));
    let extra_urls_bytes = summary.additional_urls.iter().fold(24usize, |acc, url| {
        acc.saturating_add(url.len()).saturating_add(4)
    });
    let tags_bytes = summary.tags.iter().fold(0usize, |acc, tag| {
        acc.saturating_add(tag.len()).saturating_add(4)
    });
    let labels_bytes = summary
        .custom_field_labels
        .iter()
        .fold(0usize, |acc, label| {
            acc.saturating_add(label.len()).saturating_add(4)
        });
    base.saturating_add(extra_urls_bytes)
        .saturating_add(tags_bytes)
        .saturating_add(labels_bytes)
}

/// Checks whether two [`ItemSummaryView`] versions have identical scope, quick-filter, trash, and
/// expiry predicate fields so [`VaultSummaryIndex::upsert_item`] can safely retain `filtered_cache`.
///
/// # Arguments
/// * `left` - Previous [`ItemSummaryView`] before mutation.
/// * `right` - Rebuilt [`ItemSummaryView`] after mutation.
///
/// # Returns
/// * `true` when every predicate input used by `FilteredOrderCache` is unchanged; `false` otherwise.
fn entry_filter_predicates_equal(left: &ItemSummaryView, right: &ItemSummaryView) -> bool {
    left.trashed_at_unix.is_some() == right.trashed_at_unix.is_some()
        && left.favorite == right.favorite
        && left.item_type == right.item_type
        && left.personal_folder_id == right.personal_folder_id
        && left.folder_id == right.folder_id
        && left.has_totp == right.has_totp
        && (left.attachment_count == 0) == (right.attachment_count == 0)
        && left.expires_at_unix == right.expires_at_unix
        && left.tags == right.tags
}

/// Byte-offset `(start, end)` slice into [`IndexedEntry::norm_blob`].
type ByteSpan = (u32, u32);

/// Canonical sort ordering modes supported by [`VaultSummaryIndex::query`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SortMode {
    TitleAsc,
    TitleDesc,
    UpdatedDesc,
    UpdatedAsc,
    TypeAsc,
    SizeDesc,
    SizeAsc,
    TrashDesc,
}

impl SortMode {
    /// Resolves a client `sort_by` identifier into a [`SortMode`], forcing [`Self::TrashDesc`] for the Trash scope.
    ///
    /// # Arguments
    /// * `raw` - Wire `sort_by` token (e.g. `"title_asc"`, `"updated_desc"`, `"size_desc"`).
    /// * `want_trash` - `true` when querying `ItemQueryScope::Trash`.
    ///
    /// # Returns
    /// * Parsed [`SortMode`] (defaulting to [`Self::TitleAsc`] for unknown tokens).
    fn parse(raw: &str, want_trash: bool) -> Self {
        if want_trash {
            return Self::TrashDesc;
        }
        match raw {
            "title_desc" => Self::TitleDesc,
            "updated_desc" => Self::UpdatedDesc,
            "updated_asc" => Self::UpdatedAsc,
            "type_asc" => Self::TypeAsc,
            "size_desc" => Self::SizeDesc,
            "size_asc" => Self::SizeAsc,
            "trash_desc" => Self::TrashDesc,
            _ => Self::TitleAsc,
        }
    }
}

/// Converts a `vault-core` [`ItemSummary`] into an IPC [`ItemSummaryView`] and extracts outgoing link labels without cloning strings.
///
/// # Arguments
/// * `summary` - Owned [`ItemSummary`] returned by `Vault::list_summaries` or `Vault::get_item_summary`.
///
/// # Returns
/// * `(ItemSummaryView, Vec<String>)` pairing the wire summary view with aligned outgoing link field labels.
fn item_summary_to_view_with_labels(mut summary: ItemSummary) -> (ItemSummaryView, Vec<String>) {
    let labels = std::mem::take(&mut summary.linked_item_labels);
    let view = ItemSummaryView {
        id: summary.id,
        revision: summary.revision,
        title: std::mem::take(&mut summary.title),
        username: std::mem::take(&mut summary.username),
        item_type: summary.item_type,
        subtitle: std::mem::take(&mut summary.subtitle),
        has_totp: summary.has_totp,
        require_step_up: summary.require_step_up,
        has_password: summary.has_password,
        favorite: summary.favorite,
        personal_folder_id: summary.personal_folder_id,
        tags: std::mem::take(&mut summary.tags),
        url: summary.url.take(),
        additional_urls: std::mem::take(&mut summary.additional_urls),
        updated_at_unix: summary.updated_at_unix,
        folder_id: summary.folder_id,
        attachment_count: summary.attachment_count,
        attachment_bytes: summary.attachment_bytes,
        total_size_bytes: summary.total_size_bytes,
        expires_at_unix: summary.expires_at_unix,
        custom_field_labels: std::mem::take(&mut summary.custom_field_labels),
        trashed_at_unix: summary.trashed_at_unix,
        linked_item_ids: std::mem::take(&mut summary.linked_item_ids),
        ssh_public_key_blob_base64: summary.ssh_public_key_blob_base64.take(),
        ssh_fingerprint: summary.ssh_fingerprint.take(),
        ssh_agent_enabled: summary.ssh_agent_enabled,
        has_passkey: summary.has_passkey,
        passkey_rp_id: summary.passkey_rp_id.take(),
        passkey_credential_id_b64url: summary.passkey_credential_id_b64url.take(),
        passkey_user_name: summary.passkey_user_name.take(),
    };
    (view, labels)
}

/// Maps an [`ItemType`] to its compact human-facing UI badge label used for type sorting and search tokens.
///
/// # Arguments
/// * `item_type` - Vault item category enum variant.
///
/// # Returns
/// * Static display label (`"Login"`, `"Note"`, `"Card"`, `"Identity"`, `"SSH"`, or `"API"`).
fn item_type_ui_label(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "Login",
        ItemType::SecureNote => "Note",
        ItemType::PaymentCard => "Card",
        ItemType::Identity => "Identity",
        ItemType::SshKey => "SSH",
        ItemType::ApiCredential => "API",
    }
}

/// Maps an [`ItemType`] to its canonical `snake_case` wire identifier for `type:<kind>` search filters.
///
/// # Arguments
/// * `item_type` - Vault item category enum variant.
///
/// # Returns
/// * Static `snake_case` identifier slice `&'static str`.
fn item_type_snake(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "login",
        ItemType::SecureNote => "secure_note",
        ItemType::PaymentCard => "payment_card",
        ItemType::Identity => "identity",
        ItemType::SshKey => "ssh_key",
        ItemType::ApiCredential => "api_credential",
    }
}

/// Returns synonym keywords indexed alongside `item_type` so natural search terms match categories cleanly.
///
/// # Arguments
/// * `item_type` - Vault item category enum variant.
///
/// # Returns
/// * Static slice of lowercase alias tokens `&'static [&'static str]`.
fn item_type_alias_tokens(item_type: ItemType) -> &'static [&'static str] {
    match item_type {
        ItemType::Login => &["login", "password", "account", "website", "site"],
        ItemType::PaymentCard => &[
            "card",
            "payment",
            "credit",
            "debit",
            "visa",
            "mastercard",
            "amex",
        ],
        ItemType::SecureNote => &["note", "secure", "memo"],
        ItemType::Identity => &[
            "identity", "passport", "ssn", "address", "person", "profile",
        ],
        ItemType::SshKey => &[
            "ssh", "key", "ed25519", "ecdsa", "nistp256", "nistp384", "pubkey", "keypair",
        ],
        ItemType::ApiCredential => &["api", "token", "key", "credential", "secret", "access"],
    }
}

/// Checks whether a lowercased URL string is empty or contains only an incomplete scheme prefix.
///
/// # Arguments
/// * `lower` - Trimmed lowercase URL string.
///
/// # Returns
/// * `true` if `lower` carries no host authority beyond a bare scheme marker; `false` otherwise.
fn is_bare_url_scheme_only(lower: &str) -> bool {
    matches!(
        lower,
        "" | "https://" | "http://" | "https:" | "http:" | "://"
    )
}

/// Extracts the host component (stripping scheme, userinfo, port, IPv6 brackets, path, and query)
/// from an already-lowercased URL slice without allocating intermediate heap strings.
///
/// # Arguments
/// * `url_lower` - Lowercased URL string slice.
///
/// # Returns
/// * Borrowed lowercase host `&str`, or `""` when `url_lower` is empty or scheme-only.
fn extract_host_from_lowercased_url(url_lower: &str) -> &str {
    let trimmed = url_lower.trim();
    if is_bare_url_scheme_only(trimmed) {
        return "";
    }
    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let valid_scheme = !scheme.is_empty()
            && scheme.bytes().enumerate().all(|(idx, b)| {
                b.is_ascii_lowercase()
                    || (idx > 0 && (b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')))
            });
        if valid_scheme { rest } else { trimmed }
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, right)| right);
    if host_port.is_empty() {
        return "";
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        if let Some((inside, _)) = after_open.split_once(']') {
            return inside;
        }
        return after_open.trim_end_matches(']');
    }
    if let Some((host, port)) = host_port.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host;
    }
    host_port
}

/// Checks whether any contiguous alphanumeric / `.` / `_` / `-` word token in `lower` begins with `prefix`.
///
/// # Arguments
/// * `lower` - Lowercased text slice (such as an item title) to scan.
/// * `prefix` - Lowercased query term prefix to test.
///
/// # Returns
/// * `true` if at least one non-empty word token in `lower` starts with `prefix`; `false` otherwise.
fn has_word_prefix(lower: &str, prefix: &str) -> bool {
    lower
        .split(|ch: char| !(ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-')))
        .any(|word| !word.is_empty() && word.starts_with(prefix))
}

/// Appends a space separator (when `blob` is non-empty) followed by the lowercase expansion of
/// `raw` into `blob`, returning its `(start, end)` UTF-8 byte span.
///
/// # Arguments
/// * `blob` - Destination normalized search buffer.
/// * `raw` - Source UTF-8 string to lowercase into `blob`.
///
/// # Returns
/// * [`ByteSpan`] marking the appended lowercase text inside `blob`.
fn push_lower_span(blob: &mut String, raw: &str) -> ByteSpan {
    if !blob.is_empty() {
        blob.push(' ');
    }
    let start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
    for ch in raw.chars() {
        for lower_ch in ch.to_lowercase() {
            blob.push(lower_ch);
        }
    }
    let end = u32::try_from(blob.len()).unwrap_or(start);
    (start, end)
}

/// Appends a space separator (when `blob` is non-empty) followed by an already-lowercased slice
/// `already_lower` into `blob`, returning its `(start, end)` UTF-8 byte span.
///
/// # Arguments
/// * `blob` - Destination normalized search buffer.
/// * `already_lower` - Lowercased UTF-8 slice to append verbatim.
///
/// # Returns
/// * [`ByteSpan`] marking the appended slice inside `blob`.
fn push_verbatim_span(blob: &mut String, already_lower: &str) -> ByteSpan {
    if !blob.is_empty() {
        blob.push(' ');
    }
    let start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
    blob.push_str(already_lower);
    let end = u32::try_from(blob.len()).unwrap_or(start);
    (start, end)
}

/// Case-insensitive natural numeric string comparison matching `{ sensitivity: "base", numeric: true }`.
///
/// # Arguments
/// * `left` - Left string operand.
/// * `right` - Right string operand.
///
/// # Returns
/// * [`Ordering`] comparing `left` and `right` case-insensitively with multi-digit integer runs ordered numerically.
pub(crate) fn natural_case_insensitive_cmp(left: &str, right: &str) -> Ordering {
    let mut lb = left.as_bytes();
    let mut rb = right.as_bytes();
    if lb.is_ascii() && rb.is_ascii() {
        while let (Some(&lc), Some(&rc)) = (lb.first(), rb.first()) {
            if lc.is_ascii_digit() && rc.is_ascii_digit() {
                let l_digits_len = lb.iter().take_while(|b| b.is_ascii_digit()).count();
                let r_digits_len = rb.iter().take_while(|b| b.is_ascii_digit()).count();
                let l_run = lb.get(..l_digits_len).unwrap_or_default();
                let r_run = rb.get(..r_digits_len).unwrap_or_default();
                let l_trimmed_skip = l_run.iter().take_while(|&&b| b == b'0').count();
                let r_trimmed_skip = r_run.iter().take_while(|&&b| b == b'0').count();
                let l_sig = l_run.get(l_trimmed_skip..).unwrap_or_default();
                let r_sig = r_run.get(r_trimmed_skip..).unwrap_or_default();
                match l_sig.len().cmp(&r_sig.len()) {
                    Ordering::Equal => match l_sig.cmp(r_sig) {
                        Ordering::Equal => match l_run.len().cmp(&r_run.len()) {
                            Ordering::Equal => {}
                            non_eq => return non_eq,
                        },
                        non_eq => return non_eq,
                    },
                    non_eq => return non_eq,
                }
                lb = lb.get(l_digits_len..).unwrap_or_default();
                rb = rb.get(r_digits_len..).unwrap_or_default();
            } else {
                let ll = lc.to_ascii_lowercase();
                let rl = rc.to_ascii_lowercase();
                if ll != rl {
                    return ll.cmp(&rl);
                }
                lb = lb.get(1..).unwrap_or_default();
                rb = rb.get(1..).unwrap_or_default();
            }
        }
        return lb.len().cmp(&rb.len());
    }

    let mut l_chars = left.chars().peekable();
    let mut r_chars = right.chars().peekable();
    loop {
        match (l_chars.peek().copied(), r_chars.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(lc), Some(rc)) if lc.is_ascii_digit() && rc.is_ascii_digit() => {
                let mut l_run = String::new();
                while let Some(&c) = l_chars.peek() {
                    if c.is_ascii_digit() {
                        l_run.push(c);
                        l_chars.next();
                    } else {
                        break;
                    }
                }
                let mut r_run = String::new();
                while let Some(&c) = r_chars.peek() {
                    if c.is_ascii_digit() {
                        r_run.push(c);
                        r_chars.next();
                    } else {
                        break;
                    }
                }
                let l_sig = l_run.trim_start_matches('0');
                let r_sig = r_run.trim_start_matches('0');
                match l_sig.len().cmp(&r_sig.len()) {
                    Ordering::Equal => match l_sig.cmp(r_sig) {
                        Ordering::Equal => match l_run.len().cmp(&r_run.len()) {
                            Ordering::Equal => {}
                            non_eq => return non_eq,
                        },
                        non_eq => return non_eq,
                    },
                    non_eq => return non_eq,
                }
            }
            (Some(lc), Some(rc)) => {
                l_chars.next();
                r_chars.next();
                let ord = lc.to_lowercase().cmp(rc.to_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Compares two UUIDs in deterministic tie-breaker order matching canonical lowercase hyphenated ASCII order.
///
/// # Arguments
/// * `left` - First item UUID.
/// * `right` - Second item UUID.
///
/// # Returns
/// * [`Ordering`] over the big-endian 16-byte UUID representations.
fn compare_uuid_hyphenated_ascii(left: &Uuid, right: &Uuid) -> Ordering {
    // Canonical lowercase hyphenated UUID order is identical to raw 16-byte big-endian UUID order.
    left.as_bytes().cmp(right.as_bytes())
}

/// Pre-normalized, single-buffer zeroize-on-drop non-secret search entry paired with its [`ItemSummaryView`].
struct IndexedEntry {
    summary: ItemSummaryView,
    outgoing_link_labels: Vec<String>,
    norm_blob: Zeroizing<String>,
    title_span: ByteSpan,
    host_span: ByteSpan,
    url_span: ByteSpan,
    username_span: ByteSpan,
    subtitle_span: ByteSpan,
    tags_span: ByteSpan,
    folder_span: ByteSpan,
    custom_span: ByteSpan,
}

impl Drop for IndexedEntry {
    /// Zeroizes outgoing link labels and the packed `norm_blob` search buffer on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing cached search strings (`summary` zeroizes via its own `ZeroizeOnDrop` impl).
    fn drop(&mut self) {
        for label in &mut self.outgoing_link_labels {
            label.zeroize();
        }
        self.norm_blob.zeroize();
    }
}

impl IndexedEntry {
    /// Packs lowercased title, URL/host, username, subtitle, newline-delimited tags, folder names,
    /// custom-field labels, and category synonyms into a single [`Zeroizing<String>`] buffer with
    /// `(u32, u32)` byte spans to avoid per-field heap allocations at 100,000+ items.
    ///
    /// # Arguments
    /// * `summary` - Non-secret [`ItemSummaryView`] for the item.
    /// * `outgoing_link_labels` - Custom-field labels aligned 1:1 with `summary.linked_item_ids`.
    /// * `personal_folders` - Map from Personal Folder UUID to current folder display name.
    /// * `shared_folders` - Map from Shared Folder UUID to current folder display name.
    ///
    /// # Returns
    /// * Constructed [`IndexedEntry`] ready for zero-allocation search scoring and natural sorting.
    fn build(
        summary: ItemSummaryView,
        outgoing_link_labels: Vec<String>,
        personal_folders: &BTreeMap<Uuid, String>,
        shared_folders: &BTreeMap<Uuid, String>,
    ) -> Self {
        let url_raw = summary.url.as_deref().unwrap_or_default();
        let extra_urls_len: usize = summary.additional_urls.iter().map(String::len).sum();
        let personal_raw = summary
            .personal_folder_id
            .and_then(|fid| personal_folders.get(&fid))
            .map_or("", String::as_str);
        let shared_raw = summary
            .folder_id
            .and_then(|fid| shared_folders.get(&fid))
            .map_or("", String::as_str);
        let approx_cap = summary
            .title
            .len()
            .saturating_add(
                url_raw
                    .len()
                    .saturating_add(extra_urls_len)
                    .saturating_mul(2),
            )
            .saturating_add(summary.username.len())
            .saturating_add(summary.subtitle.len())
            .saturating_add(personal_raw.len())
            .saturating_add(shared_raw.len())
            .saturating_add(96);
        let mut blob = String::with_capacity(approx_cap);

        let title_span = push_lower_span(&mut blob, &summary.title);
        let url_span = {
            if !blob.is_empty() {
                blob.push(' ');
            }
            let u_start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
            let mut wrote_any_url = false;
            if !url_raw.is_empty() {
                for ch in url_raw.chars() {
                    for lower_ch in ch.to_lowercase() {
                        blob.push(lower_ch);
                    }
                }
                wrote_any_url = true;
            }
            for extra in &summary.additional_urls {
                let trimmed = extra.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if wrote_any_url {
                    blob.push('\n');
                }
                for ch in trimmed.chars() {
                    for lower_ch in ch.to_lowercase() {
                        blob.push(lower_ch);
                    }
                }
                wrote_any_url = true;
            }
            let u_end = u32::try_from(blob.len()).unwrap_or(u_start);
            (u_start, u_end)
        };
        let host_span = {
            let url_start = usize::try_from(url_span.0).unwrap_or(0);
            let url_end = usize::try_from(url_span.1).unwrap_or(url_start);
            let mut host_ranges: Vec<(usize, usize)> = Vec::new();
            let mut extra_punycode_hosts: Vec<String> = Vec::new();
            if let Some(urls_slice) = blob.get(url_start..url_end) {
                for single_url in urls_slice.split('\n') {
                    let host_slice = extract_host_from_lowercased_url(single_url);
                    if host_slice.is_empty() {
                        continue;
                    }
                    if let Some(offset) =
                        (host_slice.as_ptr() as usize).checked_sub(urls_slice.as_ptr() as usize)
                        && offset
                            .checked_add(host_slice.len())
                            .is_some_and(|end| end <= urls_slice.len())
                    {
                        host_ranges.push((url_start.saturating_add(offset), host_slice.len()));
                    }
                    if !host_slice.is_ascii()
                        && let Some(ascii_host) =
                            coyote_vault_core::autofill::canonicalize_web_host(host_slice)
                        && ascii_host != host_slice
                        && !extra_punycode_hosts.contains(&ascii_host)
                    {
                        extra_punycode_hosts.push(ascii_host);
                    }
                }
            }
            if !blob.is_empty() {
                blob.push(' ');
            }
            let h_start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
            let mut wrote_host = false;
            for (src_start, src_len) in host_ranges {
                if src_len > 0 {
                    if wrote_host {
                        blob.push('\n');
                    }
                    blob.extend_from_within(src_start..src_start.saturating_add(src_len));
                    wrote_host = true;
                }
            }
            for punycode_host in extra_punycode_hosts {
                if wrote_host {
                    blob.push('\n');
                }
                blob.push_str(&punycode_host);
                wrote_host = true;
            }
            let h_end = u32::try_from(blob.len()).unwrap_or(h_start);
            (h_start, h_end)
        };
        let username_span = push_lower_span(&mut blob, &summary.username);
        let subtitle_span = push_lower_span(&mut blob, &summary.subtitle);

        if !blob.is_empty() {
            blob.push(' ');
        }
        let tags_start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
        for (idx, tag) in summary.tags.iter().enumerate() {
            if idx > 0 {
                blob.push('\n');
            }
            for ch in tag.chars() {
                for lower_ch in ch.to_lowercase() {
                    blob.push(lower_ch);
                }
            }
        }
        let tags_end = u32::try_from(blob.len()).unwrap_or(tags_start);
        let tags_span = (tags_start, tags_end);

        if !blob.is_empty() {
            blob.push(' ');
        }
        let folder_start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
        for ch in personal_raw.chars() {
            for lower_ch in ch.to_lowercase() {
                blob.push(lower_ch);
            }
        }
        if !personal_raw.is_empty() && !shared_raw.is_empty() {
            blob.push(' ');
        }
        for ch in shared_raw.chars() {
            for lower_ch in ch.to_lowercase() {
                blob.push(lower_ch);
            }
        }
        let folder_end = u32::try_from(blob.len()).unwrap_or(folder_start);
        let folder_span = (folder_start, folder_end);

        if !blob.is_empty() {
            blob.push(' ');
        }
        let custom_start = u32::try_from(blob.len()).unwrap_or(u32::MAX);
        for (idx, label) in summary.custom_field_labels.iter().enumerate() {
            if idx > 0 {
                blob.push(' ');
            }
            for ch in label.chars() {
                for lower_ch in ch.to_lowercase() {
                    blob.push(lower_ch);
                }
            }
        }
        let custom_end = u32::try_from(blob.len()).unwrap_or(custom_start);
        let custom_span = (custom_start, custom_end);

        let _ = push_lower_span(&mut blob, item_type_ui_label(summary.item_type));
        for alias in item_type_alias_tokens(summary.item_type) {
            let _ = push_verbatim_span(&mut blob, alias);
        }

        Self {
            summary,
            outgoing_link_labels,
            norm_blob: Zeroizing::new(blob),
            title_span,
            host_span,
            url_span,
            username_span,
            subtitle_span,
            tags_span,
            folder_span,
            custom_span,
        }
    }

    /// Resolves a `(start, end)` [`ByteSpan`] against `self.norm_blob` without unchecked indexing.
    ///
    /// # Arguments
    /// * `span` - UTF-8 byte range recorded during [`Self::build`].
    ///
    /// # Returns
    /// * Borrowed `&str` slice for `span`, or `""` if out of bounds.
    fn span_str(&self, span: ByteSpan) -> &str {
        let start = usize::try_from(span.0).unwrap_or(0);
        let end = usize::try_from(span.1).unwrap_or(start);
        self.norm_blob.get(start..end).unwrap_or_default()
    }

    /// Checks whether the item carries an `expires_at_unix` deadline at or before `now_unix`.
    ///
    /// # Arguments
    /// * `now_unix` - Reference Unix timestamp in seconds.
    ///
    /// # Returns
    /// * `true` if `expires_at_unix` is present and `<= now_unix`; `false` otherwise.
    fn is_expired(&self, now_unix: i64) -> bool {
        self.summary
            .expires_at_unix
            .is_some_and(|expires_at| expires_at <= now_unix)
    }
}

/// Optional search-query predicate restricting matches to expired or non-expired items.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExpiryFilter {
    Expired,
    Active,
}

/// Zeroize-on-drop structured representation of a user's conjunctive search query.
struct ParsedQuery {
    has_query: bool,
    raw_lower: String,
    terms: Vec<String>,
    tag_filters: Vec<String>,
    type_filters: Vec<String>,
    folder_filters: Vec<String>,
    require_totp: bool,
    require_files: bool,
    require_favorite: bool,
    expiry_filter: Option<ExpiryFilter>,
}

impl Drop for ParsedQuery {
    /// Zeroizes all lowercased query strings, terms, and facet filter tokens when the query finishes.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing parsed query buffers.
    fn drop(&mut self) {
        self.raw_lower.zeroize();
        for s in &mut self.terms {
            s.zeroize();
        }
        for s in &mut self.tag_filters {
            s.zeroize();
        }
        for s in &mut self.type_filters {
            s.zeroize();
        }
        for s in &mut self.folder_filters {
            s.zeroize();
        }
    }
}

/// Appends `candidate` to `target` if not already present, zeroizing `candidate` immediately when deduplicated.
///
/// # Arguments
/// * `target` - Destination token list preserving insertion order.
/// * `candidate` - Lowercased query token to insert or zeroize.
///
/// # Returns
/// * `()` after inserting or scrubbing `candidate`.
fn push_unique_token(target: &mut Vec<String>, candidate: String) {
    if !target.contains(&candidate) {
        target.push(candidate);
    } else {
        let mut dropped = candidate;
        dropped.zeroize();
    }
}

/// Parses up to [`MAX_SEARCH_QUERY_TOKENS`] whitespace-separated query tokens into structured
/// `has:*`, `is:*`, `tag:*` / `#*`, `type:*`, `in:*` / `folder:*` predicates and free-text terms.
///
/// # Arguments
/// * `raw_query` - Raw search string from [`ItemQueryParams::search_query`].
///
/// # Returns
/// * Zeroize-on-drop [`ParsedQuery`] ready for [`score_entry`].
fn parse_search_query(raw_query: &str) -> ParsedQuery {
    let tokens = raw_query
        .split_whitespace()
        .filter(|tok| !tok.is_empty())
        .take(MAX_SEARCH_QUERY_TOKENS)
        .map(str::to_lowercase)
        .collect::<Vec<_>>();
    let has_query = !tokens.is_empty();
    let raw_lower = tokens.join(" ");
    let mut terms = Vec::new();
    let mut tag_filters = Vec::new();
    let mut type_filters = Vec::new();
    let mut folder_filters = Vec::new();
    let mut require_totp = false;
    let mut require_files = false;
    let mut require_favorite = false;
    let mut expiry_filter = None;

    for mut token in tokens {
        if token == "has:2fa" || token == "has:totp" {
            require_totp = true;
            token.zeroize();
        } else if matches!(token.as_str(), "has:file" | "has:files" | "has:attachment") {
            require_files = true;
            token.zeroize();
        } else if matches!(token.as_str(), "is:fav" | "is:favorite" | "is:starred") {
            require_favorite = true;
            token.zeroize();
        } else if token == "is:expired" {
            expiry_filter = Some(ExpiryFilter::Expired);
            token.zeroize();
        } else if token == "is:active" || token == "-is:expired" {
            expiry_filter = Some(ExpiryFilter::Active);
            token.zeroize();
        } else if let Some(tag_rest) = token.strip_prefix("tag:")
            && !tag_rest.is_empty()
        {
            let cleaned = tag_rest.trim_start_matches('#');
            if !cleaned.is_empty() {
                push_unique_token(&mut tag_filters, cleaned.to_owned());
            }
            token.zeroize();
        } else if let Some(hash_rest) = token.strip_prefix('#')
            && !hash_rest.is_empty()
        {
            push_unique_token(&mut tag_filters, hash_rest.to_owned());
            token.zeroize();
        } else if let Some(type_rest) = token.strip_prefix("type:")
            && !type_rest.is_empty()
        {
            push_unique_token(&mut type_filters, type_rest.to_owned());
            token.zeroize();
        } else if let Some(in_rest) = token.strip_prefix("in:")
            && !in_rest.is_empty()
        {
            push_unique_token(&mut folder_filters, in_rest.to_owned());
            token.zeroize();
        } else if let Some(folder_rest) = token.strip_prefix("folder:")
            && !folder_rest.is_empty()
        {
            push_unique_token(&mut folder_filters, folder_rest.to_owned());
            token.zeroize();
        } else {
            push_unique_token(&mut terms, token);
        }
    }

    ParsedQuery {
        has_query,
        raw_lower,
        terms,
        tag_filters,
        type_filters,
        folder_filters,
        require_totp,
        require_files,
        require_favorite,
        expiry_filter,
    }
}

/// Evaluates all conjunctive filters in `parsed` against `entry` and computes a relevance score
/// weighting exact/prefix title, domain/host, username, tag, folder, and custom-field matches.
///
/// # Arguments
/// * `entry` - Pre-indexed item entry to test and score.
/// * `parsed` - Structured query predicates and free-text terms.
/// * `now_unix` - Current Unix timestamp used for expiry checks.
/// * `exclude_expired_by_default` - Whether expired items are excluded unless `is:expired` was explicitly queried.
///
/// # Returns
/// * `Some(i32)` relevance score when every predicate and term matches, or `None` when filtered out.
fn score_entry(
    entry: &IndexedEntry,
    parsed: &ParsedQuery,
    now_unix: i64,
    exclude_expired_by_default: bool,
) -> Option<i32> {
    let item = &entry.summary;
    let expired = entry.is_expired(now_unix);
    if parsed.expiry_filter == Some(ExpiryFilter::Expired) && !expired {
        return None;
    }
    if parsed.expiry_filter == Some(ExpiryFilter::Active) && expired {
        return None;
    }
    if exclude_expired_by_default && parsed.expiry_filter != Some(ExpiryFilter::Expired) && expired
    {
        return None;
    }
    if parsed.require_totp && !item.has_totp {
        return None;
    }
    if parsed.require_files && item.attachment_count == 0 {
        return None;
    }
    if parsed.require_favorite && !item.favorite {
        return None;
    }
    let tags_lower = entry.span_str(entry.tags_span);
    for tag in &parsed.tag_filters {
        if !tags_lower
            .split('\n')
            .any(|candidate| !candidate.is_empty() && candidate.contains(tag.as_str()))
        {
            return None;
        }
    }
    let snake = item_type_snake(item.item_type);
    let ui_lower = item_type_ui_label(item.item_type).to_ascii_lowercase();
    let aliases = item_type_alias_tokens(item.item_type);
    for type_term in &parsed.type_filters {
        let matched = snake == type_term
            || snake.starts_with(type_term.as_str())
            || ui_lower == *type_term
            || ui_lower.starts_with(type_term.as_str())
            || aliases
                .iter()
                .any(|tok| *tok == type_term || tok.starts_with(type_term.as_str()));
        if !matched {
            return None;
        }
    }
    let folder_lower = entry.span_str(entry.folder_span);
    for folder_term in &parsed.folder_filters {
        if !folder_lower.contains(folder_term.as_str()) {
            return None;
        }
    }

    let title_lower = entry.span_str(entry.title_span);
    let host_lower = entry.span_str(entry.host_span);
    let url_lower = entry.span_str(entry.url_span);
    let username_lower = entry.span_str(entry.username_span);
    let subtitle_lower = entry.span_str(entry.subtitle_span);
    let custom_labels_lower = entry.span_str(entry.custom_span);
    let search_blob = entry.norm_blob.as_str();

    let mut score = 0i32;
    for term in &parsed.terms {
        let term_str = term.as_str();
        if !search_blob.contains(term_str) {
            return None;
        }
        if title_lower == term_str {
            score = score.saturating_add(240);
        } else if title_lower.starts_with(term_str) {
            score = score.saturating_add(160);
        } else if has_word_prefix(title_lower, term_str) {
            score = score.saturating_add(125);
        } else if title_lower.contains(term_str) {
            score = score.saturating_add(85);
        }

        if host_lower.split('\n').any(|host| {
            !host.is_empty()
                && (host == term_str
                    || host
                        .split('.')
                        .any(|part| !part.is_empty() && part == term_str))
        }) {
            score = score.saturating_add(170);
        } else if host_lower.split('\n').any(|host| {
            !host.is_empty()
                && (host.starts_with(term_str)
                    || host
                        .split('.')
                        .any(|part| !part.is_empty() && part.starts_with(term_str)))
        }) {
            score = score.saturating_add(130);
        } else if url_lower.contains(term_str) {
            score = score.saturating_add(65);
        }

        if username_lower == term_str {
            score = score.saturating_add(110);
        } else if username_lower.starts_with(term_str) {
            score = score.saturating_add(80);
        } else if username_lower.contains(term_str) || subtitle_lower.contains(term_str) {
            score = score.saturating_add(45);
        }

        if tags_lower
            .split('\n')
            .any(|tag| !tag.is_empty() && (tag == term_str || tag.starts_with(term_str)))
        {
            score = score.saturating_add(75);
        }
        if folder_lower.contains(term_str) {
            score = score.saturating_add(40);
        }
        if custom_labels_lower.contains(term_str) {
            score = score.saturating_add(35);
        }
        if ui_lower.starts_with(term_str) || aliases.iter().any(|alias| alias.starts_with(term_str))
        {
            score = score.saturating_add(25);
        }
    }
    if parsed.terms.len() > 1 && title_lower.starts_with(parsed.raw_lower.as_str()) {
        score = score.saturating_add(90);
    }
    if item.favorite {
        score = score.saturating_add(6);
    }
    if expired && parsed.expiry_filter != Some(ExpiryFilter::Expired) {
        score = score.saturating_sub(60);
    }
    Some(score)
}

/// Compares two [`IndexedEntry`] records under `mode`, breaking ties deterministically by natural title and UUID.
///
/// # Arguments
/// * `left` - First indexed entry.
/// * `right` - Second indexed entry.
/// * `mode` - Selected [`SortMode`].
///
/// # Returns
/// * Total [`Ordering`] between `left` and `right`.
fn compare_entries_for_sort(left: &IndexedEntry, right: &IndexedEntry, mode: SortMode) -> Ordering {
    let a = &left.summary;
    let b = &right.summary;
    let title_order = || {
        natural_case_insensitive_cmp(&a.title, &b.title)
            .then_with(|| compare_uuid_hyphenated_ascii(&a.id, &b.id))
    };
    match mode {
        SortMode::TrashDesc => b
            .trashed_at_unix
            .unwrap_or(0)
            .cmp(&a.trashed_at_unix.unwrap_or(0))
            .then_with(title_order),
        SortMode::TitleDesc => natural_case_insensitive_cmp(&b.title, &a.title)
            .then_with(|| compare_uuid_hyphenated_ascii(&a.id, &b.id)),
        SortMode::UpdatedDesc => b
            .updated_at_unix
            .cmp(&a.updated_at_unix)
            .then_with(title_order),
        SortMode::UpdatedAsc => a
            .updated_at_unix
            .cmp(&b.updated_at_unix)
            .then_with(title_order),
        SortMode::TypeAsc => natural_case_insensitive_cmp(
            item_type_ui_label(a.item_type),
            item_type_ui_label(b.item_type),
        )
        .then_with(title_order),
        SortMode::SizeDesc => b
            .total_size_bytes
            .cmp(&a.total_size_bytes)
            .then_with(title_order),
        SortMode::SizeAsc => a
            .total_size_bytes
            .cmp(&b.total_size_bytes)
            .then_with(title_order),
        SortMode::TitleAsc => title_order(),
    }
}

/// Compares two `(entry_idx, score, order_rank)` search matches in descending relevance `score`
/// order, breaking score ties deterministically by ascending `order_rank` from `cached_sort`.
///
/// # Arguments
/// * `left` - First `(entry_idx, score, order_rank)` candidate tuple.
/// * `right` - Second `(entry_idx, score, order_rank)` candidate tuple.
///
/// # Returns
/// * Strict total [`Ordering`] placing higher scores and lower `order_rank` values first.
fn compare_scored_tuples(left: &(usize, i32, usize), right: &(usize, i32, usize)) -> Ordering {
    right.1.cmp(&left.1).then_with(|| left.2.cmp(&right.2))
}

/// Locates `target` inside `indices` in `O(log N)` comparisons using `compare_entries_for_sort`.
///
/// # Arguments
/// * `entries` - Backing [`IndexedEntry`] slice referenced by `indices`.
/// * `indices` - Entry-index permutation sorted under `mode`.
/// * `target_idx` - Expected entry index at the matching binary-search slot.
/// * `target_entry` - Reference [`IndexedEntry`] supplying the sort key and tie-breaker UUID.
/// * `mode` - Active [`SortMode`] governing `indices`.
///
/// # Returns
/// * `Some(pos)` when `indices[pos] == target_idx`, or `None` if invariant checks fail.
fn find_sorted_position(
    entries: &[IndexedEntry],
    indices: &[usize],
    target_idx: usize,
    target_entry: &IndexedEntry,
    mode: SortMode,
) -> Option<usize> {
    let pos = indices
        .binary_search_by(|&probe_idx| match entries.get(probe_idx) {
            Some(probe) => compare_entries_for_sort(probe, target_entry, mode),
            None => Ordering::Less,
        })
        .ok()?;
    (indices.get(pos) == Some(&target_idx)).then_some(pos)
}

/// Cached non-query filtered entry permutation enabling `O(limit)` (`< 0.1 ms`) virtual scroll
/// slicing and `O(1)` adjacent-item selection lookup across 100,000+ items.
struct FilteredOrderCache {
    scope: ItemQueryScope,
    sort_mode: SortMode,
    require_favorites: bool,
    require_totp: bool,
    require_files: bool,
    exclude_expired: bool,
    max_expired_at: Option<i64>,
    min_future_expiry: Option<i64>,
    first_active_item_id: Option<Uuid>,
    matched_indices: Vec<usize>,
    pos_by_entry_idx: Vec<u32>,
}

impl FilteredOrderCache {
    /// Checks whether this cached filter permutation is exact for `params`, `sort_mode`, and `now_unix`,
    /// automatically invalidating the instant `now_unix` crosses an item expiration boundary.
    ///
    /// # Arguments
    /// * `params` - Incoming [`ItemQueryParams`] for a query without search text.
    /// * `sort_mode` - Resolved [`SortMode`] for `params`.
    /// * `now_unix` - Effective Unix timestamp for expiry evaluation.
    /// * `entries_len` - Current length of `VaultSummaryIndex::entries`.
    ///
    /// # Returns
    /// * `true` if `matched_indices` is guaranteed identical to a fresh scan; `false` otherwise.
    fn matches(
        &self,
        params: &ItemQueryParams,
        sort_mode: SortMode,
        now_unix: i64,
        entries_len: usize,
    ) -> bool {
        if self.pos_by_entry_idx.len() != entries_len
            || self.sort_mode != sort_mode
            || self.scope != params.scope
            || self.require_favorites != params.require_favorites
            || self.require_totp != params.require_totp
            || self.require_files != params.require_files
            || self.exclude_expired != params.exclude_expired
        {
            return false;
        }
        if self.exclude_expired {
            let after_last_expired = self.max_expired_at.is_none_or(|ts| ts <= now_unix);
            let before_next_expiry = self.min_future_expiry.is_none_or(|ts| now_unix < ts);
            if !after_last_expired || !before_next_expiry {
                return false;
            }
        }
        true
    }
}

/// Unlocked-only in-memory non-secret item summary and search/sort index.
pub(crate) struct VaultSummaryIndex {
    mutation_epoch: u64,
    sqlite_data_version: i64,
    entries: Vec<IndexedEntry>,
    index_by_id: HashMap<Uuid, usize>,
    personal_folders: BTreeMap<Uuid, String>,
    shared_folders: BTreeMap<Uuid, String>,
    incoming_links: HashMap<Uuid, BTreeSet<Uuid>>,
    active_count: usize,
    favorite_count: usize,
    trash_count: usize,
    by_category: BTreeMap<ItemType, usize>,
    by_personal_folder: BTreeMap<Uuid, usize>,
    tag_counts: BTreeMap<String, usize>,
    sorted_tags_cache: Option<Vec<TagCountView>>,
    cached_sort: Option<(SortMode, Vec<usize>)>,
    filtered_cache: Option<FilteredOrderCache>,
}

impl Drop for VaultSummaryIndex {
    /// Zeroizes all cached entries, Personal/Shared folder names, tag keys, and sort caches on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing and clearing all in-memory index structures.
    fn drop(&mut self) {
        self.entries.clear();
        for name in self.personal_folders.values_mut() {
            name.zeroize();
        }
        self.personal_folders.clear();
        for name in self.shared_folders.values_mut() {
            name.zeroize();
        }
        self.shared_folders.clear();
        let old_tags = std::mem::take(&mut self.tag_counts);
        for (mut tag, _) in old_tags {
            tag.zeroize();
        }
        if let Some(mut tags) = self.sorted_tags_cache.take() {
            tags.zeroize();
        }
        self.incoming_links.clear();
        self.index_by_id.clear();
        self.cached_sort = None;
        self.filtered_cache = None;
    }
}

impl VaultSummaryIndex {
    /// Builds a fresh [`VaultSummaryIndex`] from an open [`Vault`] at `mutation_epoch`.
    ///
    /// # Arguments
    /// * `vault` - Open unlocked [`Vault`] supplying item summaries, folder lists, and SQLite `data_version`.
    /// * `mutation_epoch` - Current in-process `Vault::items_mutation_epoch()` counter.
    ///
    /// # Returns
    /// * `Ok(VaultSummaryIndex)` hydrated with all active and trashed summaries, or `Err(VaultError)` if SQLite reads or decryption fail.
    pub(crate) fn hydrate(vault: &Vault, mutation_epoch: u64) -> Result<Self, VaultError> {
        let summaries = vault.list_summaries()?;
        let personal_list = vault.list_personal_folders()?;
        let shared_list = vault.list_shared_folders()?;
        let sqlite_data_version = vault.current_sqlite_data_version()?;
        Ok(Self::from_parts(
            summaries,
            &personal_list,
            &shared_list,
            mutation_epoch,
            sqlite_data_version,
        ))
    }

    /// Assembles a [`VaultSummaryIndex`] from pre-fetched item summaries, folder lists, and epoch stamps.
    ///
    /// # Arguments
    /// * `summaries` - Non-secret [`ItemSummary`] records to index.
    /// * `personal_list` - Personal Folders used to resolve `personal_folder_id` names.
    /// * `shared_list` - Shared Folders used to resolve `folder_id` names.
    /// * `mutation_epoch` - In-process mutation counter bound to this snapshot.
    /// * `sqlite_data_version` - SQLite `PRAGMA data_version` stamp detecting external database writes.
    ///
    /// # Returns
    /// * Fully populated [`VaultSummaryIndex`] with sidebar facet counts and backlink graph.
    pub(crate) fn from_parts(
        mut summaries: Vec<ItemSummary>,
        personal_list: &[PersonalFolderSummary],
        shared_list: &[SharedFolderSummary],
        mutation_epoch: u64,
        sqlite_data_version: i64,
    ) -> Self {
        let personal_folders = personal_list
            .iter()
            .map(|pf| (pf.folder_id, pf.name.clone()))
            .collect::<BTreeMap<_, _>>();
        let shared_folders = shared_list
            .iter()
            .map(|sf| (sf.folder_id, sf.name.clone()))
            .collect::<BTreeMap<_, _>>();

        let total_len = summaries.len();
        let worker_count = if total_len >= PARALLEL_SUMMARY_BUILD_THRESHOLD {
            std::thread::available_parallelism()
                .map(std::num::NonZeroUsize::get)
                .unwrap_or(1)
                .clamp(1, MAX_SUMMARY_BUILD_WORKERS)
        } else {
            1
        };

        let built_entries = if worker_count > 1 {
            let chunk_size = total_len.div_ceil(worker_count);
            let mut input_chunks = Vec::with_capacity(worker_count);
            while !summaries.is_empty() {
                let take_len = chunk_size.min(summaries.len());
                input_chunks.push(summaries.drain(..take_len).collect::<Vec<_>>());
            }
            let personal_ref = &personal_folders;
            let shared_ref = &shared_folders;
            let chunk_outputs = std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(input_chunks.len());
                for chunk in input_chunks {
                    handles.push(scope.spawn(move || {
                        let mut local = Vec::with_capacity(chunk.len());
                        for raw_summary in chunk {
                            let (view, labels) = item_summary_to_view_with_labels(raw_summary);
                            local.push(IndexedEntry::build(view, labels, personal_ref, shared_ref));
                        }
                        local
                    }));
                }
                let mut outputs = Vec::with_capacity(handles.len());
                for handle in handles {
                    if let Ok(built) = handle.join() {
                        outputs.push(built);
                    }
                }
                outputs
            });
            let mut flat = Vec::with_capacity(total_len);
            for mut part in chunk_outputs {
                flat.append(&mut part);
            }
            flat
        } else {
            let mut flat = Vec::with_capacity(total_len);
            for raw_summary in summaries {
                let (view, labels) = item_summary_to_view_with_labels(raw_summary);
                flat.push(IndexedEntry::build(
                    view,
                    labels,
                    &personal_folders,
                    &shared_folders,
                ));
            }
            flat
        };

        let mut out = Self {
            mutation_epoch,
            sqlite_data_version,
            entries: Vec::with_capacity(built_entries.len()),
            index_by_id: HashMap::with_capacity(built_entries.len()),
            personal_folders,
            shared_folders,
            incoming_links: HashMap::new(),
            active_count: 0,
            favorite_count: 0,
            trash_count: 0,
            by_category: BTreeMap::new(),
            by_personal_folder: BTreeMap::new(),
            tag_counts: BTreeMap::new(),
            sorted_tags_cache: None,
            cached_sort: None,
            filtered_cache: None,
        };
        for (idx, entry) in built_entries.into_iter().enumerate() {
            out.index_by_id.insert(entry.summary.id, idx);
            out.adjust_metrics(&entry.summary, true);
            out.register_links(&entry.summary);
            out.entries.push(entry);
        }
        out
    }

    /// Reports whether an incremental sort permutation cache is currently populated.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` if `self.cached_sort` holds a live sorted index vector; `false` otherwise.
    #[cfg(test)]
    pub(crate) fn has_cached_sort(&self) -> bool {
        self.cached_sort.is_some()
    }

    /// Checks whether this index matches both `mutation_epoch` and `sqlite_data_version`.
    ///
    /// # Arguments
    /// * `mutation_epoch` - Current `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `true` if no in-process or external SQLite mutations occurred since this index was updated; `false` otherwise.
    pub(crate) fn is_fresh(&self, mutation_epoch: u64, sqlite_data_version: i64) -> bool {
        self.mutation_epoch == mutation_epoch && self.sqlite_data_version == sqlite_data_version
    }

    /// Checks whether an incremental single-mutation update can safely advance this index to `next_mutation_epoch`
    /// without a full re-hydration.
    ///
    /// # Arguments
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `current_sqlite_data_version` - Post-mutation SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `true` when `sqlite_data_version` is unchanged and `next_mutation_epoch` advanced by `0` or `1`; `false` if a full rebuild is required.
    pub(crate) fn can_advance_single_step(
        &self,
        next_mutation_epoch: u64,
        current_sqlite_data_version: i64,
    ) -> bool {
        self.sqlite_data_version == current_sqlite_data_version
            && (self.mutation_epoch == next_mutation_epoch
                || self.mutation_epoch.saturating_add(1) == next_mutation_epoch)
    }

    /// Incrementally adds or subtracts `item`'s contribution to active, favorite, trash, category,
    /// Personal Folder, and tag counters, zeroizing removed tag keys when their count hits zero.
    ///
    /// # Arguments
    /// * `item` - [`ItemSummaryView`] being added (`add == true`) or removed (`add == false`).
    /// * `add` - `true` to increment counters; `false` to decrement counters.
    ///
    /// # Returns
    /// * `()` after updating counters and invalidating `sorted_tags_cache` on active-item changes.
    fn adjust_metrics(&mut self, item: &ItemSummaryView, add: bool) {
        if item.trashed_at_unix.is_some() {
            if add {
                self.trash_count = self.trash_count.saturating_add(1);
            } else {
                self.trash_count = self.trash_count.saturating_sub(1);
            }
            return;
        }
        if add {
            self.active_count = self.active_count.saturating_add(1);
            if item.favorite {
                self.favorite_count = self.favorite_count.saturating_add(1);
            }
            let cat = self.by_category.entry(item.item_type).or_insert(0);
            *cat = cat.saturating_add(1);
            if let Some(pfid) = item.personal_folder_id {
                let pf = self.by_personal_folder.entry(pfid).or_insert(0);
                *pf = pf.saturating_add(1);
            }
            for tag in &item.tags {
                let count = self.tag_counts.entry(tag.clone()).or_insert(0);
                *count = count.saturating_add(1);
            }
        } else {
            self.active_count = self.active_count.saturating_sub(1);
            if item.favorite {
                self.favorite_count = self.favorite_count.saturating_sub(1);
            }
            if let Some(cat) = self.by_category.get_mut(&item.item_type) {
                *cat = cat.saturating_sub(1);
                if *cat == 0 {
                    self.by_category.remove(&item.item_type);
                }
            }
            if let Some(pfid) = item.personal_folder_id
                && let Some(pf) = self.by_personal_folder.get_mut(&pfid)
            {
                *pf = pf.saturating_sub(1);
                if *pf == 0 {
                    self.by_personal_folder.remove(&pfid);
                }
            }
            for tag in &item.tags {
                let remove_tag = if let Some(count) = self.tag_counts.get_mut(tag) {
                    *count = count.saturating_sub(1);
                    *count == 0
                } else {
                    false
                };
                if remove_tag && let Some((mut old_key, _)) = self.tag_counts.remove_entry(tag) {
                    old_key.zeroize();
                }
            }
        }
        self.sorted_tags_cache = None;
    }

    /// Records incoming backlink edges from `item.id` to each target in `item.linked_item_ids`.
    ///
    /// # Arguments
    /// * `item` - Source [`ItemSummaryView`] whose outgoing links are registered.
    ///
    /// # Returns
    /// * `()` after inserting backlink edges into `self.incoming_links`.
    fn register_links(&mut self, item: &ItemSummaryView) {
        for target_id in &item.linked_item_ids {
            self.incoming_links
                .entry(*target_id)
                .or_default()
                .insert(item.id);
        }
    }

    /// Removes incoming backlink edges originating at `item.id` for each target in `item.linked_item_ids`.
    ///
    /// # Arguments
    /// * `item` - Previous [`ItemSummaryView`] whose outgoing links are being retired.
    ///
    /// # Returns
    /// * `()` after pruning matching edges from `self.incoming_links`.
    fn unregister_links(&mut self, item: &ItemSummaryView) {
        for target_id in &item.linked_item_ids {
            let remove_entry = if let Some(sources) = self.incoming_links.get_mut(target_id) {
                sources.remove(&item.id);
                sources.is_empty()
            } else {
                false
            };
            if remove_entry {
                self.incoming_links.remove(target_id);
            }
        }
    }

    /// Inserts or replaces a single item summary while maintaining `cached_sort` incrementally in
    /// `O(log N)` binary-search comparisons and preserving `filtered_cache` when neither sort position
    /// nor filter-predicate fields changed.
    ///
    /// # Arguments
    /// * `summary` - Updated [`ItemSummary`] projected from the committed record.
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `()` after updating entries, facet metrics, backlink graph, incremental sort order, and epoch stamps.
    pub(crate) fn upsert_item(
        &mut self,
        summary: ItemSummary,
        next_mutation_epoch: u64,
        sqlite_data_version: i64,
    ) {
        let (view, labels) = item_summary_to_view_with_labels(summary);
        let id = view.id;
        if let Some(&existing_idx) = self.index_by_id.get(&id)
            && self.entries.get(existing_idx).is_some()
        {
            let prev = self
                .entries
                .get(existing_idx)
                .map(|entry| entry.summary.clone());
            if let Some(ref prev_summary) = prev {
                self.adjust_metrics(prev_summary, false);
                self.unregister_links(prev_summary);
            }
            self.adjust_metrics(&view, true);
            self.register_links(&view);
            let rebuilt =
                IndexedEntry::build(view, labels, &self.personal_folders, &self.shared_folders);
            enum ExistingSortAction {
                InPlace,
                Relocate(SortMode, usize),
                Invalidate,
            }
            let sort_action = match (self.cached_sort.as_ref(), self.entries.get(existing_idx)) {
                (Some((mode, indices)), Some(old_entry)) => {
                    if compare_entries_for_sort(old_entry, &rebuilt, *mode) == Ordering::Equal {
                        ExistingSortAction::InPlace
                    } else {
                        find_sorted_position(&self.entries, indices, existing_idx, old_entry, *mode)
                            .map_or(ExistingSortAction::Invalidate, |old_pos| {
                                ExistingSortAction::Relocate(*mode, old_pos)
                            })
                    }
                }
                (None, _) => ExistingSortAction::InPlace,
                _ => ExistingSortAction::Invalidate,
            };
            let preserve_filtered_cache = matches!(sort_action, ExistingSortAction::InPlace)
                && self
                    .entries
                    .get(existing_idx)
                    .zip(self.filtered_cache.as_ref())
                    .is_some_and(|(old_entry, fc)| {
                        compare_entries_for_sort(old_entry, &rebuilt, fc.sort_mode)
                            == Ordering::Equal
                            && entry_filter_predicates_equal(&old_entry.summary, &rebuilt.summary)
                    });
            if !preserve_filtered_cache {
                self.filtered_cache = None;
            }
            match sort_action {
                ExistingSortAction::InPlace => {
                    if let Some(slot) = self.entries.get_mut(existing_idx) {
                        *slot = rebuilt;
                    }
                }
                ExistingSortAction::Relocate(mode, old_pos) => {
                    if let Some((_, indices)) = self.cached_sort.as_mut() {
                        indices.remove(old_pos);
                    }
                    if let Some(slot) = self.entries.get_mut(existing_idx) {
                        *slot = rebuilt;
                    }
                    if let (Some((_, indices)), Some(target_entry)) =
                        (self.cached_sort.as_mut(), self.entries.get(existing_idx))
                    {
                        let insert_pos = indices.partition_point(|&probe_idx| {
                            self.entries.get(probe_idx).is_some_and(|probe| {
                                compare_entries_for_sort(probe, target_entry, mode)
                                    == Ordering::Less
                            })
                        });
                        indices.insert(insert_pos, existing_idx);
                    }
                }
                ExistingSortAction::Invalidate => {
                    if let Some(slot) = self.entries.get_mut(existing_idx) {
                        *slot = rebuilt;
                    }
                    self.cached_sort = None;
                }
            }
        } else {
            self.filtered_cache = None;
            let next_idx = self.entries.len();
            self.index_by_id.insert(id, next_idx);
            self.adjust_metrics(&view, true);
            self.register_links(&view);
            let rebuilt =
                IndexedEntry::build(view, labels, &self.personal_folders, &self.shared_folders);
            self.entries.push(rebuilt);
            if let (Some((mode, indices)), Some(new_entry)) =
                (self.cached_sort.as_mut(), self.entries.get(next_idx))
            {
                let insert_pos = indices.partition_point(|&probe_idx| {
                    self.entries.get(probe_idx).is_some_and(|probe| {
                        compare_entries_for_sort(probe, new_entry, *mode) == Ordering::Less
                    })
                });
                indices.insert(insert_pos, next_idx);
            }
        }
        self.mutation_epoch = next_mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Drops `cached_sort` before bulk `50,000+`-item insertions so consecutive `upsert_item`
    /// calls append in `O(1)` amortized time rather than paying `O(K * N)` `Vec::insert` shifts.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable summary index.
    ///
    /// # Returns
    /// * `()` after clearing `cached_sort` and `filtered_cache`.
    pub(crate) fn invalidate_cached_sort(&mut self) {
        self.cached_sort = None;
        self.filtered_cache = None;
    }

    /// Removes `id` from the summary index via `swap_remove`, updating metrics, backlinks, ID lookup
    /// slots, and `cached_sort` in `O(log N)` binary-search comparisons without invalidating sort order.
    ///
    /// # Arguments
    /// * `id` - UUID of the deleted or purged item.
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `()` after removing the entry (if present), updating `cached_sort`, and advancing epoch stamps.
    pub(crate) fn remove_item(
        &mut self,
        id: &Uuid,
        next_mutation_epoch: u64,
        sqlite_data_version: i64,
    ) {
        self.filtered_cache = None;
        if let Some(removed_idx) = self.index_by_id.remove(id) {
            let last_idx = self.entries.len().saturating_sub(1);
            if let Some(removed_entry) = self.entries.get(removed_idx) {
                let prev = removed_entry.summary.clone();
                self.adjust_metrics(&prev, false);
                self.unregister_links(&prev);
            }
            if let Some((mode, indices)) = self.cached_sort.as_mut() {
                let removed_pos = self.entries.get(removed_idx).and_then(|removed_entry| {
                    find_sorted_position(&self.entries, indices, removed_idx, removed_entry, *mode)
                });
                let moved_pos = if removed_idx < last_idx {
                    self.entries.get(last_idx).and_then(|moved_entry| {
                        find_sorted_position(&self.entries, indices, last_idx, moved_entry, *mode)
                    })
                } else {
                    None
                };
                match (removed_pos, removed_idx < last_idx, moved_pos) {
                    (Some(r_pos), false, _) => {
                        indices.remove(r_pos);
                    }
                    (Some(r_pos), true, Some(m_pos)) => {
                        if let Some(slot) = indices.get_mut(m_pos) {
                            *slot = removed_idx;
                        }
                        indices.remove(r_pos);
                    }
                    _ => {
                        self.cached_sort = None;
                    }
                }
            }
            self.entries.swap_remove(removed_idx);
            if removed_idx < self.entries.len()
                && let Some(moved) = self.entries.get(removed_idx)
            {
                self.index_by_id.insert(moved.summary.id, removed_idx);
            }
        }
        self.mutation_epoch = next_mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Advances `(mutation_epoch, sqlite_data_version)` when a vault write touched no `Real` item summaries.
    ///
    /// # Arguments
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `()` after recording the new freshness stamps.
    pub(crate) fn advance_epoch(&mut self, next_mutation_epoch: u64, sqlite_data_version: i64) {
        self.mutation_epoch = next_mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Synchronizes Personal and Shared folder maps after folder creation, rename, or deletion,
    /// rebuilding search tokens only on affected entries and zeroizing retired folder name strings.
    ///
    /// # Arguments
    /// * `personal_list` - Updated Personal Folder summaries.
    /// * `shared_list` - Updated Shared Folder summaries.
    /// * `deleted_personal_folder_id` - Optional deleted Personal Folder UUID to unfile immediately.
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `()` after refreshing folder maps, affected item search tokens, and epoch stamps.
    pub(crate) fn sync_folders(
        &mut self,
        personal_list: &[PersonalFolderSummary],
        shared_list: &[SharedFolderSummary],
        deleted_personal_folder_id: Option<Uuid>,
        next_mutation_epoch: u64,
        sqlite_data_version: i64,
    ) {
        self.filtered_cache = None;
        let next_personal: BTreeMap<Uuid, String> = personal_list
            .iter()
            .map(|pf| (pf.folder_id, pf.name.clone()))
            .collect();
        let next_shared: BTreeMap<Uuid, String> = shared_list
            .iter()
            .map(|sf| (sf.folder_id, sf.name.clone()))
            .collect();
        let mut old_personal = std::mem::replace(&mut self.personal_folders, next_personal);
        let mut old_shared = std::mem::replace(&mut self.shared_folders, next_shared);

        if let Some(deleted_pfid) = deleted_personal_folder_id {
            self.by_personal_folder.remove(&deleted_pfid);
        }
        self.by_personal_folder
            .retain(|pfid, _| self.personal_folders.contains_key(pfid));

        let only_added_folders = deleted_personal_folder_id.is_none()
            && old_personal
                .iter()
                .all(|(id, name)| self.personal_folders.get(id) == Some(name))
            && old_shared
                .iter()
                .all(|(id, name)| self.shared_folders.get(id) == Some(name));

        if !only_added_folders {
            for entry in &mut self.entries {
                let prev_pfid = entry.summary.personal_folder_id;
                if let Some(pfid) = prev_pfid
                    && !self.personal_folders.contains_key(&pfid)
                {
                    entry.summary.personal_folder_id = None;
                }
                let prev_personal_name = prev_pfid.and_then(|pfid| old_personal.get(&pfid));
                let next_personal_name = entry
                    .summary
                    .personal_folder_id
                    .and_then(|pfid| self.personal_folders.get(&pfid));
                let prev_shared_name = entry.summary.folder_id.and_then(|fid| old_shared.get(&fid));
                let next_shared_name = entry
                    .summary
                    .folder_id
                    .and_then(|fid| self.shared_folders.get(&fid));
                let needs_rebuild = entry.summary.personal_folder_id != prev_pfid
                    || prev_personal_name != next_personal_name
                    || prev_shared_name != next_shared_name;
                if needs_rebuild {
                    let summary_clone = entry.summary.clone();
                    let labels = entry.outgoing_link_labels.clone();
                    *entry = IndexedEntry::build(
                        summary_clone,
                        labels,
                        &self.personal_folders,
                        &self.shared_folders,
                    );
                }
            }
        }
        for name in old_personal.values_mut() {
            name.zeroize();
        }
        for name in old_shared.values_mut() {
            name.zeroize();
        }
        self.mutation_epoch = next_mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Clones all indexed item summaries matching `folder_id` after verifying in `O(N)` without
    /// allocations that the result count (`<= 131_072`) and estimated JSON footprint (`<= 90 MiB`)
    /// fit safely inside a single `128 MiB` Base64-AEAD IPC frame.
    ///
    /// # Arguments
    /// * `folder_id` - Optional Shared Folder UUID (`None` returns summaries across all folders).
    ///
    /// # Returns
    /// * `Ok(Vec<ItemSummaryView>)` matching `folder_id`, or `Err(VaultError::Crypto)` directing
    ///   callers to paged `QueryItems` when single-frame capacity would be exceeded.
    pub(crate) fn list_all_bounded(
        &self,
        folder_id: Option<Uuid>,
    ) -> Result<Vec<ItemSummaryView>, VaultError> {
        let mut matched_count = 0usize;
        let mut estimated_bytes = 64usize;
        for entry in &self.entries {
            if !folder_id.is_none_or(|target| entry.summary.folder_id == Some(target)) {
                continue;
            }
            matched_count = matched_count.saturating_add(1);
            estimated_bytes =
                estimated_bytes.saturating_add(estimate_summary_json_bytes(&entry.summary));
            if matched_count > MAX_LIST_ITEMS_SINGLE_FRAME_COUNT
                || estimated_bytes > MAX_LIST_ITEMS_ESTIMATED_JSON_BYTES
            {
                return Err(VaultError::Crypto(
                    "vault item count exceeds single-frame ListItems IPC limit; use paged QueryItems",
                ));
            }
        }
        let mut out = Vec::with_capacity(matched_count);
        for entry in &self.entries {
            if folder_id.is_none_or(|target| entry.summary.folder_id == Some(target)) {
                out.push(entry.summary.clone());
            }
        }
        Ok(out)
    }

    /// Reports in unit tests whether `self.filtered_cache` currently holds a live filtered permutation.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `true` if `self.filtered_cache` is populated; `false` otherwise.
    #[cfg(test)]
    pub(crate) fn has_filtered_cache(&self) -> bool {
        self.filtered_cache.is_some()
    }

    /// Projects non-secret [`ItemSummary`] headers from the in-memory index so full-vault exports
    /// can build deterministic item/folder groupings without re-scanning `vault_items`.
    ///
    /// # Arguments
    /// * `include_trashed` - Whether trashed items should be included in the exported summary list.
    ///
    /// # Returns
    /// * `Vec<ItemSummary>` carrying item UUIDs, titles, folder assignments, and trash timestamps.
    pub(crate) fn export_core_summaries(&self, include_trashed: bool) -> Vec<ItemSummary> {
        let cap = if include_trashed {
            self.entries.len()
        } else {
            self.active_count
        };
        let mut out = Vec::with_capacity(cap);
        for entry in &self.entries {
            if !include_trashed && entry.summary.trashed_at_unix.is_some() {
                continue;
            }
            out.push(ItemSummary {
                id: entry.summary.id,
                revision: entry.summary.revision,
                title: entry.summary.title.clone(),
                username: String::new(),
                item_type: entry.summary.item_type,
                subtitle: String::new(),
                has_totp: entry.summary.has_totp,
                require_step_up: entry.summary.require_step_up,
                has_password: entry.summary.has_password,
                favorite: entry.summary.favorite,
                personal_folder_id: entry.summary.personal_folder_id,
                tags: Vec::new(),
                url: None,
                additional_urls: Vec::new(),
                updated_at_unix: entry.summary.updated_at_unix,
                folder_id: entry.summary.folder_id,
                attachment_count: entry.summary.attachment_count,
                attachment_bytes: entry.summary.attachment_bytes,
                total_size_bytes: entry.summary.total_size_bytes,
                expires_at_unix: entry.summary.expires_at_unix,
                custom_field_labels: Vec::new(),
                trashed_at_unix: entry.summary.trashed_at_unix,
                linked_item_ids: Vec::new(),
                linked_item_labels: Vec::new(),
                ssh_public_key_blob_base64: None,
                ssh_fingerprint: None,
                ssh_agent_enabled: entry.summary.ssh_agent_enabled,
                has_passkey: entry.summary.has_passkey,
                passkey_rp_id: entry.summary.passkey_rp_id.clone(),
                passkey_credential_id_b64url: entry.summary.passkey_credential_id_b64url.clone(),
                passkey_user_name: entry.summary.passkey_user_name.clone(),
                passkey_user_handle_b64url: None,
            });
        }
        out
    }

    /// Resolves a batch of deduplicated item UUIDs into [`ItemSummaryView`]s in request order, silently skipping missing IDs.
    ///
    /// # Arguments
    /// * `ids` - Slice of requested item UUIDs.
    ///
    /// # Returns
    /// * `Vec<ItemSummaryView>` for every distinct UUID found in the index.
    pub(crate) fn get_summaries(&self, ids: &[Uuid]) -> Vec<ItemSummaryView> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::with_capacity(ids.len().min(self.entries.len()));
        for id in ids {
            if !seen.insert(*id) {
                continue;
            }
            if let Some(&idx) = self.index_by_id.get(id)
                && let Some(entry) = self.entries.get(idx)
            {
                out.push(entry.summary.clone());
            }
        }
        out
    }

    /// Resolves outgoing `ItemLink` edges and incoming backlinks for `item_id` up to [`MAX_LINKED_ITEMS_RETURNED`].
    ///
    /// # Arguments
    /// * `item_id` - Source item UUID being inspected in the Detail Inspector.
    ///
    /// # Returns
    /// * `Ok(Vec<LinkedItemEdgeView>)` with outgoing edges followed by incoming backlink edges, or `Err(VaultError::ItemNotFound)` if `item_id` does not exist.
    pub(crate) fn get_linked_items(
        &self,
        item_id: &Uuid,
    ) -> Result<Vec<LinkedItemEdgeView>, VaultError> {
        let &source_idx = self
            .index_by_id
            .get(item_id)
            .ok_or(VaultError::ItemNotFound(*item_id))?;
        let source_entry = self
            .entries
            .get(source_idx)
            .ok_or(VaultError::ItemNotFound(*item_id))?;
        let mut links = Vec::new();
        for (pos, target_id) in source_entry.summary.linked_item_ids.iter().enumerate() {
            if links.len() >= MAX_LINKED_ITEMS_RETURNED {
                break;
            }
            if let Some(&idx) = self.index_by_id.get(target_id)
                && let Some(entry) = self.entries.get(idx)
            {
                let label = source_entry
                    .outgoing_link_labels
                    .get(pos)
                    .filter(|s| !s.trim().is_empty())
                    .cloned()
                    .unwrap_or_else(|| "Linked item".to_owned());
                links.push(LinkedItemEdgeView {
                    label,
                    incoming: false,
                    item: entry.summary.clone(),
                });
            }
        }
        if links.len() < MAX_LINKED_ITEMS_RETURNED
            && let Some(sources) = self.incoming_links.get(item_id)
        {
            for source_id in sources {
                if links.len() >= MAX_LINKED_ITEMS_RETURNED {
                    break;
                }
                if let Some(&idx) = self.index_by_id.get(source_id)
                    && let Some(entry) = self.entries.get(idx)
                {
                    links.push(LinkedItemEdgeView {
                        label: "Linked from".to_owned(),
                        incoming: true,
                        item: entry.summary.clone(),
                    });
                }
            }
        }
        Ok(links)
    }

    /// Ranks active, non-trashed, non-expired [`ItemType::Login`] entries against `origin` across
    /// both primary `summary.url` and `summary.additional_urls` (`CustomFieldKind::Url`) in `0`
    /// SQLite decryptions and zero per-entry heap allocations using the warm in-memory
    /// [`VaultSummaryIndex`].
    ///
    /// # Arguments
    /// * `origin` - Validated HTTPS, loopback HTTP, or signed Android request origin.
    /// * `search_query` - Optional conjunctive whitespace-tokenized filter matched case-insensitively against title, username, subtitle, primary/additional URLs, or tags.
    /// * `now_unix` - Current Unix timestamp in seconds for excluding expired credentials.
    /// * `limit` - Maximum candidates to return (clamped to `1..=MAX_AUTOFILL_CANDIDATES`).
    ///
    /// # Returns
    /// * `Vec<BrowserAutofillCandidateView>` ordered by `(match_rank desc, favorite desc, updated_at desc, natural title asc, id asc)`.
    pub(crate) fn autofill_candidates(
        &self,
        origin: &coyote_vault_core::autofill::ParsedAutofillOrigin,
        search_query: Option<&str>,
        now_unix: i64,
        limit: usize,
    ) -> Vec<BrowserAutofillCandidateView> {
        use coyote_vault_core::autofill::{
            AutofillMatchRank, ParsedAutofillOrigin, match_stored_url_against_origin,
            registrable_domain,
        };

        let capped_limit = limit.clamp(1, MAX_AUTOFILL_CANDIDATES);
        let query_tokens: Vec<Zeroizing<String>> = search_query
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(|q| {
                q.split_whitespace()
                    .filter(|tok| !tok.is_empty())
                    .map(|tok| Zeroizing::new(tok.to_lowercase()))
                    .collect()
            })
            .unwrap_or_default();

        let web_reg_domain: Option<&str> = match origin {
            ParsedAutofillOrigin::Web { host, .. } => registrable_domain(host),
            ParsedAutofillOrigin::AndroidApp { .. } => None,
        };

        let mut ranked: Vec<(AutofillMatchRank, usize)> = Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            let summary = &entry.summary;
            if summary.item_type != ItemType::Login
                || summary.trashed_at_unix.is_some()
                || summary.expires_at_unix.is_some_and(|exp| exp <= now_unix)
            {
                continue;
            }
            let has_primary_url = summary.url.as_deref().is_some_and(|u| !u.trim().is_empty());
            if !has_primary_url && summary.additional_urls.is_empty() {
                continue;
            }
            // Zero-allocation pre-filter over `norm_blob` spans so 100,000-item scans skip
            // non-matching domains without parsing URLs or allocating heap strings.
            match origin {
                ParsedAutofillOrigin::Web { host: req_host, .. } => {
                    let hosts_lower = entry.span_str(entry.host_span);
                    let any_host_ok = hosts_lower.split('\n').any(|entry_host| {
                        if entry_host.is_empty() {
                            return false;
                        }
                        if let Some(reg_dom) = web_reg_domain {
                            entry_host == reg_dom
                                || entry_host
                                    .strip_suffix(reg_dom)
                                    .is_some_and(|prefix| prefix.ends_with('.'))
                        } else if req_host.starts_with('[') {
                            entry_host.contains(':')
                        } else {
                            entry_host == req_host.as_str()
                        }
                    });
                    if !any_host_ok {
                        continue;
                    }
                }
                ParsedAutofillOrigin::AndroidApp { .. } => {
                    let urls_lower = entry.span_str(entry.url_span);
                    if !urls_lower
                        .split('\n')
                        .any(|u| u.trim_start().starts_with("android://"))
                    {
                        continue;
                    }
                }
            }
            let mut best_rank: Option<AutofillMatchRank> = None;
            if let Some(primary) = summary.url.as_deref()
                && let Some(rank) = match_stored_url_against_origin(primary, origin)
            {
                best_rank = Some(rank);
            }
            for extra in &summary.additional_urls {
                if let Some(rank) = match_stored_url_against_origin(extra, origin) {
                    best_rank = Some(best_rank.map_or(rank, |prev| prev.max(rank)));
                }
            }
            let Some(rank) = best_rank else {
                continue;
            };
            if !query_tokens.is_empty() {
                let title_lower = entry.span_str(entry.title_span);
                let username_lower = entry.span_str(entry.username_span);
                let subtitle_lower = entry.span_str(entry.subtitle_span);
                let urls_lower = entry.span_str(entry.url_span);
                let tags_lower = entry.span_str(entry.tags_span);
                let all_tokens_match = query_tokens.iter().all(|tok| {
                    let t = tok.as_str();
                    title_lower.contains(t)
                        || username_lower.contains(t)
                        || subtitle_lower.contains(t)
                        || urls_lower.contains(t)
                        || tags_lower.contains(t)
                });
                if !all_tokens_match {
                    continue;
                }
            }
            ranked.push((rank, idx));
        }

        let compare_candidates =
            |&(rank_a, idx_a): &(AutofillMatchRank, usize),
             &(rank_b, idx_b): &(AutofillMatchRank, usize)| {
                rank_b.cmp(&rank_a).then_with(|| {
                    match (self.entries.get(idx_a), self.entries.get(idx_b)) {
                        (Some(a), Some(b)) => b
                            .summary
                            .favorite
                            .cmp(&a.summary.favorite)
                            .then_with(|| b.summary.updated_at_unix.cmp(&a.summary.updated_at_unix))
                            .then_with(|| {
                                natural_case_insensitive_cmp(&a.summary.title, &b.summary.title)
                            })
                            .then_with(|| a.summary.id.cmp(&b.summary.id)),
                        _ => idx_a.cmp(&idx_b),
                    }
                })
            };

        if ranked.len() > capped_limit {
            let _ = ranked.select_nth_unstable_by(capped_limit - 1, compare_candidates);
            ranked.truncate(capped_limit);
        }
        ranked.sort_unstable_by(compare_candidates);

        let mut out = Vec::with_capacity(ranked.len().min(capped_limit));
        for (rank, idx) in ranked.into_iter().take(capped_limit) {
            let Some(entry) = self.entries.get(idx) else {
                continue;
            };
            let rank_str = match rank {
                AutofillMatchRank::ExactOrigin => "exact_origin",
                AutofillMatchRank::Subdomain => "subdomain",
                AutofillMatchRank::RegistrableDomain => "registrable_domain",
            };
            out.push(BrowserAutofillCandidateView {
                item_id: entry.summary.id,
                title: entry.summary.title.clone(),
                username: entry.summary.username.clone(),
                subtitle: entry.summary.subtitle.clone(),
                url: entry.summary.url.clone(),
                has_password: entry.summary.has_password,
                has_totp: entry.summary.has_totp,
                require_step_up: entry.summary.require_step_up,
                favorite: entry.summary.favorite,
                match_rank: rank_str.to_owned(),
            });
        }
        out
    }

    /// Computes or reuses the cached entry-index permutation ordered by `sort_mode`.
    ///
    /// # Arguments
    /// * `sort_mode` - Requested [`SortMode`] for the current query.
    ///
    /// # Returns
    /// * Slice `&[usize]` of indices into `self.entries` ordered according to `sort_mode`.
    fn ensure_sorted_indices(&mut self, sort_mode: SortMode) -> &[usize] {
        let cache_matches = self
            .cached_sort
            .as_ref()
            .is_some_and(|(cached_mode, indices)| {
                *cached_mode == sort_mode && indices.len() == self.entries.len()
            });
        if !cache_matches {
            let mut indices: Vec<usize> = (0..self.entries.len()).collect();
            let entries = &self.entries;
            indices.sort_by(
                |&l_idx, &r_idx| match (entries.get(l_idx), entries.get(r_idx)) {
                    (Some(left), Some(right)) => compare_entries_for_sort(left, right, sort_mode),
                    _ => l_idx.cmp(&r_idx),
                },
            );
            self.cached_sort = Some((sort_mode, indices));
        }
        self.cached_sort
            .as_ref()
            .map(|(_, indices)| indices.as_slice())
            .unwrap_or(&[])
    }

    /// Snapshots active, favorite, trash, category, Personal Folder, and naturally sorted tag counts for the sidebar.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * [`SidebarMetricsView`] populated from incremental counters and `sorted_tags_cache`.
    fn build_sidebar_metrics(&mut self) -> SidebarMetricsView {
        if self.sorted_tags_cache.is_none() {
            let mut tags = self
                .tag_counts
                .iter()
                .map(|(tag, &count)| TagCountView {
                    tag: tag.clone(),
                    count,
                })
                .collect::<Vec<_>>();
            tags.sort_by(|left, right| natural_case_insensitive_cmp(&left.tag, &right.tag));
            self.sorted_tags_cache = Some(tags);
        }
        SidebarMetricsView {
            active_count: self.active_count,
            favorite_count: self.favorite_count,
            trash_count: self.trash_count,
            by_category: self
                .by_category
                .iter()
                .map(|(&item_type, &count)| CategoryCountView { item_type, count })
                .collect(),
            by_personal_folder: self
                .by_personal_folder
                .iter()
                .map(|(&folder_id, &count)| PersonalFolderCountView { folder_id, count })
                .collect(),
            sorted_tags: self.sorted_tags_cache.clone().unwrap_or_default(),
        }
    }

    /// Executes a scoped, filtered, ranked/sorted, and paginated item summary query with adjacent-selection resolution.
    ///
    /// # Arguments
    /// * `params` - [`ItemQueryParams`] specifying scope, search query, sort order, offset/limit, selection UUID, and sidebar metrics flag.
    ///
    /// # Returns
    /// * [`ItemQueryPageView`] containing the requested viewport slice, total counts, adjacent item IDs, and optional sidebar metrics.
    pub(crate) fn query(&mut self, params: &ItemQueryParams) -> ItemQueryPageView {
        let want_trash = matches!(params.scope, ItemQueryScope::Trash);
        let sort_mode = SortMode::parse(&params.sort_by, want_trash);
        let sidebar_metrics = params
            .include_sidebar_metrics
            .then(|| self.build_sidebar_metrics());
        let active_count = self.active_count;
        let trash_count = self.trash_count;
        let total_items = self.entries.len();
        let scope_total = if want_trash {
            trash_count
        } else {
            active_count
        };

        let now_unix = if params.now_unix > 0 {
            params.now_unix
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0))
        };
        let parsed = parse_search_query(&params.search_query);
        let limit = if params.limit == 0 {
            DEFAULT_QUERY_ITEMS_LIMIT
        } else {
            params.limit.min(MAX_QUERY_ITEMS_LIMIT)
        };

        if !parsed.has_query {
            let cache_hit = self
                .filtered_cache
                .as_ref()
                .is_some_and(|cache| cache.matches(params, sort_mode, now_unix, total_items));
            if !cache_hit {
                let _ = self.ensure_sorted_indices(sort_mode);
                let ordered_copy = self
                    .cached_sort
                    .as_ref()
                    .map(|(_, v)| v.as_slice())
                    .unwrap_or(&[]);
                let first_active_item_id = ordered_copy.iter().find_map(|&idx| {
                    let entry = self.entries.get(idx)?;
                    entry
                        .summary
                        .trashed_at_unix
                        .is_none()
                        .then_some(entry.summary.id)
                });
                let mut matched = Vec::new();
                let mut pos_by_entry_idx = vec![u32::MAX; total_items];
                let mut max_expired_at: Option<i64> = None;
                let mut min_future_expiry: Option<i64> = None;

                for &idx in ordered_copy {
                    let Some(entry) = self.entries.get(idx) else {
                        continue;
                    };
                    let item = &entry.summary;
                    if want_trash != item.trashed_at_unix.is_some() {
                        continue;
                    }
                    let in_scope = match &params.scope {
                        ItemQueryScope::All | ItemQueryScope::Trash => true,
                        ItemQueryScope::Favorites => item.favorite,
                        ItemQueryScope::Category { item_type } => item.item_type == *item_type,
                        ItemQueryScope::Personal { folder_id } => {
                            item.personal_folder_id == Some(*folder_id)
                        }
                        ItemQueryScope::Shared { folder_id } => item.folder_id == Some(*folder_id),
                        ItemQueryScope::Tag { tag } => {
                            item.tags.iter().any(|candidate| candidate == tag)
                        }
                    };
                    if !in_scope {
                        continue;
                    }
                    if params.require_favorites && !item.favorite {
                        continue;
                    }
                    if params.require_totp && !item.has_totp {
                        continue;
                    }
                    if params.require_files && item.attachment_count == 0 {
                        continue;
                    }
                    if params.exclude_expired
                        && let Some(expires_at) = item.expires_at_unix
                    {
                        if expires_at <= now_unix {
                            max_expired_at =
                                Some(max_expired_at.map_or(expires_at, |cur| cur.max(expires_at)));
                            continue;
                        }
                        min_future_expiry =
                            Some(min_future_expiry.map_or(expires_at, |cur| cur.min(expires_at)));
                    }
                    let pos = matched.len();
                    if let Some(slot) = pos_by_entry_idx.get_mut(idx) {
                        *slot = u32::try_from(pos).unwrap_or(u32::MAX);
                    }
                    matched.push(idx);
                }

                self.filtered_cache = Some(FilteredOrderCache {
                    scope: params.scope.clone(),
                    sort_mode,
                    require_favorites: params.require_favorites,
                    require_totp: params.require_totp,
                    require_files: params.require_files,
                    exclude_expired: params.exclude_expired,
                    max_expired_at,
                    min_future_expiry,
                    first_active_item_id,
                    matched_indices: matched,
                    pos_by_entry_idx,
                });
            }

            let Some(cache) = self.filtered_cache.as_ref() else {
                return ItemQueryPageView::default();
            };
            let total_matched = cache.matched_indices.len();
            let first_active_item_id = cache.first_active_item_id;
            let mut selected_index = None;
            let mut prev_item_id = None;
            let mut next_item_id = None;
            if let Some(target_id) = params.selected_id
                && let Some(&target_entry_idx) = self.index_by_id.get(&target_id)
                && let Some(&raw_pos) = cache.pos_by_entry_idx.get(target_entry_idx)
                && raw_pos != u32::MAX
            {
                let pos = usize::try_from(raw_pos).unwrap_or(0);
                selected_index = Some(pos);
                if let Some(prev_pos) = pos.checked_sub(1)
                    && let Some(&prev_entry_idx) = cache.matched_indices.get(prev_pos)
                    && let Some(prev_entry) = self.entries.get(prev_entry_idx)
                {
                    prev_item_id = Some(prev_entry.summary.id);
                }
                if let Some(&next_entry_idx) = cache.matched_indices.get(pos.saturating_add(1))
                    && let Some(next_entry) = self.entries.get(next_entry_idx)
                {
                    next_item_id = Some(next_entry.summary.id);
                }
            }

            let clamped_offset = params.offset.min(total_matched);
            let end = clamped_offset.saturating_add(limit).min(total_matched);
            let slice = cache
                .matched_indices
                .get(clamped_offset..end)
                .unwrap_or_default();
            let mut page_items = Vec::with_capacity(slice.len());
            for &entry_idx in slice {
                if let Some(entry) = self.entries.get(entry_idx) {
                    page_items.push(entry.summary.clone());
                }
            }

            return ItemQueryPageView {
                items: page_items,
                offset: clamped_offset,
                total_matched,
                scope_total,
                total_items,
                selected_index,
                prev_item_id,
                next_item_id,
                first_active_item_id,
                sidebar_metrics,
            };
        }

        let _ = self.ensure_sorted_indices(sort_mode);
        let ordered_copy = self
            .cached_sort
            .as_ref()
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[]);

        let first_active_item_id = ordered_copy.iter().find_map(|&idx| {
            let entry = self.entries.get(idx)?;
            entry
                .summary
                .trashed_at_unix
                .is_none()
                .then_some(entry.summary.id)
        });

        let mut scored: Vec<(usize, i32, usize)> = Vec::new();
        let mut selected_tuple: Option<(usize, i32, usize)> = None;
        for (order_rank, &idx) in ordered_copy.iter().enumerate() {
            let Some(entry) = self.entries.get(idx) else {
                continue;
            };
            let item = &entry.summary;
            if want_trash != item.trashed_at_unix.is_some() {
                continue;
            }
            let in_scope = match &params.scope {
                ItemQueryScope::All | ItemQueryScope::Trash => true,
                ItemQueryScope::Favorites => item.favorite,
                ItemQueryScope::Category { item_type } => item.item_type == *item_type,
                ItemQueryScope::Personal { folder_id } => {
                    item.personal_folder_id == Some(*folder_id)
                }
                ItemQueryScope::Shared { folder_id } => item.folder_id == Some(*folder_id),
                ItemQueryScope::Tag { tag } => item.tags.iter().any(|candidate| candidate == tag),
            };
            if !in_scope {
                continue;
            }
            if params.require_favorites && !item.favorite {
                continue;
            }
            if params.require_totp && !item.has_totp {
                continue;
            }
            if params.require_files && item.attachment_count == 0 {
                continue;
            }
            if let Some(score) = score_entry(entry, &parsed, now_unix, params.exclude_expired) {
                let tuple = (idx, score, order_rank);
                if params.selected_id == Some(item.id) {
                    selected_tuple = Some(tuple);
                }
                scored.push(tuple);
            }
        }

        let total_matched = scored.len();
        let mut selected_index = None;
        let mut prev_item_id = None;
        let mut next_item_id = None;
        if let Some(sel) = selected_tuple {
            let mut rank = 0usize;
            let mut best_prev: Option<(usize, i32, usize)> = None;
            let mut best_next: Option<(usize, i32, usize)> = None;
            for candidate in &scored {
                match compare_scored_tuples(candidate, &sel) {
                    Ordering::Less => {
                        rank = rank.saturating_add(1);
                        if best_prev.is_none_or(|prev| {
                            compare_scored_tuples(candidate, &prev) == Ordering::Greater
                        }) {
                            best_prev = Some(*candidate);
                        }
                    }
                    Ordering::Greater => {
                        if best_next.is_none_or(|next| {
                            compare_scored_tuples(candidate, &next) == Ordering::Less
                        }) {
                            best_next = Some(*candidate);
                        }
                    }
                    Ordering::Equal => {}
                }
            }
            selected_index = Some(rank);
            prev_item_id = best_prev
                .and_then(|(e_idx, _, _)| self.entries.get(e_idx))
                .map(|entry| entry.summary.id);
            next_item_id = best_next
                .and_then(|(e_idx, _, _)| self.entries.get(e_idx))
                .map(|entry| entry.summary.id);
        }

        let clamped_offset = params.offset.min(total_matched);
        let end = clamped_offset.saturating_add(limit).min(total_matched);
        if end > 0 {
            if scored.len() > end {
                let _ = scored.select_nth_unstable_by(end - 1, compare_scored_tuples);
            }
            if let Some(prefix_slice) = scored.get_mut(..end) {
                if clamped_offset > 0 && clamped_offset < prefix_slice.len() {
                    let _ =
                        prefix_slice.select_nth_unstable_by(clamped_offset, compare_scored_tuples);
                }
                if let Some(window_slice) = prefix_slice.get_mut(clamped_offset..) {
                    window_slice.sort_unstable_by(compare_scored_tuples);
                }
            }
        }
        let slice = scored.get(clamped_offset..end).unwrap_or_default();
        let mut page_items = Vec::with_capacity(slice.len());
        for &(entry_idx, _, _) in slice {
            if let Some(entry) = self.entries.get(entry_idx) {
                page_items.push(entry.summary.clone());
            }
        }

        ItemQueryPageView {
            items: page_items,
            offset: clamped_offset,
            total_matched,
            scope_total,
            total_items,
            selected_index,
            prev_item_id,
            next_item_id,
            first_active_item_id,
            sidebar_metrics,
        }
    }

    /// Lists all active, non-trashed SSH key items opted into `ssh-agent` directly from the
    /// in-memory `VaultSummaryIndex` (`0` SQLite decrypts).
    ///
    /// # Arguments
    /// * `&self` - Unlocked summary index.
    ///
    /// # Returns
    /// Non-secret [`coyote_vault_core::ssh::SshAgentIdentity`] entries ready for `SSH_AGENT_IDENTITIES_ANSWER`.
    pub fn list_ssh_agent_identities(&self) -> Vec<coyote_vault_core::ssh::SshAgentIdentity> {
        crate::ssh_agent::identities_from_summary_iter(self.entries.iter().filter_map(|entry| {
            let s = &entry.summary;
            if s.trashed_at_unix.is_none() && s.item_type == ItemType::SshKey && s.ssh_agent_enabled
            {
                s.ssh_public_key_blob_base64
                    .as_deref()
                    .map(|blob| (blob, s.title.as_str()))
            } else {
                None
            }
        }))
    }

    /// Locates an active, non-trashed `ssh-agent`-enabled SSH key item matching `target_blob`
    /// in constant time directly inside `VaultSummaryIndex` (`0` SQLite decrypts).
    ///
    /// # Arguments
    /// * `&self` - Unlocked summary index.
    /// * `target_blob` - Raw OpenSSH binary public-key blob from `SSH_AGENTC_SIGN_REQUEST`.
    ///
    /// # Returns
    /// `Some((item_id, require_step_up))` on exact constant-time match, or `None`.
    pub fn find_ssh_agent_key_by_blob(&self, target_blob: &[u8]) -> Option<(Uuid, bool)> {
        let mut matched: Option<(Uuid, bool)> = None;
        for entry in &self.entries {
            let s = &entry.summary;
            if s.trashed_at_unix.is_none()
                && s.item_type == ItemType::SshKey
                && s.ssh_agent_enabled
                && let Some(ref blob_b64) = s.ssh_public_key_blob_base64
                && crate::ssh_agent::summary_blob_matches(blob_b64, target_blob)
            {
                matched = Some(match matched {
                    Some((id, req)) => {
                        if !req && s.require_step_up {
                            (s.id, true)
                        } else {
                            (id, req)
                        }
                    }
                    None => (s.id, s.require_step_up),
                });
            }
        }
        matched
    }

    /// Matches non-trashed `Login` passkey credentials authorized for `request_origin` and
    /// `rp_id` in `0` SQLite decrypts.
    ///
    /// # Arguments
    /// * `&self` - Unlocked summary index.
    /// * `request_origin` - Verified caller web origin.
    /// * `rp_id` - Optional Relying Party ID (defaults to `request_origin.web_host()`).
    /// * `allow_credential_ids` - Optional WebAuthn `allowCredentials` filter list (empty = any).
    ///
    /// # Returns
    /// `(effective_rp_id, candidates)` verified via `verify_rp_id_for_origin`.
    pub fn match_passkey_candidates(
        &self,
        request_origin: &coyote_vault_core::autofill::ParsedAutofillOrigin,
        rp_id: Option<&str>,
        allow_credential_ids: &[String],
    ) -> Result<
        (String, Vec<crate::protocol::BrowserPasskeyCandidateView>),
        coyote_vault_core::VaultError,
    > {
        let raw_rp = match rp_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(v) => v,
            None => request_origin
                .web_host()
                .ok_or(coyote_vault_core::VaultError::Serialization)?,
        };
        let effective_rp =
            coyote_vault_core::passkey::verify_rp_id_for_origin(raw_rp, request_origin)?;
        let mut out = Vec::new();
        for entry in &self.entries {
            let s = &entry.summary;
            if s.trashed_at_unix.is_some() || s.item_type != ItemType::Login || !s.has_passkey {
                continue;
            }
            let (Some(cred_rp), Some(cred_id)) = (
                s.passkey_rp_id.as_deref(),
                s.passkey_credential_id_b64url.as_deref(),
            ) else {
                continue;
            };
            if cred_rp != effective_rp {
                continue;
            }
            if !allow_credential_ids.is_empty()
                && !allow_credential_ids
                    .iter()
                    .any(|allowed| allowed == cred_id)
            {
                continue;
            }
            out.push(crate::protocol::BrowserPasskeyCandidateView {
                item_id: s.id,
                title: s.title.clone(),
                username: s.username.clone(),
                rp_id: cred_rp.to_owned(),
                credential_id_b64url: cred_id.to_owned(),
                user_name: s.passkey_user_name.clone().unwrap_or_default(),
                require_step_up: s.require_step_up,
            });
            if out.len() >= MAX_AUTOFILL_CANDIDATES {
                break;
            }
        }
        Ok((effective_rp, out))
    }

    /// Collects all non-trashed `Login` item UUIDs holding a passkey for `rp_id` without the
    /// `MAX_AUTOFILL_CANDIDATES` picker cap, and reports whether any matches `exclude_credential_ids`.
    ///
    /// Runs in `0` SQLite decrypts so `create_passkey` checks `excludeCredentials` completeness and
    /// locates candidate items for exact `user_handle_b64url` upsert matching even past 64 keys.
    ///
    /// # Arguments
    /// * `&self` - Unlocked summary index.
    /// * `rp_id` - Canonical Relying Party ID already validated against caller origin.
    /// * `exclude_credential_ids` - Optional WebAuthn `excludeCredentials` Base64URL ID list.
    ///
    /// # Returns
    /// `(excluded_hit, item_ids)` across the full index without picker truncation.
    pub fn collect_passkey_item_ids_for_rp(
        &self,
        rp_id: &str,
        exclude_credential_ids: &[String],
    ) -> (bool, Vec<Uuid>) {
        let mut excluded_hit = false;
        let mut ids = Vec::new();
        for entry in &self.entries {
            let s = &entry.summary;
            if s.trashed_at_unix.is_some()
                || s.item_type != ItemType::Login
                || !s.has_passkey
                || s.passkey_rp_id.as_deref() != Some(rp_id)
            {
                continue;
            }
            if !exclude_credential_ids.is_empty()
                && let Some(cid) = s.passkey_credential_id_b64url.as_deref()
                && exclude_credential_ids.iter().any(|ex| ex == cid)
            {
                excluded_hit = true;
            }
            ids.push(s.id);
        }
        (excluded_hit, ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_summary(id_num: u128, title: &str, url: Option<&str>, fav: bool) -> ItemSummary {
        ItemSummary {
            id: Uuid::from_u128(id_num),
            revision: 1,
            title: title.to_owned(),
            username: format!("user{id_num}@example.org"),
            item_type: ItemType::Login,
            subtitle: format!("user{id_num}@example.org"),
            has_totp: id_num.is_multiple_of(2),
            require_step_up: false,
            has_password: true,
            favorite: fav,
            personal_folder_id: None,
            tags: vec!["ops".into()],
            url: url.map(str::to_owned),
            additional_urls: Vec::new(),
            updated_at_unix: 1_700_000_000 + i64::try_from(id_num).unwrap_or(0),
            trashed_at_unix: None,
            linked_item_ids: Vec::new(),
            linked_item_labels: Vec::new(),
            ssh_public_key_blob_base64: None,
            ssh_fingerprint: None,
            ssh_agent_enabled: false,
            has_passkey: false,
            passkey_rp_id: None,
            passkey_credential_id_b64url: None,
            passkey_user_name: None,
            passkey_user_handle_b64url: None,
            folder_id: None,
            attachment_count: 0,
            attachment_bytes: 0,
            total_size_bytes: 640,
            expires_at_unix: None,
            custom_field_labels: vec!["Environment".into()],
        }
    }

    #[test]
    fn natural_sort_paging_search_and_incremental_upsert_are_exact() {
        let items = vec![
            sample_summary(10, "Runbook #10", Some("https://ops.github.com"), false),
            sample_summary(2, "Runbook #2", Some("https://github.com/org"), true),
            sample_summary(1, "Runbook #1", Some("https://gitlab.com"), false),
        ];
        let mut index = VaultSummaryIndex::from_parts(items, &[], &[], 1, 7);
        assert!(index.is_fresh(1, 7));

        let mut params = ItemQueryParams::default();
        params.scope = ItemQueryScope::All;
        params.sort_by = "title_asc".into();
        params.limit = 2;
        params.offset = 0;
        params.selected_id = Some(Uuid::from_u128(2));
        params.include_sidebar_metrics = true;
        let page = index.query(&params);
        assert_eq!(page.total_matched, 3);
        assert_eq!(page.items.len(), 2);
        assert_eq!(page.items[0].title, "Runbook #1");
        assert_eq!(page.items[1].title, "Runbook #2");
        assert_eq!(page.selected_index, Some(1));
        assert_eq!(page.prev_item_id, Some(Uuid::from_u128(1)));
        assert_eq!(page.next_item_id, Some(Uuid::from_u128(10)));
        let metrics = page.sidebar_metrics.as_ref().unwrap();
        assert_eq!(metrics.active_count, 3);
        assert_eq!(metrics.favorite_count, 1);

        // Search with `has:2fa github` must match only id=2 and id=10, ranking exact host higher.
        let mut search_params = ItemQueryParams::default();
        search_params.scope = ItemQueryScope::All;
        search_params.search_query = "has:2fa github".into();
        search_params.limit = 10;
        let search_page = index.query(&search_params);
        assert_eq!(search_page.total_matched, 2);
        assert_eq!(search_page.items[0].id, Uuid::from_u128(2));

        // Incremental O(1) trash transition updates active/trash counts immediately.
        let mut trashed = sample_summary(2, "Runbook #2", Some("https://github.com/org"), true);
        trashed.trashed_at_unix = Some(1_700_000_999);
        index.upsert_item(trashed, 2, 7);
        let mut after_params = ItemQueryParams::default();
        after_params.scope = ItemQueryScope::All;
        after_params.include_sidebar_metrics = true;
        let after_trash = index.query(&after_params);
        assert_eq!(after_trash.total_matched, 2);
        let metrics_after = after_trash.sidebar_metrics.as_ref().unwrap();
        assert_eq!(metrics_after.active_count, 2);
        assert_eq!(metrics_after.favorite_count, 0);
        assert_eq!(metrics_after.trash_count, 1);
    }

    #[test]
    fn fifty_thousand_item_paged_query_sort_search_and_upsert_are_crisp() {
        let mut items = Vec::with_capacity(50_000);
        let domains = [
            "https://github.com/org",
            "https://stripe.com/dashboard",
            "https://cloudflare.com",
            "https://acme-corp.io",
            "https://proton.me",
        ];
        for i in 0..50_000u128 {
            let domain = domains[(i as usize) % domains.len()];
            items.push(sample_summary(
                i + 1,
                &format!("Scale Credential #{i:05}"),
                Some(domain),
                i.is_multiple_of(25),
            ));
        }

        let t_build = std::time::Instant::now();
        let mut index = VaultSummaryIndex::from_parts(items, &[], &[], 1, 42);
        let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

        // First query builds cached natural sort order across 50k items + sidebar metrics
        let mut p1 = ItemQueryParams::default();
        p1.scope = ItemQueryScope::All;
        p1.sort_by = "title_asc".into();
        p1.limit = 200;
        p1.offset = 0;
        p1.include_sidebar_metrics = true;
        let t_cold_q = std::time::Instant::now();
        let first_page = index.query(&p1);
        let cold_q_ms = t_cold_q.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(first_page.total_matched, 50_000);
        assert_eq!(first_page.items.len(), 200);
        assert_eq!(
            first_page.sidebar_metrics.as_ref().unwrap().active_count,
            50_000
        );

        // Warm scroll to mid-vault offset 25,000
        p1.offset = 25_000;
        p1.include_sidebar_metrics = false;
        let t_scroll = std::time::Instant::now();
        let mid_page = index.query(&p1);
        let scroll_ms = t_scroll.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(mid_page.items.len(), 200);
        assert_eq!(mid_page.items[0].title, "Scale Credential #25000");

        // Multi-term conjunctive search across 50,000 items (`42424 proton.me`)
        let mut sq = ItemQueryParams::default();
        sq.scope = ItemQueryScope::All;
        sq.search_query = "42424 proton.me".into();
        sq.limit = 200;
        let t_search = std::time::Instant::now();
        let search_page = index.query(&sq);
        let search_ms = t_search.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(search_page.total_matched, 1);
        assert_eq!(search_page.items[0].title, "Scale Credential #42424");

        // Incremental O(1) single-item favorite toggle (preserving cached title sort!)
        let updated = sample_summary(
            42_425,
            "Scale Credential #42424",
            Some("https://proton.me"),
            true,
        );
        let t_upsert = std::time::Instant::now();
        index.upsert_item(updated, 2, 42);
        let upsert_ms = t_upsert.elapsed().as_secs_f64() * 1000.0;
        assert!(index.has_cached_sort());

        let _ = (build_ms, cold_q_ms, scroll_ms, search_ms, upsert_ms);
    }

    #[test]
    fn hundred_thousand_item_query_scroll_insert_and_cli_paged_list() {
        let mut items = Vec::with_capacity(100_005);
        let domains = [
            "https://github.com/org",
            "https://stripe.com/dashboard",
            "https://cloudflare.com",
            "https://acme-corp.io",
            "https://proton.me",
        ];
        for i in 0..100_000u128 {
            let domain = domains[(i as usize) % domains.len()];
            items.push(sample_summary(
                i + 1,
                &format!("HundredK Credential #{i:06}"),
                Some(domain),
                i.is_multiple_of(50),
            ));
        }
        for t in 0..5u128 {
            let mut trashed = sample_summary(
                200_000 + t,
                &format!("Trashed Credential #{t:02}"),
                Some("https://trash.example.org"),
                false,
            );
            trashed.trashed_at_unix = Some(1_700_500_000 + i64::try_from(t).unwrap_or(0));
            items.push(trashed);
        }

        let mut index = VaultSummaryIndex::from_parts(items, &[], &[], 1, 99);

        // 1. Cold query builds cached sort + FilteredOrderCache across 100,000 active items.
        let mut q = ItemQueryParams::default();
        q.scope = ItemQueryScope::All;
        q.sort_by = "title_asc".into();
        q.limit = 200;
        q.offset = 0;
        q.include_sidebar_metrics = true;
        let first_page = index.query(&q);
        assert_eq!(first_page.total_matched, 100_000);
        assert_eq!(first_page.total_items, 100_005);
        assert_eq!(first_page.items.len(), 200);
        assert!(index.has_cached_sort());
        let metrics = first_page.sidebar_metrics.as_ref().unwrap();
        assert_eq!(metrics.active_count, 100_000);
        assert_eq!(metrics.trash_count, 5);

        // 2. O(limit) FilteredOrderCache virtual scroll at offset 50,000 + O(1) selected_id lookup.
        q.offset = 50_000;
        q.include_sidebar_metrics = false;
        q.selected_id = Some(Uuid::from_u128(50_001));
        let mid_page = index.query(&q);
        assert_eq!(mid_page.items.len(), 200);
        assert_eq!(mid_page.items[0].title, "HundredK Credential #050000");
        assert_eq!(mid_page.selected_index, Some(50_000));
        assert_eq!(mid_page.prev_item_id, Some(Uuid::from_u128(50_000)));
        assert_eq!(mid_page.next_item_id, Some(Uuid::from_u128(50_002)));

        // 3. Broad prefix search ("https") matching all 100,000 active items via partial top-K sort.
        let mut broad = ItemQueryParams::default();
        broad.scope = ItemQueryScope::All;
        broad.search_query = "https".into();
        broad.limit = 200;
        broad.selected_id = Some(Uuid::from_u128(50_001));
        let broad_page = index.query(&broad);
        assert_eq!(broad_page.total_matched, 100_000);
        assert_eq!(broad_page.items.len(), 200);
        assert!(broad_page.selected_index.is_some());

        // 4. Incremental O(log N) new-item insert, title-relocating update, and removal keep cached_sort!
        let inserted_id = 300_001u128;
        index.upsert_item(
            sample_summary(
                inserted_id,
                "AAA First Credential",
                Some("https://first.example.org"),
                true,
            ),
            2,
            99,
        );
        assert!(
            index.has_cached_sort(),
            "inserting a new item must maintain cached_sort incrementally in O(log N)"
        );
        q.offset = 0;
        q.selected_id = None;
        let top_after_insert = index.query(&q);
        assert_eq!(top_after_insert.total_matched, 100_001);
        assert_eq!(top_after_insert.items[0].title, "AAA First Credential");

        index.upsert_item(
            sample_summary(
                inserted_id,
                "ZZZ Last Credential",
                Some("https://last.example.org"),
                true,
            ),
            3,
            99,
        );
        assert!(
            index.has_cached_sort(),
            "relocating an updated item's title must maintain cached_sort incrementally"
        );
        q.offset = 100_000;
        let tail_after_rename = index.query(&q);
        assert_eq!(tail_after_rename.items.len(), 1);
        assert_eq!(tail_after_rename.items[0].title, "ZZZ Last Credential");

        index.remove_item(&Uuid::from_u128(inserted_id), 4, 99);
        assert!(
            index.has_cached_sort(),
            "removing an item via swap_remove must maintain cached_sort incrementally"
        );

        // 5. CLI-equivalent 500-item paged streaming yields all 100,000 active items and 0 trashed items.
        let mut streamed_active = 0usize;
        let mut offset = 0usize;
        loop {
            let mut page_req = ItemQueryParams::default();
            page_req.scope = ItemQueryScope::All;
            page_req.sort_by = "title_asc".into();
            page_req.offset = offset;
            page_req.limit = MAX_QUERY_ITEMS_LIMIT;
            let page = index.query(&page_req);
            assert!(
                page.items.iter().all(|item| item.trashed_at_unix.is_none()),
                "active paged CLI stream must never include trashed items"
            );
            let n = page.items.len();
            streamed_active += n;
            offset += n;
            if n == 0 || offset >= page.total_matched {
                break;
            }
        }
        assert_eq!(streamed_active, 100_000);

        let mut trash_req = ItemQueryParams::default();
        trash_req.scope = ItemQueryScope::Trash;
        trash_req.limit = MAX_QUERY_ITEMS_LIMIT;
        let trash_page = index.query(&trash_req);
        assert_eq!(trash_page.total_matched, 5);
        assert_eq!(trash_page.items.len(), 5);
    }

    #[test]
    fn hundred_k_deep_offset_search_sorts_only_visible_window_and_matches_exact_order() {
        // 1. Exact rank equivalence against a full reference sort on a 10,000-item multi-score corpus.
        let mut ref_items = Vec::with_capacity(10_000);
        for i in 0..10_000u128 {
            let title = match i % 5 {
                0 => "corp".to_owned(),
                1 => format!("corp portal #{i:05}"),
                2 => format!("Service #{i:05} corp"),
                3 => format!("Internal #{i:05}"),
                _ => format!("Archive #{i:05}"),
            };
            let url = if i % 5 == 3 {
                Some("https://corp.example.org/login")
            } else {
                Some("https://corp-cloud.example.net")
            };
            ref_items.push(sample_summary(i + 1, &title, url, i.is_multiple_of(7)));
        }
        let mut ref_index = VaultSummaryIndex::from_parts(ref_items, &[], &[], 1, 7);

        let mut all_matched_ids = Vec::with_capacity(10_000);
        let mut cursor = 0usize;
        while cursor < 10_000 {
            let mut page_q = ItemQueryParams::default();
            page_q.scope = ItemQueryScope::All;
            page_q.search_query = "corp".into();
            page_q.offset = cursor;
            page_q.limit = MAX_QUERY_ITEMS_LIMIT;
            let page = ref_index.query(&page_q);
            assert_eq!(page.total_matched, 10_000);
            for item in &page.items {
                all_matched_ids.push(item.id);
            }
            cursor += page.items.len();
        }
        assert_eq!(all_matched_ids.len(), 10_000);
        let unique_ids: BTreeSet<Uuid> = all_matched_ids.iter().copied().collect();
        assert_eq!(
            unique_ids.len(),
            10_000,
            "adjacent dual-partitioned deep-offset windows must partition all 10,000 items with zero duplicates or drops"
        );

        // Probe arbitrary deep overlapping windows and verify exact 1:1 ID & order parity.
        for (deep_offset, window_len) in
            [(0usize, 120usize), (4_321, 137), (7_500, 120), (9_910, 120)]
        {
            let mut probe = ItemQueryParams::default();
            probe.scope = ItemQueryScope::All;
            probe.search_query = "corp".into();
            probe.offset = deep_offset;
            probe.limit = window_len;
            let res = ref_index.query(&probe);
            let expected_end = (deep_offset + window_len).min(10_000);
            let actual_ids: Vec<Uuid> = res.items.iter().map(|it| it.id).collect();
            assert_eq!(
                actual_ids.as_slice(),
                &all_matched_ids[deep_offset..expected_end],
                "deep-offset window mismatch at offset={deep_offset}, limit={window_len}"
            );
        }

        // 2. 100,000-item deep-offset search (`offset = 75_000, limit = 120`) + predicate-invariant
        //    `FilteredOrderCache` preservation + pre-clone `list_all_bounded` capacity guard.
        let mut items_100k = Vec::with_capacity(100_000);
        for i in 0..100_000u128 {
            let title = if i.is_multiple_of(10) {
                format!(" https gateway #{i:06}")
            } else {
                format!("Node #{i:06}")
            };
            items_100k.push(sample_summary(
                i + 1,
                title.trim(),
                Some("https://mesh.example.org"),
                i.is_multiple_of(25),
            ));
        }
        let mut index_100k = VaultSummaryIndex::from_parts(items_100k, &[], &[], 1, 101);

        let mut deep_q = ItemQueryParams::default();
        deep_q.scope = ItemQueryScope::All;
        deep_q.search_query = "https".into();
        deep_q.offset = 75_000;
        deep_q.limit = 120;
        let deep_page = index_100k.query(&deep_q);
        assert_eq!(deep_page.total_matched, 100_000);
        assert_eq!(deep_page.items.len(), 120);

        let mut overlap_q = deep_q.clone();
        overlap_q.offset = 75_060;
        overlap_q.limit = 120;
        let overlap_page = index_100k.query(&overlap_q);
        assert_eq!(
            deep_page.items[60..120]
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            overlap_page.items[0..60]
                .iter()
                .map(|i| i.id)
                .collect::<Vec<_>>(),
            "100k deep-offset overlapping search slices must align identically"
        );

        // Populate `FilteredOrderCache` on an unsearched Favorites scope, then update a non-predicate
        // field (`url` / `username`) with unchanged title & predicates -> `filtered_cache` MUST survive!
        let mut fav_q = ItemQueryParams::default();
        fav_q.scope = ItemQueryScope::Favorites;
        fav_q.sort_by = "title_asc".into();
        fav_q.limit = 50;
        let _ = index_100k.query(&fav_q);
        assert!(index_100k.has_filtered_cache());

        let mut non_pred_edit = sample_summary(
            26, // i = 25 -> favorite == true, title == "Node #000025"
            "Node #000025",
            Some("https://rotated-endpoint.example.org"),
            true,
        );
        non_pred_edit.username = "rotated-user@example.org".into();
        index_100k.upsert_item(non_pred_edit, 2, 101);
        assert!(
            index_100k.has_cached_sort() && index_100k.has_filtered_cache(),
            "predicate-invariant InPlace upsert must preserve both cached_sort and filtered_cache"
        );

        // Flipping `favorite` (`true -> false`) changes scope predicate -> invalidates `filtered_cache`
        // while keeping `cached_sort` intact!
        let pred_edit = sample_summary(
            26,
            "Node #000025",
            Some("https://rotated-endpoint.example.org"),
            false,
        );
        index_100k.upsert_item(pred_edit, 3, 101);
        assert!(index_100k.has_cached_sort());
        assert!(!index_100k.has_filtered_cache());

        // `list_all_bounded` succeeds at 100,000 items (`< 131,072` & `< 90 MiB`) and fails fast
        // before cloning once item count exceeds `MAX_LIST_ITEMS_SINGLE_FRAME_COUNT` (`131,072`).
        assert_eq!(index_100k.list_all_bounded(None).unwrap().len(), 100_000);
        for extra in 100_000..=MAX_LIST_ITEMS_SINGLE_FRAME_COUNT {
            let id_num = (extra + 1) as u128;
            index_100k.upsert_item(
                sample_summary(id_num, "Overflow Entry", None, false),
                4 + extra as u64,
                101,
            );
        }
        let over_err = index_100k
            .list_all_bounded(None)
            .expect_err("131,073 items must reject single-frame ListItems before cloning");
        assert!(over_err.to_string().contains("QueryItems"));
    }

    #[test]
    fn autofill_candidates_zero_alloc_prefilter_natural_order_and_ipv6_loopback() {
        use coyote_vault_core::autofill::ParsedAutofillOrigin;

        let mut items = Vec::with_capacity(10_010);
        for i in 0..10_000u128 {
            items.push(sample_summary(
                i + 1,
                &format!("Noise Item #{i}"),
                Some("https://noise.example.org/login"),
                false,
            ));
        }
        let mut acct_10 = sample_summary(50_010, "Account 10", Some("https://github.com"), false);
        acct_10.updated_at_unix = 1_700_000_000;
        let mut acct_2 = sample_summary(50_002, "Account 2", Some("https://github.com"), false);
        acct_2.updated_at_unix = 1_700_000_000;
        let mut acct_sub = sample_summary(
            50_003,
            "Gist Account",
            Some("https://gist.github.com"),
            false,
        );
        acct_sub.updated_at_unix = 1_700_000_000;
        let ipv6_dev = sample_summary(
            50_004,
            "IPv6 Dev Server",
            Some("http://[::1]:8080/auth"),
            true,
        );
        items.extend([acct_10, acct_2, acct_sub, ipv6_dev]);

        let index = VaultSummaryIndex::from_parts(items, &[], &[], 1, 1);

        // Natural title sorting orders "Account 2" ahead of "Account 10" at identical rank/timestamp,
        // and ranks exact origin ahead of registrable_domain sibling (`gist.github.com`).
        let gh_origin = ParsedAutofillOrigin::parse("https://github.com/login").unwrap();
        let gh_candidates = index.autofill_candidates(&gh_origin, None, 1_700_100_000, 10);
        assert_eq!(gh_candidates.len(), 3);
        assert_eq!(gh_candidates[0].title, "Account 2");
        assert_eq!(gh_candidates[0].match_rank, "exact_origin");
        assert_eq!(gh_candidates[1].title, "Account 10");
        assert_eq!(gh_candidates[1].match_rank, "exact_origin");
        assert_eq!(gh_candidates[2].title, "Gist Account");
        assert_eq!(gh_candidates[2].match_rank, "registrable_domain");

        // Pre-lowercased `norm_blob` span filter matches case-insensitively.
        let filtered = index.autofill_candidates(&gh_origin, Some("  GIST "), 1_700_100_000, 10);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].title, "Gist Account");

        // Bracketed IPv6 loopback origin matches `http://[::1]:8080/auth` cleanly despite unbracketed `host_span`.
        let ipv6_origin = ParsedAutofillOrigin::parse("http://[::1]:8080/").unwrap();
        let ipv6_candidates = index.autofill_candidates(&ipv6_origin, None, 1_700_100_000, 10);
        assert_eq!(ipv6_candidates.len(), 1);
        assert_eq!(ipv6_candidates[0].title, "IPv6 Dev Server");
        assert_eq!(ipv6_candidates[0].match_rank, "exact_origin");
    }

    #[test]
    fn autofill_candidates_matches_additional_urls_and_conjunctive_search_tokens() {
        use coyote_vault_core::autofill::ParsedAutofillOrigin;

        let mut sso_multi = sample_summary(
            1,
            "Corporate SSO",
            Some("https://login.corp-primary.example"),
            false,
        );
        sso_multi.username = "alice.ops@corp.example".into();
        sso_multi.tags = vec!["production".into(), "infra".into()];
        sso_multi.additional_urls = vec![
            "https://console.corp-secondary.example/auth".into(),
            "https://sub.corp-primary.example/portal".into(),
        ];

        let mut secondary_only = sample_summary(2, "Custom URL Field Login", None, false);
        secondary_only.username = "bob@secondary.example".into();
        secondary_only.additional_urls = vec!["https://console.corp-secondary.example".into()];

        let index = VaultSummaryIndex::from_parts(vec![sso_multi, secondary_only], &[], &[], 1, 1);

        // Both items match `https://console.corp-secondary.example` via `additional_urls` in 0 decrypts!
        let sec_origin =
            ParsedAutofillOrigin::parse("https://console.corp-secondary.example/dashboard")
                .unwrap();
        let sec_matches = index.autofill_candidates(&sec_origin, None, 1_700_100_000, 10);
        assert_eq!(sec_matches.len(), 2);
        assert_eq!(sec_matches[0].match_rank, "exact_origin");
        assert_eq!(sec_matches[1].match_rank, "exact_origin");

        // `sub.corp-primary.example` promotes `sso_multi` from `registrable_domain` (primary URL)
        // to `exact_origin` via its secondary URL!
        let sub_origin = ParsedAutofillOrigin::parse("https://sub.corp-primary.example").unwrap();
        let sub_matches = index.autofill_candidates(&sub_origin, None, 1_700_100_000, 10);
        assert_eq!(sub_matches.len(), 1);
        assert_eq!(sub_matches[0].title, "Corporate SSO");
        assert_eq!(sub_matches[0].match_rank, "exact_origin");

        // Conjunctive lowercase whitespace tokens match across title + username + tag + additional URL!
        let conj_ok = index.autofill_candidates(
            &sec_origin,
            Some("  corporate   ALICE   production  corp-secondary "),
            1_700_100_000,
            10,
        );
        assert_eq!(conj_ok.len(), 1);
        assert_eq!(conj_ok[0].title, "Corporate SSO");

        // If any single conjunctive token fails to match, candidate is excluded.
        let conj_miss = index.autofill_candidates(
            &sec_origin,
            Some("corporate nonexistent-token"),
            1_700_100_000,
            10,
        );
        assert!(conj_miss.is_empty());
    }

    #[test]
    fn autofill_candidates_matches_unicode_idn_and_ideographic_dot_stored_urls() {
        use coyote_vault_core::autofill::ParsedAutofillOrigin;

        let muenchen = sample_summary(
            1,
            "Stadt München Portal",
            Some("https://login.münchen.de/portal"),
            false,
        );
        let jp_ideographic = sample_summary(2, "JP Example", Some("https://例え。jp/auth"), false);
        let intranet_idn = sample_summary(3, "Intranet Büro", Some("https://büro.corp/sso"), false);

        let index = VaultSummaryIndex::from_parts(
            vec![muenchen, jp_ideographic, intranet_idn],
            &[],
            &[],
            1,
            1,
        );

        for req_url in [
            "https://xn--mnchen-3ya.de/login",
            "https://münchen.de/login",
        ] {
            let origin = ParsedAutofillOrigin::parse(req_url).unwrap();
            let hits = index.autofill_candidates(&origin, None, 1_700_100_000, 10);
            assert_eq!(hits.len(), 1, "expected match for {req_url}");
            assert_eq!(hits[0].title, "Stadt München Portal");
        }

        let jp_origin = ParsedAutofillOrigin::parse("https://xn--r8jz45g.jp/login").unwrap();
        let jp_hits = index.autofill_candidates(&jp_origin, None, 1_700_100_000, 10);
        assert_eq!(jp_hits.len(), 1);
        assert_eq!(jp_hits[0].title, "JP Example");

        let corp_origin = ParsedAutofillOrigin::parse("https://xn--bro-hoa.corp/login").unwrap();
        let corp_hits = index.autofill_candidates(&corp_origin, None, 1_700_100_000, 10);
        assert_eq!(corp_hits.len(), 1);
        assert_eq!(corp_hits[0].title, "Intranet Büro");
    }

    #[test]
    fn find_ssh_agent_key_by_blob_prefers_step_up_protected_duplicate_item_id() {
        use base64::Engine as _;

        let raw_blob = b"ssh-ed25519-dummy-public-key-blob".to_vec();
        let blob_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_blob);

        let mut unprotected = sample_summary(101, "Dup SSH Unprotected", None, false);
        unprotected.item_type = ItemType::SshKey;
        unprotected.ssh_agent_enabled = true;
        unprotected.ssh_public_key_blob_base64 = Some(blob_b64.clone());
        unprotected.require_step_up = false;

        let mut protected = sample_summary(102, "Dup SSH Protected", None, false);
        protected.item_type = ItemType::SshKey;
        protected.ssh_agent_enabled = true;
        protected.ssh_public_key_blob_base64 = Some(blob_b64);
        protected.require_step_up = true;

        let id_b = protected.id;
        let idx_forward = VaultSummaryIndex::from_parts(
            vec![unprotected.clone(), protected.clone()],
            &[],
            &[],
            1,
            1,
        );
        assert_eq!(
            idx_forward.find_ssh_agent_key_by_blob(&raw_blob),
            Some((id_b, true))
        );

        let idx_reverse =
            VaultSummaryIndex::from_parts(vec![protected, unprotected], &[], &[], 1, 1);
        assert_eq!(
            idx_reverse.find_ssh_agent_key_by_blob(&raw_blob),
            Some((id_b, true))
        );
    }
}
