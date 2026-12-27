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
use zeroize::Zeroize;

use crate::protocol::{
    CategoryCountView, ItemQueryPageView, ItemQueryParams, ItemQueryScope, ItemSummaryView,
    LinkedItemEdgeView, PersonalFolderCountView, SidebarMetricsView, TagCountView,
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
/// Default page size applied when [`ItemQueryParams::limit`] is `0`.
const DEFAULT_QUERY_ITEMS_LIMIT: usize = 160;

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
        has_password: summary.has_password,
        favorite: summary.favorite,
        personal_folder_id: summary.personal_folder_id,
        tags: std::mem::take(&mut summary.tags),
        url: summary.url.take(),
        updated_at_unix: summary.updated_at_unix,
        folder_id: summary.folder_id,
        attachment_count: summary.attachment_count,
        attachment_bytes: summary.attachment_bytes,
        total_size_bytes: summary.total_size_bytes,
        expires_at_unix: summary.expires_at_unix,
        custom_field_labels: std::mem::take(&mut summary.custom_field_labels),
        trashed_at_unix: summary.trashed_at_unix,
        linked_item_ids: std::mem::take(&mut summary.linked_item_ids),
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

/// Extracts and lowercases the host component (stripping scheme, userinfo, port, IPv6 brackets, path, and query) from `raw_url`.
///
/// # Arguments
/// * `raw_url` - Optional item URL string.
///
/// # Returns
/// * Lowercase host `String`, or an empty `String` when absent or scheme-only.
fn extract_url_host(raw_url: Option<&str>) -> String {
    let Some(raw) = raw_url else {
        return String::new();
    };
    let trimmed = raw.trim().to_lowercase();
    if is_bare_url_scheme_only(&trimmed) {
        return String::new();
    }
    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        let valid_scheme = !scheme.is_empty()
            && scheme.bytes().enumerate().all(|(idx, b)| {
                b.is_ascii_lowercase()
                    || (idx > 0 && (b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-')))
            });
        if valid_scheme { rest } else { trimmed.as_str() }
    } else {
        trimmed.as_str()
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, right)| right);
    if host_port.is_empty() {
        return String::new();
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        if let Some((inside, _)) = after_open.split_once(']') {
            return inside.to_owned();
        }
        return after_open.trim_end_matches(']').to_owned();
    }
    if let Some((host, port)) = host_port.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        return host.to_owned();
    }
    host_port.to_owned()
}

/// Splits a lowercased string into contiguous alphanumeric / `.` / `_` / `-` word tokens for prefix ranking.
///
/// # Arguments
/// * `lower` - Lowercased text (such as an item title) to tokenize.
///
/// # Returns
/// * `Vec<String>` of extracted word tokens.
fn tokenize_words(lower: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    for ch in lower.chars() {
        if ch.is_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            current.push(ch);
        } else if !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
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

/// Pre-tokenized, zeroize-on-drop non-secret search entry paired with its [`ItemSummaryView`].
struct IndexedEntry {
    summary: ItemSummaryView,
    outgoing_link_labels: Vec<String>,
    title_lower: String,
    title_words: Vec<String>,
    url_lower: String,
    host_lower: String,
    host_parts: Vec<String>,
    username_lower: String,
    subtitle_lower: String,
    tags_lower: Vec<String>,
    folder_lower: String,
    custom_labels_lower: String,
    search_blob: String,
}

impl Drop for IndexedEntry {
    /// Zeroizes all pre-lowercased search tokens, link labels, and composite search strings on drop.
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
        self.title_lower.zeroize();
        for word in &mut self.title_words {
            word.zeroize();
        }
        self.url_lower.zeroize();
        self.host_lower.zeroize();
        for part in &mut self.host_parts {
            part.zeroize();
        }
        self.username_lower.zeroize();
        self.subtitle_lower.zeroize();
        for tag in &mut self.tags_lower {
            tag.zeroize();
        }
        self.folder_lower.zeroize();
        self.custom_labels_lower.zeroize();
        self.search_blob.zeroize();
    }
}

impl IndexedEntry {
    /// Precomputes lowercased title, URL/host, username, subtitle, tag, folder, and custom-label tokens
    /// for fast conjunctive matching and relevance scoring.
    ///
    /// # Arguments
    /// * `summary` - Non-secret [`ItemSummaryView`] for the item.
    /// * `outgoing_link_labels` - Custom-field labels aligned 1:1 with `summary.linked_item_ids`.
    /// * `personal_folders` - Map from Personal Folder UUID to current folder display name.
    /// * `shared_folders` - Map from Shared Folder UUID to current folder display name.
    ///
    /// # Returns
    /// * Constructed [`IndexedEntry`] ready for search scoring and natural sorting.
    fn build(
        summary: ItemSummaryView,
        outgoing_link_labels: Vec<String>,
        personal_folders: &BTreeMap<Uuid, String>,
        shared_folders: &BTreeMap<Uuid, String>,
    ) -> Self {
        let title_lower = summary.title.to_lowercase();
        let title_words = tokenize_words(&title_lower);
        let url_lower = summary
            .url
            .as_deref()
            .map(str::to_lowercase)
            .unwrap_or_default();
        let host_lower = extract_url_host(summary.url.as_deref());
        let host_parts = host_lower
            .split('.')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let username_lower = summary.username.to_lowercase();
        let subtitle_lower = summary.subtitle.to_lowercase();
        let tags_lower = summary
            .tags
            .iter()
            .map(|tag| tag.to_lowercase())
            .collect::<Vec<_>>();
        let personal_lower = summary
            .personal_folder_id
            .and_then(|fid| personal_folders.get(&fid))
            .map(|name| name.to_lowercase())
            .unwrap_or_default();
        let shared_lower = summary
            .folder_id
            .and_then(|fid| shared_folders.get(&fid))
            .map(|name| name.to_lowercase())
            .unwrap_or_default();
        let folder_lower = match (personal_lower.is_empty(), shared_lower.is_empty()) {
            (true, true) => String::new(),
            (false, true) => personal_lower,
            (true, false) => shared_lower,
            (false, false) => format!("{personal_lower} {shared_lower}"),
        };
        let custom_labels_lower = summary.custom_field_labels.join(" ").to_lowercase();
        let type_aliases = item_type_alias_tokens(summary.item_type).join(" ");
        let ui_type_lower = item_type_ui_label(summary.item_type).to_lowercase();
        let tags_joined = tags_lower.join(" ");
        let search_blob = format!(
            "{title_lower} {host_lower} {url_lower} {username_lower} {subtitle_lower} {tags_joined} {folder_lower} {custom_labels_lower} {ui_type_lower} {type_aliases}"
        );
        Self {
            summary,
            outgoing_link_labels,
            title_lower,
            title_words,
            url_lower,
            host_lower,
            host_parts,
            username_lower,
            subtitle_lower,
            tags_lower,
            folder_lower,
            custom_labels_lower,
            search_blob,
        }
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
    for tag in &parsed.tag_filters {
        if !entry
            .tags_lower
            .iter()
            .any(|candidate| candidate.contains(tag))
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
    for folder_term in &parsed.folder_filters {
        if !entry.folder_lower.contains(folder_term.as_str()) {
            return None;
        }
    }

    let mut score = 0i32;
    for term in &parsed.terms {
        if !entry.search_blob.contains(term.as_str()) {
            return None;
        }
        if entry.title_lower == *term {
            score = score.saturating_add(240);
        } else if entry.title_lower.starts_with(term.as_str()) {
            score = score.saturating_add(160);
        } else if entry
            .title_words
            .iter()
            .any(|word| word.starts_with(term.as_str()))
        {
            score = score.saturating_add(125);
        } else if entry.title_lower.contains(term.as_str()) {
            score = score.saturating_add(85);
        }

        if entry.host_lower == *term || entry.host_parts.iter().any(|part| part == term) {
            score = score.saturating_add(170);
        } else if entry.host_lower.starts_with(term.as_str())
            || entry
                .host_parts
                .iter()
                .any(|part| part.starts_with(term.as_str()))
        {
            score = score.saturating_add(130);
        } else if entry.url_lower.contains(term.as_str()) {
            score = score.saturating_add(65);
        }

        if entry.username_lower == *term {
            score = score.saturating_add(110);
        } else if entry.username_lower.starts_with(term.as_str()) {
            score = score.saturating_add(80);
        } else if entry.username_lower.contains(term.as_str())
            || entry.subtitle_lower.contains(term.as_str())
        {
            score = score.saturating_add(45);
        }

        if entry
            .tags_lower
            .iter()
            .any(|tag| tag == term || tag.starts_with(term.as_str()))
        {
            score = score.saturating_add(75);
        }
        if entry.folder_lower.contains(term.as_str()) {
            score = score.saturating_add(40);
        }
        if entry.custom_labels_lower.contains(term.as_str()) {
            score = score.saturating_add(35);
        }
        if ui_lower.starts_with(term.as_str())
            || aliases.iter().any(|alias| alias.starts_with(term.as_str()))
        {
            score = score.saturating_add(25);
        }
    }
    if parsed.terms.len() > 1 && entry.title_lower.starts_with(parsed.raw_lower.as_str()) {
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
        summaries: Vec<ItemSummary>,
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

        let mut out = Self {
            mutation_epoch,
            sqlite_data_version,
            entries: Vec::with_capacity(summaries.len()),
            index_by_id: HashMap::with_capacity(summaries.len()),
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
        };
        for (idx, raw_summary) in summaries.into_iter().enumerate() {
            let (view, labels) = item_summary_to_view_with_labels(raw_summary);
            out.index_by_id.insert(view.id, idx);
            out.adjust_metrics(&view, true);
            out.register_links(&view);
            let entry =
                IndexedEntry::build(view, labels, &out.personal_folders, &out.shared_folders);
            out.entries.push(entry);
        }
        out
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

    /// Inserts or replaces a single item summary in `O(1)` while preserving cached title sort order
    /// whenever an existing item's `title` is unchanged.
    ///
    /// # Arguments
    /// * `summary` - Updated [`ItemSummary`] read from `Vault::get_item_summary`.
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `()` after updating entries, facet metrics, backlink graph, and epoch stamps.
    pub(crate) fn upsert_item(
        &mut self,
        summary: ItemSummary,
        next_mutation_epoch: u64,
        sqlite_data_version: i64,
    ) {
        let (view, labels) = item_summary_to_view_with_labels(summary);
        let id = view.id;
        let mut preserve_title_sort = false;
        if let Some(&existing_idx) = self.index_by_id.get(&id)
            && let Some(existing_entry) = self.entries.get(existing_idx)
        {
            let prev = existing_entry.summary.clone();
            preserve_title_sort = prev.title == view.title;
            self.adjust_metrics(&prev, false);
            self.unregister_links(&prev);
            self.adjust_metrics(&view, true);
            self.register_links(&view);
            let rebuilt =
                IndexedEntry::build(view, labels, &self.personal_folders, &self.shared_folders);
            if let Some(slot) = self.entries.get_mut(existing_idx) {
                *slot = rebuilt;
            }
        } else {
            let next_idx = self.entries.len();
            self.index_by_id.insert(id, next_idx);
            self.adjust_metrics(&view, true);
            self.register_links(&view);
            let rebuilt =
                IndexedEntry::build(view, labels, &self.personal_folders, &self.shared_folders);
            self.entries.push(rebuilt);
        }
        if !preserve_title_sort
            || !self
                .cached_sort
                .as_ref()
                .is_some_and(|(mode, _)| matches!(mode, SortMode::TitleAsc | SortMode::TitleDesc))
        {
            self.cached_sort = None;
        }
        self.mutation_epoch = next_mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Removes `id` from the summary index in `O(1)` via `swap_remove`, updating metrics, backlinks, and ID lookup slots.
    ///
    /// # Arguments
    /// * `id` - UUID of the deleted or purged item.
    /// * `next_mutation_epoch` - Post-mutation `Vault::items_mutation_epoch()`.
    /// * `sqlite_data_version` - Current SQLite `PRAGMA data_version`.
    ///
    /// # Returns
    /// * `()` after removing the entry (if present), invalidating cached sort indices, and advancing epoch stamps.
    pub(crate) fn remove_item(
        &mut self,
        id: &Uuid,
        next_mutation_epoch: u64,
        sqlite_data_version: i64,
    ) {
        if let Some(removed_idx) = self.index_by_id.remove(id) {
            let last_idx = self.entries.len().saturating_sub(1);
            if let Some(removed_entry) = self.entries.get(removed_idx) {
                let prev = removed_entry.summary.clone();
                self.adjust_metrics(&prev, false);
                self.unregister_links(&prev);
            }
            self.entries.swap_remove(removed_idx);
            if removed_idx < self.entries.len()
                && let Some(moved) = self.entries.get(removed_idx)
            {
                self.index_by_id.insert(moved.summary.id, removed_idx);
            }
            let _ = last_idx;
            self.cached_sort = None;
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
        for name in old_personal.values_mut() {
            name.zeroize();
        }
        for name in old_shared.values_mut() {
            name.zeroize();
        }
        self.mutation_epoch = next_mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Clones all indexed item summaries, optionally filtered to a specific Shared Folder UUID.
    ///
    /// # Arguments
    /// * `folder_id` - Optional Shared Folder UUID (`None` returns summaries across all folders).
    ///
    /// # Returns
    /// * `Vec<ItemSummaryView>` matching the optional `folder_id` filter.
    pub(crate) fn list_all(&self, folder_id: Option<Uuid>) -> Vec<ItemSummaryView> {
        self.entries
            .iter()
            .filter(|entry| folder_id.is_none_or(|target| entry.summary.folder_id == Some(target)))
            .map(|entry| entry.summary.clone())
            .collect()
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

        let ordered_len = self.ensure_sorted_indices(sort_mode).len();
        let ordered_copy = self
            .cached_sort
            .as_ref()
            .map(|(_, v)| v.as_slice())
            .unwrap_or(&[]);
        let _ = ordered_len;

        let first_active_item_id = ordered_copy.iter().find_map(|&idx| {
            let entry = self.entries.get(idx)?;
            entry
                .summary
                .trashed_at_unix
                .is_none()
                .then_some(entry.summary.id)
        });

        let scope_matches = |item: &ItemSummaryView| -> bool {
            if want_trash != item.trashed_at_unix.is_some() {
                return false;
            }
            match &params.scope {
                ItemQueryScope::All | ItemQueryScope::Trash => true,
                ItemQueryScope::Favorites => item.favorite,
                ItemQueryScope::Category { item_type } => item.item_type == *item_type,
                ItemQueryScope::Personal { folder_id } => {
                    item.personal_folder_id == Some(*folder_id)
                }
                ItemQueryScope::Shared { folder_id } => item.folder_id == Some(*folder_id),
                ItemQueryScope::Tag { tag } => item.tags.iter().any(|candidate| candidate == tag),
            }
        };

        let matched_indices: Vec<usize> = if !parsed.has_query {
            let mut matched = Vec::new();
            for &idx in ordered_copy {
                let Some(entry) = self.entries.get(idx) else {
                    continue;
                };
                let item = &entry.summary;
                if !scope_matches(item) {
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
                if params.exclude_expired && entry.is_expired(now_unix) {
                    continue;
                }
                matched.push(idx);
            }
            matched
        } else {
            let mut scored: Vec<(usize, i32)> = Vec::new();
            for &idx in ordered_copy {
                let Some(entry) = self.entries.get(idx) else {
                    continue;
                };
                let item = &entry.summary;
                if !scope_matches(item) {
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
                    scored.push((idx, score));
                }
            }
            scored.sort_by_key(|left| std::cmp::Reverse(left.1));
            scored.into_iter().map(|(idx, _)| idx).collect()
        };

        let total_matched = matched_indices.len();
        let mut selected_index = None;
        let mut prev_item_id = None;
        let mut next_item_id = None;
        if let Some(target_id) = params.selected_id {
            for (pos, &entry_idx) in matched_indices.iter().enumerate() {
                if self
                    .entries
                    .get(entry_idx)
                    .is_some_and(|entry| entry.summary.id == target_id)
                {
                    selected_index = Some(pos);
                    if let Some(prev_pos) = pos.checked_sub(1)
                        && let Some(&prev_entry_idx) = matched_indices.get(prev_pos)
                        && let Some(prev_entry) = self.entries.get(prev_entry_idx)
                    {
                        prev_item_id = Some(prev_entry.summary.id);
                    }
                    if let Some(&next_entry_idx) = matched_indices.get(pos.saturating_add(1))
                        && let Some(next_entry) = self.entries.get(next_entry_idx)
                    {
                        next_item_id = Some(next_entry.summary.id);
                    }
                    break;
                }
            }
        }

        let clamped_offset = params.offset.min(total_matched);
        let end = clamped_offset.saturating_add(limit).min(total_matched);
        let slice = matched_indices.get(clamped_offset..end).unwrap_or_default();
        let mut page_items = Vec::with_capacity(slice.len());
        for &entry_idx in slice {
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
            has_password: true,
            favorite: fav,
            personal_folder_id: None,
            tags: vec!["ops".into()],
            url: url.map(str::to_owned),
            updated_at_unix: 1_700_000_000 + i64::try_from(id_num).unwrap_or(0),
            trashed_at_unix: None,
            linked_item_ids: Vec::new(),
            linked_item_labels: Vec::new(),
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

        let _ = (build_ms, cold_q_ms, scroll_ms, search_ms, upsert_ms);
    }
}
