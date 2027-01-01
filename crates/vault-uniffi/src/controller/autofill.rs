// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Jetsam-safe (`< 20 MB`) `MobileSummaryIndex`, packed lowercase search buffers,
//! and cached per-origin AutoFill candidate ranking.
//!
//! Ensures zero repeat-keystroke SQLite decrypts during live AutoFill filtering.

use super::*;

/// Builds a single packed `\0`-delimited lowercase search buffer (`title\0username\0subtitle...`)
/// and returns `(packed_lower, title_lower_end)` for allocation-free search and sort comparisons.
///
/// # Arguments
/// * `summary` - Borrowed [`ItemSummary`] projection.
///
/// # Returns
/// * `(String, usize)` containing the packed lowercase buffer and byte end of the lowercase title.
pub(super) fn build_packed_lower_buffer(summary: &ItemSummary) -> (String, usize) {
    let title_lower = summary.title.to_lowercase();
    let title_lower_end = title_lower.len();
    let extra_cap = summary.username.len()
        + summary.subtitle.len()
        + summary.url.as_ref().map_or(0, String::len)
        + summary
            .additional_urls
            .iter()
            .map(|u| u.len().saturating_add(1))
            .sum::<usize>()
        + summary
            .tags
            .iter()
            .map(|t| t.len().saturating_add(1))
            .sum::<usize>()
        + 8;
    let mut packed_lower = String::with_capacity(title_lower_end.saturating_add(extra_cap));
    packed_lower.push_str(&title_lower);
    packed_lower.push('\0');
    for ch in summary.username.chars().flat_map(char::to_lowercase) {
        packed_lower.push(ch);
    }
    packed_lower.push('\0');
    for ch in summary.subtitle.chars().flat_map(char::to_lowercase) {
        packed_lower.push(ch);
    }
    if let Some(ref url) = summary.url {
        packed_lower.push('\0');
        for ch in url.chars().flat_map(char::to_lowercase) {
            packed_lower.push(ch);
        }
    }
    for extra_url in &summary.additional_urls {
        packed_lower.push('\0');
        for ch in extra_url.chars().flat_map(char::to_lowercase) {
            packed_lower.push(ch);
        }
    }
    for tag in &summary.tags {
        packed_lower.push('\0');
        for ch in tag.chars().flat_map(char::to_lowercase) {
            packed_lower.push(ch);
        }
    }
    (packed_lower, title_lower_end)
}

/// Single pre-lowercased item entry inside `MobileSummaryIndex`, avoiding all heap allocations
/// during `100k`-item search token matching and partial-sort comparisons.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct IndexedMobileEntry {
    pub(super) summary: ItemSummary,
    pub(super) packed_lower: String,
    #[zeroize(skip)]
    pub(super) title_lower_end: usize,
}

impl IndexedMobileEntry {
    /// Builds an [`IndexedMobileEntry`] with a single packed lowercase search/sort buffer.
    ///
    /// # Arguments
    /// * `summary` - Non-secret [`ItemSummary`] projection.
    ///
    /// # Returns
    /// * Pre-indexed [`IndexedMobileEntry`].
    pub(super) fn new(summary: ItemSummary) -> Self {
        let (packed_lower, title_lower_end) = build_packed_lower_buffer(&summary);
        Self {
            summary,
            packed_lower,
            title_lower_end,
        }
    }

    /// Returns the pre-computed lowercase title slice with zero heap allocations.
    ///
    /// # Arguments
    /// * `&self` - Indexed entry.
    ///
    /// # Returns
    /// * Borrowed lowercase title `&str`.
    #[inline]
    pub(super) fn title_lower(&self) -> &str {
        self.packed_lower.get(..self.title_lower_end).unwrap_or("")
    }
}

/// Pre-ranked active [`ItemType::Login`] candidate cached for `< 20 MB` AutoFill origin search so
/// live search keystrokes run with `0` SQLite decrypts.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct CachedOriginLoginEntry {
    #[zeroize(skip)]
    pub(super) id: Uuid,
    #[zeroize(skip)]
    pub(super) base_rank: AutofillMatchRank,
    pub(super) title: String,
    pub(super) username: String,
    pub(super) url: Option<String>,
    pub(super) has_totp: bool,
    pub(super) require_step_up: bool,
    pub(super) favorite: bool,
    pub(super) updated_at_unix: i64,
    #[zeroize(skip)]
    pub(super) expires_at_unix: Option<i64>,
    pub(super) packed_lower: String,
    #[zeroize(skip)]
    pub(super) title_lower_end: usize,
}

impl CachedOriginLoginEntry {
    /// Projects a verified active login [`ItemSummary`] into a zeroize-on-drop origin cache entry.
    ///
    /// # Arguments
    /// * `summary` - Verified active login [`ItemSummary`].
    /// * `base_rank` - Highest [`AutofillMatchRank`] matched against the active request origin.
    ///
    /// # Returns
    /// * [`CachedOriginLoginEntry`].
    pub(super) fn from_summary(summary: &ItemSummary, base_rank: AutofillMatchRank) -> Self {
        let (packed_lower, title_lower_end) = build_packed_lower_buffer(summary);
        Self {
            id: summary.id,
            base_rank,
            title: summary.title.clone(),
            username: summary.username.clone(),
            url: summary.url.clone(),
            has_totp: summary.has_totp,
            require_step_up: summary.require_step_up,
            favorite: summary.favorite,
            updated_at_unix: summary.updated_at_unix,
            expires_at_unix: summary.expires_at_unix,
            packed_lower,
            title_lower_end,
        }
    }

    /// Returns the pre-computed lowercase title slice with zero heap allocations.
    ///
    /// # Arguments
    /// * `&self` - Cached origin login entry.
    ///
    /// # Returns
    /// * Borrowed lowercase title `&str`.
    #[inline]
    pub(super) fn title_lower(&self) -> &str {
        self.packed_lower.get(..self.title_lower_end).unwrap_or("")
    }
}

/// Bounded per-origin AutoFill candidate cache validated against
/// `(canonical_origin_key, items_mutation_epoch, sqlite_data_version)` and zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(super) struct CachedAutofillOrigin {
    pub(super) canonical_origin_key: String,
    pub(super) mutation_epoch: u64,
    pub(super) sqlite_data_version: i64,
    pub(super) entries: Vec<CachedOriginLoginEntry>,
}

/// Lazy `100k`-scale in-memory summary index validated against `(items_mutation_epoch, sqlite_data_version)`
/// with `O(1)` point upserts/removals and zeroize-on-drop semantics.
pub(super) struct MobileSummaryIndex {
    pub(super) mutation_epoch: u64,
    pub(super) sqlite_data_version: i64,
    pub(super) entries: Vec<IndexedMobileEntry>,
    pub(super) index_by_id: HashMap<Uuid, usize>,
}

impl Drop for MobileSummaryIndex {
    /// Zeroizes all cached entries and clears the UUID lookup table on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping summary index.
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        self.entries.clear();
        self.index_by_id.clear();
    }
}

impl MobileSummaryIndex {
    /// Hydrates a fresh `MobileSummaryIndex` from `vault`.
    ///
    /// # Arguments
    /// * `vault` - Unlocked [`Vault`].
    ///
    /// # Returns
    /// * `Ok(MobileSummaryIndex)` or `Err(MobileVaultError)`.
    pub(super) fn hydrate(vault: &Vault) -> Result<Self, MobileVaultError> {
        let mutation_epoch = vault.items_mutation_epoch();
        let sqlite_data_version = vault.current_sqlite_data_version()?;
        let est_cap = vault.item_count().unwrap_or(0);
        let mut entries = Vec::with_capacity(est_cap);
        let mut index_by_id = HashMap::with_capacity(est_cap);
        vault.visit_summaries_streaming(|summary| {
            let idx = entries.len();
            index_by_id.insert(summary.id, idx);
            entries.push(IndexedMobileEntry::new(summary));
            Ok(())
        })?;
        Ok(Self {
            mutation_epoch,
            sqlite_data_version,
            entries,
            index_by_id,
        })
    }

    /// Checks whether this index matches `vault`'s current `(items_mutation_epoch, sqlite_data_version)`.
    ///
    /// # Arguments
    /// * `&self` - Summary index.
    /// * `vault` - Unlocked [`Vault`].
    ///
    /// # Returns
    /// * `Ok(bool)` indicating cache freshness, or `Err(MobileVaultError)`.
    pub(super) fn is_fresh(&self, vault: &Vault) -> Result<bool, MobileVaultError> {
        let current_epoch = vault.items_mutation_epoch();
        if self.mutation_epoch != current_epoch {
            return Ok(false);
        }
        let current_dv = vault.current_sqlite_data_version()?;
        Ok(self.sqlite_data_version == current_dv)
    }

    /// Updates or inserts a single [`ItemSummary`] in `O(1)` and refreshes dual-epoch stamps.
    ///
    /// # Arguments
    /// * `&mut self` - Summary index.
    /// * `summary` - Updated [`ItemSummary`].
    /// * `mutation_epoch` - Latest `vault.items_mutation_epoch()`.
    /// * `sqlite_data_version` - Latest `vault.current_sqlite_data_version()`.
    ///
    /// # Returns
    /// * `()`.
    pub(super) fn upsert(
        &mut self,
        summary: ItemSummary,
        mutation_epoch: u64,
        sqlite_data_version: i64,
    ) {
        let id = summary.id;
        let indexed = IndexedMobileEntry::new(summary);
        if let Some(&slot) = self.index_by_id.get(&id) {
            if let Some(existing) = self.entries.get_mut(slot) {
                *existing = indexed;
            }
        } else {
            let slot = self.entries.len();
            self.entries.push(indexed);
            self.index_by_id.insert(id, slot);
        }
        self.mutation_epoch = mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }

    /// Removes `item_id` in `O(1)` via `swap_remove` and refreshes dual-epoch stamps.
    ///
    /// # Arguments
    /// * `&mut self` - Summary index.
    /// * `item_id` - Removed [`Uuid`].
    /// * `mutation_epoch` - Latest `vault.items_mutation_epoch()`.
    /// * `sqlite_data_version` - Latest `vault.current_sqlite_data_version()`.
    ///
    /// # Returns
    /// * `()`.
    pub(super) fn remove(&mut self, item_id: &Uuid, mutation_epoch: u64, sqlite_data_version: i64) {
        if let Some(slot) = self.index_by_id.remove(item_id) {
            let _ = self.entries.swap_remove(slot);
            if let Some(moved) = self.entries.get(slot) {
                self.index_by_id.insert(moved.summary.id, slot);
            }
        }
        self.mutation_epoch = mutation_epoch;
        self.sqlite_data_version = sqlite_data_version;
    }
}

/// Evaluates the highest [`AutofillMatchRank`] across `primary_url` and `additional_urls`.
///
/// # Arguments
/// * `primary_url` - Optional primary item URL.
/// * `additional_urls` - Slice of secondary `CustomFieldKind::Url` URLs.
/// * `origin` - Validated [`ParsedAutofillOrigin`].
///
/// # Returns
/// * `Option<AutofillMatchRank>` highest match rank, or `None` if no URL matches `origin`.
pub(super) fn best_origin_match_rank(
    primary_url: Option<&str>,
    additional_urls: &[String],
    origin: &ParsedAutofillOrigin,
) -> Option<AutofillMatchRank> {
    let mut best: Option<AutofillMatchRank> = None;
    if let Some(url) = primary_url
        && let Some(rank) = match_stored_url_against_origin(url, origin)
    {
        best = Some(rank);
    }
    for extra in additional_urls {
        if let Some(rank) = match_stored_url_against_origin(extra, origin) {
            best = Some(match best {
                Some(prev) => prev.max(rank),
                None => rank,
            });
        }
    }
    best
}

/// Compares two pre-indexed AutoFill candidates with zero heap allocations.
///
/// # Arguments
/// * `ra` - Match rank of `a`.
/// * `a` - First [`IndexedMobileEntry`].
/// * `rb` - Match rank of `b`.
/// * `b` - Second [`IndexedMobileEntry`].
///
/// # Returns
/// * [`Ordering`] placing better-ranked / favorited / newer items first.
pub(super) fn compare_autofill_indexed(
    ra: AutofillMatchRank,
    a: &IndexedMobileEntry,
    rb: AutofillMatchRank,
    b: &IndexedMobileEntry,
) -> Ordering {
    rb.cmp(&ra)
        .then_with(|| b.summary.favorite.cmp(&a.summary.favorite))
        .then_with(|| b.summary.updated_at_unix.cmp(&a.summary.updated_at_unix))
        .then_with(|| a.title_lower().cmp(b.title_lower()))
        .then_with(|| a.summary.id.cmp(&b.summary.id))
}

/// Compares two cached per-origin AutoFill candidates with zero heap allocations.
///
/// # Arguments
/// * `a` - First [`CachedOriginLoginEntry`].
/// * `b` - Second [`CachedOriginLoginEntry`].
///
/// # Returns
/// * [`Ordering`] placing better-ranked / favorited / newer items first.
pub(super) fn compare_cached_origin_entries(
    a: &CachedOriginLoginEntry,
    b: &CachedOriginLoginEntry,
) -> Ordering {
    b.base_rank
        .cmp(&a.base_rank)
        .then_with(|| b.favorite.cmp(&a.favorite))
        .then_with(|| b.updated_at_unix.cmp(&a.updated_at_unix))
        .then_with(|| a.title_lower().cmp(b.title_lower()))
        .then_with(|| a.id.cmp(&b.id))
}

/// Converts a [`CachedOriginLoginEntry`] into an FFI [`MobileAutofillCandidate`].
///
/// # Arguments
/// * `entry` - Borrowed [`CachedOriginLoginEntry`].
///
/// # Returns
/// * [`MobileAutofillCandidate`].
pub(super) fn autofill_candidate_from_cached_entry(
    entry: &CachedOriginLoginEntry,
) -> MobileAutofillCandidate {
    MobileAutofillCandidate {
        item_id: entry.id.to_string(),
        title: entry.title.clone(),
        username: entry.username.clone(),
        url: entry.url.clone(),
        has_totp: entry.has_totp,
        require_step_up: entry.require_step_up,
        favorite: entry.favorite,
        match_rank: match entry.base_rank {
            AutofillMatchRank::ExactOrigin => "exact_origin".to_owned(),
            AutofillMatchRank::Subdomain => "subdomain".to_owned(),
            AutofillMatchRank::RegistrableDomain => "registrable_domain".to_owned(),
        },
    }
}

/// Converts a ranked [`ItemSummary`] into an FFI [`MobileAutofillCandidate`].
///
/// # Arguments
/// * `rank` - [`AutofillMatchRank`].
/// * `s` - Borrowed [`ItemSummary`].
///
/// # Returns
/// * [`MobileAutofillCandidate`].
pub(super) fn autofill_candidate_from_summary(
    rank: AutofillMatchRank,
    s: &ItemSummary,
) -> MobileAutofillCandidate {
    MobileAutofillCandidate {
        item_id: s.id.to_string(),
        title: s.title.clone(),
        username: s.username.clone(),
        url: s.url.clone(),
        has_totp: s.has_totp,
        require_step_up: s.require_step_up,
        favorite: s.favorite,
        match_rank: match rank {
            AutofillMatchRank::ExactOrigin => "exact_origin".to_owned(),
            AutofillMatchRank::Subdomain => "subdomain".to_owned(),
            AutofillMatchRank::RegistrableDomain => "registrable_domain".to_owned(),
        },
    }
}
