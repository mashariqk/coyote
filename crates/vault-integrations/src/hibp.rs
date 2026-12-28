// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Online Have I Been Pwned (`k`-anonymity password range, public site breach catalog, and BYOK
//! paced per-email account breach) providers.
//!
//! # Protocol & Security Invariants
//!
//! - **Password `k`-Anonymity ([`HibpOnlinePasswordProvider`]):** Splits sorted 20-byte SHA-1
//!   digests into 5-uppercase-hex prefixes (`GET /range/{5-HEX}`) and zeroizing 35-hex suffixes,
//!   requests `Add-Padding: true` and discards `:0` padded decoy rows, shuffles unique prefix
//!   queries with a rejection-sampled CSPRNG Fisher-Yates permutation so network observers cannot
//!   infer sorted digest order, and matches suffixes in constant time (`subtle::ConstantTimeEq`).
//! - **Site Catalog & BYOK Account Checks ([`HibpAccountProvider`]):** Caches the unauthenticated
//!   `/api/v3/breaches` catalog in memory for 1 hour, matches registrable eTLD+1 domains locally
//!   against item `password_updated_at_unix` timestamps using dependency-free civil calendar math,
//!   and wraps percent-encoded `/api/v3/breachedaccount/{email}` URLs and BYOK `hibp-api-key`
//!   credentials inside `Zeroizing` buffers over [`HardenedHttpClient`].

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::Deserialize;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{
    AccountBreachHit, AccountBreachProvider, DomainCheck, IntegrationError, PasswordBreachProvider,
    SiteBreachHit,
    domain::{extract_registrable_domain, percent_encode_component},
    http_client::HardenedHttpClient,
    raw_dump::parse_dump_record_line,
};

/// Default HTTPS origin for the unauthenticated HIBP Pwned Passwords `k`-anonymity range API.
const HIBP_RANGE_BASE_URL: &str = "https://api.pwnedpasswords.com";
/// Default HTTPS origin for the HIBP v3 site breach catalog and BYOK breached-account API.
const HIBP_V3_BASE_URL: &str = "https://haveibeenpwned.com";
/// In-memory TTL (`1` hour) for cached public `/api/v3/breaches` site catalog snapshots.
const SITE_CATALOG_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Online HIBP Pwned Passwords `k`-anonymity range provider (`GET /range/{5-HEX}` with
/// `Add-Padding: true` and CSPRNG Fisher-Yates prefix shuffling).
pub struct HibpOnlinePasswordProvider {
    client: Arc<HardenedHttpClient>,
    base_url: String,
}

impl HibpOnlinePasswordProvider {
    /// Creates an online HIBP Pwned Passwords `k`-anonymity provider targeting `https://api.pwnedpasswords.com`.
    ///
    /// # Arguments
    /// * `client` - Shared SSRF-guarded [`HardenedHttpClient`] used to issue padded `/range/{5-HEX}` requests.
    ///
    /// # Returns
    /// Configured [`HibpOnlinePasswordProvider`] instance.
    pub fn new(client: Arc<HardenedHttpClient>) -> Self {
        Self {
            client,
            base_url: HIBP_RANGE_BASE_URL.to_owned(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_base_url_for_test(
        client: Arc<HardenedHttpClient>,
        base_url: String,
    ) -> Self {
        Self { client, base_url }
    }
}

impl PasswordBreachProvider for HibpOnlinePasswordProvider {
    /// Queries unique 5-hex SHA-1 prefixes in CSPRNG-shuffled order with `Add-Padding: true`,
    /// checks `on_step` before every prefix HTTP request (and every `<= 50 ms` during a bounded
    /// HTTP `429` `Retry-After` backoff), strips `:0` padded decoy entries, and matches 35-hex
    /// suffixes in constant time.
    ///
    /// # Arguments
    /// * `digests` - Ascending-sorted slice of 20-byte SHA-1 password digests to check.
    /// * `on_step` - Cooperative progress and cancellation callback invoked with `(completed_prefixes, total_prefixes)`.
    ///
    /// # Returns
    /// Vector of breach occurrence counts (`0` when unbreached or only matched by `:0` padding)
    /// aligned 1:1 with `digests`, or [`IntegrationError`] on cancellation, unsorted input,
    /// persistent HTTP `429` rate limiting, transport failure, or malformed range lines.
    fn check_sorted_sha1_cancellable(
        &self,
        digests: &[[u8; 20]],
        on_step: &mut dyn FnMut(usize, usize) -> Result<(), IntegrationError>,
    ) -> Result<Vec<u64>, IntegrationError> {
        if digests.is_empty() {
            on_step(0, 0)?;
            return Ok(Vec::new());
        }
        for pair in digests.windows(2) {
            if let [left, right] = pair
                && left > right
            {
                return Err(IntegrationError::InvalidConfig(
                    "SHA-1 digests passed to check_sorted_sha1 must be sorted ascending".into(),
                ));
            }
        }

        // Group digest indices by 5-uppercase-hex prefix (`20` bits) while storing each 35-hex
        // suffix in `Zeroizing`.
        type PrefixSuffixEntries = Vec<(usize, Zeroizing<[u8; 35]>)>;
        let mut prefix_groups: BTreeMap<[u8; 5], PrefixSuffixEntries> = BTreeMap::new();
        for (idx, digest) in digests.iter().enumerate() {
            let full_hex = upper_hex_40(digest);
            let mut prefix = [0u8; 5];
            prefix.copy_from_slice(
                full_hex
                    .get(..5)
                    .ok_or_else(|| IntegrationError::MalformedResponse("prefix slice".into()))?,
            );
            let mut suffix = Zeroizing::new([0u8; 35]);
            suffix.copy_from_slice(
                full_hex
                    .get(5..)
                    .ok_or_else(|| IntegrationError::MalformedResponse("suffix slice".into()))?,
            );
            prefix_groups.entry(prefix).or_default().push((idx, suffix));
        }

        // Shuffle unique 5-hex prefixes using CSPRNG Fisher-Yates so network observers cannot
        // correlate query order with sorted digest order.
        let mut prefixes: Vec<[u8; 5]> = prefix_groups.keys().copied().collect();
        csprng_fisher_yates_shuffle(&mut prefixes)?;

        let total_prefixes = prefixes.len();
        let mut counts = vec![0u64; digests.len()];
        for (step_idx, prefix) in prefixes.into_iter().enumerate() {
            on_step(step_idx, total_prefixes)?;
            let prefix_str = std::str::from_utf8(&prefix)
                .map_err(|_| IntegrationError::MalformedResponse("invalid prefix UTF-8".into()))?;
            let url = format!("{}/range/{prefix_str}", self.base_url);
            let mut response = self.client.get(&url, &[("Add-Padding", "true")])?;
            if response.status == 429 {
                let backoff_ms = response
                    .retry_after_secs
                    .unwrap_or(2)
                    .saturating_mul(1000)
                    .clamp(250, 30_000);
                sleep_with_step_cancellation(backoff_ms, step_idx, total_prefixes, on_step)?;
                response = self.client.get(&url, &[("Add-Padding", "true")])?;
                if response.status == 429 {
                    return Err(IntegrationError::RateLimited {
                        retry_after_ms: response
                            .retry_after_secs
                            .unwrap_or(2)
                            .saturating_mul(1000)
                            .clamp(250, 30_000),
                    });
                }
            }
            if response.status != 200 {
                return Err(IntegrationError::Transport(format!(
                    "HIBP range lookup returned HTTP {}",
                    response.status
                )));
            }
            let Some(targets) = prefix_groups.get(&prefix) else {
                continue;
            };
            let body_text = std::str::from_utf8(response.body.as_slice()).map_err(|_| {
                IntegrationError::MalformedResponse("HIBP range response is not valid UTF-8".into())
            })?;
            for raw_line in body_text.lines() {
                let trimmed = raw_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (raw_suffix_upper, count) = parse_dump_record_line(trimmed.as_bytes(), 35)
                    .map_err(|_| {
                        IntegrationError::MalformedResponse(
                            "malformed line in HIBP range response".into(),
                        )
                    })?;
                let suffix_upper = Zeroizing::new(raw_suffix_upper);
                // Ignore `:0` padded decoy rows added by `Add-Padding: true`.
                if count == 0 {
                    continue;
                }
                for (digest_idx, expected_suffix) in targets {
                    if bool::from(suffix_upper.as_slice().ct_eq(expected_suffix.as_slice()))
                        && let Some(slot) = counts.get_mut(*digest_idx)
                    {
                        *slot = count;
                    }
                }
            }
        }
        on_step(total_prefixes, total_prefixes)?;
        Ok(counts)
    }
}

/// Sleeps for `total_ms` in bounded `<= 50 ms` slices while polling `on_step` so an HTTP `429`
/// `Retry-After` pause aborts promptly if the caller cancels or the vault locks.
///
/// # Arguments
/// * `total_ms` - Clamped backoff duration in milliseconds (`250..=30_000`).
/// * `completed_prefixes` - Number of completed 5-hex prefix queries so far.
/// * `total_prefixes` - Total unique 5-hex prefix queries in the current batch.
/// * `on_step` - Cooperative cancellation and progress callback.
///
/// # Returns
/// `Ok(())` when the backoff finishes without cancellation, or `Err(IntegrationError)` if `on_step` aborts.
fn sleep_with_step_cancellation(
    total_ms: u64,
    completed_prefixes: usize,
    total_prefixes: usize,
    on_step: &mut dyn FnMut(usize, usize) -> Result<(), IntegrationError>,
) -> Result<(), IntegrationError> {
    let deadline = Instant::now() + Duration::from_millis(total_ms);
    while Instant::now() < deadline {
        on_step(completed_prefixes, total_prefixes)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
    on_step(completed_prefixes, total_prefixes)
}

/// Encodes a 20-byte SHA-1 digest into a zeroizing 40-byte uppercase ASCII hexadecimal buffer.
///
/// # Arguments
/// * `digest` - Raw 20-byte SHA-1 password digest.
///
/// # Returns
/// `Zeroizing<[u8; 40]>` containing uppercase hexadecimal ASCII bytes (`0-9`, `A-F`).
fn upper_hex_40(digest: &[u8; 20]) -> Zeroizing<[u8; 40]> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Zeroizing::new([0u8; 40]);
    for (idx, byte) in digest.iter().copied().enumerate() {
        if let Some(hi) = out.get_mut(idx * 2)
            && let Some(ch) = HEX.get(usize::from(byte >> 4))
        {
            *hi = *ch;
        }
        if let Some(lo) = out.get_mut(idx * 2 + 1)
            && let Some(ch) = HEX.get(usize::from(byte & 0x0f))
        {
            *lo = *ch;
        }
    }
    out
}

/// Permutes `items` uniformly in place using a Fisher-Yates shuffle backed by rejection-sampled
/// 64-bit OS CSPRNG draws (`getrandom`) to eliminate modulo bias.
///
/// # Arguments
/// * `items` - Mutable slice of elements (such as 5-hex SHA-1 prefixes) to shuffle in place.
///
/// # Returns
/// `Ok(())` after shuffling `items`, or [`IntegrationError::Transport`] if the OS CSPRNG fails.
fn csprng_fisher_yates_shuffle<T>(items: &mut [T]) -> Result<(), IntegrationError> {
    if items.len() <= 1 {
        return Ok(());
    }
    for i in (1..items.len()).rev() {
        let bound = (i + 1) as u64;
        let zone = u64::MAX - (u64::MAX % bound);
        let j = loop {
            let mut raw = [0u8; 8];
            getrandom::fill(&mut raw)
                .map_err(|_| IntegrationError::Transport("CSPRNG unavailable".into()))?;
            let sample = u64::from_le_bytes(raw);
            if sample < zone {
                break usize::try_from(sample % bound).unwrap_or(0);
            }
        };
        items.swap(i, j);
    }
    Ok(())
}

/// Deserialized breach entry returned by HIBP `/api/v3/breaches` and `/api/v3/breachedaccount/{email}`.
#[derive(Debug, Clone, Deserialize)]
struct HibpCatalogEntry {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Title")]
    title: String,
    #[serde(rename = "Domain")]
    domain: String,
    #[serde(rename = "BreachDate")]
    breach_date: String,
    #[serde(rename = "PwnCount", default)]
    pwn_count: u64,
    #[serde(rename = "DataClasses", default)]
    data_classes: Vec<String>,
    #[serde(rename = "IsRetired", default)]
    is_retired: bool,
    #[serde(rename = "IsSpamList", default)]
    is_spam_list: bool,
}

/// Shared in-memory TTL cache for the public HIBP `/api/v3/breaches` site catalog.
#[derive(Default)]
pub struct SiteCatalogCache {
    inner: Mutex<Option<(Instant, Vec<HibpCatalogEntry>)>>,
}

/// HIBP public site breach catalog + optional BYOK per-email `/api/v3/breachedaccount/{email}`
/// provider.
pub struct HibpAccountProvider {
    client: Arc<HardenedHttpClient>,
    catalog_cache: Arc<SiteCatalogCache>,
    api_key: Option<Zeroizing<String>>,
    base_url: String,
}

impl HibpAccountProvider {
    /// Creates an HIBP account and site-catalog breach provider targeting `https://haveibeenpwned.com`.
    ///
    /// # Arguments
    /// * `client` - Shared SSRF-guarded [`HardenedHttpClient`] for outbound HTTPS requests.
    /// * `catalog_cache` - Shared 1-hour TTL cache for the public `/api/v3/breaches` catalog.
    /// * `api_key` - Optional zeroizing BYOK `hibp-api-key` required for per-email `/api/v3/breachedaccount` checks.
    ///
    /// # Returns
    /// Configured [`HibpAccountProvider`] instance.
    pub fn new(
        client: Arc<HardenedHttpClient>,
        catalog_cache: Arc<SiteCatalogCache>,
        api_key: Option<Zeroizing<String>>,
    ) -> Self {
        Self {
            client,
            catalog_cache,
            api_key,
            base_url: HIBP_V3_BASE_URL.to_owned(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_base_url_for_test(
        client: Arc<HardenedHttpClient>,
        catalog_cache: Arc<SiteCatalogCache>,
        api_key: Option<Zeroizing<String>>,
        base_url: String,
    ) -> Self {
        Self {
            client,
            catalog_cache,
            api_key,
            base_url,
        }
    }

    /// Returns the public HIBP site breach catalog from the 1-hour in-memory cache or fetches and
    /// validates a fresh JSON snapshot from `GET /api/v3/breaches`.
    ///
    /// # Arguments
    /// * `self` - Account breach provider holding the HTTP client and shared [`SiteCatalogCache`].
    ///
    /// # Returns
    /// Cloned vector of [`HibpCatalogEntry`] records, or [`IntegrationError`] on rate limiting,
    /// non-`200` HTTP status, non-JSON content, or JSON deserialization failure.
    fn load_catalog(&self) -> Result<Vec<HibpCatalogEntry>, IntegrationError> {
        if let Ok(guard) = self.catalog_cache.inner.lock()
            && let Some((fetched_at, entries)) = guard.as_ref()
            && fetched_at.elapsed() < SITE_CATALOG_CACHE_TTL
        {
            return Ok(entries.clone());
        }
        let url = format!("{}/api/v3/breaches", self.base_url);
        let response = self.client.get(&url, &[("Accept", "application/json")])?;
        if response.status == 429 {
            return Err(IntegrationError::RateLimited {
                retry_after_ms: response
                    .retry_after_secs
                    .unwrap_or(5)
                    .saturating_mul(1000)
                    .clamp(1_000, 300_000),
            });
        }
        if response.status != 200 {
            return Err(IntegrationError::Transport(format!(
                "HIBP breach catalog returned HTTP {}",
                response.status
            )));
        }
        ensure_json_content_type_or_shape(&response.content_type, response.body.as_slice())?;
        let catalog: Vec<HibpCatalogEntry> = serde_json::from_slice(response.body.as_slice())
            .map_err(|_| {
                IntegrationError::MalformedResponse("invalid HIBP breach catalog JSON".into())
            })?;
        if let Ok(mut guard) = self.catalog_cache.inner.lock() {
            *guard = Some((Instant::now(), catalog.clone()));
        }
        Ok(catalog)
    }
}

impl AccountBreachProvider for HibpAccountProvider {
    /// Matches login items' registrable eTLD+1 domains locally against non-retired, non-spam HIBP
    /// site catalog entries whose UTC end-of-day breach date exceeds `password_updated_at_unix`.
    ///
    /// # Arguments
    /// * `domains` - Slice of [`DomainCheck`] items containing item UUIDs, domains/URLs, and password timestamps.
    ///
    /// # Returns
    /// Vector of [`SiteBreachHit`] matches requiring password rotation, or [`IntegrationError`] if
    /// loading the public site catalog fails.
    fn check_site_catalog(
        &self,
        domains: &[DomainCheck],
    ) -> Result<Vec<SiteBreachHit>, IntegrationError> {
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        let catalog = self.load_catalog()?;
        let mut by_domain: BTreeMap<String, Vec<&HibpCatalogEntry>> = BTreeMap::new();
        for entry in &catalog {
            if entry.is_retired || entry.is_spam_list || entry.domain.trim().is_empty() {
                continue;
            }
            if let Some(reg) = extract_registrable_domain(&entry.domain) {
                by_domain.entry(reg).or_default().push(entry);
            }
        }

        let mut hits = Vec::new();
        for check in domains {
            let Some(reg) = extract_registrable_domain(&check.domain) else {
                continue;
            };
            let Some(entries) = by_domain.get(&reg) else {
                continue;
            };
            for entry in entries {
                let Some(breach_end_of_day_unix) =
                    parse_yyyy_mm_dd_end_of_day_utc(&entry.breach_date)
                else {
                    continue;
                };
                if breach_end_of_day_unix > check.password_updated_at_unix {
                    hits.push(SiteBreachHit {
                        item_id: check.item_id,
                        domain: reg.clone(),
                        breach_name: entry.name.clone(),
                        breach_title: entry.title.clone(),
                        breach_date: entry.breach_date.clone(),
                        pwn_count: entry.pwn_count,
                    });
                }
            }
        }
        Ok(hits)
    }

    /// Queries `GET /api/v3/breachedaccount/{email}?truncateResponse=false` using the configured
    /// BYOK `hibp-api-key`, zeroizing both the percent-encoded email component and request URL on drop.
    ///
    /// # Arguments
    /// * `email` - Account email address to query (empty or `@`-less strings return `Ok(Vec::new())` without network I/O).
    ///
    /// # Returns
    /// Vector of [`AccountBreachHit`] records (`Ok(Vec::new())` on HTTP `404`), or
    /// [`IntegrationError`] when the API key is missing/rejected (`401`/`403`), rate-limited (`429`), or malformed.
    fn check_email(&self, email: &str) -> Result<Vec<AccountBreachHit>, IntegrationError> {
        let api_key = self
            .api_key
            .as_ref()
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                IntegrationError::InvalidConfig("HIBP API key is not configured".into())
            })?;
        let trimmed = email.trim();
        if trimmed.is_empty() || !trimmed.contains('@') {
            return Ok(Vec::new());
        }
        let encoded = percent_encode_component(trimmed);
        let url = Zeroizing::new(format!(
            "{}/api/v3/breachedaccount/{}?truncateResponse=false",
            self.base_url,
            encoded.as_str()
        ));
        let response = self.client.get(
            url.as_str(),
            &[
                ("hibp-api-key", api_key.as_str()),
                ("Accept", "application/json"),
            ],
        )?;
        match response.status {
            404 => Ok(Vec::new()),
            401 | 403 => Err(IntegrationError::Unauthorized),
            429 => Err(IntegrationError::RateLimited {
                retry_after_ms: response
                    .retry_after_secs
                    .unwrap_or(6)
                    .saturating_mul(1000)
                    .clamp(1_000, 300_000),
            }),
            200 => {
                if response.body.is_empty() {
                    return Ok(Vec::new());
                }
                ensure_json_content_type_or_shape(
                    &response.content_type,
                    response.body.as_slice(),
                )?;
                let entries: Vec<HibpCatalogEntry> =
                    serde_json::from_slice(response.body.as_slice()).map_err(|_| {
                        IntegrationError::MalformedResponse(
                            "invalid HIBP breachedaccount JSON".into(),
                        )
                    })?;
                Ok(entries
                    .into_iter()
                    .map(|entry| AccountBreachHit {
                        breach_name: entry.name,
                        breach_title: entry.title,
                        domain: entry.domain,
                        breach_date: entry.breach_date,
                        data_classes: entry.data_classes,
                    })
                    .collect())
            }
            status => Err(IntegrationError::Transport(format!(
                "HIBP account lookup returned HTTP {status}"
            ))),
        }
    }
}

/// Verifies that an HTTP response declares a JSON `Content-Type` (when present) and starts with a
/// JSON object (`{`) or array (`[`) delimiter after leading ASCII whitespace.
///
/// # Arguments
/// * `content_type` - Optional `Content-Type` header string returned by the upstream endpoint.
/// * `body` - Raw response body bytes to inspect before `serde_json` parsing.
///
/// # Returns
/// `Ok(())` when both header and leading byte shape are JSON-compatible, or
/// [`IntegrationError::MalformedResponse`] if an HTML error page or non-JSON payload was returned.
pub(crate) fn ensure_json_content_type_or_shape(
    content_type: &Option<String>,
    body: &[u8],
) -> Result<(), IntegrationError> {
    if let Some(ct) = content_type
        && !ct.to_ascii_lowercase().contains("json")
    {
        return Err(IntegrationError::MalformedResponse(
            "expected application/json response from provider".into(),
        ));
    }
    let first_non_ws = body.iter().copied().find(|b| !b.is_ascii_whitespace());
    if !matches!(first_non_ws, Some(b'{' | b'[')) {
        return Err(IntegrationError::MalformedResponse(
            "provider returned non-JSON body".into(),
        ));
    }
    Ok(())
}

/// Returns the number of calendar days in Gregorian `(year, month)` accounting for leap years.
///
/// # Arguments
/// * `year` - Gregorian year in `1970..=2500`.
/// * `month` - Calendar month in `1..=12`.
///
/// # Returns
/// Exact day count (`28`, `29`, `30`, or `31`) for `(year, month)`.
fn max_day_for_month(year: i64, month: i64) -> i64 {
    match month {
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap { 29 } else { 28 }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Converts an ISO-8601 `"YYYY-MM-DD"` calendar date into UTC `23:59:59` Unix timestamp seconds
/// using Howard Hinnant's `days_from_civil` formula with zero external date crates.
///
/// # Arguments
/// * `raw` - Date string expected in strict 10-byte `"YYYY-MM-DD"` format within years `1970..=2500`.
///
/// # Returns
/// `Some(unix_seconds)` representing `23:59:59` UTC on that date, or `None` if `raw` is malformed
/// or outside valid Gregorian per-month calendar bounds (`1970..=2500`, `01..=12`, `01..=max_day`).
pub fn parse_yyyy_mm_dd_end_of_day_utc(raw: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.len() != 10
        || trimmed.as_bytes().get(4) != Some(&b'-')
        || trimmed.as_bytes().get(7) != Some(&b'-')
    {
        return None;
    }
    let year: i64 = trimmed.get(0..4)?.parse().ok()?;
    let month: i64 = trimmed.get(5..7)?.parse().ok()?;
    let day: i64 = trimmed.get(8..10)?.parse().ok()?;
    if !(1970..=2500).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=max_day_for_month(year, month)).contains(&day)
    {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days.saturating_mul(86_400).saturating_add(86_399))
}

#[cfg(test)]
mod tests {
    use std::{io::Write, net::TcpListener, sync::Arc, thread};

    use sha1::{Digest, Sha1};
    use uuid::Uuid;
    use zeroize::Zeroizing;

    use super::{
        HibpAccountProvider, HibpOnlinePasswordProvider, SiteCatalogCache,
        parse_yyyy_mm_dd_end_of_day_utc,
    };
    use crate::{
        AccountBreachProvider, DomainCheck, IntegrationError, PasswordBreachProvider,
        http_client::{HardenedHttpClient, read_test_http_request},
    };

    #[test]
    fn hibp_online_ignores_zero_padded_decoys_and_account_handles_404_429_and_catalog() {
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("1970-01-01"), Some(86_399));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let d_pwned: [u8; 20] = Sha1::digest(b"password123").into();
        let d_padded_decoy: [u8; 20] = Sha1::digest(b"not-actually-pwned-decoy").into();
        let pwned_hex = hex::encode_upper(d_pwned);
        let decoy_hex = hex::encode_upper(d_padded_decoy);
        let pwned_prefix = pwned_hex[..5].to_owned();
        let pwned_suffix = pwned_hex[5..].to_owned();
        let decoy_prefix = decoy_hex[..5].to_owned();
        let decoy_suffix = decoy_hex[5..].to_owned();

        let server = thread::spawn(move || {
            for _ in 0..5 {
                let Some(mut stream) = crate::http_client::accept_test_stream(
                    &listener,
                    std::time::Duration::from_secs(5),
                ) else {
                    break;
                };
                let req = read_test_http_request(&mut stream);
                let first_line = req.lines().next().unwrap_or("");
                let resp = if first_line.contains(&format!("/range/{pwned_prefix}")) {
                    let body =
                        format!("{pwned_suffix}:4219\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first_line.contains(&format!("/range/{decoy_prefix}")) {
                    let body = format!("{decoy_suffix}:0\r\n");
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first_line.contains("/api/v3/breaches") {
                    let body = r#"[{"Name":"ExampleBreach","Title":"Example Breach","Domain":"example.com","BreachDate":"2025-06-15","PwnCount":1000,"DataClasses":["Passwords"]}]"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first_line.contains("/api/v3/breachedaccount/clean%40example.com") {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else {
                    "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let client = Arc::new(HardenedHttpClient::new_loopback_for_test(addr));
        let base = format!("http://127.0.0.1:{}", addr.port());
        let pw_provider =
            HibpOnlinePasswordProvider::with_base_url_for_test(Arc::clone(&client), base.clone());
        let mut sorted = vec![d_pwned, d_padded_decoy];
        sorted.sort();
        let counts = pw_provider.check_sorted_sha1(&sorted).unwrap();
        let expected: Vec<u64> = sorted
            .iter()
            .map(|d| if *d == d_pwned { 4219 } else { 0 })
            .collect();
        assert_eq!(counts, expected);

        let acct = HibpAccountProvider::with_base_url_for_test(
            client,
            Arc::new(SiteCatalogCache::default()),
            Some(Zeroizing::new("hibp-key".into())),
            base,
        );
        let item_old = Uuid::new_v4();
        let item_rotated = Uuid::new_v4();
        let site_hits = acct
            .check_site_catalog(&[
                DomainCheck {
                    item_id: item_old,
                    domain: "https://login.example.com/auth".into(),
                    password_updated_at_unix: 1_700_000_000, // 2023 < 2025-06-15
                },
                DomainCheck {
                    item_id: item_rotated,
                    domain: "https://example.com".into(),
                    password_updated_at_unix: 1_760_000_000, // late 2025 > 2025-06-15
                },
            ])
            .unwrap();
        assert_eq!(site_hits.len(), 1);
        assert_eq!(site_hits[0].item_id, item_old);

        assert!(acct.check_email("clean@example.com").unwrap().is_empty());
        assert_eq!(
            acct.check_email("throttled@example.com"),
            Err(IntegrationError::RateLimited {
                retry_after_ms: 7000
            })
        );
        let _ = server.join();
    }

    #[test]
    fn hibp_date_parser_rejects_impossible_calendar_days() {
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2026-02-29"), None);
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2026-02-31"), None);
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2100-02-29"), None);
        assert!(parse_yyyy_mm_dd_end_of_day_utc("2024-02-29").is_some());
        assert!(parse_yyyy_mm_dd_end_of_day_utc("2400-02-29").is_some());
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2026-04-31"), None);
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2026-06-31"), None);
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2026-09-31"), None);
        assert_eq!(parse_yyyy_mm_dd_end_of_day_utc("2026-11-31"), None);
        assert!(parse_yyyy_mm_dd_end_of_day_utc("2026-12-31").is_some());
    }
}
