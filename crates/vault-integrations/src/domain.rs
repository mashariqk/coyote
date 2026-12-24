// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Local registrable domain extraction and privacy-preserving alias prefix suggestions.

use std::net::IpAddr;

/// Common two-label public suffix endings handled locally without external network calls.
const MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "ac.jp",
    "ac.kr",
    "ac.nz",
    "ac.uk",
    "ac.za",
    "co.id",
    "co.il",
    "co.in",
    "co.jp",
    "co.ke",
    "co.kr",
    "co.nz",
    "co.th",
    "co.tr",
    "co.uk",
    "co.za",
    "com.ar",
    "com.au",
    "com.br",
    "com.cn",
    "com.co",
    "com.hk",
    "com.mx",
    "com.my",
    "com.ng",
    "com.pe",
    "com.ph",
    "com.pl",
    "com.sa",
    "com.sg",
    "com.tr",
    "com.tw",
    "com.ua",
    "com.vn",
    "edu.au",
    "edu.br",
    "edu.cn",
    "edu.hk",
    "edu.mx",
    "edu.sg",
    "edu.tw",
    "eu.org",
    "github.io",
    "gov.au",
    "gov.br",
    "gov.in",
    "gov.uk",
    "ne.jp",
    "net.au",
    "net.br",
    "net.cn",
    "net.nz",
    "net.uk",
    "or.jp",
    "or.kr",
    "org.au",
    "org.br",
    "org.il",
    "org.in",
    "org.nz",
    "org.uk",
    "org.za",
];

/// Extracts the normalized lowercase hostname from a URL or bare host string, rejecting IP
/// literals, `localhost`, userinfo-smuggled authorities, and malformed labels.
pub fn extract_clean_hostname(url_or_host: &str) -> Option<String> {
    let trimmed = url_or_host.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return None;
    }
    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return None;
        }
        rest
    } else {
        trimmed
    };
    let authority_end = without_scheme
        .find(['/', '?', '#'])
        .unwrap_or(without_scheme.len());
    let authority = without_scheme.get(..authority_end)?;
    if authority.is_empty() || authority.contains('@') || authority.starts_with('[') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return None,
        None => authority,
    };
    let normalized = host.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty()
        || normalized.len() > 253
        || normalized == "localhost"
        || normalized.parse::<IpAddr>().is_ok()
    {
        return None;
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let valid_labels = labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    let tld_valid = labels
        .last()
        .is_some_and(|tld| tld.len() >= 2 && !tld.bytes().all(|b| b.is_ascii_digit()));
    if !valid_labels || !tld_valid {
        return None;
    }
    Some(normalized)
}

/// Extracts the registrable eTLD+1 domain (e.g., `login.accounts.example.co.uk` -> `example.co.uk`)
/// strictly locally in Rust so site breach catalog checks and alias suggestions never send URLs out.
pub fn extract_registrable_domain(url_or_host: &str) -> Option<String> {
    let host = extract_clean_hostname(url_or_host)?;
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return Some(host);
    }
    let last_two = format!(
        "{}.{}",
        labels.get(labels.len().checked_sub(2)?).copied()?,
        labels.last().copied()?
    );
    let needed = if MULTI_LABEL_PUBLIC_SUFFIXES
        .binary_search(&last_two.as_str())
        .is_ok()
    {
        3usize
    } else {
        2usize
    };
    if labels.len() <= needed {
        return Some(host);
    }
    let start = labels.len().checked_sub(needed)?;
    Some(labels.get(start..)?.join("."))
}

/// Derives a sanitized SimpleLogin `alias_prefix` suggestion (`[a-z0-9._-]`, `1..=32` chars)
/// locally from a login item's URL registrable domain or title without leaking the domain online.
pub fn suggest_alias_prefix(url: Option<&str>, title: Option<&str>) -> Option<String> {
    if let Some(raw_url) = url
        && let Some(reg) = extract_registrable_domain(raw_url)
        && let Some(first_label) = reg.split('.').next()
        && let Some(cleaned) = sanitize_alias_prefix(first_label)
    {
        return Some(cleaned);
    }
    if let Some(raw_title) = title
        && let Some(cleaned) = sanitize_alias_prefix(raw_title)
    {
        return Some(cleaned);
    }
    None
}

/// Sanitizes an alias prefix into lowercase `[a-z0-9_-]` (`1..=32` chars), collapsing separators.
pub fn sanitize_alias_prefix(input: &str) -> Option<String> {
    let mut out = String::with_capacity(32);
    let mut prev_sep = true;
    for ch in input.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            out.push(lower);
            prev_sep = false;
        } else if matches!(lower, '-' | '_' | '.' | ' ') && !prev_sep && !out.is_empty() {
            out.push('-');
            prev_sep = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    let trimmed = out.trim_matches(['-', '_', '.']);
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Percent-encodes a query or path segment per RFC 3986 unreserved characters.
pub fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().saturating_mul(2));
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{extract_registrable_domain, suggest_alias_prefix};

    #[test]
    fn registrable_domain_and_prefix_extraction_stay_local_and_accurate() {
        assert_eq!(
            extract_registrable_domain("https://app.sub.github.com:8443/login?x=1"),
            Some("github.com".into())
        );
        assert_eq!(
            extract_registrable_domain("portal.service.gov.uk/path"),
            Some("service.gov.uk".into())
        );
        assert_eq!(extract_registrable_domain("http://127.0.0.1:8080"), None);
        assert_eq!(
            extract_registrable_domain("https://user:pass@example.com"),
            None
        );
        assert_eq!(
            suggest_alias_prefix(Some("https://signin.amazon.co.uk/ap"), Some("Shopping")),
            Some("amazon".into())
        );
        assert_eq!(
            suggest_alias_prefix(None, Some("Acme Cloud (Prod)!")),
            Some("acme-cloud-prod".into())
        );
    }
}
