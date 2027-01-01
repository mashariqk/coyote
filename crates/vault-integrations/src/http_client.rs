// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! SSRF-hardened `rustls` (TLS 1.2/1.3) HTTP client with disabled redirects and bounded reads.
//!
//! # Security & Transport Invariants
//!
//! - **Defense-in-Depth SSRF Filtering:** Validates both configured base URLs
//!   ([`normalize_custom_https_base_url`]) and every DNS-resolved socket address at connection time
//!   (`SsrfGuardedResolver`) against [`is_public_routable_ip`], blocking loopback, RFC 1918,
//!   RFC 4193 ULA, link-local / cloud IMDS (`169.254.169.254`), CGNAT (`100.64.0.0/10`), NAT64,
//!   non-public 6to4, IPv4-mapped/translated IPv6, numeric/hex IPv4 aliases, and DNS rebinding.
//! - **Bounded DNS Concurrency & Deadlines:** Caps concurrent OS `getaddrinfo` lookups at
//!   [`MAX_CONCURRENT_DNS_LOOKUPS`] (`8`) and enforces a `<= 5s` resolution deadline so stalled
//!   resolvers cannot exhaust daemon threads.
//! - **Zero Redirects & Bounded Zeroizing Reads:** Enforces `https://`, native OS certificate
//!   verification (`rustls-platform-verifier` + `ring`), `max_redirects = 0` (rejecting all `3xx`
//!   responses so API keys never follow cross-origin redirects), and `2 MiB` (`MAX_HTTP_BODY_BYTES`)
//!   response caps read directly into `Zeroizing<Vec<u8>>`.

use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use ureq::{
    Agent,
    config::Config,
    http::Uri,
    tls::{TlsConfig, TlsProvider},
    unversioned::{
        resolver::{ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};
use zeroize::Zeroizing;

use crate::IntegrationError;

/// Maximum TCP + TLS connection establishment timeout (`5` seconds).
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum HTTP response header and body read timeout (`15` seconds).
pub const READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Hard ceiling (`2 MiB`) on decompressed HTTP response body bytes buffered into memory.
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum simultaneous background OS DNS resolution threads permitted across a resolver instance.
pub const MAX_CONCURRENT_DNS_LOOKUPS: usize = 8;
/// Fixed `User-Agent` header sent on outbound Coyote integration requests.
pub const COYOTE_USER_AGENT: &str = "CoyoteVault/1.0";

/// Returns `true` only for globally routable unicast public IPv4 addresses, rejecting unspecified,
/// RFC 1918 private, RFC 6598 CGNAT, loopback, link-local/IMDS (`169.254.0.0/16`), IETF protocol
/// assignments, 6to4 relay anycast, benchmarking, documentation (`TEST-NET`), multicast, and broadcast ranges.
///
/// # Arguments
/// * `ip` - IPv4 address to classify.
///
/// # Returns
/// `true` if `ip` belongs to globally routable public unicast IPv4 space; `false` otherwise.
pub fn is_public_routable_ipv4(ip: Ipv4Addr) -> bool {
    let [o0, o1, o2, _] = ip.octets();
    // 0.0.0.0/8 (unspecified / "this" network)
    if o0 == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918)
    if o0 == 10 {
        return false;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if o0 == 100 && (o1 & 0b1100_0000) == 64 {
        return false;
    }
    // 127.0.0.0/8 (loopback)
    if o0 == 127 {
        return false;
    }
    // 169.254.0.0/16 (link-local / cloud metadata 169.254.169.254)
    if o0 == 169 && o1 == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918)
    if o0 == 172 && (16..=31).contains(&o1) {
        return false;
    }
    // 192.0.0.0/24 & 192.0.2.0/24 (IETF protocol assignments / TEST-NET-1)
    if o0 == 192 && o1 == 0 && (o2 == 0 || o2 == 2) {
        return false;
    }
    // 192.88.99.0/24 (deprecated 6to4 relay anycast, RFC 7526)
    if o0 == 192 && o1 == 88 && o2 == 99 {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918)
    if o0 == 192 && o1 == 168 {
        return false;
    }
    // 198.18.0.0/15 (benchmarking) & 198.51.100.0/24 (TEST-NET-2)
    if o0 == 198 && (o1 == 18 || o1 == 19 || (o1 == 51 && o2 == 100)) {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if o0 == 203 && o1 == 0 && o2 == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
    if o0 >= 224 {
        return false;
    }
    true
}

/// Returns `true` only for globally routable unicast public IPv6 addresses (`2000::/3`),
/// rejecting NAT64, 6to4 non-public embeddings, IPv4-mapped/compatible private targets,
/// Teredo/benchmarking/ORCHIDv2 (`2001::/23`), documentation, discard, site-local, ULA,
/// link-local, and multicast ranges.
///
/// # Arguments
/// * `ip` - IPv6 address to classify (including recursive validation of IPv4-mapped and `2002::/16` 6to4 addresses).
///
/// # Returns
/// `true` if `ip` belongs to globally routable public unicast IPv6 space; `false` otherwise.
pub fn is_public_routable_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_public_routable_ipv4(mapped_v4);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = ip.segments();
    // IPv4-compatible `::x.x.x.x` and SIIT IPv4-translated `::ffff:0:x.x.x.x`
    if s0 == 0
        && s1 == 0
        && s2 == 0
        && s3 == 0
        && ((s4 == 0 && s5 == 0) || (s4 == 0xffff && s5 == 0))
    {
        let _ = (s6, s7);
        return false;
    }
    // NAT64 well-known `64:ff9b::/96` and local-use `64:ff9b:1::/48` (RFC 6052 / RFC 8215)
    if s0 == 0x0064 && s1 == 0xff9b && ((s2 == 0 && s3 == 0 && s4 == 0 && s5 == 0) || s2 == 0x0001)
    {
        return false;
    }
    // Discard-only `100::/64` (RFC 6666)
    if s0 == 0x0100 && s1 == 0 && s2 == 0 && s3 == 0 {
        return false;
    }
    // fc00::/7 (RFC 4193 unique-local), fe80::/10 (link-local), fec0::/10 (deprecated site-local)
    if (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xffc0) == 0xfec0 {
        return false;
    }
    // Require IANA Global Unicast space `2000::/3` (blocks `5f00::/16` SRv6 and reserved space)
    if (s0 & 0xe000) != 0x2000 {
        return false;
    }
    // `2001::/23` IETF protocol assignments (includes Teredo `2001:0::/32`,
    // benchmarking `2001:2::/48`, and ORCHIDv2 `2001:20::/28`) and `2001:db8::/32` documentation
    if s0 == 0x2001 && (s1 <= 0x01ff || s1 == 0x0db8) {
        return false;
    }
    // `2002::/16` 6to4 (RFC 3056): validate embedded 32-bit IPv4 destination
    if s0 == 0x2002 {
        let embedded_v4 = Ipv4Addr::new(
            (s1 >> 8) as u8,
            (s1 & 0xff) as u8,
            (s2 >> 8) as u8,
            (s2 & 0xff) as u8,
        );
        return is_public_routable_ipv4(embedded_v4);
    }
    // `3fff::/20` documentation prefix (RFC 9637)
    !(s0 == 0x3fff && (s1 & 0xf000) == 0)
}

/// Checks whether `ip` is globally routable (blocking loopback, RFC 1918, RFC 4193, link-local,
/// cloud IMDS `169.254.169.254`, CGNAT, NAT64, non-public 6to4, and multicast/reserved space).
///
/// # Arguments
/// * `ip` - IPv4 or IPv6 address to validate against Coyote's SSRF blocklist.
///
/// # Returns
/// `true` when `ip` is a public globally routable unicast address; `false` if internal, reserved, or special-use.
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_routable_ipv4(v4),
        IpAddr::V6(v6) => is_public_routable_ipv6(v6),
    }
}

/// Alias of [`is_public_routable_ip`] verifying global public routability across IPv4 and IPv6.
///
/// # Arguments
/// * `ip` - IPv4 or IPv6 address to check for global public routability.
///
/// # Returns
/// `true` when `ip` passes [`is_public_routable_ip`]; `false` otherwise.
pub fn is_publicly_routable_ip(ip: IpAddr) -> bool {
    is_public_routable_ip(ip)
}

/// Validates and normalizes an HTTPS base URL (`https://host[:port][/base]`), stripping trailing
/// slashes, rejecting `http://`, embedded credentials (`user:pass@`), query strings, fragments,
/// `localhost`, single-label/numeric/hex intranet aliases, and private/loopback/link-local literal IPs.
///
/// Bare hostnames without a scheme (such as `"app.simplelogin.io"` entered from scheme-free UI
/// inputs) are normalized to `"https://<host>"`.
///
/// # Arguments
/// * `raw` - User-configured base URL or bare HTTPS host/path string (`1..=2048` bytes).
///
/// # Returns
/// Canonicalized `https://` base URL without trailing slashes, or [`IntegrationError::InvalidConfig`]
/// / [`IntegrationError::BlockedOrigin`] when syntax or SSRF origin rules are violated.
pub fn normalize_custom_https_base_url(raw: &str) -> Result<String, IntegrationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err(IntegrationError::InvalidConfig(
            "base URL cannot be empty or exceed 2048 bytes".into(),
        ));
    }
    if trimmed.chars().any(|ch| {
        ch.is_control() || ch.is_whitespace() || coyote_vault_core::envelope::is_bidi_control(ch)
    }) {
        return Err(IntegrationError::InvalidConfig(
            "base URL contains control or whitespace characters".into(),
        ));
    }
    let with_scheme = if let Some((scheme, _)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(IntegrationError::BlockedOrigin(
                "custom integration base URLs must use https://".into(),
            ));
        }
        let rest = trimmed.get(scheme.len() + 3..).unwrap_or("");
        format!("https://{rest}")
    } else {
        if trimmed.contains(':')
            && !trimmed.starts_with('[')
            && trimmed.split_once(':').is_some_and(|(_, after)| {
                !after
                    .bytes()
                    .take_while(|b| *b != b'/')
                    .all(|b| b.is_ascii_digit())
            })
        {
            return Err(IntegrationError::BlockedOrigin(
                "custom integration base URLs must use https://".into(),
            ));
        }
        format!("https://{trimmed}")
    };

    if with_scheme.contains('?') || with_scheme.contains('#') {
        return Err(IntegrationError::InvalidConfig(
            "base URL must not include query parameters or fragments".into(),
        ));
    }

    let after_scheme = with_scheme
        .strip_prefix("https://")
        .ok_or_else(|| IntegrationError::BlockedOrigin("https:// is required".into()))?;
    let (authority, path_tail) = match after_scheme.find('/') {
        Some(idx) => (
            after_scheme.get(..idx).unwrap_or(""),
            after_scheme.get(idx..).unwrap_or(""),
        ),
        None => (after_scheme, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(IntegrationError::BlockedOrigin(
            "embedded credentials and empty authorities are forbidden".into(),
        ));
    }

    let (host_only, explicit_port) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| {
            IntegrationError::InvalidConfig("unclosed IPv6 literal in base URL".into())
        })?;
        let after_bracket = authority.get(close + 1..).unwrap_or("");
        let port = if after_bracket.is_empty() {
            None
        } else {
            let port_str = after_bracket.strip_prefix(':').ok_or_else(|| {
                IntegrationError::InvalidConfig("invalid authority after IPv6 literal".into())
            })?;
            let parsed = port_str.parse::<u16>().map_err(|_| {
                IntegrationError::InvalidConfig("invalid TCP port in base URL".into())
            })?;
            if parsed == 0 {
                return Err(IntegrationError::InvalidConfig("port 0 is invalid".into()));
            }
            Some(parsed)
        };
        (authority.get(1..close).unwrap_or(""), port)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(IntegrationError::InvalidConfig(
                "IPv6 literals in base URL must be enclosed in brackets".into(),
            ));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| IntegrationError::InvalidConfig("invalid TCP port in base URL".into()))?;
        if port == 0 {
            return Err(IntegrationError::InvalidConfig("port 0 is invalid".into()));
        }
        (h, Some(port))
    } else {
        (authority, None)
    };

    let lower_host = host_only
        .strip_suffix('.')
        .unwrap_or(host_only)
        .to_ascii_lowercase();
    if lower_host.is_empty()
        || lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
    {
        return Err(IntegrationError::BlockedOrigin(
            "loopback and local-link hostnames are blocked".into(),
        ));
    }

    let canonical_host = if let Ok(ip) = lower_host.parse::<IpAddr>() {
        if !is_public_routable_ip(ip) {
            return Err(IntegrationError::BlockedOrigin(
                "private, loopback, and link-local IP addresses are blocked".into(),
            ));
        }
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        }
    } else {
        if !lower_host.contains('.') {
            return Err(IntegrationError::BlockedOrigin(
                "single-label intranet hostnames are blocked".into(),
            ));
        }
        let labels: Vec<&str> = lower_host.split('.').collect();
        if labels.iter().any(|label| label.is_empty()) {
            return Err(IntegrationError::InvalidConfig(
                "empty hostname label in base URL".into(),
            ));
        }
        let is_numeric_or_hex_label = |label: &str| {
            label.bytes().all(|byte| byte.is_ascii_digit())
                || label == "0x"
                || label.strip_prefix("0x").is_some_and(|hex| {
                    !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
        };
        if labels.iter().all(|label| is_numeric_or_hex_label(label))
            || labels
                .last()
                .is_some_and(|tld| is_numeric_or_hex_label(tld))
        {
            return Err(IntegrationError::BlockedOrigin(
                "non-canonical numeric and hex IPv4 aliases are blocked".into(),
            ));
        }
        if labels.iter().any(|label| {
            label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        }) {
            return Err(IntegrationError::InvalidConfig(
                "invalid hostname characters in base URL".into(),
            ));
        }
        lower_host
    };

    let cleaned_path = path_tail.trim_end_matches('/');
    if cleaned_path.contains("..") {
        return Err(IntegrationError::InvalidConfig(
            "relative path traversal segments are forbidden in base URL".into(),
        ));
    }
    let canonical_authority = match explicit_port {
        Some(port) => format!("{canonical_host}:{port}"),
        None => canonical_host,
    };
    Ok(format!("https://{canonical_authority}{cleaned_path}")
        .trim_end_matches('/')
        .to_owned())
}

type HostLookupFn = Arc<dyn Fn(&str, u16) -> Result<Vec<SocketAddr>, std::io::Error> + Send + Sync>;

/// Resolves `(host, port)` into concrete socket addresses via the OS standard library resolver.
///
/// # Arguments
/// * `host` - DNS hostname string to resolve.
/// * `port` - Destination TCP port number.
///
/// # Returns
/// Vector of resolved [`SocketAddr`] entries, or [`std::io::Error`] if OS resolution fails.
fn system_dns_lookup(host: &str, port: u16) -> Result<Vec<SocketAddr>, std::io::Error> {
    (host, port).to_socket_addrs().map(Iterator::collect)
}

/// RAII concurrency guard decrementing the active DNS lookup counter when dropped.
struct DnsLookupPermit {
    active_lookups: Arc<AtomicUsize>,
}

impl DnsLookupPermit {
    /// Atomically acquires one DNS lookup slot if fewer than [`MAX_CONCURRENT_DNS_LOOKUPS`] are active.
    ///
    /// # Arguments
    /// * `active_lookups` - Shared atomic counter tracking in-flight OS DNS worker threads.
    ///
    /// # Returns
    /// `Some(DnsLookupPermit)` when a slot was acquired, or `None` when the concurrency cap is saturated.
    fn try_acquire(active_lookups: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = active_lookups.load(Ordering::SeqCst);
        while current < MAX_CONCURRENT_DNS_LOOKUPS {
            match active_lookups.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active_lookups: Arc::clone(active_lookups),
                    });
                }
                Err(actual) => current = actual,
            }
        }
        None
    }
}

impl Drop for DnsLookupPermit {
    /// Releases the DNS lookup concurrency slot back to `active_lookups`.
    ///
    /// # Arguments
    /// * `self` - Permit leaving scope after DNS lookup completion or thread unwind.
    ///
    /// # Returns
    /// `()` after atomically decrementing `active_lookups`.
    fn drop(&mut self) {
        self.active_lookups.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Custom DNS resolver enforcing a `<= 5s` resolution deadline, a `MAX_CONCURRENT_DNS_LOOKUPS`
/// thread cap, and Coyote's SSRF IP blocklist at connection time so hung `getaddrinfo()` calls or
/// DNS rebinding cannot spawn unbounded worker threads or reach non-public IPv4/IPv6 destinations.
struct SsrfGuardedResolver {
    lookup: HostLookupFn,
    max_resolve_timeout: Duration,
    active_lookups: Arc<AtomicUsize>,
}

impl std::fmt::Debug for SsrfGuardedResolver {
    /// Formats `SsrfGuardedResolver` timeout and live lookup count without requiring `Debug` on the lookup closure.
    ///
    /// # Arguments
    /// * `formatter` - Destination [`std::fmt::Formatter`] receiving the debug struct representation.
    ///
    /// # Returns
    /// [`std::fmt::Result`] indicating whether formatting succeeded.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SsrfGuardedResolver")
            .field("max_resolve_timeout", &self.max_resolve_timeout)
            .field(
                "active_lookups",
                &self.active_lookups.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl Default for SsrfGuardedResolver {
    /// Creates an `SsrfGuardedResolver` backed by [`system_dns_lookup`] and [`CONNECT_TIMEOUT`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Default production `SsrfGuardedResolver`.
    fn default() -> Self {
        Self::with_lookup(Arc::new(system_dns_lookup), CONNECT_TIMEOUT)
    }
}

impl SsrfGuardedResolver {
    /// Constructs an `SsrfGuardedResolver` with an explicit host-lookup function and deadline ceiling.
    ///
    /// # Arguments
    /// * `lookup` - Thread-safe `(host, port)` lookup closure.
    /// * `max_resolve_timeout` - Maximum wall-clock duration to wait for a lookup response.
    ///
    /// # Returns
    /// Configured `SsrfGuardedResolver` starting with zero active lookups.
    fn with_lookup(lookup: HostLookupFn, max_resolve_timeout: Duration) -> Self {
        Self {
            lookup,
            max_resolve_timeout,
            active_lookups: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Resolves `(host, port)` directly for IP literals or on a permit-bounded helper thread subject
    /// to `deadline` so blocking OS `getaddrinfo` calls cannot stall requests indefinitely.
    ///
    /// # Arguments
    /// * `host` - Hostname or bracketed/unbracketed IP literal extracted from the request URI.
    /// * `port` - Destination TCP port (`443` by default for `https`).
    /// * `deadline` - Maximum duration to wait for the helper thread's lookup result.
    ///
    /// # Returns
    /// Vector of candidate [`SocketAddr`] targets (prior to SSRF IP filtering), or [`ureq::Error`]
    /// on concurrency saturation (`WouldBlock`), timeout (`TimedOut`), thread failure, or missing host.
    fn resolve_with_deadline(
        &self,
        host: &str,
        port: u16,
        deadline: Duration,
    ) -> Result<Vec<SocketAddr>, ureq::Error> {
        let stripped = host
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(host);
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let Some(permit) = DnsLookupPermit::try_acquire(&self.active_lookups) else {
            return Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "concurrent DNS lookup limit reached",
            )));
        };
        let lookup = Arc::clone(&self.lookup);
        let host_owned = stripped.to_owned();
        let (tx, rx) = mpsc::channel();
        if let Err(spawn_err) = thread::Builder::new()
            .name("coyote-dns".into())
            .spawn(move || {
                let _permit = permit;
                let _ = tx.send(lookup(&host_owned, port));
            })
        {
            return Err(ureq::Error::Io(spawn_err));
        }
        match rx.recv_timeout(deadline) {
            Ok(Ok(addrs)) => Ok(addrs),
            Ok(Err(io_err)) => Err(ureq::Error::Io(io_err)),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ureq::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DNS resolution timed out",
            ))),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ureq::Error::HostNotFound),
        }
    }
}

impl Resolver for SsrfGuardedResolver {
    /// Resolves `uri` within the bounded connection timeout and fails closed if *any* returned DNS
    /// answer maps to a non-public IPv4 or IPv6 address.
    ///
    /// # Arguments
    /// * `uri` - Target HTTP/HTTPS [`Uri`] being connected by `ureq`.
    /// * `_config` - Unused `ureq` agent configuration reference.
    /// * `timeout` - Remaining `ureq` phase timeout capped against `self.max_resolve_timeout`.
    ///
    /// # Returns
    /// Non-empty [`ResolvedSocketAddrs`] containing strictly public routable IPs, or [`ureq::Error`]
    /// (`PermissionDenied` with `coyote-ssrf-blocked-ip` sentinel when any non-public IP is resolved).
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let Some(host) = uri.host() else {
            return Err(ureq::Error::HostNotFound);
        };
        let port = uri.port_u16().unwrap_or_else(|| {
            if uri.scheme_str() == Some("http") {
                80
            } else {
                443
            }
        });
        let budget = (*timeout.after).min(self.max_resolve_timeout);
        let resolved = self.resolve_with_deadline(host, port, budget)?;
        let mut filtered = self.empty();
        for addr in &resolved {
            if !is_public_routable_ip(addr.ip()) {
                return Err(ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "coyote-ssrf-blocked-ip: blocked non-public IP address resolved by integration endpoint",
                )));
            }
            let _ = filtered.try_push(*addr);
        }
        if filtered.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(filtered)
    }
}

/// Bounded HTTP response returned by [`HardenedHttpClient`].
pub struct BoundedHttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub retry_after_secs: Option<u64>,
    pub body: Zeroizing<Vec<u8>>,
}

/// Custom transport interceptor signature `(method, url)` used by deterministic integration tests
/// to verify exact outbound request counts and endpoints without live internet dependencies.
pub type HttpTransportHook =
    Arc<dyn Fn(&str, &str) -> Result<BoundedHttpResponse, IntegrationError> + Send + Sync>;

/// Reusable `rustls` (TLS 1.2/1.3) HTTP client enforcing SSRF IP filtering, zero redirects,
/// `5s` connect / `15s` read timeouts, and `2 MiB` bounded body reads.
pub struct HardenedHttpClient {
    agent: Agent,
    request_count: AtomicUsize,
    transport_hook: Option<HttpTransportHook>,
}

impl Default for HardenedHttpClient {
    /// Constructs a production [`HardenedHttpClient`] via [`Self::new`].
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Default SSRF-guarded [`HardenedHttpClient`].
    fn default() -> Self {
        Self::new()
    }
}

impl HardenedHttpClient {
    /// Constructs a new [`HardenedHttpClient`] configured with `rustls` + OS platform certificate
    /// verification, `SsrfGuardedResolver`, zero redirects, and bounded timeouts.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Ready-to-use [`HardenedHttpClient`] with request counter initialized to `0`.
    pub fn new() -> Self {
        Self::build_with_resolver(SsrfGuardedResolver::default())
    }

    /// Initializes the underlying `ureq::Agent` with `rustls` (`ring` crypto provider + OS trust
    /// store), `max_redirects(0)`, connect/read timeouts, and the supplied DNS [`Resolver`].
    ///
    /// # Arguments
    /// * `resolver` - Custom [`Resolver`] enforcing SSRF IP filtering (or a fixed test socket in unit tests).
    ///
    /// # Returns
    /// Configured [`HardenedHttpClient`] without an active transport interceptor hook.
    fn build_with_resolver(resolver: impl Resolver) -> Self {
        // `rustls-platform-verifier` reads the process-level default `CryptoProvider` when
        // initializing native OS trust-store verification (`ClientConfig`), even when `ureq`'s
        // `TlsConfig` also receives an explicit provider instance. Installing `ring` idempotently
        // prevents `CryptoProvider::get_default()` from panicking on the first `https://` request.
        #[allow(deprecated)]
        let crypto_provider = {
            let provider = rustls::crypto::ring::default_provider();
            let _ = provider.clone().install_default();
            Arc::new(provider)
        };
        let tls_config = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(crypto_provider)
            .build();
        let config = Agent::config_builder()
            .tls_config(tls_config)
            .proxy(None)
            .https_only(!cfg!(test))
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_recv_response(Some(READ_TIMEOUT))
            .timeout_recv_body(Some(READ_TIMEOUT))
            .user_agent(COYOTE_USER_AGENT)
            .build();
        let agent = Agent::with_parts(config, DefaultConnector::default(), resolver);
        Self {
            agent,
            request_count: AtomicUsize::new(0),
            transport_hook: None,
        }
    }

    /// Constructs a [`HardenedHttpClient`] backed by an in-memory transport hook while counting
    /// every attempted outbound HTTP call.
    ///
    /// # Arguments
    /// * `hook` - Thread-safe `(method, url)` interceptor returning synthetic [`BoundedHttpResponse`] results.
    ///
    /// # Returns
    /// [`HardenedHttpClient`] routing `get` and `post_json` calls through `hook` after scheme checks.
    pub fn with_transport_hook(hook: HttpTransportHook) -> Self {
        let mut client = Self::new();
        client.transport_hook = Some(hook);
        client
    }

    /// Returns the total number of outbound HTTP requests attempted through this client.
    ///
    /// # Arguments
    /// * `self` - HTTP client instance whose atomic request counter is read.
    ///
    /// # Returns
    /// Total count of `get` and `post_json` calls attempted since client construction.
    pub fn outbound_request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }

    /// Test-only constructor pinning resolution to an ephemeral local mock socket without enabling
    /// private IPs in production code.
    #[cfg(test)]
    pub(crate) fn new_loopback_for_test(target: std::net::SocketAddr) -> Self {
        #[derive(Debug)]
        struct FixedTestResolver(std::net::SocketAddr);
        impl Resolver for FixedTestResolver {
            fn resolve(
                &self,
                _uri: &Uri,
                _config: &Config,
                _timeout: NextTimeout,
            ) -> Result<ResolvedSocketAddrs, ureq::Error> {
                let mut out = self.empty();
                let _ = out.try_push(self.0);
                Ok(out)
            }
        }
        Self::build_with_resolver(FixedTestResolver(target))
    }

    /// Executes an SSRF-guarded HTTPS `GET` request with zero redirects and a `2 MiB` zeroizing body cap.
    ///
    /// # Arguments
    /// * `url` - Full `https://` target URL.
    /// * `headers` - Slice of `(header_name, header_value)` pairs attached to the request.
    ///
    /// # Returns
    /// [`BoundedHttpResponse`] containing the HTTP status, `Content-Type`, clamped `Retry-After`,
    /// and zeroizing body bytes, or [`IntegrationError`] on non-HTTPS scheme, SSRF block, redirect,
    /// timeout, or oversized response.
    pub fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<BoundedHttpResponse, IntegrationError> {
        self.request_count.fetch_add(1, Ordering::SeqCst);
        if !cfg!(test) && !url.starts_with("https://") {
            return Err(IntegrationError::BlockedOrigin(
                "outbound integration requests require https://".into(),
            ));
        }
        if let Some(hook) = &self.transport_hook {
            return hook("GET", url);
        }
        let mut req = self.agent.get(url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let response = req.call().map_err(map_ureq_error)?;
        read_bounded_response(response)
    }

    /// Executes an SSRF-guarded HTTPS `POST` request with `Content-Type: application/json`, zero
    /// redirects, and a `2 MiB` zeroizing response body cap.
    ///
    /// # Arguments
    /// * `url` - Full `https://` target URL.
    /// * `headers` - Additional `(header_name, header_value)` pairs (such as authentication headers).
    /// * `json_body` - Optional UTF-8 JSON request payload bytes (`None` sends an empty body).
    ///
    /// # Returns
    /// [`BoundedHttpResponse`] containing the HTTP status, headers, and zeroizing response body, or
    /// [`IntegrationError`] on non-HTTPS scheme, SSRF block, redirect, transport failure, or `> 2 MiB` body.
    pub fn post_json(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        json_body: Option<&[u8]>,
    ) -> Result<BoundedHttpResponse, IntegrationError> {
        self.request_count.fetch_add(1, Ordering::SeqCst);
        if !cfg!(test) && !url.starts_with("https://") {
            return Err(IntegrationError::BlockedOrigin(
                "outbound integration requests require https://".into(),
            ));
        }
        if let Some(hook) = &self.transport_hook {
            return hook("POST", url);
        }
        let mut req = self
            .agent
            .post(url)
            .header("Content-Type", "application/json");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let response = match json_body {
            Some(payload) => req.send(payload).map_err(map_ureq_error)?,
            None => req.send_empty().map_err(map_ureq_error)?,
        };
        read_bounded_response(response)
    }
}

/// Translates `ureq::Error` transport failures into [`IntegrationError`], preserving SSRF IP block
/// and redirect rejections as [`IntegrationError::BlockedOrigin`] while scrubbing raw URLs/tokens.
///
/// # Arguments
/// * `err` - Underlying `ureq::Error` produced during DNS resolution, TLS handshake, or socket I/O.
///
/// # Returns
/// [`IntegrationError::BlockedOrigin`] for SSRF-blocked IPs or redirects, and opaque
/// [`IntegrationError::Transport`] for all other network/TLS failures.
fn map_ureq_error(err: ureq::Error) -> IntegrationError {
    match err {
        ureq::Error::Io(io_err)
            if io_err.kind() == std::io::ErrorKind::PermissionDenied
                && io_err.to_string().contains("coyote-ssrf-blocked-ip") =>
        {
            IntegrationError::BlockedOrigin(
                "destination resolved to a blocked private, loopback, or link-local IP".into(),
            )
        }
        ureq::Error::TooManyRedirects => IntegrationError::BlockedOrigin(
            "HTTP redirects are disabled on credentialed integration requests".into(),
        ),
        _ => IntegrationError::Transport("network request to integration endpoint failed".into()),
    }
}

/// Rejects HTTP `3xx` redirects, extracts `Content-Type` and clamped `Retry-After` (`1..=300s`),
/// and reads at most [`MAX_HTTP_BODY_BYTES`] (`2 MiB`) into a `Zeroizing<Vec<u8>>` buffer.
///
/// # Arguments
/// * `response` - Streaming `ureq` HTTP response returned after headers are received.
///
/// # Returns
/// [`BoundedHttpResponse`] when body length is `<= 2 MiB`, [`IntegrationError::BlockedOrigin`] on
/// `3xx` status codes, [`IntegrationError::MalformedResponse`] if the body exceeds `2 MiB`, or
/// [`IntegrationError::Transport`] on socket read failure.
fn read_bounded_response(
    response: ureq::http::Response<ureq::Body>,
) -> Result<BoundedHttpResponse, IntegrationError> {
    let status = response.status().as_u16();
    if (300..400).contains(&status) {
        return Err(IntegrationError::BlockedOrigin(
            "HTTP redirect responses are rejected on integration endpoints".into(),
        ));
    }
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let retry_after_secs = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(1, 300));

    let mut body = Zeroizing::new(Vec::new());
    let reader = response.into_body().into_reader();
    reader
        .take((MAX_HTTP_BODY_BYTES + 1) as u64)
        .read_to_end(&mut body)
        .map_err(|_| {
            IntegrationError::Transport("failed reading integration response body".into())
        })?;
    if body.len() > MAX_HTTP_BODY_BYTES {
        return Err(IntegrationError::MalformedResponse(
            "integration response exceeded 2 MiB ceiling".into(),
        ));
    }
    Ok(BoundedHttpResponse {
        status,
        content_type,
        retry_after_secs,
        body,
    })
}

#[cfg(test)]
pub(crate) fn accept_test_stream(
    listener: &std::net::TcpListener,
    timeout: Duration,
) -> Option<std::net::TcpStream> {
    let _ = listener.set_nonblocking(true);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                return Some(stream);
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
}

#[cfg(test)]
pub(crate) fn read_test_http_request(stream: &mut std::net::TcpStream) -> String {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if let Some(header_end) = buf
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|idx| idx.saturating_add(4))
                {
                    let headers =
                        String::from_utf8_lossy(buf.get(..header_end).unwrap_or_default());
                    let content_length = headers
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if buf.len() >= header_end.saturating_add(content_length) {
                        break;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener},
        thread,
        time::Duration,
    };

    use super::{
        HardenedHttpClient, SsrfGuardedResolver, is_public_routable_ip, is_publicly_routable_ip,
        normalize_custom_https_base_url, read_test_http_request,
    };

    #[test]
    fn ssrf_blocks_ipv4_mapped_ipv6_cgnat_and_nat64() {
        for blocked in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.10",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.42",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::",
            "::1",
            "::127.0.0.1",
            "::10.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a00:1",
            "2002:7f00:0001::1",
            "2002:0a00:0001::1",
            "2002:6440:0001::1",
            "100::1",
            "2001:0::1",
            "2001:2::1",
            "2001:20::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            "fec0::1",
            "fe80::1",
            "fd00::1",
            "ff02::1",
        ] {
            let parsed: IpAddr = blocked.parse().unwrap();
            assert!(
                !is_publicly_routable_ip(parsed),
                "expected {blocked} to be rejected as non-public"
            );
            let url = if parsed.is_ipv6() {
                format!("https://[{blocked}]/api")
            } else {
                format!("https://{blocked}/api")
            };
            assert_eq!(
                normalize_custom_https_base_url(&url).map_err(|err| match err {
                    crate::IntegrationError::BlockedOrigin(_) => "blocked",
                    _ => "other",
                }),
                Err("blocked"),
                "expected origin {url} to return IntegrationError::BlockedOrigin"
            );
        }

        // Valid global public IPv4, IPv6, and 6to4 over a public IPv4 remain usable.
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2002:0101:0101::1",
        ] {
            let parsed: IpAddr = allowed.parse().unwrap();
            assert!(
                is_publicly_routable_ip(parsed),
                "expected {allowed} to remain routable"
            );
        }

        // Mixed public + private DNS answers must fail closed with BlockedOrigin.
        let mixed_client =
            HardenedHttpClient::build_with_resolver(SsrfGuardedResolver::with_lookup(
                std::sync::Arc::new(|_host, port| {
                    Ok(vec![
                        std::net::SocketAddr::new("1.1.1.1".parse().unwrap(), port),
                        std::net::SocketAddr::new("64:ff9b::7f00:1".parse().unwrap(), port),
                    ])
                }),
                Duration::from_secs(1),
            ));
        assert!(matches!(
            mixed_client.get("https://rebind.example.org/api", &[]),
            Err(crate::IntegrationError::BlockedOrigin(_))
        ));

        // Hung DNS lookup must abort at the bounded resolver deadline.
        let hung_client =
            HardenedHttpClient::build_with_resolver(SsrfGuardedResolver::with_lookup(
                std::sync::Arc::new(|_host, _port| {
                    thread::sleep(Duration::from_secs(10));
                    Ok(Vec::new())
                }),
                Duration::from_millis(60),
            ));
        let started = std::time::Instant::now();
        assert!(matches!(
            hung_client.get("https://stalled-dns.example.org/api", &[]),
            Err(crate::IntegrationError::Transport(_))
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn split_segment_http_mock_reader_waits_for_full_content_length_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(addr).unwrap();
        let _ = client.set_nodelay(true);
        let (mut accepted, _) = listener.accept().unwrap();
        let writer = thread::spawn(move || {
            let body = br#"{"alias_prefix":"github","signed_suffix":"tok_123"}"#;
            let headers = format!(
                "POST /api/v3/alias/custom/new HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            client.write_all(headers.as_bytes()).unwrap();
            client.flush().unwrap();
            thread::sleep(Duration::from_millis(20));
            client.write_all(body).unwrap();
            client.flush().unwrap();
        });
        let full = read_test_http_request(&mut accepted);
        writer.join().unwrap();
        assert!(full.contains("\"signed_suffix\":\"tok_123\""));
    }

    #[test]
    fn ssrf_ip_and_origin_validators_block_private_loopback_imds_and_userinfo() {
        for blocked in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 5, 4)),
            IpAddr::V4(Ipv4Addr::new(172, 31, 255, 255)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            "fe80::1".parse().unwrap(),
            "fd12:3456:789a::1".parse().unwrap(),
            "::ffff:169.254.169.254".parse().unwrap(),
            "::ffff:127.0.0.1".parse().unwrap(),
        ] {
            assert!(
                !is_public_routable_ip(blocked),
                "expected {blocked} to be blocked"
            );
        }
        assert!(is_public_routable_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(is_public_routable_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));

        assert_eq!(
            normalize_custom_https_base_url("https://app.simplelogin.io/").unwrap(),
            "https://app.simplelogin.io"
        );
        assert_eq!(
            normalize_custom_https_base_url("alias.example.org/sl/").unwrap(),
            "https://alias.example.org/sl"
        );
        for bad in [
            "http://app.simplelogin.io",
            "https://user:secret@app.simplelogin.io",
            "https://127.0.0.1:8443",
            "https://169.254.169.254/latest/meta-data",
            "https://192.168.1.10",
            "https://[::1]:8443",
            "https://[fd00::1]",
            "https://localhost:8443",
            "https://intranet",
            "https://alias.example.org?leak=1",
        ] {
            assert!(
                normalize_custom_https_base_url(bad).is_err(),
                "expected {bad} to fail SSRF validation"
            );
        }
    }

    #[test]
    fn hardened_http_client_initializes_https_platform_verifier_and_sends_tls_client_hello() {
        use std::io::Read;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || -> Vec<u8> {
            let Some(mut accepted) = super::accept_test_stream(&listener, Duration::from_secs(5))
            else {
                return Vec::new();
            };
            let _ = accepted.set_read_timeout(Some(Duration::from_secs(5)));
            let mut prefix = [0u8; 5];
            let n = accepted.read(&mut prefix).unwrap_or(0);
            prefix.get(..n).unwrap_or_default().to_vec()
        });

        let client = super::HardenedHttpClient::new_loopback_for_test(addr);
        let result = client.get(
            "https://alias.example.org/api/v5/alias/options",
            &[("Authentication", "sl_test_key")],
        );
        assert!(matches!(result, Err(crate::IntegrationError::Transport(_))));

        let record_header = server.join().unwrap();
        // TLS record content_type 0x16 (Handshake) + TLS 1.x major version 0x03 proves
        // `rustls-platform-verifier` + `rustls` initialized without panicking and emitted ClientHello.
        assert!(
            record_header.len() >= 2
                && record_header.first() == Some(&0x16)
                && record_header.get(1) == Some(&0x03),
            "expected TLS Handshake ClientHello header, got {record_header:?}"
        );
    }

    #[test]
    fn http_client_canonicalizes_authority_rejects_numeric_ipv4_aliases_and_caps_dns_threads() {
        use std::{
            net::SocketAddr,
            sync::{
                Arc, Condvar, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
        };

        for bad_alias in [
            "https://0x7f.0.0.1",
            "https://127.1",
            "https://0177.0.0.1",
            "https://0x7f000001",
            "https://127.0.1:8443",
        ] {
            assert!(
                matches!(
                    normalize_custom_https_base_url(bad_alias),
                    Err(crate::IntegrationError::BlockedOrigin(_))
                ),
                "expected numeric/hex IPv4 alias {bad_alias} to be blocked"
            );
        }

        assert_eq!(
            normalize_custom_https_base_url("https://App.SimpleLogin.io.:8443/").unwrap(),
            "https://app.simplelogin.io:8443"
        );
        assert_eq!(
            normalize_custom_https_base_url("App.SimpleLogin.io./v2/").unwrap(),
            "https://app.simplelogin.io/v2"
        );

        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let spawned_threads = Arc::new(AtomicUsize::new(0));
        let release_for_lookup = Arc::clone(&release);
        let spawned_for_lookup = Arc::clone(&spawned_threads);
        let resolver = SsrfGuardedResolver::with_lookup(
            Arc::new(move |_host, port| {
                spawned_for_lookup.fetch_add(1, Ordering::SeqCst);
                let mut unblocked = release_for_lookup.0.lock().unwrap();
                while !*unblocked {
                    let (next, _) = release_for_lookup
                        .1
                        .wait_timeout(unblocked, Duration::from_secs(5))
                        .unwrap();
                    unblocked = next;
                }
                Ok(vec![SocketAddr::new("1.1.1.1".parse().unwrap(), port)])
            }),
            Duration::from_millis(30),
        );

        // Saturate all `MAX_CONCURRENT_DNS_LOOKUPS` (`8`) slots with stalled OS lookup threads.
        for _ in 0..super::MAX_CONCURRENT_DNS_LOOKUPS {
            let err = resolver
                .resolve_with_deadline("stalled.example.org", 443, Duration::from_millis(20))
                .unwrap_err();
            assert!(
                matches!(err, ureq::Error::Io(ref io) if io.kind() == std::io::ErrorKind::TimedOut)
            );
        }

        // Wait briefly for the 8 spawned threads to enter the lookup closure.
        let wait_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while spawned_threads.load(Ordering::SeqCst) < super::MAX_CONCURRENT_DNS_LOOKUPS
            && std::time::Instant::now() < wait_deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            spawned_threads.load(Ordering::SeqCst),
            super::MAX_CONCURRENT_DNS_LOOKUPS
        );

        // Lookups #9 and #10 fail fast with `WouldBlock` without spawning any new OS threads!
        for _ in 0..2 {
            let err = resolver
                .resolve_with_deadline("excess.example.org", 443, Duration::from_secs(2))
                .unwrap_err();
            assert!(
                matches!(err, ureq::Error::Io(ref io) if io.kind() == std::io::ErrorKind::WouldBlock)
            );
        }
        assert_eq!(
            spawned_threads.load(Ordering::SeqCst),
            super::MAX_CONCURRENT_DNS_LOOKUPS
        );

        // Release the 8 stalled threads and verify slots recover automatically.
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        let recover_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while resolver.active_lookups.load(Ordering::SeqCst) > 0
            && std::time::Instant::now() < recover_deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        let resolved = resolver
            .resolve_with_deadline("recovered.example.org", 443, Duration::from_secs(1))
            .unwrap();
        assert_eq!(resolved.len(), 1);
    }
}
