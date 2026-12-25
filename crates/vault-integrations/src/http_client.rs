// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! SSRF-hardened `rustls` (TLS 1.2/1.3) HTTP client with disabled redirects and bounded reads.

use std::{
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use ureq::{
    Agent,
    config::Config,
    http::Uri,
    tls::{TlsConfig, TlsProvider},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};
use zeroize::Zeroizing;

use crate::IntegrationError;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const READ_TIMEOUT: Duration = Duration::from_secs(15);
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const COYOTE_USER_AGENT: &str = "CoyoteVault/1.0";

/// Returns `true` only for globally routable unicast public IPv4 addresses.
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

/// Returns `true` only for globally routable unicast public IPv6 addresses.
pub fn is_public_routable_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_public_routable_ipv4(mapped_v4);
    }
    let [s0, s1, s2, s3, s4, s5, s6, s7] = ip.segments();
    // ::ffff:0:0/96 or IPv4-compatible ::x.x.x.x
    if s0 == 0 && s1 == 0 && s2 == 0 && s3 == 0 && s4 == 0 && (s5 == 0 || s5 == 0xffff) {
        let v4 = Ipv4Addr::new(
            (s6 >> 8) as u8,
            (s6 & 0xff) as u8,
            (s7 >> 8) as u8,
            (s7 & 0xff) as u8,
        );
        return is_public_routable_ipv4(v4);
    }
    // fc00::/7 (RFC 4193 unique-local)
    if (s0 & 0xfe00) == 0xfc00 {
        return false;
    }
    // fe80::/10 (link-local)
    if (s0 & 0xffc0) == 0xfe80 {
        return false;
    }
    // 2001:db8::/32 (documentation)
    if s0 == 0x2001 && s1 == 0x0db8 {
        return false;
    }
    true
}

/// Checks whether `ip` is globally routable (blocking loopback, RFC 1918, RFC 4193, link-local,
/// cloud IMDS `169.254.169.254`, CGNAT, and multicast/reserved space).
pub fn is_public_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_routable_ipv4(v4),
        IpAddr::V6(v6) => is_public_routable_ipv6(v6),
    }
}

/// Validates and normalizes an HTTPS base URL (`https://host[:port][/base]`), stripping trailing
/// slashes, rejecting `http://`, embedded credentials (`user:pass@`), query strings, fragments,
/// `localhost`, and private/loopback/link-local literal IPs.
///
/// Bare hostnames without a scheme (such as `"app.simplelogin.io"` entered from scheme-free UI
/// inputs) are normalized to `"https://<host>"`.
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

    let host_only = if authority.starts_with('[') {
        let close = authority.find(']').ok_or_else(|| {
            IntegrationError::InvalidConfig("unclosed IPv6 literal in base URL".into())
        })?;
        let after_bracket = authority.get(close + 1..).unwrap_or("");
        if !after_bracket.is_empty() {
            let port_str = after_bracket.strip_prefix(':').ok_or_else(|| {
                IntegrationError::InvalidConfig("invalid authority after IPv6 literal".into())
            })?;
            let port = port_str.parse::<u16>().map_err(|_| {
                IntegrationError::InvalidConfig("invalid TCP port in base URL".into())
            })?;
            if port == 0 {
                return Err(IntegrationError::InvalidConfig("port 0 is invalid".into()));
            }
        }
        authority.get(1..close).unwrap_or("")
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        let port = port_str
            .parse::<u16>()
            .map_err(|_| IntegrationError::InvalidConfig("invalid TCP port in base URL".into()))?;
        if port == 0 {
            return Err(IntegrationError::InvalidConfig("port 0 is invalid".into()));
        }
        h
    } else {
        authority
    };

    let lower_host = host_only.trim_end_matches('.').to_ascii_lowercase();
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

    if let Ok(ip) = lower_host.parse::<IpAddr>() {
        if !is_public_routable_ip(ip) {
            return Err(IntegrationError::BlockedOrigin(
                "private, loopback, and link-local IP addresses are blocked".into(),
            ));
        }
    } else if !lower_host.contains('.') {
        return Err(IntegrationError::BlockedOrigin(
            "single-label intranet hostnames are blocked".into(),
        ));
    }

    let cleaned_path = path_tail.trim_end_matches('/');
    if cleaned_path.contains("..") {
        return Err(IntegrationError::InvalidConfig(
            "relative path traversal segments are forbidden in base URL".into(),
        ));
    }
    Ok(format!("https://{authority}{cleaned_path}")
        .trim_end_matches('/')
        .to_owned())
}

/// Custom DNS resolver enforcing Coyote's SSRF IP blocklist at connection time so DNS rebinding
/// between validation and socket connect cannot reach loopback, link-local, or RFC 1918/4193 hosts.
#[derive(Debug, Default)]
struct SsrfGuardedResolver {
    inner: DefaultResolver,
}

impl Resolver for SsrfGuardedResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolved = self.inner.resolve(uri, config, timeout)?;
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

/// Reusable `rustls` (TLS 1.2/1.3) HTTP client enforcing SSRF IP filtering, zero redirects,
/// `5s` connect / `15s` read timeouts, and `2 MiB` bounded body reads.
pub struct HardenedHttpClient {
    agent: Agent,
}

impl Default for HardenedHttpClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HardenedHttpClient {
    pub fn new() -> Self {
        Self::build_with_resolver(SsrfGuardedResolver::default())
    }

    fn build_with_resolver(resolver: impl Resolver) -> Self {
        // `rustls-platform-verifier` reads the process-level default `CryptoProvider` when
        // initializing native OS trust-store verification (`ClientConfig`), even when `ureq`'s
        // `TlsConfig` also receives an explicit provider instance. Installing `ring` idempotently
        // prevents `CryptoProvider::get_default()` from panicking on the first `https://` request.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .unversioned_rustls_crypto_provider(crypto_provider)
            .build();
        let config = Agent::config_builder()
            .tls_config(tls_config)
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_recv_response(Some(READ_TIMEOUT))
            .timeout_recv_body(Some(READ_TIMEOUT))
            .user_agent(COYOTE_USER_AGENT)
            .build();
        let agent = Agent::with_parts(config, DefaultConnector::default(), resolver);
        Self { agent }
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

    pub fn get(
        &self,
        url: &str,
        headers: &[(&str, &str)],
    ) -> Result<BoundedHttpResponse, IntegrationError> {
        if !cfg!(test) && !url.starts_with("https://") {
            return Err(IntegrationError::BlockedOrigin(
                "outbound integration requests require https://".into(),
            ));
        }
        let mut req = self.agent.get(url);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let response = req.call().map_err(map_ureq_error)?;
        read_bounded_response(response)
    }

    pub fn post_json(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        json_body: Option<&[u8]>,
    ) -> Result<BoundedHttpResponse, IntegrationError> {
        if !cfg!(test) && !url.starts_with("https://") {
            return Err(IntegrationError::BlockedOrigin(
                "outbound integration requests require https://".into(),
            ));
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

    use super::{is_public_routable_ip, normalize_custom_https_base_url, read_test_http_request};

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
}
