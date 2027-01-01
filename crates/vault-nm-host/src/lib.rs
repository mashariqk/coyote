// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-knowledge WebExtension Native Messaging `stdio` firewall and IPC proxy (`coyote-nm-host`).
//!
//! Security boundaries & invariants:
//! - Holds zero `Vault` SQLite connections, `DEK`s, `.key` Device Keys, or `CYQ1` recovery seeds.
//! - Extracts the caller WebExtension identity exclusively from the host browser's `argv`
//!   (`chrome-extension://<32-a..p>/` on Chromium browsers or `<addon-id>` on Mozilla Firefox),
//!   never trusting self-asserted origin fields inside untrusted JSON messages.
//! - Enforces a strict [`NmRequest`] capability firewall (`<= 64 KiB` inbound / `<= 256 KiB`
//!   outbound 4-byte native-endian frames) so non-browser `DaemonRequest` operations (exports,
//!   slot/recovery/Distress mutations, raw file reads, or full-vault listings) cannot be proxied.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::indexing_slicing,
    )
)]

use std::{
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Safe idle-reuse margin (`4s`) strictly below `coyoted`'s congested `5s` idle frame timeout so
/// signed requests proactively open a fresh socket instead of hitting stale-connection EOF.
const PERSISTENT_SESSION_MAX_IDLE: Duration = Duration::from_secs(4);

pub use coyote_vault_daemon::protocol::BrowserCopyField;
use coyote_vault_daemon::{
    DaemonClient, DaemonClientError, DaemonErrorKind, DaemonRequest, DaemonResponse,
    RandomAliasKind, SessionState, VaultError,
    browser_bridge::{validate_extension_origin, validate_firefox_extension_id},
    ipc::{PersistentDaemonSession, default_runtime_dir},
    protocol::{
        BrowserAutofillCandidateView, BrowserPairingView, BrowserRequestAuth,
        BrowserSecretGeneratorKind, SensitiveString,
    },
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Maximum JSON byte length (`64 KiB`) accepted on a single inbound Native Messaging frame.
pub const MAX_NM_REQUEST_BYTES: usize = 64 * 1024;
/// Maximum JSON byte length (`256 KiB`) emitted on a single outbound Native Messaging frame.
pub const MAX_NM_RESPONSE_BYTES: usize = 256 * 1024;

/// Narrow capability-firewalled request schema accepted from a Chrome or Firefox WebExtension.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum NmRequest {
    /// Queries daemon lock posture and whether this extension pairing is active.
    Status {
        #[serde(default)]
        auth: Option<NmAuthHeader>,
    },
    /// Redeems a one-time 4-word EFF pairing code generated in an unlocked Desktop/CLI session.
    CompletePairing {
        pairing_code: String,
        #[serde(default)]
        browser_label: Option<String>,
    },
    /// Requests OS biometric unlock (Touch ID / Windows Hello / Secret Service) for a paired browser.
    UnlockBiometric { auth: NmAuthHeader },
    /// Lists non-secret origin-matched login candidates for `tab_origin` (`0` SQLite decrypts).
    ListCandidates {
        auth: NmAuthHeader,
        tab_origin: String,
        #[serde(default)]
        search_query: Option<String>,
    },
    /// Decrypts and fills a single origin-verified login credential under the `10-in-10s` Velocity Guard.
    FillCredential {
        auth: NmAuthHeader,
        tab_origin: String,
        item_id: Uuid,
    },
    /// Copies an origin-verified login secret (`password` or `totp`) directly into `coyoted`'s
    /// concealed 30s auto-clearing OS clipboard without transmitting the secret over `stdio`.
    CopySecret {
        auth: NmAuthHeader,
        tab_origin: String,
        item_id: Uuid,
        copy_field: BrowserCopyField,
    },
    /// Locks the paired vault profile (`SoftLocked` when soft-lock policy is active, else `ColdLocked`)
    /// and immediately scrubs any active Coyote secret from the OS clipboard.
    Lock { auth: NmAuthHeader },
    /// Self-revokes this browser extension's pairing (`auth.pairing_id`) from `coyoted`'s `registry.bin`.
    RevokeSelf { auth: NmAuthHeader },
    /// Generates an unbiased CSPRNG random password or EFF passphrase in Rust.
    GenerateSecret {
        auth: NmAuthHeader,
        kind: BrowserSecretGeneratorKind,
    },
    /// Mints a SimpleLogin random email alias for `tab_origin` while the vault is unlocked.
    CreateAlias {
        auth: NmAuthHeader,
        tab_origin: String,
        #[serde(default = "default_word_alias_kind")]
        kind: RandomAliasKind,
    },
    /// Saves a newly submitted login credential for `tab_origin` into the unlocked vault.
    SaveLogin {
        auth: NmAuthHeader,
        tab_origin: String,
        #[serde(default)]
        title: String,
        username: String,
        password: String,
    },
    /// Lists non-secret WebAuthn passkey assertion candidates for `tab_origin` (`0` decrypts).
    ListPasskeyCandidates {
        auth: NmAuthHeader,
        tab_origin: String,
        #[serde(default)]
        rp_id: Option<String>,
        #[serde(default)]
        allow_credential_ids: Vec<String>,
    },
    /// Creates a new synced WebAuthn passkey credential inside the unlocked vault.
    CreatePasskey {
        auth: NmAuthHeader,
        tab_origin: String,
        rp_id: String,
        rp_name: String,
        user_handle_b64url: String,
        user_name: String,
        user_display_name: String,
        challenge_b64url: String,
        algorithm: coyote_vault_core::passkey::PasskeyAlgorithm,
        #[serde(default)]
        exclude_credential_ids: Vec<String>,
    },
    /// Signs a WebAuthn passkey assertion for `item_id` under the `10-in-10s` Velocity Guard.
    GetPasskeyAssertion {
        auth: NmAuthHeader,
        tab_origin: String,
        item_id: Uuid,
        rp_id: String,
        challenge_b64url: String,
    },
}

impl Drop for NmRequest {
    /// Zeroizes transient pairing codes, HMAC signatures, and submitted passwords on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping [`NmRequest`].
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        match self {
            Self::Status { auth } => auth.zeroize(),
            Self::CompletePairing {
                pairing_code,
                browser_label,
            } => {
                pairing_code.zeroize();
                browser_label.zeroize();
            }
            Self::UnlockBiometric { auth }
            | Self::Lock { auth }
            | Self::RevokeSelf { auth }
            | Self::GenerateSecret { auth, .. } => {
                auth.zeroize();
            }
            Self::ListCandidates {
                auth,
                tab_origin,
                search_query,
            } => {
                auth.zeroize();
                tab_origin.zeroize();
                search_query.zeroize();
            }
            Self::FillCredential {
                auth, tab_origin, ..
            }
            | Self::CreateAlias {
                auth, tab_origin, ..
            } => {
                auth.zeroize();
                tab_origin.zeroize();
            }
            Self::CopySecret {
                auth,
                tab_origin,
                copy_field,
                ..
            } => {
                auth.zeroize();
                tab_origin.zeroize();
                copy_field.zeroize();
            }
            Self::SaveLogin {
                auth,
                tab_origin,
                title,
                username,
                password,
            } => {
                auth.zeroize();
                tab_origin.zeroize();
                title.zeroize();
                username.zeroize();
                password.zeroize();
            }
            Self::ListPasskeyCandidates {
                auth,
                tab_origin,
                rp_id,
                allow_credential_ids,
            } => {
                auth.zeroize();
                tab_origin.zeroize();
                rp_id.zeroize();
                allow_credential_ids.zeroize();
            }
            Self::CreatePasskey {
                auth,
                tab_origin,
                rp_id,
                rp_name,
                user_handle_b64url,
                user_name,
                user_display_name,
                challenge_b64url,
                exclude_credential_ids,
                ..
            } => {
                auth.zeroize();
                tab_origin.zeroize();
                rp_id.zeroize();
                rp_name.zeroize();
                user_handle_b64url.zeroize();
                user_name.zeroize();
                user_display_name.zeroize();
                challenge_b64url.zeroize();
                exclude_credential_ids.zeroize();
            }
            Self::GetPasskeyAssertion {
                auth,
                tab_origin,
                rp_id,
                challenge_b64url,
                ..
            } => {
                auth.zeroize();
                tab_origin.zeroize();
                rp_id.zeroize();
                challenge_b64url.zeroize();
            }
        }
    }
}

/// Serde default returning [`RandomAliasKind::Word`] when omitted on `create_alias`.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * [`RandomAliasKind::Word`].
const fn default_word_alias_kind() -> RandomAliasKind {
    RandomAliasKind::Word
}

/// Signed WebCrypto `HMAC-SHA256` request header sent by the browser extension background worker.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct NmAuthHeader {
    #[zeroize(skip)]
    pub pairing_id: Uuid,
    #[zeroize(skip)]
    pub seq: u64,
    #[zeroize(skip)]
    pub timestamp_ms: i64,
    pub nonce_hex: String,
    pub signature_base64: String,
}

impl NmAuthHeader {
    /// Converts [`NmAuthHeader`] into a daemon [`BrowserRequestAuth`] bound to `caller_origin`.
    ///
    /// # Arguments
    /// * `&self` - Signed Native Messaging header.
    /// * `caller_origin` - Browser-enforced canonical extension origin from `argv`.
    ///
    /// # Returns
    /// * [`BrowserRequestAuth`] ready for `coyoted` verification.
    fn to_daemon_auth(&self, caller_origin: &str) -> BrowserRequestAuth {
        BrowserRequestAuth {
            pairing_id: self.pairing_id,
            extension_origin: caller_origin.to_owned(),
            seq: self.seq,
            timestamp_ms: self.timestamp_ms,
            nonce_hex: self.nonce_hex.clone(),
            signature_base64: SensitiveString::new(self.signature_base64.as_str()),
        }
    }
}

/// JSON response envelope returned to the WebExtension over `stdout`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NmResponse {
    /// Bridge status posture (`daemon_running: false` when `coyoted` is offline).
    BridgeState {
        daemon_running: bool,
        state: SessionState,
        paired: bool,
        #[serde(default)]
        pairing_revoked: bool,
        pairing_label: Option<String>,
        biometric_unlock_available: bool,
        active_profile_name: Option<String>,
        simplelogin_configured: bool,
    },
    /// Completed pairing payload delivering the bound `profile_id` and one-time 256-bit Base64 HMAC secret.
    PairingCompleted {
        profile_id: Uuid,
        pairing: BrowserPairingView,
        pairing_secret_base64: String,
    },
    /// Non-secret origin-matched login candidates.
    Candidates {
        origin: String,
        candidates: Vec<BrowserAutofillCandidateView>,
    },
    /// Decrypted single-login autofill credential payload.
    Credential {
        item_id: Uuid,
        title: String,
        username: String,
        password: String,
        totp_code: Option<String>,
    },
    /// Generated random password or EFF passphrase.
    GeneratedSecret { value: String },
    /// Newly minted SimpleLogin email alias.
    AliasCreated { alias: String },
    /// Newly saved or updated login item UUID.
    LoginSaved { item_id: Uuid },
    /// Non-secret WebAuthn passkey assertion candidates matching `origin` and `rp_id`.
    PasskeyCandidates {
        origin: String,
        rp_id: String,
        candidates: Vec<coyote_vault_daemon::protocol::BrowserPasskeyCandidateView>,
    },
    /// Created WebAuthn passkey registration payload with daemon-serialized `clientDataJSON`.
    PasskeyCreated {
        item_id: Uuid,
        credential_id_b64url: String,
        user_handle_b64url: String,
        client_data_json_b64url: String,
        attestation_object_b64url: String,
        authenticator_data_b64url: String,
        public_key_cose_b64url: String,
        algorithm: String,
    },
    /// Signed WebAuthn passkey assertion payload with daemon-serialized `clientDataJSON`.
    PasskeyAssertion {
        credential_id_b64url: String,
        user_handle_b64url: String,
        authenticator_data_b64url: String,
        client_data_json_b64url: String,
        signature_b64url: String,
    },
    /// Confirmation that the requested secret was copied directly to the concealed OS clipboard.
    SecretCopied,
    /// Confirmation that the paired vault profile is now locked.
    Locked,
    /// Confirmation that this browser extension pairing was removed from `registry.bin`.
    Unpaired,
    /// Structured non-secret error returned when locked, unpaired, offline, or harvest-locked.
    Error { code: String, message: String },
}

impl Drop for NmResponse {
    /// Zeroizes decrypted passwords, TOTP codes, pairing secrets, and generated values on drop.
    ///
    /// # Arguments
    /// * `&mut self` - Dropping [`NmResponse`].
    ///
    /// # Returns
    /// * `()`.
    fn drop(&mut self) {
        match self {
            Self::BridgeState {
                pairing_label,
                active_profile_name,
                ..
            } => {
                pairing_label.zeroize();
                active_profile_name.zeroize();
            }
            Self::PairingCompleted {
                pairing,
                pairing_secret_base64,
                ..
            } => {
                pairing.zeroize();
                pairing_secret_base64.zeroize();
            }
            Self::Candidates { origin, candidates } => {
                origin.zeroize();
                candidates.zeroize();
            }
            Self::Credential {
                title,
                username,
                password,
                totp_code,
                ..
            } => {
                title.zeroize();
                username.zeroize();
                password.zeroize();
                totp_code.zeroize();
            }
            Self::GeneratedSecret { value } => value.zeroize(),
            Self::AliasCreated { alias } => alias.zeroize(),
            Self::Error { code, message } => {
                code.zeroize();
                message.zeroize();
            }
            Self::PasskeyCandidates {
                origin,
                rp_id,
                candidates,
            } => {
                origin.zeroize();
                rp_id.zeroize();
                candidates.zeroize();
            }
            Self::PasskeyCreated {
                credential_id_b64url,
                user_handle_b64url,
                client_data_json_b64url,
                attestation_object_b64url,
                authenticator_data_b64url,
                public_key_cose_b64url,
                algorithm,
                ..
            } => {
                credential_id_b64url.zeroize();
                user_handle_b64url.zeroize();
                client_data_json_b64url.zeroize();
                attestation_object_b64url.zeroize();
                authenticator_data_b64url.zeroize();
                public_key_cose_b64url.zeroize();
                algorithm.zeroize();
            }
            Self::PasskeyAssertion {
                credential_id_b64url,
                user_handle_b64url,
                authenticator_data_b64url,
                client_data_json_b64url,
                signature_b64url,
            } => {
                credential_id_b64url.zeroize();
                user_handle_b64url.zeroize();
                authenticator_data_b64url.zeroize();
                client_data_json_b64url.zeroize();
                signature_b64url.zeroize();
            }
            Self::LoginSaved { .. } | Self::SecretCopied | Self::Locked | Self::Unpaired => {}
        }
    }
}

/// Runtime configuration for `coyote-nm-host` carrying the browser-enforced caller origin and an
/// optional Rust-only `runtime_dir` override for isolated integration tests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NmHostConfig {
    /// Canonical validated extension origin (`chrome-extension://<id>`, `moz-addon://<id>`, or `moz-extension://<uuid>`).
    pub extension_origin: String,
    /// Optional explicit daemon `runtime_dir` override (never exposed on CLI `argv`).
    pub runtime_dir_override: Option<PathBuf>,
}

/// Parses browser-supplied Native Messaging `argv` tokens (skipping `argv[0]`), extracting the
/// mandatory browser-enforced caller extension origin and failing closed on any unknown or
/// duplicate CLI token.
///
/// Supports Chromium (`chrome-extension://<32-a..p>/` + optional Windows `--parent-window=<hwnd>`)
/// and Firefox (`</path/to/com.coyotevault.nm.json> <gecko-addon-id>` or `moz-extension://<uuid>`).
///
/// # Arguments
/// * `args` - Slice of command-line arguments following `argv[0]`.
///
/// # Returns
/// * `Ok(NmHostConfig)` when exactly one valid browser extension origin/ID is present and every
///   token is a recognized browser Native Messaging argument, or `Err(VaultError::AuthenticationFailed)`.
pub fn parse_nm_host_args(args: &[String]) -> Result<NmHostConfig, VaultError> {
    let mut caller_origin: Option<String> = None;
    let mut seen_parent_window = false;
    let mut seen_manifest_json = false;

    for arg in args {
        if let Some(hwnd) = arg.strip_prefix("--parent-window=") {
            if seen_parent_window || hwnd.is_empty() || !hwnd.bytes().all(|b| b.is_ascii_digit()) {
                return Err(VaultError::AuthenticationFailed);
            }
            seen_parent_window = true;
            continue;
        }
        if arg.starts_with("chrome-extension://")
            || arg.starts_with("moz-extension://")
            || arg.starts_with("moz-addon://")
        {
            let (canonical, _) =
                validate_extension_origin(arg).map_err(|_| VaultError::AuthenticationFailed)?;
            if caller_origin.is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
            caller_origin = Some(canonical);
            continue;
        }
        // Firefox passes the Native Messaging manifest `.json` path as arg 1 and the Gecko add-on ID as arg 2.
        if Path::new(arg)
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            if seen_manifest_json {
                return Err(VaultError::AuthenticationFailed);
            }
            seen_manifest_json = true;
            continue;
        }
        if let Ok(firefox_id) = validate_firefox_extension_id(arg) {
            let synthetic = format!("moz-addon://{firefox_id}");
            let (canonical, _) = validate_extension_origin(&synthetic)
                .map_err(|_| VaultError::AuthenticationFailed)?;
            if caller_origin.is_some() {
                return Err(VaultError::AuthenticationFailed);
            }
            caller_origin = Some(canonical);
            continue;
        }
        return Err(VaultError::AuthenticationFailed);
    }

    let extension_origin = caller_origin.ok_or(VaultError::AuthenticationFailed)?;
    Ok(NmHostConfig {
        extension_origin,
        runtime_dir_override: None,
    })
}

/// Reads a single 4-byte native-endian length-prefixed Native Messaging JSON frame from `reader`.
///
/// # Arguments
/// * `reader` - Input stream (typically `stdin`).
///
/// # Returns
/// * `Ok(Some(Zeroizing<Vec<u8>>))` on a valid frame (`1..=MAX_NM_REQUEST_BYTES`), `Ok(None)` on
///   clean EOF before the 4-byte prefix, or `Err(io::Error)` on truncated or oversized input.
pub fn read_nm_frame(reader: &mut impl Read) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len_buf = [0u8; 4];
    let mut read_header = 0usize;
    while read_header < 4 {
        let slice = len_buf
            .get_mut(read_header..)
            .ok_or_else(|| io::Error::other("invalid header slice"))?;
        match reader.read(slice)? {
            0 if read_header == 0 => return Ok(None),
            0 => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated native messaging length header",
                ));
            }
            n => read_header = read_header.saturating_add(n),
        }
    }
    let frame_len = u32::from_ne_bytes(len_buf) as usize;
    if frame_len == 0 || frame_len > MAX_NM_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native messaging request frame exceeds 64 KiB limit",
        ));
    }
    let mut payload = Zeroizing::new(vec![0u8; frame_len]);
    reader.read_exact(payload.as_mut_slice())?;
    Ok(Some(payload))
}

/// Writes a single 4-byte native-endian length-prefixed Native Messaging JSON response to `writer`.
///
/// # Arguments
/// * `writer` - Output stream (typically `stdout`).
/// * `response` - [`NmResponse`] to serialize and flush in one zeroizing write.
///
/// # Returns
/// * `Ok(())` once written and flushed, or `Err(io::Error)` on size overflow or broken pipe.
pub fn write_nm_response(writer: &mut impl Write, response: &NmResponse) -> io::Result<()> {
    let json = Zeroizing::new(
        serde_json::to_vec(response)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response encode failed"))?,
    );
    if json.len() > MAX_NM_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native messaging response exceeds 256 KiB limit",
        ));
    }
    let len_u32 = u32::try_from(json.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame length overflow"))?;
    let mut coalesced = Zeroizing::new(Vec::with_capacity(4usize.saturating_add(json.len())));
    coalesced.extend_from_slice(&len_u32.to_ne_bytes());
    coalesced.extend_from_slice(json.as_slice());
    writer.write_all(coalesced.as_slice())?;
    writer.flush()
}

/// Runs the blocking `stdio` Native Messaging loop until the browser closes `stdin`, reusing a
/// cached [`DaemonClient`] across sequential frames.
///
/// # Arguments
/// * `config` - Validated [`NmHostConfig`] carrying `extension_origin` and optional test `runtime_dir_override`.
/// * `reader` - Input byte stream.
/// * `writer` - Output byte stream.
///
/// # Returns
/// * `Ok(())` on clean `stdin` EOF, or `Err(io::Error)` on fatal framing/pipe errors.
pub fn run_nm_stdio_loop(
    config: &NmHostConfig,
    reader: &mut impl Read,
    writer: &mut impl Write,
) -> io::Result<()> {
    let runtime_dir = match &config.runtime_dir_override {
        Some(path) => path.clone(),
        None => default_runtime_dir().map_err(|err| io::Error::other(err.to_string()))?,
    };
    let mut cached_client: Option<(DaemonClient, Option<(PersistentDaemonSession, Instant)>)> =
        None;
    while let Some(frame) = read_nm_frame(reader)? {
        let response = match serde_json::from_slice::<NmRequest>(&frame) {
            Ok(req) => dispatch_nm_request_with_session(
                &runtime_dir,
                &config.extension_origin,
                req,
                &mut cached_client,
            ),
            Err(_) => NmResponse::Error {
                code: "invalid_request".to_owned(),
                message: "Malformed Native Messaging request payload.".to_owned(),
            },
        };
        write_nm_response(writer, &response)?;
    }
    Ok(())
}

/// Builds the offline [`NmResponse`] returned when `coyoted` cannot be reached at `runtime_dir`.
///
/// # Arguments
/// * `request` - Inbound [`NmRequest`] used to select `BridgeState` (`daemon_running: false`) vs `daemon_offline`.
///
/// # Returns
/// * Offline [`NmResponse`] appropriate for `request`.
fn offline_nm_response(request: &NmRequest) -> NmResponse {
    if matches!(request, NmRequest::Status { .. }) {
        NmResponse::BridgeState {
            daemon_running: false,
            state: SessionState::ColdLocked,
            paired: false,
            pairing_revoked: false,
            pairing_label: None,
            biometric_unlock_available: false,
            active_profile_name: None,
            simplelogin_configured: false,
        }
    } else {
        NmResponse::Error {
            code: "daemon_offline".to_owned(),
            message: "Coyote Vault is not running. Open Coyote Vault Desktop or start coyoted."
                .to_owned(),
        }
    }
}

/// Dispatches a validated [`NmRequest`] to the running local `coyoted` over authenticated IPC.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory containing `coyoted.auth` and the Unix/TCP endpoint.
/// * `caller_origin` - Browser-enforced canonical caller extension origin.
/// * `request` - Deserialized [`NmRequest`].
///
/// # Returns
/// * [`NmResponse`] projecting the daemon reply or structured error code.
pub fn dispatch_nm_request(
    runtime_dir: &Path,
    caller_origin: &str,
    request: NmRequest,
) -> NmResponse {
    let mut transient_client = None;
    dispatch_nm_request_with_client(runtime_dir, caller_origin, request, &mut transient_client)
}

/// Dispatches a validated [`NmRequest`] to `coyoted` using a lazily connected `cached_client`,
/// dropping `cached_client` immediately on transport/EOF errors (`err.kind().is_none()`) and
/// retrying once strictly for unsigned `NmRequest::Status { auth: None }` probes so signed
/// monotonic-`seq` requests never replay a potentially consumed sequence number.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory containing `coyoted.auth` and the Unix/TCP endpoint.
/// * `caller_origin` - Browser-enforced canonical caller extension origin.
/// * `request` - Deserialized [`NmRequest`].
/// * `cached_client` - Mutable slot caching the connected [`DaemonClient`] across `stdio` frames.
///
/// # Returns
/// * [`NmResponse`] projecting the daemon reply or structured error code.
pub fn dispatch_nm_request_with_client(
    runtime_dir: &Path,
    caller_origin: &str,
    request: NmRequest,
    cached_client: &mut Option<DaemonClient>,
) -> NmResponse {
    let mut wrapped = cached_client.take().map(|client| (client, None));
    let response =
        dispatch_nm_request_with_session(runtime_dir, caller_origin, request, &mut wrapped);
    *cached_client = wrapped.map(|(client, _)| client);
    response
}

/// Dispatches a validated [`NmRequest`] to `coyoted` over a cached persistent
/// [`PersistentDaemonSession`] (`seq = 0, 1, 2, ...`), refreshing capability on daemon restarts,
/// dropping the session on EOF/transport errors, and retrying once strictly for unsigned
/// `NmRequest::Status { auth: None }` probes so signed monotonic-`seq` requests never replay.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory containing `coyoted.auth` and the Unix/TCP endpoint.
/// * `caller_origin` - Browser-enforced canonical caller extension origin.
/// * `request` - Deserialized [`NmRequest`].
/// * `cached_session` - Mutable cache storing the active [`DaemonClient`] and optional [`PersistentDaemonSession`].
///
/// # Returns
/// * [`NmResponse`] projecting the daemon reply or structured error code.
pub fn dispatch_nm_request_with_session(
    runtime_dir: &Path,
    caller_origin: &str,
    request: NmRequest,
    cached_session: &mut Option<(DaemonClient, Option<(PersistentDaemonSession, Instant)>)>,
) -> NmResponse {
    let is_unsigned_status_probe = matches!(request, NmRequest::Status { auth: None });
    if cached_session
        .as_ref()
        .is_none_or(|(client, _)| !client.has_current_capability())
    {
        *cached_session = None;
        match DaemonClient::connect(runtime_dir) {
            Ok(client) => *cached_session = Some((client, None)),
            Err(_) => return offline_nm_response(&request),
        }
    }
    if let Some((_, session_slot)) = cached_session.as_mut()
        && session_slot
            .as_ref()
            .is_some_and(|(_, last_used)| last_used.elapsed() >= PERSISTENT_SESSION_MAX_IDLE)
    {
        *session_slot = None;
    }

    let daemon_req = match &request {
        NmRequest::Status { auth } => DaemonRequest::BrowserBridgeStatus {
            extension_origin: caller_origin.to_owned(),
            auth: auth.as_ref().map(|a| a.to_daemon_auth(caller_origin)),
        },
        NmRequest::CompletePairing {
            pairing_code,
            browser_label,
        } => DaemonRequest::CompleteBrowserPairing {
            extension_origin: caller_origin.to_owned(),
            pairing_code: SensitiveString::new(pairing_code.as_str()),
            browser_label: browser_label.clone(),
        },
        NmRequest::UnlockBiometric { auth } => DaemonRequest::BrowserUnlockWithBiometric {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
        },
        NmRequest::ListCandidates {
            auth,
            tab_origin,
            search_query,
        } => DaemonRequest::BrowserListAutofillCandidates {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            search_query: search_query.clone(),
        },
        NmRequest::FillCredential {
            auth,
            tab_origin,
            item_id,
        } => DaemonRequest::BrowserFillAutofillCredential {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            item_id: *item_id,
        },
        NmRequest::CopySecret {
            auth,
            tab_origin,
            item_id,
            copy_field,
        } => DaemonRequest::BrowserCopyAutofillSecret {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            item_id: *item_id,
            copy_field: *copy_field,
        },
        NmRequest::Lock { auth } => DaemonRequest::BrowserLockVault {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
        },
        NmRequest::RevokeSelf { auth } => DaemonRequest::BrowserRevokeSelf {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
        },
        NmRequest::GenerateSecret { auth, kind } => DaemonRequest::BrowserGenerateSecret {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            kind: *kind,
        },
        NmRequest::CreateAlias {
            auth,
            tab_origin,
            kind,
        } => DaemonRequest::BrowserCreateEmailAlias {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            kind: *kind,
        },
        NmRequest::SaveLogin {
            auth,
            tab_origin,
            title,
            username,
            password,
        } => DaemonRequest::BrowserSaveLogin {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            title: title.clone(),
            username: username.clone(),
            password: SensitiveString::new(password.as_str()),
        },
        NmRequest::ListPasskeyCandidates {
            auth,
            tab_origin,
            rp_id,
            allow_credential_ids,
        } => DaemonRequest::BrowserListPasskeyCandidates {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            rp_id: rp_id.clone(),
            allow_credential_ids: allow_credential_ids.clone(),
        },
        NmRequest::CreatePasskey {
            auth,
            tab_origin,
            rp_id,
            rp_name,
            user_handle_b64url,
            user_name,
            user_display_name,
            challenge_b64url,
            algorithm,
            exclude_credential_ids,
        } => DaemonRequest::BrowserCreatePasskey {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            rp_id: rp_id.clone(),
            rp_name: rp_name.clone(),
            user_handle_b64url: user_handle_b64url.clone(),
            user_name: user_name.clone(),
            user_display_name: user_display_name.clone(),
            challenge_b64url: challenge_b64url.clone(),
            algorithm: *algorithm,
            exclude_credential_ids: exclude_credential_ids.clone(),
        },
        NmRequest::GetPasskeyAssertion {
            auth,
            tab_origin,
            item_id,
            rp_id,
            challenge_b64url,
        } => DaemonRequest::BrowserGetPasskeyAssertion {
            extension_origin: caller_origin.to_owned(),
            auth: auth.to_daemon_auth(caller_origin),
            tab_origin: tab_origin.clone(),
            item_id: *item_id,
            rp_id: rp_id.clone(),
            challenge_b64url: challenge_b64url.clone(),
        },
    };

    let first_result = match cached_session.as_mut() {
        Some((client, session_slot)) => if session_slot.is_none() {
            match client.open_persistent_session() {
                Ok(session) => {
                    *session_slot = Some((session, Instant::now()));
                    Ok(())
                }
                Err(err) => Err(DaemonClientError::Vault(err)),
            }
        } else {
            Ok(())
        }
        .and_then(|()| match session_slot.as_mut() {
            Some((session, last_used)) => {
                let res = session.request_detailed(&daemon_req);
                *last_used = Instant::now();
                res
            }
            None => Err(DaemonClientError::Vault(VaultError::AuthenticationFailed)),
        }),
        None => return offline_nm_response(&request),
    };
    match first_result {
        Ok(resp) => map_daemon_response(resp),
        Err(err) => {
            if err.kind().is_none() {
                *cached_session = None;
                if is_unsigned_status_probe {
                    let client = match DaemonClient::connect(runtime_dir) {
                        Ok(client) => client,
                        Err(_) => return offline_nm_response(&request),
                    };
                    let mut session = match client.open_persistent_session() {
                        Ok(session) => session,
                        Err(_) => return offline_nm_response(&request),
                    };
                    let retry_result = session.request_detailed(&daemon_req);
                    let used_at = Instant::now();
                    return match retry_result {
                        Ok(resp) => {
                            *cached_session = Some((client, Some((session, used_at))));
                            map_daemon_response(resp)
                        }
                        Err(retry_err) => {
                            if retry_err.kind().is_some() {
                                *cached_session = Some((client, Some((session, used_at))));
                            }
                            map_client_error(&retry_err)
                        }
                    };
                }
                if DaemonClient::connect(runtime_dir).is_err() {
                    return offline_nm_response(&request);
                }
            }
            map_client_error(&err)
        }
    }
}

/// Maps a successful [`DaemonResponse`] into its wire [`NmResponse`] counterpart.
///
/// # Arguments
/// * `response` - Authenticated [`DaemonResponse`] from `coyoted`.
///
/// # Returns
/// * Corresponding [`NmResponse`].
fn map_daemon_response(response: DaemonResponse) -> NmResponse {
    match response {
        DaemonResponse::BrowserBridgeState {
            ref state,
            paired,
            pairing_revoked,
            ref pairing_label,
            biometric_unlock_available,
            ref active_profile_name,
            simplelogin_configured,
        } => NmResponse::BridgeState {
            daemon_running: true,
            state: *state,
            paired,
            pairing_revoked,
            pairing_label: pairing_label.clone(),
            biometric_unlock_available,
            active_profile_name: active_profile_name.clone(),
            simplelogin_configured,
        },
        DaemonResponse::BrowserPairingCompleted {
            profile_id,
            ref pairing,
            ref pairing_secret_base64,
        } => NmResponse::PairingCompleted {
            profile_id,
            pairing: pairing.clone(),
            pairing_secret_base64: pairing_secret_base64.as_str().to_owned(),
        },
        DaemonResponse::BrowserAutofillCandidates {
            ref origin,
            ref candidates,
        } => NmResponse::Candidates {
            origin: origin.clone(),
            candidates: candidates.clone(),
        },
        DaemonResponse::BrowserAutofillPayload {
            item_id,
            ref title,
            ref username,
            ref password,
            ref totp_code,
        } => NmResponse::Credential {
            item_id,
            title: title.clone(),
            username: username.clone(),
            password: password.as_str().to_owned(),
            totp_code: totp_code.as_ref().map(|c| c.as_str().to_owned()),
        },
        DaemonResponse::SecretValue { ref value } => NmResponse::GeneratedSecret {
            value: value.as_str().to_owned(),
        },
        DaemonResponse::AliasCreated { ref created } => NmResponse::AliasCreated {
            alias: created.alias.clone(),
        },
        DaemonResponse::ItemAdded { id } => NmResponse::LoginSaved { item_id: id },
        DaemonResponse::BrowserPasskeyCandidates {
            ref origin,
            ref rp_id,
            ref candidates,
        } => NmResponse::PasskeyCandidates {
            origin: origin.clone(),
            rp_id: rp_id.clone(),
            candidates: candidates.clone(),
        },
        DaemonResponse::BrowserPasskeyCreated {
            item_id,
            ref credential_id_b64url,
            ref user_handle_b64url,
            ref client_data_json_b64url,
            ref attestation_object_b64url,
            ref authenticator_data_b64url,
            ref public_key_cose_b64url,
            ref algorithm,
        } => NmResponse::PasskeyCreated {
            item_id,
            credential_id_b64url: credential_id_b64url.clone(),
            user_handle_b64url: user_handle_b64url.clone(),
            client_data_json_b64url: client_data_json_b64url.clone(),
            attestation_object_b64url: attestation_object_b64url.clone(),
            authenticator_data_b64url: authenticator_data_b64url.clone(),
            public_key_cose_b64url: public_key_cose_b64url.clone(),
            algorithm: algorithm.clone(),
        },
        DaemonResponse::BrowserPasskeyAssertion {
            ref credential_id_b64url,
            ref user_handle_b64url,
            ref authenticator_data_b64url,
            ref client_data_json_b64url,
            ref signature_b64url,
        } => NmResponse::PasskeyAssertion {
            credential_id_b64url: credential_id_b64url.clone(),
            user_handle_b64url: user_handle_b64url.clone(),
            authenticator_data_b64url: authenticator_data_b64url.clone(),
            client_data_json_b64url: client_data_json_b64url.clone(),
            signature_b64url: signature_b64url.clone(),
        },
        DaemonResponse::SecretCopied => NmResponse::SecretCopied,
        DaemonResponse::Locked { .. } => NmResponse::Locked,
        DaemonResponse::BrowserPairingRevoked => NmResponse::Unpaired,
        DaemonResponse::Error {
            ref kind,
            ref message,
        } => NmResponse::Error {
            code: daemon_error_code(Some(*kind)),
            message: message.clone(),
        },
        _ => NmResponse::Error {
            code: "unexpected_response".to_owned(),
            message: "Unexpected response from Coyote Vault daemon.".to_owned(),
        },
    }
}

/// Maps a [`DaemonClientError`] into a sanitized [`NmResponse::Error`].
///
/// # Arguments
/// * `error` - Client transport or daemon RPC error.
///
/// # Returns
/// * [`NmResponse::Error`] carrying a stable error code and user-safe message.
fn map_client_error(error: &DaemonClientError) -> NmResponse {
    let code = daemon_error_code(error.kind());
    let message = match error.kind() {
        Some(DaemonErrorKind::HarvestLocked) => {
            "Rapid secret access tripped Coyote's Anti-Harvesting Velocity Guard. Unlock Coyote Vault with your Master Password.".to_owned()
        }
        Some(DaemonErrorKind::Authentication) => {
            "Vault is locked, pairing expired, or origin verification failed.".to_owned()
        }
        _ => error.to_string(),
    };
    NmResponse::Error { code, message }
}

/// Converts an optional [`DaemonErrorKind`] into a stable snake_case error code for the extension UI.
///
/// # Arguments
/// * `kind` - Optional [`DaemonErrorKind`].
///
/// # Returns
/// *Owned `String` error code.
fn daemon_error_code(kind: Option<DaemonErrorKind>) -> String {
    match kind {
        Some(DaemonErrorKind::Authentication) => "authentication_failed".to_owned(),
        Some(DaemonErrorKind::HarvestLocked) => "harvest_locked".to_owned(),
        Some(DaemonErrorKind::StepUpRequired) => "step_up_required".to_owned(),
        Some(DaemonErrorKind::UpdateRequired) => "update_required".to_owned(),
        Some(DaemonErrorKind::Unavailable) => "unavailable".to_owned(),
        Some(DaemonErrorKind::InvalidInput) => "invalid_input".to_owned(),
        Some(DaemonErrorKind::Internal) | None => "daemon_error".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chromium_and_firefox_argv_and_rejects_missing_or_spoofed_origins() {
        let chrome = parse_nm_host_args(&[
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
            "--parent-window=0".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            chrome.extension_origin,
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
        );

        let firefox = parse_nm_host_args(&[
            "/Users/x/Library/Application Support/Mozilla/NativeMessagingHosts/com.coyotevault.nm.json"
                .to_owned(),
            "Security@CoyoteVault.com".to_owned(),
        ])
        .unwrap();
        assert_eq!(
            firefox.extension_origin,
            "moz-addon://security@coyotevault.com"
        );

        assert!(parse_nm_host_args(&[]).is_err());
        assert!(parse_nm_host_args(&["https://evil.example".to_owned()]).is_err());
        // Fail closed on any unknown flag (including removed `--runtime-dir`) or extra tokens!
        assert!(
            parse_nm_host_args(&[
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
                "--runtime-dir".to_owned(),
                "/tmp/evil".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_nm_host_args(&[
                "chrome-extension://abcdefghijklmnopabcdefghijklmnop/".to_owned(),
                "--unknown-flag".to_owned(),
            ])
            .is_err()
        );
    }

    #[test]
    fn native_messaging_stdio_framing_roundtrips_and_enforces_64k_cap() {
        let mut pipe = Vec::new();
        let req_bytes = br#"{"op":"status"}"#;
        let len = u32::try_from(req_bytes.len()).unwrap();
        pipe.extend_from_slice(&len.to_ne_bytes());
        pipe.extend_from_slice(req_bytes);

        let mut cursor = io::Cursor::new(pipe);
        let decoded = read_nm_frame(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded.as_slice(), req_bytes);
        assert!(read_nm_frame(&mut cursor).unwrap().is_none());

        // Oversized (> 64 KiB) header fails closed before allocation.
        let mut oversized = Vec::new();
        oversized.extend_from_slice(&(70_000u32).to_ne_bytes());
        let mut bad_cursor = io::Cursor::new(oversized);
        assert!(read_nm_frame(&mut bad_cursor).is_err());
    }
}
