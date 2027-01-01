// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Authenticated local IPC listener, framing, `DaemonClient`, and `PersistentDaemonSession`.
//!
//! Enforces `4 MiB` request / `128 MiB` response caps, `coyoted.auth` validation, and `TCP_NODELAY` on Windows.

use super::*;

/// Platform-abstracted bidirectional byte stream (`UnixStream` on Unix, loopback `TcpStream` on
/// Windows) supporting configurable read and write deadlines.
pub(super) trait IoStream: Read + Write + Send {
    /// Configures both read and write socket timeouts on the underlying IPC transport stream.
    ///
    /// # Arguments
    /// * `timeout` - Maximum blocking duration permitted for individual read or write syscalls.
    ///
    /// # Returns
    /// `Ok(())` when both timeouts are applied, or a `VaultError` if the OS socket call fails.
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError>;
}

#[cfg(unix)]
impl IoStream for UnixStream {
    /// Sets both read and write timeouts on a Unix domain stream socket.
    ///
    /// # Arguments
    /// * `timeout` - Read and write timeout `Duration`.
    ///
    /// # Returns
    /// `Ok(())` on success, or a `VaultError::Io` if `UnixStream` timeout configuration fails.
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

#[cfg(windows)]
impl IoStream for TcpStream {
    /// Sets both read and write timeouts on a Windows loopback `TcpStream`.
    ///
    /// # Arguments
    /// * `timeout` - Read and write timeout `Duration`.
    ///
    /// # Returns
    /// `Ok(())` on success, or a `VaultError::Io` if `TcpStream` timeout configuration fails.
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

/// Cross-platform blocking local IPC listener (`UnixListener` on Unix, loopback `TcpListener` on Windows).
pub(super) enum Listener {
    #[cfg(unix)]
    Unix(UnixListener, String),
    #[cfg(windows)]
    Tcp(TcpListener),
}

impl Listener {
    /// Binds a blocking local IPC listener (`0600` `coyoted.sock` inside verified `0700`
    /// `runtime_dir` on Unix, or `127.0.0.1:0` ephemeral loopback TCP port on Windows).
    ///
    /// # Arguments
    /// * `runtime_dir` - Private runtime directory where the Unix domain socket is created.
    ///
    /// # Returns
    /// `Ok(Listener)` configured in blocking mode, or a `VaultError` if directory permissions
    /// are insecure or socket binding fails.
    pub(super) fn bind(runtime_dir: &Path) -> Result<Self, VaultError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_meta = fs::symlink_metadata(runtime_dir)?;
            if dir_meta.file_type().is_symlink()
                || !dir_meta.is_dir()
                || dir_meta.permissions().mode() & 0o077 != 0
            {
                return Err(VaultError::Crypto(
                    "runtime directory must be a private 0700 directory",
                ));
            }
            let sock = socket_path(runtime_dir);
            let listener = UnixListener::bind(&sock)?;
            fs::set_permissions(&sock, fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(false)?;
            Ok(Self::Unix(listener, endpoint_string(runtime_dir)))
        }
        #[cfg(windows)]
        {
            let _ = runtime_dir;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(false)?;
            Ok(Self::Tcp(listener))
        }
    }

    /// Returns the bound endpoint address string recorded in `coyoted.auth` (socket filesystem
    /// path on Unix or `127.0.0.1:<port>` on Windows).
    ///
    /// # Arguments
    /// * `&self` - Bound `Listener` instance.
    ///
    /// # Returns
    /// A `String` identifying the local IPC endpoint for `DaemonClient` connections.
    pub(super) fn endpoint(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(_, endpoint) => endpoint.clone(),
            #[cfg(windows)]
            Self::Tcp(listener) => listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_default(),
        }
    }

    /// Accepts a pending incoming client stream in blocking mode with a `1,000 ms` initial
    /// pre-authentication handshake timeout, and on Windows enforces loopback peer IP plus
    /// `set_nodelay(true)`.
    ///
    /// # Arguments
    /// * `&self` - Blocking `Listener` awaiting an incoming connection.
    ///
    /// # Returns
    /// `Ok(Box<dyn IoStream>)` for an accepted local peer, `Err(VaultError::AuthenticationFailed)`
    /// for a non-loopback peer, or `Err(VaultError::Io)` on socket failure.
    pub(super) fn accept(&self) -> Result<Box<dyn IoStream>, VaultError> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener, _) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_timeouts(PRE_AUTH_FIRST_FRAME_TIMEOUT)?;
                Ok(Box::new(stream))
            }
            #[cfg(windows)]
            Self::Tcp(listener) => {
                let (stream, peer) = listener.accept()?;
                if !peer.ip().is_loopback() {
                    return Err(VaultError::AuthenticationFailed);
                }
                stream.set_nonblocking(false)?;
                stream.set_nodelay(true)?;
                stream.set_timeouts(PRE_AUTH_FIRST_FRAME_TIMEOUT)?;
                Ok(Box::new(stream))
            }
        }
    }
}

/// Performs a best-effort local connection to `endpoint` after `ServerInner::shutdown` is set so
/// `coyoted-ipc` unblocks immediately from a blocking `listener.accept()` call.
///
/// # Arguments
/// * `endpoint` - Bound Unix domain socket path or `127.0.0.1:<port>` loopback TCP address.
///
/// # Returns
/// `()` after attempting the transient local wakeup connection.
pub(super) fn wake_blocking_listener(endpoint: &str) {
    if endpoint.is_empty() {
        return;
    }
    #[cfg(unix)]
    {
        let _ = UnixStream::connect(endpoint);
    }
    #[cfg(windows)]
    {
        if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(50));
        }
    }
}

/// Blocks on `listener.accept()` until shutdown, enforcing `MAX_CONCURRENT_IPC_CLIENTS` (`32`) and
/// spawning a dedicated `coyoted-client` thread running `serve_connection` for each accepted stream.
///
/// # Arguments
/// * `listener` - Bound blocking local IPC `Listener`.
/// * `inner` - Shared `ServerInner` state and active-client counter.
/// * `ipc_key` - Page-locked 256-bit master IPC key shared with `coyoted.auth`.
///
/// # Returns
/// `()` once `inner.shutdown` becomes `true`.
pub(super) fn accept_loop(listener: Listener, inner: Arc<ServerInner>, ipc_key: Arc<LockedKey>) {
    while !inner.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok(stream) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let reserved = inner.active_clients.fetch_add(1, Ordering::SeqCst);
                if reserved >= MAX_CONCURRENT_IPC_CLIENTS {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                let connection_inner = Arc::clone(&inner);
                let connection_key = Arc::clone(&ipc_key);
                if thread::Builder::new()
                    .name("coyoted-client".into())
                    .spawn(move || serve_connection(stream, connection_inner, connection_key))
                    .is_err()
                {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
                }
            }
            Err(_) => {
                if inner.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    if let Ok(mut done) = inner.accept_exited.0.lock() {
        *done = true;
        inner.accept_exited.1.notify_all();
    }
}

/// RAII guard that decrements `ServerInner::active_clients` when a client connection thread exits.
pub(super) struct ClientSlotGuard<'a>(&'a AtomicUsize);

impl Drop for ClientSlotGuard<'_> {
    /// Atomically releases one active-client slot when a connection terminates.
    ///
    /// # Arguments
    /// * `&mut self` - `ClientSlotGuard` being dropped at connection exit.
    ///
    /// # Returns
    /// `()` after decrementing the active-client counter.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves a single IPC client stream: writes a fresh 128-bit `connection_id`, reads bounded
/// request envelopes (`<= 4 MiB`), authenticates strictly monotonic `sequence` numbers under
/// derived `AES-256-GCM` subkeys, dispatches `process_request`, and writes sealed responses.
///
/// # Arguments
/// * `stream` - Accepted bidirectional IPC client stream.
/// * `inner` - Shared `ServerInner` state.
/// * `ipc_key` - Page-locked 256-bit IPC root key used for per-frame `HKDF-SHA384` derivation.
///
/// # Returns
/// `()` when the client disconnects cleanly, times out, fails AEAD verification, or requests `Shutdown`.
pub(super) fn serve_connection(
    mut stream: Box<dyn IoStream>,
    inner: Arc<ServerInner>,
    ipc_key: Arc<LockedKey>,
) {
    let _client_slot = ClientSlotGuard(&inner.active_clients);
    let Ok(connection_id) = random_uuid() else {
        return;
    };
    if stream.write_all(connection_id.as_bytes()).is_err() {
        return;
    }
    let mut expected_sequence = 0u64;
    loop {
        let envelope = if expected_sequence == 0 {
            read_frame_bounded(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                Some(PRE_AUTH_FIRST_FRAME_TIMEOUT),
            )
        } else {
            let idle_timeout = if inner.active_clients.load(Ordering::SeqCst) >= 16 {
                CONGESTED_IDLE_FRAME_TIMEOUT
            } else {
                NORMAL_IDLE_FRAME_TIMEOUT
            };
            read_frame_after_idle(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                idle_timeout,
                Duration::from_secs(5),
            )
        };
        let envelope = match envelope {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(_) => return,
        };
        let Ok(request) = receive_request(&ipc_key, &connection_id, expected_sequence, &envelope)
        else {
            return;
        };
        if stream.set_timeouts(Duration::from_secs(300)).is_err() {
            return;
        }
        let shutdown = matches!(request, DaemonRequest::Shutdown);
        let response = match process_request(&inner, request) {
            Ok(response) => response,
            Err(RequestError::HarvestLocked) => {
                inner.bump_vault_generation();
                DaemonResponse::Error {
                    kind: DaemonErrorKind::HarvestLocked,
                    message:
                        "rapid automated secret access blocked; vault cold-locked for protection"
                            .to_owned(),
                }
            }
            Err(RequestError::StepUpRequired(message)) => DaemonResponse::Error {
                kind: DaemonErrorKind::StepUpRequired,
                message: message.to_owned(),
            },
            Err(RequestError::Vault(error)) => error_response(error),
        };
        if shutdown {
            inner.signal_shutdown();
        }
        if send_response(
            &mut stream,
            &ipc_key,
            &connection_id,
            expected_sequence,
            &response,
        )
        .is_err()
        {
            return;
        }
        let Some(next) = expected_sequence.checked_add(1) else {
            return;
        };
        expected_sequence = next;
        if inner.shutdown.load(Ordering::SeqCst) {
            return;
        }
    }
}

/// Decrypts and authenticates a `DerivedAeadEnvelope` using a single-use `REQUEST_SUBKEY` and
/// Associated Data binding `FORMAT_VERSION`, `connection_id`, and `sequence`, then deserializes
/// the `DaemonRequest` JSON payload.
///
/// # Arguments
/// * `key` - Page-locked 256-bit IPC root key.
/// * `connection_id` - Per-connection 128-bit UUID established during handshake.
/// * `sequence` - Expected zero-based monotonic request sequence number on this connection.
/// * `envelope` - Received AEAD salt, nonce, and ciphertext envelope.
///
/// # Returns
/// `Ok(DaemonRequest)` when AEAD authentication and JSON deserialization succeed, or
/// `Err(VaultError::AuthenticationFailed)` on any tamper, sequence mismatch, or malformed payload.
pub(super) fn receive_request(
    key: &LockedKey,
    connection_id: &Uuid,
    sequence: u64,
    envelope: &DerivedAeadEnvelope,
) -> Result<DaemonRequest, VaultError> {
    let plaintext = aead_open_with_subkey(
        key.expose(),
        REQUEST_SUBKEY,
        envelope,
        &frame_aad(REQUEST_AAD, connection_id, sequence),
    )?;
    serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)
}

/// Serializes `response` into a `Zeroizing<Vec<u8>>` buffer, seals it with a single-use
/// `RESPONSE_SUBKEY` binding `connection_id` and `sequence` in Associated Data, and writes the
/// coalesced length-prefixed frame to `stream`.
///
/// # Arguments
/// * `stream` - Client IPC stream receiving the encrypted response frame.
/// * `key` - Page-locked 256-bit IPC root key.
/// * `connection_id` - Per-connection 128-bit UUID.
/// * `sequence` - Monotonic sequence number matching the corresponding request.
/// * `response` - `DaemonResponse` payload to serialize and encrypt.
///
/// # Returns
/// `Ok(())` once the encrypted frame is written and flushed, or a `VaultError` on serialization,
/// size-cap, crypto, or socket I/O failure.
pub(super) fn send_response(
    stream: &mut Box<dyn IoStream>,
    key: &LockedKey,
    connection_id: &Uuid,
    sequence: u64,
    response: &DaemonResponse,
) -> Result<(), VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(response).map_err(|_| VaultError::Serialization)?);
    let envelope = aead_seal_with_subkey(
        key.expose(),
        RESPONSE_SUBKEY,
        &serialized,
        &frame_aad(RESPONSE_AAD, connection_id, sequence),
    )?;
    write_frame(stream, &envelope)
}

/// Error returned by `DaemonClient::request_detailed` and `IpcChannel::read_response_detailed`,
/// distinguishing local transport/crypto errors from structured `DaemonResponse::Error` replies.
#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    /// Local filesystem, capability, transport, or AEAD framing failure.
    #[error(transparent)]
    Vault(#[from] VaultError),
    /// Authenticated error response returned explicitly by `coyoted`.
    #[error("{message}")]
    Remote {
        /// Categorized daemon error code (`Authentication`, `HarvestLocked`, `StepUpRequired`, etc.).
        kind: DaemonErrorKind,
        /// Sanitized non-secret diagnostic message from `coyoted`.
        message: String,
    },
}

impl DaemonClientError {
    /// Extracts the structured `DaemonErrorKind` when this error originated from a remote
    /// `DaemonResponse::Error` reply.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClientError` to inspect.
    ///
    /// # Returns
    /// `Some(DaemonErrorKind)` for `DaemonClientError::Remote`, or `None` for local `Vault` errors.
    pub fn kind(&self) -> Option<DaemonErrorKind> {
        match self {
            Self::Vault(_) => None,
            Self::Remote { kind, .. } => Some(*kind),
        }
    }
}

/// Authenticated local IPC client that loads `coyoted.auth` into a page-locked `LockedKey` and
/// opens sequence-authenticated `IpcChannel` streams to `coyoted`.
pub struct DaemonClient {
    runtime_dir: PathBuf,
    endpoint: String,
    ipc_key: Arc<LockedKey>,
}

impl DaemonClient {
    /// Reads and validates `coyoted.auth` from `runtime_dir`, decoding its 256-bit `ipc_key` into
    /// a zeroizing buffer and pinning it in a page-isolated `LockedKey`.
    ///
    /// # Arguments
    /// * `runtime_dir` - Private runtime directory containing `coyoted.auth` and the IPC endpoint.
    ///
    /// # Returns
    /// `Ok(DaemonClient)` ready to open authenticated IPC channels, or a `VaultError` if
    /// `coyoted.auth` is missing, a symlink, world/group-accessible on Unix, or malformed.
    pub fn connect(runtime_dir: &Path) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let decoded = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(auth.ipc_key_base64.as_bytes())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        let mut key = Zeroizing::new(
            <[u8; 32]>::try_from(decoded.as_slice())
                .map_err(|_| VaultError::AuthenticationFailed)?,
        );
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut key)?),
        })
    }

    /// Creates a `DaemonClient` using the endpoint advertised in `coyoted.auth` paired with an
    /// explicitly supplied `LockedKey` (used in key-mismatch and capability rotation tests).
    ///
    /// # Arguments
    /// * `runtime_dir` - Private runtime directory containing `coyoted.auth`.
    /// * `key` - Explicit 256-bit `LockedKey` to copy into the client instance.
    ///
    /// # Returns
    /// `Ok(DaemonClient)` configured with `key`, or a `VaultError` if `coyoted.auth` cannot be read
    /// or `LockedKey` allocation fails.
    pub fn connect_with_key(runtime_dir: &Path, key: &LockedKey) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let mut copied = Zeroizing::new(*key.expose());
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut copied)?),
        })
    }

    /// Checks in constant time whether this client's endpoint and `ipc_key` still match the
    /// current `coyoted.auth` capability file on disk.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClient` whose cached capability is compared against `runtime_dir`.
    ///
    /// # Returns
    /// `true` if `coyoted.auth` exists, passes validation, and matches both `endpoint` and
    /// `ipc_key`, or `false` if `coyoted` restarted or stopped.
    pub fn has_current_capability(&self) -> bool {
        let Ok(auth) = read_auth(&self.runtime_dir) else {
            return false;
        };
        if auth.endpoint != self.endpoint {
            return false;
        }
        let expected = Zeroizing::new(STANDARD_NO_PAD.encode(self.ipc_key.expose()));
        bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes()))
    }

    /// Opens a fresh `IpcChannel`, sends a single `DaemonRequest` at sequence `0`, and collapses
    /// any remote `DaemonClientError` into a `VaultError`.
    ///
    /// # Arguments
    /// * `request` - `DaemonRequest` command to send to `coyoted`.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` for non-error replies, or a mapped `VaultError` on transport, AEAD, or
    /// remote daemon error.
    pub fn request(&self, request: &DaemonRequest) -> Result<DaemonResponse, VaultError> {
        self.request_detailed(request)
            .map_err(client_error_to_vault)
    }

    /// Opens a fresh `IpcChannel`, sends `request` at sequence `0`, and returns the authenticated
    /// `DaemonResponse` while preserving structured `DaemonClientError::Remote` kinds.
    ///
    /// # Arguments
    /// * `request` - `DaemonRequest` command to execute over IPC.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` on success, or `Err(DaemonClientError)` on local transport/crypto
    /// failure or remote `DaemonResponse::Error`.
    pub fn request_detailed(
        &self,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let mut channel = self.open_channel()?;
        channel.send_request(0, request)?;
        channel.read_response_detailed(0)
    }

    /// Connects a new `IpcChannel` to `coyoted` using the default `5s` handshake timeout and
    /// `300s` per-operation I/O timeout.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClient` holding the endpoint and `ipc_key`.
    ///
    /// # Returns
    /// `Ok(IpcChannel)` after reading the server's 16-byte `connection_id`, or a `VaultError` if
    /// connection or handshake fails.
    pub fn open_channel(&self) -> Result<IpcChannel, VaultError> {
        self.open_channel_with_timeout(Duration::from_secs(5), Duration::from_secs(300))
    }

    /// Connects a new `IpcChannel` to `coyoted`, reads the 16-byte `connection_id` within
    /// `handshake_timeout`, and configures subsequent socket operations with `io_timeout`.
    ///
    /// # Arguments
    /// * `handshake_timeout` - Deadline for connecting and reading the 16-byte `connection_id`.
    /// * `io_timeout` - Read/write socket timeout applied after the handshake succeeds.
    ///
    /// # Returns
    /// `Ok(IpcChannel)` bound to the server-assigned `connection_id`, or a `VaultError` on timeout,
    /// EOF, or socket failure.
    pub fn open_channel_with_timeout(
        &self,
        handshake_timeout: Duration,
        io_timeout: Duration,
    ) -> Result<IpcChannel, VaultError> {
        let mut stream = connect_endpoint(&self.runtime_dir, &self.endpoint, handshake_timeout)?;
        let mut id = [0u8; 16];
        if !read_exact_with_deadline(
            &mut stream,
            &mut id,
            Some(Instant::now() + handshake_timeout),
            false,
        )? {
            return Err(VaultError::AuthenticationFailed);
        }
        stream.set_timeouts(io_timeout)?;
        let connection_id = Uuid::from_bytes(id);
        Ok(IpcChannel {
            stream,
            connection_id,
            ipc_key: Arc::clone(&self.ipc_key),
        })
    }

    /// Opens a persistent authenticated `IpcChannel` session (`seq = 0, 1, 2, ...`) so callers such
    /// as `coyote-nm-host` can reuse one socket stream across sequential requests without
    /// reconnecting per frame.
    ///
    /// # Arguments
    /// * `&self` - `DaemonClient` holding the endpoint and `ipc_key`.
    ///
    /// # Returns
    /// `Ok(PersistentDaemonSession)` initialized at sequence `0`, or a `VaultError` if connection
    /// or handshake fails.
    pub fn open_persistent_session(&self) -> Result<PersistentDaemonSession, VaultError> {
        let channel = self.open_channel()?;
        Ok(PersistentDaemonSession {
            channel,
            next_sequence: 0,
        })
    }

    /// Connects to `runtime_dir` and performs a bounded AEAD `DaemonRequest::Ping` round-trip to
    /// verify that `coyoted` is alive and holds the matching `ipc_key`.
    ///
    /// # Arguments
    /// * `runtime_dir` - Runtime directory containing `coyoted.auth` and the IPC endpoint.
    /// * `timeout` - Maximum duration allowed for connection, handshake, and `Pong` reply.
    ///
    /// # Returns
    /// `Ok((DaemonClient, String, u32))` containing the connected client, daemon package version,
    /// and `protocol_revision`, or a `VaultError` if unreachable, timed out, or unauthenticated.
    pub fn probe_liveness(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<(Self, String, u32), VaultError> {
        let client = Self::connect(runtime_dir)?;
        let mut channel = client.open_channel_with_timeout(timeout, timeout)?;
        channel.send_request(0, &DaemonRequest::Ping)?;
        let envelope = read_frame_bounded(&mut channel.stream, MAX_IPC_FRAME_BYTES, Some(timeout))?
            .ok_or(VaultError::AuthenticationFailed)?;
        let plaintext = aead_open_with_subkey(
            channel.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &channel.connection_id, 0),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Pong {
            ref daemon_version,
            protocol_revision,
        } = response
        {
            Ok((client, daemon_version.clone(), protocol_revision))
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }

    /// Connects to `runtime_dir` and executes a bounded AEAD `DaemonRequest::Status` query to
    /// inspect `coyoted` liveness and current `DaemonStatus` in one round-trip.
    ///
    /// # Arguments
    /// * `runtime_dir` - Runtime directory containing `coyoted.auth` and the IPC endpoint.
    /// * `timeout` - Maximum duration allowed for handshake and status response.
    ///
    /// # Returns
    /// `Ok((DaemonClient, DaemonStatus))` on a valid authenticated `Status` reply, or a
    /// `VaultError` if `coyoted` is offline, timed out, or fails AEAD verification.
    pub fn probe_status(
        runtime_dir: &Path,
        timeout: Duration,
    ) -> Result<(Self, crate::protocol::DaemonStatus), VaultError> {
        let client = Self::connect(runtime_dir)?;
        let mut channel = client.open_channel_with_timeout(timeout, timeout)?;
        channel.send_request(0, &DaemonRequest::Status)?;
        let envelope = read_frame_bounded(&mut channel.stream, MAX_IPC_FRAME_BYTES, Some(timeout))?
            .ok_or(VaultError::AuthenticationFailed)?;
        let plaintext = aead_open_with_subkey(
            channel.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &channel.connection_id, 0),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Status { ref status } = response {
            Ok((client, status.clone()))
        } else {
            Err(VaultError::AuthenticationFailed)
        }
    }
}

/// Persistent sequence-authenticated IPC session keeping one open `IpcChannel` stream across
/// sequential requests (`next_sequence = 0, 1, 2, ...`).
pub struct PersistentDaemonSession {
    channel: IpcChannel,
    next_sequence: u64,
}

impl PersistentDaemonSession {
    /// Sends `request` over the open stream using the current monotonic sequence number and reads
    /// its authenticated `DaemonResponse`, advancing `next_sequence` on success.
    ///
    /// # Arguments
    /// * `request` - `DaemonRequest` command to transmit.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` on success, or `Err(DaemonClientError)` on transport, sequence
    /// exhaustion, AEAD, or remote daemon error.
    pub fn request_detailed(
        &mut self,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let seq = self.next_sequence;
        let next = seq
            .checked_add(1)
            .ok_or_else(|| DaemonClientError::Vault(VaultError::AuthenticationFailed))?;
        self.channel.send_request(seq, request)?;
        self.next_sequence = next;
        self.channel.read_response_detailed(seq)
    }
}

/// Established per-connection IPC channel pairing a live `IoStream` with its server-assigned
/// 128-bit `connection_id` and shared 256-bit `LockedKey`.
pub struct IpcChannel {
    stream: Box<dyn IoStream>,
    connection_id: Uuid,
    ipc_key: Arc<LockedKey>,
}

impl IpcChannel {
    /// Serializes `request` and seals it into a `DerivedAeadEnvelope` under a single-use
    /// `REQUEST_SUBKEY` with Associated Data binding `connection_id` and `sequence`.
    ///
    /// # Arguments
    /// * `sequence` - Zero-based monotonic sequence number for this request frame.
    /// * `request` - `DaemonRequest` payload to encrypt.
    ///
    /// # Returns
    /// `Ok(DerivedAeadEnvelope)` ready for transmission, or a `VaultError` on JSON serialization
    /// or CSPRNG/AEAD failure.
    pub fn request_envelope(
        &self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<DerivedAeadEnvelope, VaultError> {
        let serialized =
            Zeroizing::new(serde_json::to_vec(request).map_err(|_| VaultError::Serialization)?);
        aead_seal_with_subkey(
            self.ipc_key.expose(),
            REQUEST_SUBKEY,
            &serialized,
            &frame_aad(REQUEST_AAD, &self.connection_id, sequence),
        )
    }

    /// Encrypts `request` at `sequence` and writes the coalesced length-prefixed AEAD frame to
    /// the underlying IPC stream.
    ///
    /// # Arguments
    /// * `sequence` - Monotonic request sequence number on this channel.
    /// * `request` - `DaemonRequest` to transmit.
    ///
    /// # Returns
    /// `Ok(())` once the frame is written and flushed, or a `VaultError` on framing or I/O failure.
    pub fn send_request(
        &mut self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<(), VaultError> {
        let envelope = self.request_envelope(sequence, request)?;
        self.send_envelope(&envelope)
    }

    /// Reads and authenticates the response frame for `sequence`, converting any structured remote
    /// daemon error into a `VaultError`.
    ///
    /// # Arguments
    /// * `sequence` - Expected sequence number matching the previously sent request.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` when the reply succeeds, or a `VaultError` on transport, AEAD, or
    /// remote daemon error.
    pub fn read_response(&mut self, sequence: u64) -> Result<DaemonResponse, VaultError> {
        self.read_response_detailed(sequence)
            .map_err(client_error_to_vault)
    }

    /// Reads, decrypts, and authenticates the response frame for `sequence`, returning
    /// `Err(DaemonClientError::Remote { .. })` when `coyoted` replied with `DaemonResponse::Error`.
    ///
    /// # Arguments
    /// * `sequence` - Expected monotonic sequence number bound into response Associated Data.
    ///
    /// # Returns
    /// `Ok(DaemonResponse)` for non-error variants, or `Err(DaemonClientError)` on local framing /
    /// AEAD failure or remote daemon error.
    pub fn read_response_detailed(
        &mut self,
        sequence: u64,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let envelope = self.read_envelope()?;
        let plaintext = aead_open_with_subkey(
            self.ipc_key.expose(),
            RESPONSE_SUBKEY,
            &envelope,
            &frame_aad(RESPONSE_AAD, &self.connection_id, sequence),
        )?;
        let response: DaemonResponse =
            serde_json::from_slice(&plaintext).map_err(|_| VaultError::AuthenticationFailed)?;
        if let DaemonResponse::Error { kind, ref message } = response {
            return Err(DaemonClientError::Remote {
                kind,
                message: message.clone(),
            });
        }
        Ok(response)
    }

    /// Writes a pre-sealed `DerivedAeadEnvelope` as a length-prefixed frame to the channel stream.
    ///
    /// # Arguments
    /// * `envelope` - Sealed AEAD envelope to transmit.
    ///
    /// # Returns
    /// `Ok(())` after writing and flushing the frame, or a `VaultError` if size bounds or I/O fail.
    pub fn send_envelope(&mut self, envelope: &DerivedAeadEnvelope) -> Result<(), VaultError> {
        write_frame(&mut self.stream, envelope)
    }

    /// Reads the next length-prefixed `DerivedAeadEnvelope` (up to `MAX_IPC_FRAME_BYTES`) from the
    /// channel stream, treating clean EOF as `VaultError::AuthenticationFailed`.
    ///
    /// # Arguments
    /// * `&mut self` - Mutable `IpcChannel` to read from.
    ///
    /// # Returns
    /// `Ok(DerivedAeadEnvelope)` when a complete frame is received, or a `VaultError` on EOF,
    /// oversized length prefix, malformed JSON, or I/O timeout.
    pub fn read_envelope(&mut self) -> Result<DerivedAeadEnvelope, VaultError> {
        read_frame(&mut self.stream)?.ok_or(VaultError::AuthenticationFailed)
    }
}

/// Builds the domain-separated AEAD Associated Data buffer
/// `prefix || FORMAT_VERSION_LE32 || connection_id_16 || sequence_le64` for an IPC frame.
///
/// # Arguments
/// * `prefix` - Direction-specific `coyote:v1:cnsa2:daemon-ipc-aad:*` domain tag.
/// * `connection_id` - Per-connection 128-bit UUID preventing cross-connection replay.
/// * `sequence` - Zero-based 64-bit monotonic frame counter preventing intra-connection replay or reordering.
///
/// # Returns
/// A `Vec<u8>` Associated Data slice bound into `AES-256-GCM` sealing and opening.
pub(super) fn frame_aad(prefix: &[u8], connection_id: &Uuid, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 4 + 16 + 8);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(connection_id.as_bytes());
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad
}

/// Serializes `envelope`, enforces `MAX_IPC_FRAME_BYTES` (`128 MiB`), coalesces the 4-byte
/// little-endian length prefix and JSON payload into a single `Zeroizing<Vec<u8>>` buffer, and
/// writes and flushes it to `stream`.
///
/// # Arguments
/// * `stream` - Destination IPC stream (`UnixStream` or loopback `TcpStream`).
/// * `envelope` - Encrypted `DerivedAeadEnvelope` to frame and send.
///
/// # Returns
/// `Ok(())` when the frame is written and flushed, or a `VaultError` if serialization fails, the
/// payload exceeds `128 MiB`, or socket writing fails.
pub(super) fn write_frame(
    stream: &mut Box<dyn IoStream>,
    envelope: &DerivedAeadEnvelope,
) -> Result<(), VaultError> {
    let serialized =
        Zeroizing::new(serde_json::to_vec(envelope).map_err(|_| VaultError::Serialization)?);
    if serialized.len() > MAX_IPC_FRAME_BYTES {
        return Err(VaultError::Serialization);
    }
    let length = u32::try_from(serialized.len()).map_err(|_| VaultError::Serialization)?;
    let mut frame = Zeroizing::new(Vec::with_capacity(serialized.len() + 4));
    frame.extend_from_slice(&length.to_le_bytes());
    frame.extend_from_slice(&serialized);
    stream.write_all(&frame)?;
    stream.flush()?;
    Ok(())
}

/// Reads a single length-prefixed `DerivedAeadEnvelope` up to `MAX_IPC_FRAME_BYTES` (`128 MiB`)
/// using `stream`'s currently configured socket timeouts.
///
/// # Arguments
/// * `stream` - Source IPC stream to read from.
///
/// # Returns
/// `Ok(Some(DerivedAeadEnvelope))` when a frame arrives, `Ok(None)` on clean EOF before the first
/// prefix byte, or a `VaultError` on oversized/zero length, truncated payload, or malformed JSON.
pub(super) fn read_frame(
    stream: &mut Box<dyn IoStream>,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    read_frame_bounded(stream, MAX_IPC_FRAME_BYTES, None)
}

/// Fills `buffer` completely from `stream` while enforcing an optional wall-clock `deadline`,
/// distinguishing clean idle disconnect before the first length-prefix byte from mid-frame truncation.
///
/// # Arguments
/// * `stream` - Source IPC stream whose read timeout is tightened dynamically toward `deadline`.
/// * `buffer` - Destination byte slice that must be filled completely.
/// * `deadline` - Optional wall-clock `Instant` after which `TimedOut` is returned.
/// * `initial_prefix` - When `true`, clean EOF or connection reset at offset `0` returns `Ok(false)`.
///
/// # Returns
/// `Ok(true)` when `buffer` is filled, `Ok(false)` on clean disconnect before any prefix byte when
/// `initial_prefix` is `true`, or a `VaultError` on mid-frame EOF, deadline expiry, or I/O error.
pub(super) fn read_exact_with_deadline(
    stream: &mut Box<dyn IoStream>,
    buffer: &mut [u8],
    deadline: Option<Instant>,
    initial_prefix: bool,
) -> Result<bool, VaultError> {
    let mut offset = 0usize;
    while offset < buffer.len() {
        if let Some(limit) = deadline {
            let now = Instant::now();
            if now >= limit {
                return Err(VaultError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "IPC frame read exceeded deadline",
                )));
            }
            let remaining = limit.saturating_duration_since(now);
            let _ = stream.set_timeouts(remaining.max(Duration::from_millis(20)));
        }
        let Some(target) = buffer.get_mut(offset..) else {
            return Err(VaultError::AuthenticationFailed);
        };
        match stream.read(target) {
            Ok(0) => {
                if initial_prefix && offset == 0 {
                    return Ok(false);
                }
                return Err(VaultError::AuthenticationFailed);
            }
            Ok(read_count) => {
                offset = offset.saturating_add(read_count);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error)
                if initial_prefix
                    && offset == 0
                    && matches!(
                        error.kind(),
                        std::io::ErrorKind::UnexpectedEof
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(VaultError::Io(error)),
        }
    }
    Ok(true)
}

/// Reads a 4-byte little-endian length prefix, validates `1..=max_bytes` **before** allocating a
/// `Zeroizing<Vec<u8>>` payload buffer, and deserializes a `DerivedAeadEnvelope` within `total_timeout`.
///
/// # Arguments
/// * `stream` - Source IPC stream.
/// * `max_bytes` - Maximum allowed frame byte length (`4 MiB` for requests, `128 MiB` for responses).
/// * `total_timeout` - Optional wall-clock timeout covering both length prefix and JSON body.
///
/// # Returns
/// `Ok(Some(DerivedAeadEnvelope))` on a valid frame, `Ok(None)` on clean idle EOF, or a
/// `VaultError` if the length cap is violated, the stream truncates, or JSON parsing fails.
pub(super) fn read_frame_bounded(
    stream: &mut Box<dyn IoStream>,
    max_bytes: usize,
    total_timeout: Option<Duration>,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    let deadline = total_timeout.map(|timeout| Instant::now() + timeout);
    let mut length = [0u8; 4];
    if !read_exact_with_deadline(stream, &mut length, deadline, true)? {
        return Ok(None);
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut serialized = Zeroizing::new(vec![0u8; length]);
    if !read_exact_with_deadline(stream, &mut serialized, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    serde_json::from_slice(&serialized)
        .map(Some)
        .map_err(|_| VaultError::AuthenticationFailed)
}

/// Waits up to `idle_timeout` for the first byte of a subsequent request on a persistent
/// `IpcChannel`, then enforces `frame_timeout` and `max_bytes` for the remainder of the frame.
///
/// # Arguments
/// * `stream` - Persistent client IPC stream awaiting its next request (`sequence >= 1`).
/// * `max_bytes` - Maximum permitted serialized envelope size (`MAX_REQUEST_FRAME_BYTES`).
/// * `idle_timeout` - Maximum idle wait between consecutive requests on an open connection.
/// * `frame_timeout` - Tight deadline applied once the first prefix byte arrives to prevent slow-loris stalls.
///
/// # Returns
/// `Ok(Some(DerivedAeadEnvelope))` when a complete frame is read, `Ok(None)` on clean client close,
/// or a `VaultError` on timeout, length-cap violation, truncation, or invalid JSON.
pub(super) fn read_frame_after_idle(
    stream: &mut Box<dyn IoStream>,
    max_bytes: usize,
    idle_timeout: Duration,
    frame_timeout: Duration,
) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    stream.set_timeouts(idle_timeout)?;
    let mut length = [0u8; 4];
    let Some(first) = length.get_mut(..1) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !read_exact_with_deadline(stream, first, Some(Instant::now() + idle_timeout), true)? {
        return Ok(None);
    }
    let deadline = Some(Instant::now() + frame_timeout);
    let Some(remaining) = length.get_mut(1..) else {
        return Err(VaultError::AuthenticationFailed);
    };
    if !read_exact_with_deadline(stream, remaining, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    let length = u32::from_le_bytes(length) as usize;
    if length == 0 || length > max_bytes {
        return Err(VaultError::AuthenticationFailed);
    }
    let mut serialized = Zeroizing::new(vec![0u8; length]);
    if !read_exact_with_deadline(stream, &mut serialized, deadline, false)? {
        return Err(VaultError::AuthenticationFailed);
    }
    serde_json::from_slice(&serialized)
        .map(Some)
        .map_err(|_| VaultError::AuthenticationFailed)
}

/// Returns the filesystem path to the `coyoted.auth` bootstrap capability file inside `runtime_dir`.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// `PathBuf` pointing to `<runtime_dir>/coyoted.auth`.
pub fn auth_file_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.auth")
}

/// Returns the filesystem path to the `coyoted.sock` Unix domain socket inside `runtime_dir`.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// `PathBuf` pointing to `<runtime_dir>/coyoted.sock`.
pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.sock")
}

/// Returns the expected canonical Unix socket endpoint string (`<runtime_dir>/coyoted.sock`) for
/// validating `AuthBootstrapFile` on Unix targets.
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// Display `String` of `socket_path(runtime_dir)`.
#[cfg(unix)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    socket_path(runtime_dir).display().to_string()
}

/// Returns the runtime directory display string used for `AuthBootstrapFile` identification on
/// Windows targets (where the actual loopback TCP `127.0.0.1:<port>` lives in `auth.endpoint`).
///
/// # Arguments
/// * `runtime_dir` - Daemon runtime directory path.
///
/// # Returns
/// Display `String` of `runtime_dir`.
#[cfg(windows)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    runtime_dir.display().to_string()
}

/// Reads and validates `coyoted.auth` from `runtime_dir`, rejecting symlinks, oversized/empty
/// files, and permissive Unix file modes (`mode & 0o077 != 0`) before deserializing into zeroized memory.
///
/// # Arguments
/// * `runtime_dir` - Private runtime directory expected to hold `coyoted.auth`.
///
/// # Returns
/// `Ok(AuthBootstrapFile)` after passing structural and endpoint validation, or
/// `Err(VaultError::AuthenticationFailed)` if missing, insecure, or malformed.
pub(super) fn read_auth(runtime_dir: &Path) -> Result<AuthBootstrapFile, VaultError> {
    let path = auth_file_path(runtime_dir);
    let metadata = fs::symlink_metadata(&path).map_err(|_| VaultError::AuthenticationFailed)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || metadata.len() > 4096
    {
        return Err(VaultError::AuthenticationFailed);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(VaultError::AuthenticationFailed);
        }
    }
    let bytes = Zeroizing::new(fs::read(path)?);
    let auth: AuthBootstrapFile =
        serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)?;
    auth.validate(runtime_dir)?;
    Ok(auth)
}

/// Connects a client `IoStream` to `endpoint` (`UnixStream` matching `socket_path(runtime_dir)` on
/// Unix, or loopback-verified `TcpStream` with `set_nodelay(true)` on Windows) and applies `handshake_timeout`.
///
/// # Arguments
/// * `runtime_dir` - Runtime directory verified against `endpoint` on Unix.
/// * `endpoint` - Endpoint string read from `AuthBootstrapFile`.
/// * `handshake_timeout` - Initial read/write timeout applied to the newly connected stream.
///
/// # Returns
/// `Ok(Box<dyn IoStream>)` connected to `coyoted`, or a `VaultError` if `endpoint` is invalid,
/// non-loopback, or unreachable.
pub(super) fn connect_endpoint(
    runtime_dir: &Path,
    endpoint: &str,
    handshake_timeout: Duration,
) -> Result<Box<dyn IoStream>, VaultError> {
    #[cfg(unix)]
    {
        if endpoint != endpoint_string(runtime_dir) {
            return Err(VaultError::AuthenticationFailed);
        }
        let stream = UnixStream::connect(socket_path(runtime_dir))?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        Ok(Box::new(stream))
    }
    #[cfg(windows)]
    {
        let _ = runtime_dir;
        let address: std::net::SocketAddr = endpoint
            .parse()
            .map_err(|_| VaultError::AuthenticationFailed)?;
        if !address.ip().is_loopback() {
            return Err(VaultError::AuthenticationFailed);
        }
        let stream = TcpStream::connect_timeout(&address, handshake_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(handshake_timeout))?;
        stream.set_write_timeout(Some(handshake_timeout))?;
        Ok(Box::new(stream))
    }
}

/// Verifies before binding that no live `coyoted` already serves `runtime_dir`, then removes any
/// stale `coyoted.sock` and zero-wipes any leftover `coyoted.auth` file from a crashed predecessor.
///
/// # Arguments
/// * `runtime_dir` - Private runtime directory being prepared for a new `DaemonServer`.
///
/// # Returns
/// `Ok(())` when `runtime_dir` is clear of stale endpoints, or a `VaultError` if another live
/// `coyoted` instance responds or stale-file cleanup fails.
pub(super) fn prepare_stale_endpoint(runtime_dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    if socket_path(runtime_dir).symlink_metadata().is_ok() {
        if UnixStream::connect(socket_path(runtime_dir)).is_ok() {
            return Err(VaultError::Crypto("coyoted is already running"));
        }
        fs::remove_file(socket_path(runtime_dir))?;
    }
    #[cfg(windows)]
    if auth_file_path(runtime_dir).symlink_metadata().is_ok()
        && DaemonClient::probe_status(runtime_dir, Duration::from_secs(8)).is_ok()
    {
        return Err(VaultError::Crypto("coyoted is already running"));
    }
    if auth_file_path(runtime_dir).symlink_metadata().is_ok() {
        zero_wipe_and_remove_file(&auth_file_path(runtime_dir))?;
    }
    Ok(())
}

/// Checks in constant time whether `coyoted.auth` in `runtime_dir` now contains a different
/// `ipc_key` than `ipc_key`, indicating that a newer daemon instance has taken ownership.
///
/// # Arguments
/// * `runtime_dir` - Runtime directory holding `coyoted.auth`.
/// * `ipc_key` - This `DaemonServer` instance's own page-locked 256-bit IPC key.
///
/// # Returns
/// `true` if a valid `coyoted.auth` exists with a different `ipc_key`, or `false` otherwise.
pub(super) fn is_unseated_by_newer_daemon(runtime_dir: &Path, ipc_key: &LockedKey) -> bool {
    let Ok(auth) = read_auth(runtime_dir) else {
        return false;
    };
    let expected = Zeroizing::new(STANDARD_NO_PAD.encode(ipc_key.expose()));
    !bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes()))
}

/// Zero-wipes and removes `coyoted.auth` (and unlinks `coyoted.sock` on Unix) during server
/// shutdown **only** if `coyoted.auth` still matches this server's `ipc_key` in constant time.
///
/// # Arguments
/// * `runtime_dir` - Runtime directory containing the endpoint artifacts.
/// * `ipc_key` - This `DaemonServer` instance's own `LockedKey`.
///
/// # Returns
/// `()` after conditionally scrubbing owned endpoint artifacts.
pub(super) fn cleanup_endpoint_if_owned(runtime_dir: &Path, ipc_key: &LockedKey) {
    let Ok(auth) = read_auth(runtime_dir) else {
        return;
    };
    let expected = Zeroizing::new(STANDARD_NO_PAD.encode(ipc_key.expose()));
    if !bool::from(auth.ipc_key_base64.as_bytes().ct_eq(expected.as_bytes())) {
        return;
    }
    let _ = zero_wipe_and_remove_file(&auth_file_path(runtime_dir));
    #[cfg(unix)]
    let _ = fs::remove_file(socket_path(runtime_dir));
}

/// Resolves the platform-default private Coyote state directory (`%LOCALAPPDATA%\Coyote` on
/// Windows or `$HOME/.coyote` on Unix/macOS).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the default `state_dir`, or a `VaultError` if the required OS base
/// directory environment variable is unset.
pub fn default_state_dir() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or(VaultError::Crypto(
            "local application data directory is unavailable",
        ))?;
    #[cfg(not(target_os = "windows"))]
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or(VaultError::Crypto("home directory is unavailable"))?;
    #[cfg(target_os = "windows")]
    return Ok(base.join("Coyote"));
    #[cfg(not(target_os = "windows"))]
    Ok(base.join(".coyote"))
}

/// Resolves the platform-default private `coyoted` runtime directory (`$XDG_RUNTIME_DIR/coyote`
/// when non-empty on Unix, or `<default_state_dir>/runtime` otherwise).
///
/// # Arguments
/// * None.
///
/// # Returns
/// `Ok(PathBuf)` pointing to the default `runtime_dir`, or a `VaultError` if `default_state_dir` fails.
pub fn default_runtime_dir() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    {
        Ok(default_state_dir()?.join("runtime"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR")
            && !base.is_empty()
        {
            return Ok(PathBuf::from(base).join("coyote"));
        }
        Ok(default_state_dir()?.join("runtime"))
    }
}
