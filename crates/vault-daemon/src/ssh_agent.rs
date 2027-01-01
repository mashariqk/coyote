// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Built-in zero-knowledge OpenSSH agent (`ssh-agent`) listener and configuration coordinator.
//!
//! Security and performance invariants:
//! - Disabled by default (`<state_dir>/ssh-agent.json`, `0600`, `enabled: false`, `confirm_every_sign: true`).
//! - Serves `0` identities while `ColdLocked` or `SoftLocked` and rejects all key-add/remove/lock mutations.
//! - Uses private `0700` runtime directory + `0600` Unix domain socket on Unix, and a zero-port
//!   windowless PowerShell `.NET` `NamedPipeServerStream` relay with current-user SID `Allow` plus
//!   `WellKnownSidType.NetworkSid` (`NT AUTHORITY\NETWORK`) SMB `Deny` `PipeSecurity` DACL on
//!   Windows.

#[cfg(unix)]
use std::sync::atomic::AtomicUsize;
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use coyote_vault_core::{
    VaultError,
    ssh::{SSH_AGENT_MAX_MESSAGE_BYTES, SshAgentIdentity},
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{
    atomic_fs::replace_file,
    biometrics::{create_new_private_file_sync, create_private_directory},
    protocol::DaemonResponse,
};

const SSH_AGENT_CONFIG_FILE: &str = "ssh-agent.json";
#[cfg(unix)]
const MAX_SSH_AGENT_CLIENTS: usize = 32;
#[cfg(unix)]
const SSH_AGENT_SOCKET_TIMEOUT: Duration = Duration::from_secs(15);

/// Callback handling one raw unframed `ssh-agent` payload and returning the framed response.
pub type SshAgentHandler = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// Persisted `0600` configuration controlling the built-in `ssh-agent` listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAgentConfig {
    pub version: u8,
    pub enabled: bool,
    pub confirm_every_sign: bool,
}

impl Default for SshAgentConfig {
    /// Returns the safe-by-default disabled [`SshAgentConfig`] (`confirm_every_sign: true`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// Default disabled [`SshAgentConfig`].
    fn default() -> Self {
        Self {
            version: 1,
            enabled: false,
            confirm_every_sign: true,
        }
    }
}

/// Computes the deterministic leaf pipe identifier (`coyote-ssh-agent-<16-hex>`) for Windows.
///
/// # Arguments
/// * `state_dir` - Private daemon state directory.
///
/// # Returns
/// Deterministic 16-hex-suffixed leaf pipe name without the `\\.\pipe\` prefix.
#[cfg(windows)]
fn windows_pipe_leaf_name(state_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(state_dir.to_string_lossy().as_bytes());
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
    }
    format!("coyote-ssh-agent-{hex}")
}

/// Computes the deterministic platform `SSH_AUTH_SOCK` path or Windows named-pipe path for `state_dir`/`runtime_dir`.
///
/// # Arguments
/// * `state_dir` - Private daemon state directory.
/// * `runtime_dir` - Private `0700` runtime directory holding Unix domain sockets.
///
/// # Returns
/// Socket filesystem path on Unix or `\\.\pipe\coyote-ssh-agent-<16-hex>` on Windows.
pub fn ssh_agent_socket_endpoint(state_dir: &Path, runtime_dir: &Path) -> String {
    #[cfg(unix)]
    {
        let _ = state_dir;
        runtime_dir
            .join("coyote-ssh.sock")
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(windows)]
    {
        let _ = runtime_dir;
        format!(r"\\.\pipe\{}", windows_pipe_leaf_name(state_dir))
    }
}

/// Loads `<state_dir>/ssh-agent.json`, returning [`SshAgentConfig::default`] when absent.
///
/// # Arguments
/// * `state_dir` - Private daemon state directory.
///
/// # Returns
/// Loaded or default [`SshAgentConfig`].
pub fn load_ssh_agent_config(state_dir: &Path) -> SshAgentConfig {
    let path = state_dir.join(SSH_AGENT_CONFIG_FILE);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return SshAgentConfig::default();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 4096 {
        return SshAgentConfig::default();
    }
    let Ok(bytes) = fs::read(&path) else {
        return SshAgentConfig::default();
    };
    let Ok(cfg) = serde_json::from_slice::<SshAgentConfig>(&bytes) else {
        return SshAgentConfig::default();
    };
    if cfg.version != 1 {
        return SshAgentConfig::default();
    }
    cfg
}

/// Atomically persists `config` to `<state_dir>/ssh-agent.json` with `0600` owner-only permissions.
///
/// # Arguments
/// * `state_dir` - Private daemon state directory.
/// * `config` - [`SshAgentConfig`] to store.
///
/// # Returns
/// `Ok(())` on success, or [`VaultError`] on serialization or filesystem failure.
pub fn save_ssh_agent_config(state_dir: &Path, config: &SshAgentConfig) -> Result<(), VaultError> {
    create_private_directory(state_dir)?;
    let encoded = serde_json::to_vec_pretty(config).map_err(|_| VaultError::Serialization)?;
    let dest_path = state_dir.join(SSH_AGENT_CONFIG_FILE);
    let mut nonce = [0u8; 8];
    getrandom::fill(&mut nonce).map_err(|_| VaultError::Rng)?;
    let mut hex = String::with_capacity(16);
    for b in nonce {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
    }
    let tmp_path = state_dir.join(format!(".{SSH_AGENT_CONFIG_FILE}.{hex}.tmp"));
    let write_res = (|| -> Result<(), VaultError> {
        create_new_private_file_sync(&tmp_path, &encoded)?;
        replace_file(&tmp_path, &dest_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

/// Builds a [`DaemonResponse::SshAgentStatus`] snapshot from `config`, `listening`, and `endpoint`.
///
/// # Arguments
/// * `config` - Current [`SshAgentConfig`].
/// * `listening` - Whether the platform listener is currently bound and serving.
/// * `socket_path` - Platform `SSH_AUTH_SOCK` / named-pipe endpoint string.
///
/// # Returns
/// Populated [`DaemonResponse::SshAgentStatus`].
pub fn status_response(
    config: &SshAgentConfig,
    listening: bool,
    socket_path: String,
) -> DaemonResponse {
    DaemonResponse::SshAgentStatus {
        enabled: config.enabled,
        listening,
        confirm_every_sign: config.confirm_every_sign,
        socket_path,
    }
}

/// Reads one length-prefixed `ssh-agent` frame (`4`-byte BE length `<= 256 KiB`) from `stream`.
///
/// # Arguments
/// * `stream` - Readable client stream.
///
/// # Returns
/// `Ok(Some(payload))` for a complete request, `Ok(None)` on clean EOF, or `Err(VaultError)` on
/// framing violation or I/O error.
#[cfg(unix)]
fn read_ssh_agent_frame<R: Read>(stream: &mut R) -> Result<Option<Vec<u8>>, VaultError> {
    let deadline = Instant::now() + SSH_AGENT_SOCKET_TIMEOUT;
    let read_all_with_deadline =
        |reader: &mut R, dst: &mut [u8], allow_clean_eof: bool| -> Result<bool, VaultError> {
            let mut off = 0usize;
            while off < dst.len() {
                if Instant::now() >= deadline {
                    return Err(VaultError::Crypto("ssh-agent frame read timed out"));
                }
                let Some(chunk) = dst.get_mut(off..) else {
                    return Err(VaultError::Serialization);
                };
                match reader.read(chunk) {
                    Ok(0) => {
                        if allow_clean_eof && off == 0 {
                            return Ok(false);
                        }
                        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
                    }
                    Ok(n) => {
                        off = off.saturating_add(n);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(true)
        };
    let mut len_buf = [0u8; 4];
    if !read_all_with_deadline(stream, &mut len_buf, true)? {
        return Ok(None);
    }
    let msg_len =
        usize::try_from(u32::from_be_bytes(len_buf)).map_err(|_| VaultError::Serialization)?;
    if msg_len == 0 || msg_len > SSH_AGENT_MAX_MESSAGE_BYTES {
        return Err(VaultError::Crypto(
            "ssh-agent message exceeds 256 KiB limit",
        ));
    }
    let mut payload = vec![0u8; msg_len];
    let _ = read_all_with_deadline(stream, &mut payload, false)?;
    Ok(Some(payload))
}

/// RAII guard decrementing `active_clients` when a Unix `ssh-agent` client thread finishes.
#[cfg(unix)]
struct SshClientSlotGuard<'a>(&'a AtomicUsize);

#[cfg(unix)]
impl Drop for SshClientSlotGuard<'_> {
    /// Decrements `active_clients` on drop so client slots can never leak.
    ///
    /// # Arguments
    /// * `&mut self` - Active client slot guard being dropped.
    ///
    /// # Returns
    /// `()`.
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Once-compiled C# named-pipe relay embedded inside a PowerShell single-quoted literal on Windows.
/// Must NEVER contain ASCII single quotes (`'`) so PowerShell `'...'` string framing stays valid.
#[cfg(any(windows, test))]
const WINDOWS_SSH_RELAY_CSHARP: &str = r#"using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading;
using System.Threading.Tasks;

public static class CoyoteSshRelay {
    private static async Task<bool> ReadExactAsync(Stream s, byte[] buf, int count, CancellationToken ct) {
        int off = 0;
        while (off < count) {
            int r = await s.ReadAsync(buf, off, count - off, ct).ConfigureAwait(false);
            if (r <= 0) return false;
            off += r;
        }
        return true;
    }

    private static NamedPipeServerStream NewPipe(string pipeName, PipeSecurity ps) {
        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            16,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            65536,
            65536,
            ps
        );
    }

    private static async Task HandleClientAsync(
        NamedPipeServerStream pipe,
        SemaphoreSlim stdioLock,
        SemaphoreSlim slots,
        CancellationTokenSource rootCts
    ) {
        try {
            byte[] hdr = new byte[4];
            while (!rootCts.IsCancellationRequested && pipe.IsConnected) {
                byte[] body;
                // Dispose readCts BEFORE acquiring stdioLock / Console.In.ReadLine() so a
                // >15s interactive Windows Hello prompt never disposes the client pipe mid-prompt,
                // while .NET Framework 4.8 PipeStream.ReadAsync (which ignores CancellationToken
                // mid-flight) aborts immediately at 15s or parent exit via pipe.Dispose().
                using (var readCts = CancellationTokenSource.CreateLinkedTokenSource(rootCts.Token)) {
                    readCts.CancelAfter(15000);
                    using (readCts.Token.Register(() => { try { pipe.Dispose(); } catch { } })) {
                        if (!await ReadExactAsync(pipe, hdr, 4, readCts.Token).ConfigureAwait(false)) break;
                        uint len = ((uint)hdr[0] << 24) | ((uint)hdr[1] << 16) | ((uint)hdr[2] << 8) | (uint)hdr[3];
                        if (len == 0 || len > 262144) break;
                        body = new byte[len];
                        if (!await ReadExactAsync(pipe, body, (int)len, readCts.Token).ConfigureAwait(false)) break;
                    }
                }
                string respLine;
                await stdioLock.WaitAsync(rootCts.Token).ConfigureAwait(false);
                try {
                    Console.Out.WriteLine(Convert.ToBase64String(body));
                    Console.Out.Flush();
                    respLine = Console.In.ReadLine();
                } finally {
                    stdioLock.Release();
                }
                if (string.IsNullOrEmpty(respLine)) {
                    try { rootCts.Cancel(); } catch { }
                    break;
                }
                byte[] respBytes = Convert.FromBase64String(respLine);
                using (var writeCts = CancellationTokenSource.CreateLinkedTokenSource(rootCts.Token)) {
                    writeCts.CancelAfter(15000);
                    using (writeCts.Token.Register(() => { try { pipe.Dispose(); } catch { } })) {
                        await pipe.WriteAsync(respBytes, 0, respBytes.Length, writeCts.Token).ConfigureAwait(false);
                        await pipe.FlushAsync(writeCts.Token).ConfigureAwait(false);
                    }
                }
            }
        } catch {
        } finally {
            try { if (pipe.IsConnected) pipe.Disconnect(); } catch { }
            try { pipe.Dispose(); } catch { }
            try { slots.Release(); } catch { }
        }
    }

    public static void Run(string pipeName, Process parentProc) {
        var sid = WindowsIdentity.GetCurrent().User;
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null), PipeAccessRights.FullControl, AccessControlType.Deny));
        using (var cts = new CancellationTokenSource())
        using (var slots = new SemaphoreSlim(16, 16))
        using (var stdioLock = new SemaphoreSlim(1, 1)) {
            var watchParent = Task.Run(() => {
                try { parentProc.WaitForExit(); } catch { }
                try { cts.Cancel(); } catch { }
            });
            if (parentProc.HasExited) {
                try { cts.Cancel(); } catch { }
                return;
            }
            NamedPipeServerStream firstPipe = NewPipe(pipeName, ps);
            Console.Out.WriteLine("READY");
            Console.Out.Flush();
            var loopTask = Task.Run(async () => {
                NamedPipeServerStream pendingPipe = firstPipe;
                firstPipe = null;
                try {
                    while (!cts.IsCancellationRequested) {
                        await slots.WaitAsync(cts.Token).ConfigureAwait(false);
                        NamedPipeServerStream pipe = pendingPipe;
                        pendingPipe = null;
                        if (pipe == null) {
                            try {
                                pipe = NewPipe(pipeName, ps);
                            } catch {
                                try { slots.Release(); } catch { }
                                try { await Task.Delay(50, cts.Token).ConfigureAwait(false); } catch { break; }
                                continue;
                            }
                        }
                        try {
                            using (cts.Token.Register(() => { try { pipe.Dispose(); } catch { } })) {
                                await pipe.WaitForConnectionAsync(cts.Token).ConfigureAwait(false);
                            }
                        } catch {
                            try { pipe.Dispose(); } catch { }
                            try { slots.Release(); } catch { }
                            if (cts.IsCancellationRequested) break;
                            continue;
                        }
                        var _clientTask = Task.Run(() => HandleClientAsync(pipe, stdioLock, slots, cts));
                    }
                } catch {
                } finally {
                    if (pendingPipe != null) {
                        try { pendingPipe.Dispose(); } catch { }
                    }
                }
            });
            try { loopTask.GetAwaiter().GetResult(); } catch { }
            try { watchParent.Wait(200); } catch { }
        }
    }
}"#;

/// Shared runtime state held by the `ssh-agent` listener thread and daemon RPC handlers.
pub struct SshAgentCoordinator {
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    lifecycle: Mutex<()>,
    config: Mutex<SshAgentConfig>,
    listening: AtomicBool,
    stop_flag: AtomicBool,
    #[cfg(unix)]
    active_clients: AtomicUsize,
    #[cfg(unix)]
    listener_thread: Mutex<Option<thread::JoinHandle<()>>>,
    #[cfg(windows)]
    windows_relay: Mutex<Option<WindowsPipeRelay>>,
}

#[cfg(windows)]
struct WindowsPipeRelay {
    child: std::process::Child,
    relay_done: Arc<AtomicBool>,
    relay_thread: Option<thread::JoinHandle<()>>,
}

#[cfg(windows)]
impl Drop for WindowsPipeRelay {
    /// Terminates and reaps the helper PowerShell named-pipe relay process without stalling
    /// indefinitely if its relay thread is waiting on an interactive Windows Hello prompt.
    ///
    /// # Arguments
    /// * `&mut self` - Relay handle being dropped.
    ///
    /// # Returns
    /// `()`.
    fn drop(&mut self) {
        let _ = self.child.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.relay_thread.take() {
            let deadline = Instant::now() + Duration::from_secs(2);
            while !self.relay_done.load(Ordering::SeqCst) && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            if self.relay_done.load(Ordering::SeqCst) {
                let _ = handle.join();
            }
        }
    }
}

/// Checks constant-time equality between a decoded summary blob Base64 string and `target_blob`.
///
/// # Arguments
/// * `blob_b64` - Base64-encoded OpenSSH binary public-key blob from `ItemSummaryView`.
/// * `target_blob` - Raw OpenSSH binary public-key blob from `SSH_AGENTC_SIGN_REQUEST`.
///
/// # Returns
/// `true` iff decoding succeeds and both blobs are byte-for-byte identical in constant time.
pub(crate) fn summary_blob_matches(blob_b64: &str, target_blob: &[u8]) -> bool {
    let Ok(decoded) = STANDARD.decode(blob_b64.as_bytes()) else {
        return false;
    };
    decoded.len() == target_blob.len() && bool::from(decoded.ct_eq(target_blob))
}

impl SshAgentCoordinator {
    /// Constructs a new [`SshAgentCoordinator`], loading `<state_dir>/ssh-agent.json`.
    ///
    /// # Arguments
    /// * `state_dir` - Private daemon state directory.
    /// * `runtime_dir` - Private `0700` runtime directory holding Unix sockets.
    ///
    /// # Returns
    /// `Arc<SshAgentCoordinator>` initialized in stopped state until `reconcile_listener` starts it.
    pub fn new(state_dir: PathBuf, runtime_dir: PathBuf) -> Arc<Self> {
        let cfg = load_ssh_agent_config(&state_dir);
        Arc::new(Self {
            state_dir,
            runtime_dir,
            lifecycle: Mutex::new(()),
            config: Mutex::new(cfg),
            listening: AtomicBool::new(false),
            stop_flag: AtomicBool::new(false),
            #[cfg(unix)]
            active_clients: AtomicUsize::new(0),
            #[cfg(unix)]
            listener_thread: Mutex::new(None),
            #[cfg(windows)]
            windows_relay: Mutex::new(None),
        })
    }

    /// Returns the current [`SshAgentConfig`], `listening` flag, and endpoint string.
    ///
    /// # Arguments
    /// * `&self` - Coordinator instance.
    ///
    /// # Returns
    /// `(config, listening, socket_path)`.
    pub fn status(&self) -> (SshAgentConfig, bool, String) {
        let cfg = self
            .config
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let endpoint = ssh_agent_socket_endpoint(&self.state_dir, &self.runtime_dir);
        (cfg, self.listening.load(Ordering::SeqCst), endpoint)
    }

    /// Returns the current `confirm_every_sign` policy flag.
    ///
    /// # Arguments
    /// * `&self` - Coordinator instance.
    ///
    /// # Returns
    /// `true` when every `ssh-agent` sign request requires interactive Step-Up/biometric auth.
    pub fn confirm_every_sign(&self) -> bool {
        self.config
            .lock()
            .map(|guard| guard.confirm_every_sign)
            .unwrap_or(true)
    }

    /// Atomically persists `(enabled, confirm_every_sign)` and reconciles the platform listener
    /// under a single `self.lifecycle` hold, rolling back disk and in-memory config if binding fails.
    ///
    /// # Arguments
    /// * `self` - `Arc<Self>` coordinator shared with the listener thread.
    /// * `enabled` - Desired enabled state.
    /// * `confirm_every_sign` - Desired confirmation requirement per signature.
    /// * `handler` - Request handler callback receiving raw unframed `ssh-agent` payloads.
    ///
    /// # Returns
    /// `Ok((config, listening, socket_path))` committed atomically, or [`VaultError`] on failure
    /// (with prior config restored).
    pub fn apply_config(
        self: &Arc<Self>,
        enabled: bool,
        confirm_every_sign: bool,
        handler: SshAgentHandler,
    ) -> Result<(SshAgentConfig, bool, String), VaultError> {
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = self
            .config
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        let next = SshAgentConfig {
            version: 1,
            enabled,
            confirm_every_sign,
        };
        save_ssh_agent_config(&self.state_dir, &next)?;
        if let Ok(mut guard) = self.config.lock() {
            *guard = next.clone();
        }
        if let Err(err) = self.reconcile_listener_locked(handler) {
            let _ = save_ssh_agent_config(&self.state_dir, &prev);
            if let Ok(mut guard) = self.config.lock() {
                *guard = prev;
            }
            return Err(err);
        }
        let endpoint = ssh_agent_socket_endpoint(&self.state_dir, &self.runtime_dir);
        Ok((next, self.listening.load(Ordering::SeqCst), endpoint))
    }

    /// Starts or stops the platform `ssh-agent` listener to match the current `enabled` flag.
    ///
    /// # Arguments
    /// * `self` - `Arc<Self>` coordinator shared with the listener thread.
    /// * `handler` - Request handler callback receiving raw unframed `ssh-agent` payloads.
    ///
    /// # Returns
    /// `Ok(())` once reconciled, or [`VaultError`] if binding the listener fails.
    pub fn reconcile_listener(
        self: &Arc<Self>,
        handler: SshAgentHandler,
    ) -> Result<(), VaultError> {
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.reconcile_listener_locked(handler)
    }

    /// Reconciles the platform listener while the caller already holds `self.lifecycle`.
    ///
    /// # Arguments
    /// * `self` - `Arc<Self>` coordinator whose `lifecycle` lock is held.
    /// * `handler` - Request handler callback receiving raw unframed `ssh-agent` payloads.
    ///
    /// # Returns
    /// `Ok(())` once reconciled, or [`VaultError`] if binding the listener fails.
    fn reconcile_listener_locked(
        self: &Arc<Self>,
        handler: SshAgentHandler,
    ) -> Result<(), VaultError> {
        let enabled = self.config.lock().map(|g| g.enabled).unwrap_or(false);
        if !enabled {
            self.stop_locked();
            return Ok(());
        }
        #[cfg(unix)]
        {
            use std::os::unix::{fs::PermissionsExt, net::UnixListener};
            if self.listening.load(Ordering::SeqCst) {
                return Ok(());
            }
            let dir_meta = fs::symlink_metadata(&self.runtime_dir)?;
            if dir_meta.file_type().is_symlink()
                || !dir_meta.is_dir()
                || dir_meta.permissions().mode() & 0o077 != 0
            {
                return Err(VaultError::Crypto(
                    "ssh-agent runtime directory must be a private 0700 directory",
                ));
            }
            let sock_path = PathBuf::from(ssh_agent_socket_endpoint(
                &self.state_dir,
                &self.runtime_dir,
            ));
            let _ = fs::remove_file(&sock_path);
            let listener = UnixListener::bind(&sock_path)?;
            fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
            self.stop_flag.store(false, Ordering::SeqCst);
            self.listening.store(true, Ordering::SeqCst);
            let coord = Arc::clone(self);
            let sock_path_worker = sock_path.clone();
            let handle = match thread::Builder::new()
                .name("coyoted-ssh-agent".to_owned())
                .spawn(move || {
                    while !coord.stop_flag.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                if coord.stop_flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                if coord.active_clients.fetch_add(1, Ordering::SeqCst)
                                    >= MAX_SSH_AGENT_CLIENTS
                                {
                                    coord.active_clients.fetch_sub(1, Ordering::SeqCst);
                                    continue;
                                }
                                let _ = stream.set_read_timeout(Some(SSH_AGENT_SOCKET_TIMEOUT));
                                let _ = stream.set_write_timeout(Some(SSH_AGENT_SOCKET_TIMEOUT));
                                let client_coord = Arc::clone(&coord);
                                let client_handler = Arc::clone(&handler);
                                if thread::Builder::new()
                                    .name("coyoted-ssh-client".to_owned())
                                    .spawn(move || {
                                        let _slot =
                                            SshClientSlotGuard(&client_coord.active_clients);
                                        while !client_coord.stop_flag.load(Ordering::SeqCst) {
                                            match read_ssh_agent_frame(&mut stream) {
                                                Ok(Some(req)) => {
                                                    if client_coord.stop_flag.load(Ordering::SeqCst)
                                                    {
                                                        break;
                                                    }
                                                    let resp = client_handler(&req);
                                                    if stream.write_all(&resp).is_err() {
                                                        break;
                                                    }
                                                }
                                                Ok(None) | Err(_) => break,
                                            }
                                        }
                                    })
                                    .is_err()
                                {
                                    coord.active_clients.fetch_sub(1, Ordering::SeqCst);
                                }
                            }
                            Err(_) => {
                                if coord.stop_flag.load(Ordering::SeqCst) {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(50));
                            }
                        }
                    }
                    let _ = fs::remove_file(&sock_path_worker);
                    coord.listening.store(false, Ordering::SeqCst);
                }) {
                Ok(handle) => handle,
                Err(err) => {
                    self.listening.store(false, Ordering::SeqCst);
                    let _ = fs::remove_file(&sock_path);
                    return Err(VaultError::Io(err));
                }
            };
            if let Ok(mut slot) = self.listener_thread.lock() {
                *slot = Some(handle);
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::{
                io::{BufRead, BufReader},
                os::windows::process::CommandExt,
                process::{Command, Stdio},
                sync::mpsc,
            };
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if self.listening.load(Ordering::SeqCst) {
                return Ok(());
            }
            let leaf_name = windows_pipe_leaf_name(&self.state_dir);
            let parent_pid = std::process::id();
            let escaped_cs = WINDOWS_SSH_RELAY_CSHARP.replace('\'', "''");
            let relay_script = format!(
                "$ErrorActionPreference = 'Stop'; \
                 $parentPid = {parent_pid}; \
                 $parentProc = $null; \
                 try {{ \
                   $parentProc = [System.Diagnostics.Process]::GetProcessById($parentPid); \
                   if ($parentProc.HasExited) {{ exit 0 }}; \
                   $cs = '{escaped_cs}'; \
                   Add-Type -TypeDefinition $cs -ReferencedAssemblies 'System.Core'; \
                   [CoyoteSshRelay]::Run('{leaf_name}', $parentProc); \
                 }} finally {{ \
                   if ($null -ne $parentProc) {{ try {{ $parentProc.Dispose() }} catch {{ }} }}; \
                 }}"
            );
            let powershell = crate::biometrics::system_powershell_path()?;
            let mut child = Command::new(powershell)
                .args(["-NoProfile", "-NonInteractive", "-Command", &relay_script])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()?;
            let Some(mut child_stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VaultError::Crypto("missing ssh-agent pipe relay stdin"));
            };
            let Some(child_stdout) = child.stdout.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(VaultError::Crypto("missing ssh-agent pipe relay stdout"));
            };
            let (ready_tx, ready_rx) = mpsc::channel();
            let relay_done = Arc::new(AtomicBool::new(false));
            let relay_done_worker = Arc::clone(&relay_done);
            self.stop_flag.store(false, Ordering::SeqCst);
            let coord = Arc::clone(self);
            let relay_thread = thread::Builder::new()
                .name("coyoted-ssh-winpipe".to_owned())
                .spawn(move || {
                    struct RelayDoneGuard {
                        listening: Arc<SshAgentCoordinator>,
                        done: Arc<AtomicBool>,
                    }
                    impl Drop for RelayDoneGuard {
                        /// Marks the relay thread finished even on unexpected unwind.
                        ///
                        /// # Arguments
                        /// * `&mut self` - Guard being dropped.
                        ///
                        /// # Returns
                        /// `()`.
                        fn drop(&mut self) {
                            self.listening.listening.store(false, Ordering::SeqCst);
                            self.done.store(true, Ordering::SeqCst);
                        }
                    }
                    let _done_guard = RelayDoneGuard {
                        listening: Arc::clone(&coord),
                        done: relay_done_worker,
                    };
                    let mut reader = BufReader::new(child_stdout);
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_ok() && line.trim() == "READY" {
                        coord.listening.store(true, Ordering::SeqCst);
                        let _ = ready_tx.send(true);
                    } else {
                        let _ = ready_tx.send(false);
                        return;
                    }
                    while !coord.stop_flag.load(Ordering::SeqCst) {
                        line.clear();
                        let Ok(n) = (&mut reader).take(512 * 1024).read_line(&mut line) else {
                            break;
                        };
                        if n == 0 || coord.stop_flag.load(Ordering::SeqCst) {
                            break;
                        }
                        if n >= 512 * 1024 && !line.ends_with('\n') {
                            break;
                        }
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(decoded) = STANDARD.decode(trimmed.as_bytes()) else {
                            break;
                        };
                        if decoded.is_empty() || decoded.len() > SSH_AGENT_MAX_MESSAGE_BYTES {
                            break;
                        }
                        let framed_resp = handler(&decoded);
                        let resp_b64 = STANDARD.encode(&framed_resp);
                        if writeln!(child_stdin, "{resp_b64}").is_err()
                            || child_stdin.flush().is_err()
                        {
                            break;
                        }
                    }
                })?;
            let ready = ready_rx
                .recv_timeout(Duration::from_secs(12))
                .unwrap_or(false);
            if !ready {
                let _ = child.kill();
                let _ = child.wait();
                let _ = relay_thread.join();
                return Err(VaultError::Crypto(
                    "Windows ssh-agent pipe relay failed to initialize",
                ));
            }
            if let Ok(mut slot) = self.windows_relay.lock() {
                *slot = Some(WindowsPipeRelay {
                    child,
                    relay_done,
                    relay_thread: Some(relay_thread),
                });
            }
            Ok(())
        }
    }

    /// Stops any active `ssh-agent` listener thread or Windows named-pipe relay and unlinks the Unix socket.
    ///
    /// # Arguments
    /// * `&self` - Coordinator instance.
    ///
    /// # Returns
    /// `()`.
    pub fn stop(&self) {
        let _lifecycle = self
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.stop_locked();
    }

    /// Stops any active listener while the caller already holds `self.lifecycle`.
    ///
    /// # Arguments
    /// * `&self` - Coordinator instance whose `lifecycle` lock is held.
    ///
    /// # Returns
    /// `()`.
    fn stop_locked(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let sock_path = PathBuf::from(ssh_agent_socket_endpoint(
                &self.state_dir,
                &self.runtime_dir,
            ));
            let handle = self
                .listener_thread
                .lock()
                .ok()
                .and_then(|mut slot| slot.take());
            if let Some(h) = handle {
                let _ = std::os::unix::net::UnixStream::connect(&sock_path);
                let _ = h.join();
            }
            let _ = fs::remove_file(sock_path);
        }
        #[cfg(windows)]
        {
            if let Ok(mut slot) = self.windows_relay.lock() {
                *slot = None;
            }
        }
        self.listening.store(false, Ordering::SeqCst);
    }
}

impl Drop for SshAgentCoordinator {
    /// Stops the `ssh-agent` listener and removes its Unix socket when dropped.
    ///
    /// # Arguments
    /// * `&mut self` - Coordinator instance being dropped.
    ///
    /// # Returns
    /// `()`.
    fn drop(&mut self) {
        self.stop();
    }
}

/// Converts an iterator of `(blob_b64, title)` tuples from `VaultSummaryIndex` into
/// [`SshAgentIdentity`] entries emitted by `SSH_AGENT_IDENTITIES_ANSWER`.
///
/// # Arguments
/// * `items` - Iterator of `(blob_b64, title)` tuples from `VaultSummaryIndex`.
///
/// # Returns
/// Vector of decoded non-secret [`SshAgentIdentity`] records.
pub(crate) fn identities_from_summary_iter<'a>(
    items: impl Iterator<Item = (&'a str, &'a str)>,
) -> Vec<SshAgentIdentity> {
    let mut out = Vec::new();
    for (blob_b64, title) in items {
        if let Ok(key_blob) = STANDARD.decode(blob_b64.as_bytes()) {
            out.push(SshAgentIdentity {
                key_blob,
                comment: title.to_owned(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::WINDOWS_SSH_RELAY_CSHARP;

    #[test]
    fn windows_ssh_relay_csharp_contains_no_powershell_single_quotes() {
        assert!(
            !WINDOWS_SSH_RELAY_CSHARP.contains('\''),
            "WINDOWS_SSH_RELAY_CSHARP is embedded in a PowerShell single-quoted literal and must contain zero single quotes"
        );
        assert!(WINDOWS_SSH_RELAY_CSHARP.contains("WaitForConnectionAsync"));
        assert!(WINDOWS_SSH_RELAY_CSHARP.contains("PipeDirection.InOut,\n            16,"));
        assert!(WINDOWS_SSH_RELAY_CSHARP.contains("WellKnownSidType.NetworkSid"));
        assert!(WINDOWS_SSH_RELAY_CSHARP.contains("AccessControlType.Deny"));
    }
}
