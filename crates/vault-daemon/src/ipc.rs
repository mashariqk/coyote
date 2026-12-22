// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[cfg(windows)]
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};

use crate::sync_transport::{
    AutoSyncSettings, BlindSyncPool, ObservedPeers, is_invalid_peer_bundle_error,
    load_auto_sync_settings, store_auto_sync_settings,
};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use coyote_vault_core::{
    VaultError,
    crypto::{DerivedAeadEnvelope, KdfParams, aead_open_with_subkey, aead_seal_with_subkey},
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, RecordKind, SshKeyDetails, VaultRecord, card_last4,
    },
    files::{
        FileMetadataPatch, MAX_FILE_BYTES, NewFileInput, validate_filename, validate_mime_type,
    },
    hardware::{HardwareKeyProvider, YubiKeyConfig, YubiKeyOtpSlot},
    keyfile::{
        MAX_KEYFILE_BYTES, derive_keyfile_slices_factor, derive_keyfiles_factor,
        generate_keyfile_bytes,
    },
    memory::LockedKey,
    pqc::RecipientKeyBundle,
    recovery_qr::{inspect_recovery_qr, open_recovery_qr},
    sharing::FolderInviteEnvelope,
    storage::{
        FORMAT_VERSION, KeySlotSummary, NewSlotEnrollment, OwnedSlotEnrollment, UnlockFactors,
        Vault, validate_folder_name, validate_slot_label,
    },
    sync::{
        BootstrapKdfProfile, CloudSyncMergeReport, HlcTimestamp, SyncChannelSecrets,
        SyncMergeReport,
    },
};
use secrecy::SecretString;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    biometrics::{
        BiometricProvider, SystemBiometricProvider, biometric_file, create_private_directory,
        enroll_biometric_slot, enrolled_biometric_slot_ids, revoke_biometric_slot,
        zero_wipe_and_remove_file,
    },
    distress::{self, DistressRuntime},
    hardware::{HardwareProviderFactory, SystemHardwareProviderFactory},
    keychain::{
        KeychainProvider, SimulatedKeychainProvider, SystemKeychainProvider, keychain_directory,
        load_slot_locked_key,
    },
    protocol::{
        ApiCredentialDetailsView, AuthBootstrapFile, CardDetailsView, CustomFieldView,
        DaemonErrorKind, DaemonRequest, DaemonResponse, FactorCredentials, FileSummaryView,
        IdentityDetailsView, ItemDetailsInput, ItemDetailsView, ItemSummaryView, ItemView,
        KeySlotView, PasswordHistoryEntryView, RecoveryQrExportView, RecoveryQrInspectionView,
        SensitiveString, SessionState, SharedFolderView, SshKeyDetailsView, SyncReportView,
        VaultInspectionView,
    },
    session::Session,
};

pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_REQUEST_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CONCURRENT_IPC_CLIENTS: usize = 16;
const MAX_INPUT_FILE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_MASTER_PASSWORD_BYTES: usize = 1024 * 1024;
const REQUEST_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-req-subkey";
const RESPONSE_SUBKEY: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-resp-subkey";
const REQUEST_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-aad:req:";
const RESPONSE_AAD: &[u8] = b"coyote:v1:cnsa2:daemon-ipc-aad:resp:";
const FIDO2_RP_ID: &str = "coyote.local";
type HardwareEnrollment = Option<(YubiKeyConfig, Arc<dyn HardwareKeyProvider>)>;

pub struct ServerConfig {
    pub runtime_dir: PathBuf,
    pub state_dir: PathBuf,
    pub idle_timeout: Duration,
    pub max_lifetime: Duration,
    pub allow_soft_biometric: bool,
    pub kdf_params: KdfParams,
    pub relay_helper_path: Option<PathBuf>,
    pub sync_blob_gc_grace: Duration,
}

impl ServerConfig {
    pub fn new(runtime_dir: PathBuf, state_dir: PathBuf) -> Result<Self, VaultError> {
        Ok(Self {
            runtime_dir,
            state_dir,
            idle_timeout: Duration::from_secs(crate::DEFAULT_IDLE_TIMEOUT_SECS),
            max_lifetime: Duration::from_secs(crate::DEFAULT_MAX_LIFETIME_SECS),
            allow_soft_biometric: true,
            kdf_params: KdfParams::new_default()?,
            relay_helper_path: None,
            sync_blob_gc_grace: Duration::from_secs(86_400),
        })
    }

    pub fn set_kdf_costs(
        &mut self,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<(), VaultError> {
        self.kdf_params = KdfParams::with_costs(m_cost_kib, t_cost, p_cost)?;
        Ok(())
    }
}

struct ServerInner {
    session: Mutex<Session>,
    shutdown: AtomicBool,
    active_clients: AtomicUsize,
    state_dir: PathBuf,
    runtime_dir: PathBuf,
    biometric: Arc<dyn BiometricProvider>,
    hardware_factory: Arc<dyn HardwareProviderFactory>,
    keychain: Arc<dyn KeychainProvider>,
    relay_helper_path: Option<PathBuf>,
    kdf_params: KdfParams,
    sync_blob_gc_grace: Duration,
    auto_sync: Mutex<AutoSyncSettings>,
    outbound_dirty: AtomicBool,
    dirty_shared_folders: Mutex<BTreeSet<Uuid>>,
    last_local_mutation_ms: AtomicU64,
    vault_generation: AtomicU64,
    last_synced_unix: AtomicI64,
    last_sync_error: Mutex<Option<String>>,
}

pub struct DaemonServer {
    inner: Arc<ServerInner>,
    runtime_dir: PathBuf,
    ipc_key: Arc<LockedKey>,
    cleaned_up: AtomicBool,
    accept_thread: Option<JoinHandle<()>>,
    timer_thread: Option<JoinHandle<()>>,
    auto_sync_thread: Option<JoinHandle<()>>,
}

impl DaemonServer {
    pub fn start(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
    ) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            biometric,
            Arc::new(SimulatedKeychainProvider::new()),
            Arc::new(SystemHardwareProviderFactory),
        )
    }

    pub fn start_with_providers(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            biometric,
            Arc::new(SimulatedKeychainProvider::new()),
            hardware_factory,
        )
    }

    pub fn start_with_all_providers(
        config: ServerConfig,
        biometric: Arc<dyn BiometricProvider>,
        keychain: Arc<dyn KeychainProvider>,
        hardware_factory: Arc<dyn HardwareProviderFactory>,
    ) -> Result<Self, VaultError> {
        create_private_directory(&config.runtime_dir)?;
        create_private_directory(&config.state_dir)?;
        prepare_stale_endpoint(&config.runtime_dir)?;
        let listener = Listener::bind(&config.runtime_dir)?;
        let endpoint = listener.endpoint();
        let ipc_key = Arc::new(LockedKey::generate()?);
        let auth = AuthBootstrapFile {
            version: FORMAT_VERSION,
            pid: std::process::id(),
            endpoint,
            ipc_key_base64: STANDARD_NO_PAD.encode(ipc_key.expose()),
        };
        write_new_private_file(
            &auth_file_path(&config.runtime_dir),
            Zeroizing::new(serde_json::to_vec(&auth).map_err(|_| VaultError::Serialization)?)
                .as_slice(),
        )?;
        let auto_sync = load_auto_sync_settings(&config.state_dir)?;
        let session = Session::with_all_providers(
            config.state_dir.clone(),
            Arc::clone(&biometric),
            config.idle_timeout,
            config.max_lifetime,
            config.allow_soft_biometric,
            Arc::clone(&hardware_factory),
            Arc::clone(&keychain),
        );
        let inner = Arc::new(ServerInner {
            session: Mutex::new(session),
            shutdown: AtomicBool::new(false),
            active_clients: AtomicUsize::new(0),
            state_dir: config.state_dir,
            runtime_dir: config.runtime_dir.clone(),
            biometric,
            hardware_factory,
            keychain,
            relay_helper_path: config.relay_helper_path,
            kdf_params: config.kdf_params,
            sync_blob_gc_grace: config.sync_blob_gc_grace,
            auto_sync: Mutex::new(auto_sync),
            outbound_dirty: AtomicBool::new(false),
            dirty_shared_folders: Mutex::new(BTreeSet::new()),
            last_local_mutation_ms: AtomicU64::new(0),
            vault_generation: AtomicU64::new(0),
            last_synced_unix: AtomicI64::new(0),
            last_sync_error: Mutex::new(None),
        });
        let accept_inner = Arc::clone(&inner);
        let accept_key = Arc::clone(&ipc_key);
        let accept_thread = thread::Builder::new()
            .name("coyoted-ipc".into())
            .spawn(move || accept_loop(listener, accept_inner, accept_key))
            .map_err(VaultError::Io)?;
        let timer_inner = Arc::clone(&inner);
        let timer_thread = thread::Builder::new()
            .name("coyoted-autolock".into())
            .spawn(move || {
                while !timer_inner.shutdown.load(Ordering::SeqCst) {
                    for _ in 0..40 {
                        if timer_inner.shutdown.load(Ordering::SeqCst) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(50));
                    }
                    if let Ok(mut session) = timer_inner.session.lock() {
                        session.enforce_timeouts(Instant::now());
                    }
                }
            })
            .map_err(VaultError::Io)?;
        let auto_sync_inner = Arc::clone(&inner);
        let auto_sync_thread = thread::Builder::new()
            .name("coyoted-autosync".into())
            .spawn(move || auto_sync_loop(auto_sync_inner))
            .map_err(VaultError::Io)?;
        Ok(Self {
            inner,
            runtime_dir: config.runtime_dir,
            ipc_key,
            cleaned_up: AtomicBool::new(false),
            accept_thread: Some(accept_thread),
            timer_thread: Some(timer_thread),
            auto_sync_thread: Some(auto_sync_thread),
        })
    }

    pub fn start_system(config: ServerConfig, state_dir: PathBuf) -> Result<Self, VaultError> {
        Self::start_with_all_providers(
            config,
            Arc::new(SystemBiometricProvider::new(state_dir.clone())),
            Arc::new(SystemKeychainProvider::new(state_dir)),
            Arc::new(SystemHardwareProviderFactory),
        )
    }

    pub fn is_shutdown(&self) -> bool {
        self.inner.shutdown.load(Ordering::SeqCst)
    }

    pub fn request_shutdown(&self) {
        self.inner.shutdown.store(true, Ordering::SeqCst);
    }

    pub fn stop(&mut self) {
        if let Ok(mut session) = self.inner.session.lock() {
            session.lock(true, Instant::now());
            self.inner.shutdown.store(true, Ordering::SeqCst);
        } else {
            self.request_shutdown();
        }
        if let Some(thread) = self.accept_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.timer_thread.take() {
            let _ = thread.join();
        }
        if let Some(thread) = self.auto_sync_thread.take() {
            let _ = thread.join();
        }
        if !self.cleaned_up.swap(true, Ordering::SeqCst) {
            cleanup_endpoint_if_owned(&self.runtime_dir, &self.ipc_key);
        }
    }
}

impl Drop for DaemonServer {
    fn drop(&mut self) {
        self.stop();
    }
}

trait IoStream: Read + Write + Send {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError>;
}

#[cfg(unix)]
impl IoStream for UnixStream {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

#[cfg(windows)]
impl IoStream for TcpStream {
    fn set_timeouts(&self, timeout: Duration) -> Result<(), VaultError> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))?;
        Ok(())
    }
}

enum Listener {
    #[cfg(unix)]
    Unix(UnixListener),
    #[cfg(windows)]
    Tcp(TcpListener),
}

impl Listener {
    fn bind(runtime_dir: &Path) -> Result<Self, VaultError> {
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
            let listener = UnixListener::bind(socket_path(runtime_dir))?;
            fs::set_permissions(socket_path(runtime_dir), fs::Permissions::from_mode(0o600))?;
            listener.set_nonblocking(true)?;
            Ok(Self::Unix(listener))
        }
        #[cfg(windows)]
        {
            let _ = runtime_dir;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            listener.set_nonblocking(true)?;
            Ok(Self::Tcp(listener))
        }
    }

    fn endpoint(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(listener) => listener
                .local_addr()
                .ok()
                .and_then(|address| address.as_pathname().map(|path| path.display().to_string()))
                .unwrap_or_default(),
            #[cfg(windows)]
            Self::Tcp(listener) => listener
                .local_addr()
                .map(|address| address.to_string())
                .unwrap_or_default(),
        }
    }

    fn accept(&self) -> Result<Box<dyn IoStream>, VaultError> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener) => {
                let (stream, _) = listener.accept()?;
                stream.set_nonblocking(false)?;
                stream.set_timeouts(Duration::from_secs(5))?;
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
                stream.set_timeouts(Duration::from_secs(5))?;
                Ok(Box::new(stream))
            }
        }
    }
}

fn accept_loop(listener: Listener, inner: Arc<ServerInner>, ipc_key: Arc<LockedKey>) {
    while !inner.shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok(stream) => {
                let reserved = inner.active_clients.fetch_add(1, Ordering::SeqCst);
                if reserved >= MAX_CONCURRENT_IPC_CLIENTS {
                    inner.active_clients.fetch_sub(1, Ordering::SeqCst);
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
            Err(VaultError::Io(error)) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

struct ClientSlotGuard<'a>(&'a AtomicUsize);

impl Drop for ClientSlotGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_connection(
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
                Some(Duration::from_secs(5)),
            )
        } else {
            read_frame_after_idle(
                &mut stream,
                MAX_REQUEST_FRAME_BYTES,
                Duration::from_secs(60),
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
        if stream.set_timeouts(Duration::from_secs(60)).is_err() {
            return;
        }
        let shutdown = matches!(request, DaemonRequest::Shutdown);
        let response = match process_request(&inner, request) {
            Ok(response) => response,
            Err(error) => error_response(error),
        };
        if shutdown {
            inner.shutdown.store(true, Ordering::SeqCst);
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

fn receive_request(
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

fn send_response(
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

#[derive(Debug, thiserror::Error)]
pub enum DaemonClientError {
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error("{message}")]
    Remote {
        kind: DaemonErrorKind,
        message: String,
    },
}

impl DaemonClientError {
    pub fn kind(&self) -> Option<DaemonErrorKind> {
        match self {
            Self::Vault(_) => None,
            Self::Remote { kind, .. } => Some(*kind),
        }
    }
}

pub struct DaemonClient {
    runtime_dir: PathBuf,
    endpoint: String,
    ipc_key: Arc<LockedKey>,
}

impl DaemonClient {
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

    pub fn connect_with_key(runtime_dir: &Path, key: &LockedKey) -> Result<Self, VaultError> {
        let auth = read_auth(runtime_dir)?;
        let mut copied = Zeroizing::new(*key.expose());
        Ok(Self {
            runtime_dir: runtime_dir.to_path_buf(),
            endpoint: auth.endpoint.clone(),
            ipc_key: Arc::new(LockedKey::from_mut_array(&mut copied)?),
        })
    }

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

    pub fn request(&self, request: &DaemonRequest) -> Result<DaemonResponse, VaultError> {
        self.request_detailed(request)
            .map_err(client_error_to_vault)
    }

    pub fn request_detailed(
        &self,
        request: &DaemonRequest,
    ) -> Result<DaemonResponse, DaemonClientError> {
        let mut channel = self.open_channel()?;
        channel.send_request(0, request)?;
        channel.read_response_detailed(0)
    }

    pub fn open_channel(&self) -> Result<IpcChannel, VaultError> {
        self.open_channel_with_timeout(Duration::from_secs(5), Duration::from_secs(300))
    }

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

pub struct IpcChannel {
    stream: Box<dyn IoStream>,
    connection_id: Uuid,
    ipc_key: Arc<LockedKey>,
}

impl IpcChannel {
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

    pub fn send_request(
        &mut self,
        sequence: u64,
        request: &DaemonRequest,
    ) -> Result<(), VaultError> {
        let envelope = self.request_envelope(sequence, request)?;
        self.send_envelope(&envelope)
    }

    pub fn read_response(&mut self, sequence: u64) -> Result<DaemonResponse, VaultError> {
        self.read_response_detailed(sequence)
            .map_err(client_error_to_vault)
    }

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

    pub fn send_envelope(&mut self, envelope: &DerivedAeadEnvelope) -> Result<(), VaultError> {
        write_frame(&mut self.stream, envelope)
    }

    pub fn read_envelope(&mut self) -> Result<DerivedAeadEnvelope, VaultError> {
        read_frame(&mut self.stream)?.ok_or(VaultError::AuthenticationFailed)
    }
}

fn frame_aad(prefix: &[u8], connection_id: &Uuid, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 4 + 16 + 8);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(connection_id.as_bytes());
    aad.extend_from_slice(&sequence.to_le_bytes());
    aad
}

fn write_frame(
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

fn read_frame(stream: &mut Box<dyn IoStream>) -> Result<Option<DerivedAeadEnvelope>, VaultError> {
    read_frame_bounded(stream, MAX_IPC_FRAME_BYTES, None)
}

fn read_exact_with_deadline(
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

fn read_frame_bounded(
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

fn read_frame_after_idle(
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

pub fn auth_file_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.auth")
}

pub fn socket_path(runtime_dir: &Path) -> PathBuf {
    runtime_dir.join("coyoted.sock")
}

#[cfg(unix)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    socket_path(runtime_dir).display().to_string()
}

#[cfg(windows)]
pub fn endpoint_string(runtime_dir: &Path) -> String {
    runtime_dir.display().to_string()
}

fn read_auth(runtime_dir: &Path) -> Result<AuthBootstrapFile, VaultError> {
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

fn connect_endpoint(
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

fn prepare_stale_endpoint(runtime_dir: &Path) -> Result<(), VaultError> {
    #[cfg(unix)]
    if socket_path(runtime_dir).symlink_metadata().is_ok() {
        if UnixStream::connect(socket_path(runtime_dir)).is_ok() {
            return Err(VaultError::Crypto("coyoted is already running"));
        }
        fs::remove_file(socket_path(runtime_dir))?;
    }
    #[cfg(windows)]
    if auth_file_path(runtime_dir).symlink_metadata().is_ok()
        && DaemonClient::probe_status(runtime_dir, Duration::from_secs(2)).is_ok()
    {
        return Err(VaultError::Crypto("coyoted is already running"));
    }
    if auth_file_path(runtime_dir).symlink_metadata().is_ok() {
        zero_wipe_and_remove_file(&auth_file_path(runtime_dir))?;
    }
    Ok(())
}

fn cleanup_endpoint_if_owned(runtime_dir: &Path, ipc_key: &LockedKey) {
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

fn process_request(
    inner: &Arc<ServerInner>,
    request: DaemonRequest,
) -> Result<DaemonResponse, VaultError> {
    let now = Instant::now();
    let local_mutation = request_mutates_vault(&request);
    let shared_mutation = if local_mutation {
        shared_folder_mutation(inner, &request, now)?
    } else {
        SharedFolderMutation::None
    };
    let unlocks = matches!(
        &request,
        DaemonRequest::UnlockWithFactors { .. }
            | DaemonRequest::UnlockWithRecoveryQr { .. }
            | DaemonRequest::UnlockWithBiometric { .. }
            | DaemonRequest::BootstrapVaultFromSyncDir { .. }
    );
    let response = match request {
        DaemonRequest::Status => {
            let mut status = lock_session(inner)?.status(now)?;
            status.relay_helper_available = crate::sync_transport::locate_verified_relay_helper(
                inner.relay_helper_path.as_deref(),
            )
            .is_some();
            status.vault_generation = inner.vault_generation.load(Ordering::SeqCst);
            let auto_sync = inner
                .auto_sync
                .lock()
                .map(|value| value.clone())
                .unwrap_or_default();
            status.auto_sync_enabled = auto_sync.enabled;
            status.auto_sync_dir = auto_sync.sync_dir;
            let last_synced = inner.last_synced_unix.load(Ordering::SeqCst);
            status.last_synced_unix = (last_synced != 0).then_some(last_synced);
            if status.state == SessionState::Unlocked {
                let (initialized, rekey_pending) =
                    lock_session(inner)?.with_vault_background(now, Vault::sync_status)?;
                status.sync_initialized = initialized;
                status.sync_capsule_rekey_pending = rekey_pending;
                if let Some(path) = status.vault_path.as_deref() {
                    let (configured, shreds) = distress::configuration_status(
                        &inner.state_dir,
                        inner.keychain.as_ref(),
                        path,
                    )?;
                    status.distress_pin_configured = configured;
                    status.distress_shreds_vault_headers = shreds;
                }
            }
            Ok(DaemonResponse::Status { status })
        }
        DaemonRequest::InspectVault { ref vault_path } => inspect_vault(inner, vault_path),
        DaemonRequest::InspectRecoveryQr { ref qr_code } => {
            let version = inspect_recovery_qr(qr_code.as_str())?;
            Ok(DaemonResponse::RecoveryQrInspection {
                inspection: RecoveryQrInspectionView { version },
            })
        }
        DaemonRequest::GenerateRecoveryQr { ref current } => {
            generate_recovery_qr(inner, current, now)
        }
        DaemonRequest::UnlockWithRecoveryQr {
            ref vault_path,
            ref master_password,
            ref qr_code,
            ref restore_keyfile_path,
            enroll_in_keychain,
            use_yubikey,
            yubikey_serial,
            ref fido2_pin,
            target_slot_id,
        } => {
            let runtime = DistressRuntime {
                state_dir: &inner.state_dir,
                keychain: inner.keychain.as_ref(),
                biometric: inner.biometric.as_ref(),
                auto_sync: &inner.auto_sync,
            };
            let mut session = lock_session(inner)?;
            let _ = distress::check_and_execute_distress(
                &runtime,
                &mut session,
                vault_path,
                master_password.as_str(),
                restore_keyfile_path.as_slice(),
                None,
                now,
            )?;
            let (slot_id, item_count, restored_keyfile_path, stored_in_keychain) = session
                .unlock_with_recovery_qr(
                    vault_path.clone(),
                    SensitiveString::new(master_password.as_str()),
                    SensitiveString::new(qr_code.as_str()),
                    restore_keyfile_path.clone(),
                    enroll_in_keychain,
                    use_yubikey,
                    yubikey_serial,
                    fido2_pin
                        .as_ref()
                        .map(|value| SensitiveString::new(value.as_str())),
                    target_slot_id,
                    &inner.runtime_dir,
                    now,
                )?;
            Ok(DaemonResponse::UnlockedWithRecoveryQr {
                slot_id,
                item_count,
                state: SessionState::Unlocked,
                restored_keyfile_path,
                stored_in_keychain,
            })
        }
        DaemonRequest::UnlockWithFactors {
            ref vault_path,
            ref credentials,
            target_slot_id,
        } => {
            let runtime = DistressRuntime {
                state_dir: &inner.state_dir,
                keychain: inner.keychain.as_ref(),
                biometric: inner.biometric.as_ref(),
                auto_sync: &inner.auto_sync,
            };
            let mut session = lock_session(inner)?;
            let _ = distress::check_and_execute_distress(
                &runtime,
                &mut session,
                vault_path,
                credentials.master_password.as_str(),
                &credentials.keyfile_paths,
                credentials.default_keyfile_path.as_deref(),
                now,
            )?;
            let password = SecretString::from(credentials.master_password.as_str().to_owned());
            let fido2_pin = credentials
                .fido2_pin
                .as_ref()
                .map(|pin| SensitiveString::new(pin.as_str()));
            let (slot_id, item_count, used_keychain) = session.unlock_with_factors(
                vault_path.clone(),
                password,
                credentials.keyfile_paths.clone(),
                credentials.default_keyfile_path.clone(),
                credentials.use_yubikey,
                credentials.yubikey_serial,
                fido2_pin,
                target_slot_id,
                now,
            )?;
            Ok(DaemonResponse::Unlocked {
                slot_id,
                item_count,
                state: SessionState::Unlocked,
                used_keychain,
            })
        }
        DaemonRequest::UnlockWithBiometric {
            ref vault_path,
            slot_id,
            yubikey_serial,
            ref fido2_pin,
        } => {
            let mut session = lock_session(inner)?;
            let mut soft = session.status(now)?.state == SessionState::SoftLocked;
            if soft {
                let same_vault = match session.current_vault_path(now) {
                    Ok(current) => match (
                        resolve_path_preserving_leaf(&current),
                        resolve_path_preserving_leaf(vault_path),
                    ) {
                        (Ok(current), Ok(requested)) => current == requested,
                        _ => false,
                    },
                    Err(_) => false,
                };
                if !same_vault {
                    session.lock(true, now);
                    soft = false;
                }
            }
            let (slot_id, item_count) = if soft {
                session.biometric_resume(
                    vault_path,
                    slot_id,
                    yubikey_serial,
                    fido2_pin
                        .as_ref()
                        .map(|pin| SensitiveString::new(pin.as_str())),
                    now,
                )?
            } else {
                session.unlock_with_biometric(
                    vault_path.clone(),
                    slot_id,
                    yubikey_serial,
                    fido2_pin
                        .as_ref()
                        .map(|pin| SensitiveString::new(pin.as_str())),
                    now,
                )?
            };
            Ok(DaemonResponse::Unlocked {
                slot_id,
                item_count,
                state: SessionState::Unlocked,
                used_keychain: false,
            })
        }
        DaemonRequest::Lock { hard } => Ok(DaemonResponse::Locked {
            state: lock_session(inner)?.lock(hard, now),
        }),
        DaemonRequest::SetSoftLockPolicy { allow_soft_lock } => {
            lock_session(inner)?.set_soft_lock_policy(allow_soft_lock);
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::SetDistressPin {
            ref current,
            ref distress_pin,
            shred_vault_headers,
        } => set_distress_pin(inner, current, distress_pin, shred_vault_headers, now),
        DaemonRequest::ClearDistressPin { ref current } => clear_distress_pin(inner, current, now),
        DaemonRequest::Shutdown => {
            let mut session = lock_session(inner)?;
            session.lock(true, now);
            inner.shutdown.store(true, Ordering::SeqCst);
            Ok(DaemonResponse::Shutdown)
        }
        DaemonRequest::InitVault {
            ref vault_path,
            ref master_password,
            ref label,
            ref keyfile_path,
            generate_keyfile,
            store_in_keychain,
        } => init_vault(
            inner,
            vault_path.clone(),
            SensitiveString::new(master_password.as_str()),
            label.clone(),
            keyfile_path.clone(),
            generate_keyfile,
            store_in_keychain,
            now,
        ),
        DaemonRequest::ListItems { folder_id } => {
            let items = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_summaries()?
                    .into_iter()
                    .filter(|summary| {
                        folder_id.is_none_or(|folder| summary.folder_id == Some(folder))
                    })
                    .map(|summary| ItemSummaryView {
                        id: summary.id,
                        revision: summary.revision,
                        title: summary.title.clone(),
                        username: summary.username.clone(),
                        item_type: summary.item_type,
                        subtitle: summary.subtitle.clone(),
                        has_totp: summary.has_totp,
                        has_password: summary.has_password,
                        favorite: summary.favorite,
                        personal_folder_id: summary.personal_folder_id,
                        tags: summary.tags.clone(),
                        url: summary.url.clone(),
                        updated_at_unix: summary.updated_at_unix,
                        folder_id: summary.folder_id,
                        attachment_count: summary.attachment_count,
                        trashed_at_unix: summary.trashed_at_unix,
                        linked_item_ids: summary.linked_item_ids.clone(),
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Items { items })
        }
        DaemonRequest::GetItem { id, reveal } => {
            let item = lock_session(inner)?.with_vault(now, |vault| {
                let record = vault.get_item(&id)?;
                Ok(ItemView {
                    id,
                    revision: record.revision,
                    title: record.title.clone(),
                    username: record.username.clone(),
                    item_type: record.item_type,
                    subtitle: record.subtitle(),
                    has_password: !record.password.is_empty(),
                    password: reveal.then(|| SensitiveString::new(record.password.as_str())),
                    has_totp: record.totp.is_some(),
                    totp: record
                        .totp
                        .as_ref()
                        .filter(|_| reveal)
                        .map(|value| SensitiveString::new(value.as_str())),
                    details: details_view(record.details.as_ref(), reveal),
                    custom_fields: record
                        .custom_fields
                        .iter()
                        .map(|field| CustomFieldView {
                            label: field.label.clone(),
                            kind: field.kind,
                            has_secret: field.kind == CustomFieldKind::Hidden
                                && !field.value.is_empty(),
                            value: (reveal || field.kind != CustomFieldKind::Hidden)
                                .then(|| SensitiveString::new(field.value.as_str())),
                        })
                        .collect(),
                    password_history_count: record.password_history.len(),
                    url: record.url.clone(),
                    notes: record.notes.clone(),
                    updated_at_unix: record.updated_at_unix,
                    folder_id: record.folder_id,
                    favorite: record.favorite,
                    personal_folder_id: record.personal_folder_id,
                    tags: record.tags.clone(),
                    trashed_at_unix: record.trashed_at_unix,
                })
            })?;
            Ok(DaemonResponse::Item {
                item: Box::new(item),
            })
        }
        DaemonRequest::AddItem {
            ref title,
            ref username,
            ref password,
            item_type,
            ref totp,
            ref details,
            ref custom_fields,
            ref url,
            ref notes,
            folder_id,
            favorite,
            personal_folder_id,
            ref tags,
        } => {
            let mut record = new_record(
                title.clone(),
                username.clone(),
                SensitiveString::new(password.as_str()),
                url.clone(),
                notes.clone(),
                folder_id,
            )?;
            record.item_type = item_type;
            record.totp = totp
                .as_ref()
                .map(|value| value.as_str().to_owned())
                .filter(|value| !value.is_empty());
            record.details = details_from_input(details.as_ref(), None);
            record.custom_fields = custom_fields_from_input(custom_fields, &[]);
            record.favorite = favorite;
            record.personal_folder_id = personal_folder_id;
            record.tags = tags.clone();
            let id = lock_session(inner)?.with_vault_mut(now, |vault| vault.add_item(&record))?;
            Ok(DaemonResponse::ItemAdded { id })
        }
        DaemonRequest::UpdateItem {
            id,
            ref title,
            ref username,
            ref password,
            item_type,
            ref totp,
            ref details,
            ref custom_fields,
            ref url,
            ref notes,
            folder_id,
            favorite,
            personal_folder_id,
            ref tags,
        } => {
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                let existing = vault.get_item(&id)?;
                if existing.trashed_at_unix.is_some() {
                    return Err(VaultError::Crypto("restore item from Trash before editing"));
                }
                let password = password
                    .as_ref()
                    .map(|value| value.as_str())
                    .unwrap_or(existing.password.as_str());
                let mut record = new_record(
                    title.clone(),
                    username.clone(),
                    SensitiveString::new(password),
                    url.clone(),
                    notes.clone(),
                    folder_id,
                )?;
                record.item_type = item_type;
                record.totp = match totp.as_ref() {
                    Some(value) if value.as_str().is_empty() => None,
                    Some(value) => Some(value.as_str().to_owned()),
                    None => existing.totp.clone(),
                };
                record.details = if matches!(item_type, ItemType::Login | ItemType::SecureNote) {
                    None
                } else if details.is_none() && existing.item_type != item_type {
                    return Err(VaultError::Crypto(
                        "changing item type to a rich credential requires matching type details",
                    ));
                } else {
                    let matching_existing = (existing.item_type == item_type)
                        .then_some(existing.details.as_ref())
                        .flatten();
                    details_from_input(details.as_ref(), matching_existing)
                };
                record.custom_fields = match custom_fields.as_ref() {
                    Some(fields) => custom_fields_from_input(fields, &existing.custom_fields),
                    None => existing.custom_fields.clone(),
                };
                record.favorite = favorite;
                record.personal_folder_id = personal_folder_id;
                record.tags = tags.clone();
                record.trashed_at_unix = existing.trashed_at_unix;
                vault.update_item(&id, &record)
            })?;
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::DeleteItem { id } => {
            lock_session(inner)?.with_vault_mut(now, |vault| vault.delete_item(&id))?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateTotp { id } => {
            let snapshot =
                lock_session(inner)?.with_vault(now, |vault| vault.generate_totp(&id))?;
            Ok(DaemonResponse::TotpCode {
                code: SensitiveString::new(snapshot.code.as_str()),
                period: snapshot.period,
                seconds_remaining: snapshot.seconds_remaining,
                digits: snapshot.digits,
                algorithm: snapshot.algorithm.as_str().to_owned(),
                issuer: snapshot.issuer.clone(),
            })
        }
        DaemonRequest::GetPasswordHistory { id } => {
            let entries = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .get_item(&id)?
                    .password_history
                    .iter()
                    .map(|entry| PasswordHistoryEntryView {
                        password: SensitiveString::new(entry.password.as_str()),
                        replaced_at_unix: entry.replaced_at_unix,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::PasswordHistory { entries })
        }
        DaemonRequest::ClearPasswordHistory { id } => {
            let revision = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.clear_password_history(&id))?;
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::ListFiles {
            folder_id,
            attached_to,
        } => {
            let files = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_files()?
                    .into_iter()
                    .filter(|file| {
                        folder_id.is_none_or(|folder| file.folder_id == Some(folder))
                            && attached_to.is_none_or(|parent| file.parent_id == Some(parent))
                    })
                    .map(file_view)
                    .collect())
            })?;
            Ok(DaemonResponse::Files { files })
        }
        DaemonRequest::AddFileFromPath {
            ref input_path,
            ref filename,
            ref mime_type,
            ref notes,
            folder_id,
            parent_id,
        } => {
            validate_filename(filename)?;
            validate_mime_type(mime_type)?;
            let input_path = validate_input(inner, input_path, now)?;
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let id = lock_session(inner)?.with_vault_mut(now, |vault| {
                let effective_folder_id = if folder_id.is_none()
                    && let Some(parent) = parent_id
                {
                    vault.get_item(&parent)?.folder_id
                } else {
                    folder_id
                };
                vault.add_file(NewFileInput {
                    filename: filename.clone(),
                    mime_type: mime_type.clone(),
                    notes: notes.clone(),
                    updated_at_unix: current_unix_seconds()?,
                    folder_id: effective_folder_id,
                    parent_id,
                    bytes: &bytes,
                })
            })?;
            Ok(DaemonResponse::FileAdded { id })
        }
        DaemonRequest::SaveFileToPath {
            file_id,
            ref dest_path,
        } => {
            let dest_path = validate_new_output(inner, dest_path, now)?;
            let bytes = lock_session(inner)?
                .with_vault(now, |vault| Ok(vault.get_file(&file_id)?.bytes.clone()))?;
            write_new_private_file(&dest_path, &bytes)?;
            Ok(DaemonResponse::PathWritten { path: dest_path })
        }
        DaemonRequest::GetFileBytes { file_id } => {
            let (summary, bytes) = lock_session(inner)?.with_vault(now, |vault| {
                let file = vault.get_file(&file_id)?;
                Ok((file_view(file.summary.clone()), file.bytes.clone()))
            })?;
            Ok(DaemonResponse::FileBytes {
                summary,
                data_base64: SensitiveString::new(STANDARD_NO_PAD.encode(bytes.as_slice())),
            })
        }
        DaemonRequest::UpdateFileMetadata {
            file_id,
            ref filename,
            ref mime_type,
            ref notes,
            folder_id,
            parent_id,
        } => {
            validate_filename(filename)?;
            validate_mime_type(mime_type)?;
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                let effective_folder_id = if folder_id.is_none()
                    && let Some(parent) = parent_id
                {
                    vault.get_item(&parent)?.folder_id
                } else {
                    folder_id
                };
                vault.update_file_metadata(
                    &file_id,
                    FileMetadataPatch {
                        filename: filename.clone(),
                        mime_type: mime_type.clone(),
                        notes: notes.clone(),
                        updated_at_unix: current_unix_seconds()?,
                        folder_id: effective_folder_id,
                        parent_id,
                    },
                )
            })?;
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::ReplaceFileFromPath {
            file_id,
            ref input_path,
            ref filename,
            ref mime_type,
        } => {
            if let Some(filename) = filename.as_deref() {
                validate_filename(filename)?;
            }
            if let Some(mime_type) = mime_type.as_deref() {
                validate_mime_type(mime_type)?;
            }
            let input_path = validate_input(inner, input_path, now)?;
            let bytes = read_file_bounded(&input_path, MAX_FILE_BYTES as u64)?;
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.replace_file(
                    &file_id,
                    &bytes,
                    filename.clone(),
                    mime_type.clone(),
                    current_unix_seconds()?,
                )
            })?;
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::DeleteFile { file_id } => {
            lock_session(inner)?.with_vault_mut(now, |vault| vault.delete_file(&file_id))?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ListSlots => {
            let slots = lock_session(inner)?.with_vault(now, |vault| {
                let active = vault.unlocked_via_slot_id();
                Ok(vault
                    .list_slots()?
                    .into_iter()
                    .map(|slot| KeySlotView {
                        slot_id: slot.slot_id,
                        label: slot.label,
                        requires_keyfile: slot.requires_keyfile,
                        keychain_backed: inner.keychain.has_slot_key(&slot.slot_id),
                        has_yubikey: slot.yubikey_config.is_some(),
                        created_at_unix: slot.created_at_unix,
                        active: slot.slot_id == active,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Slots { slots })
        }
        DaemonRequest::AddUnlockSlot {
            ref label,
            ref current,
            ref new_keyfile_path,
            generate_keyfile,
            reuse_current_keyfiles,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            ref new_fido2_pin,
        } => add_unlock_slot(
            inner,
            label,
            current,
            new_keyfile_path,
            generate_keyfile,
            reuse_current_keyfiles,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin,
            now,
        ),
        DaemonRequest::RotateMasterPassword {
            ref current,
            ref new_password,
        } => rotate_master_password(inner, current, new_password, now),
        DaemonRequest::RevokeSlot {
            slot_id,
            allow_active,
            ref current,
        } => {
            revoke_slot(inner, slot_id, allow_active, current, now, false)?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::RevokeBiometricSlot {
            slot_id,
            allow_active,
            ref current,
        } => {
            revoke_slot(inner, slot_id, allow_active, current, now, true)?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::EnrollBiometricSlot {
            ref device_label,
            ref current,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            ref new_fido2_pin,
        } => enroll_biometric(
            inner,
            device_label,
            current,
            yubikey_slot,
            yubikey_fido2,
            new_yubikey_serial,
            new_fido2_pin,
            now,
        ),
        DaemonRequest::ExportPubkey => {
            let public_key = lock_session(inner)?.with_vault(now, |vault| {
                Ok(RecipientKeyBundle::from_public_key(vault.public_key()))
            })?;
            Ok(DaemonResponse::PublicKey { public_key })
        }
        DaemonRequest::ListSharedFolders => {
            let folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_shared_folders()?
                    .into_iter()
                    .map(|folder| SharedFolderView {
                        folder_id: folder.folder_id,
                        name: folder.name.clone(),
                        key_epoch: folder.key_epoch,
                        member_count: folder.member_count,
                        is_owner: folder.is_owner,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::Folders { folders })
        }
        DaemonRequest::CreateSharedFolder { ref name } => {
            validate_folder_name(name)?;
            let folder_id = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.create_shared_folder(name))?;
            Ok(DaemonResponse::FolderCreated { folder_id })
        }
        DaemonRequest::InviteFolderMemberToPath {
            folder_id,
            ref member_label,
            ref recipient,
            ref out_path,
        } => {
            validate_slot_label(member_label)?;
            recipient.to_public_key()?;
            let out_path = validate_new_output(inner, out_path, now)?;
            let invite = lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.invite_folder_member(&folder_id, member_label, recipient)
            })?;
            write_json_new(&out_path, &invite)?;
            Ok(DaemonResponse::PathWritten { path: out_path })
        }
        DaemonRequest::AcceptFolderInviteFromPath { ref input_path } => {
            let input_path = validate_input(inner, input_path, now)?;
            let invite: FolderInviteEnvelope = read_json_bounded(&input_path)?;
            let folder_id = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.accept_folder_invite(&invite))?;
            Ok(DaemonResponse::FolderAccepted { folder_id })
        }
        DaemonRequest::RevokeFolderMemberToPath {
            folder_id,
            ref member_fingerprint,
            ref out_path,
        } => {
            let out_path = validate_new_output(inner, out_path, now)?;
            let bundle = lock_session(inner)?.with_vault_mut(now, |vault| {
                vault.revoke_folder_member(&folder_id, member_fingerprint)
            })?;
            write_json_new(&out_path, &bundle)?;
            Ok(DaemonResponse::PathWritten { path: out_path })
        }
        DaemonRequest::SyncDirectory {
            ref sync_dir,
            folder_id,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let sync_dir = validate_sync_directory(inner, sync_dir, now)?;
            if let Some(folder_id) = folder_id {
                let report = sync_shared_pool(inner, &sync_dir, folder_id, false, None, true)?;
                Ok(DaemonResponse::SyncReport { report })
            } else {
                let report = sync_pool(inner, &sync_dir, false, None)?;
                Ok(DaemonResponse::SyncReport { report })
            }
        }
        DaemonRequest::SetRelayToken { ref token } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            crate::sync_transport::store_relay_token(inner.keychain.as_ref(), token.as_str())?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ClearRelayToken => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            crate::sync_transport::clear_relay_token(inner.keychain.as_ref())?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::ListPersonalFolders => {
            let folders = lock_session(inner)?.with_vault(now, |vault| {
                Ok(vault
                    .list_personal_folders()?
                    .into_iter()
                    .map(|folder| crate::protocol::PersonalFolderView {
                        folder_id: folder.folder_id,
                        revision: folder.revision,
                        name: folder.name,
                        updated_at_unix: folder.updated_at_unix,
                    })
                    .collect())
            })?;
            Ok(DaemonResponse::PersonalFolders { folders })
        }
        DaemonRequest::CreatePersonalFolder { ref name } => {
            let folder_id = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.create_personal_folder(name))?;
            Ok(DaemonResponse::PersonalFolderCreated { folder_id })
        }
        DaemonRequest::RenamePersonalFolder {
            folder_id,
            ref name,
        } => {
            let revision = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.rename_personal_folder(&folder_id, name))?;
            Ok(DaemonResponse::PersonalFolderUpdated { revision })
        }
        DaemonRequest::DeletePersonalFolder { folder_id } => {
            lock_session(inner)?
                .with_vault_mut(now, |vault| vault.delete_personal_folder(&folder_id))?;
            Ok(DaemonResponse::Ack)
        }
        DaemonRequest::GenerateSshKey { ref comment } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let generated =
                coyote_vault_core::ssh::generate_ed25519_openssh_keypair(comment.as_deref())?;
            Ok(DaemonResponse::SshKeyGenerated {
                key_type: generated.key_type,
                public_key: generated.public_key,
                private_key: SensitiveString::new(generated.private_key.as_str()),
                fingerprint: generated.fingerprint,
            })
        }
        DaemonRequest::InspectSshKey {
            ref public_key,
            ref private_key,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let metadata = coyote_vault_core::ssh::inspect_openssh_key(
                public_key.as_deref(),
                private_key.as_ref().map(|value| value.as_str()),
            )?;
            Ok(DaemonResponse::SshKeyInspected {
                key_type: metadata.key_type,
                public_key: metadata.public_key,
                fingerprint: metadata.fingerprint,
            })
        }
        DaemonRequest::AuditLookout => {
            let report = lock_session(inner)?
                .with_vault(now, |vault| vault.audit_lookout(current_unix_seconds()?))?;
            Ok(DaemonResponse::Lookout { report })
        }
        DaemonRequest::CopyItemSecret { id, field }
        | DaemonRequest::RevealItemSecret { id, field } => {
            let value = lock_session(inner)?.with_vault(now, |vault| {
                let record = vault.get_item(&id)?;
                let value = match field {
                    crate::protocol::CopySecretField::PrimarySecret => match record.item_type {
                        ItemType::Login | ItemType::ApiCredential => record.password.clone(),
                        ItemType::SecureNote => record.notes.clone().unwrap_or_default(),
                        ItemType::PaymentCard => match &record.details {
                            Some(ItemDetails::PaymentCard(card)) => card.card_number.clone(),
                            _ => return Err(VaultError::Crypto("item has no card number")),
                        },
                        ItemType::Identity => match &record.details {
                            Some(ItemDetails::Identity(identity)) => {
                                identity.id_number.clone().unwrap_or_default()
                            }
                            _ => return Err(VaultError::Crypto("item has no identity number")),
                        },
                        ItemType::SshKey => match &record.details {
                            Some(ItemDetails::SshKey(ssh)) => ssh.private_key.clone(),
                            _ => return Err(VaultError::Crypto("item has no private key")),
                        },
                    },
                    crate::protocol::CopySecretField::CardCvv
                    | crate::protocol::CopySecretField::CardPin => match &record.details {
                        Some(ItemDetails::PaymentCard(card)) => {
                            if matches!(field, crate::protocol::CopySecretField::CardCvv) {
                                card.cvv.clone().unwrap_or_default()
                            } else {
                                card.pin.clone().unwrap_or_default()
                            }
                        }
                        _ => return Err(VaultError::Crypto("item has no card secret")),
                    },
                    crate::protocol::CopySecretField::CustomField { index } => record
                        .custom_fields
                        .get(index)
                        .ok_or(VaultError::Crypto("custom field not found"))?
                        .value
                        .clone(),
                };
                if value.is_empty() {
                    return Err(VaultError::Crypto("requested secret is empty"));
                }
                Ok(value)
            })?;
            Ok(DaemonResponse::SecretValue {
                value: SensitiveString::new(value),
            })
        }
        DaemonRequest::TrashItem { id } => {
            let revision =
                lock_session(inner)?.with_vault_mut(now, |vault| vault.trash_item(&id))?;
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::RestoreItem { id } => {
            let revision =
                lock_session(inner)?.with_vault_mut(now, |vault| vault.restore_item(&id))?;
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::TrashFile { file_id } => {
            let revision =
                lock_session(inner)?.with_vault_mut(now, |vault| vault.trash_file(&file_id))?;
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::RestoreFile { file_id } => {
            let revision =
                lock_session(inner)?.with_vault_mut(now, |vault| vault.restore_file(&file_id))?;
            Ok(DaemonResponse::FileUpdated { revision })
        }
        DaemonRequest::EmptyTrash => {
            let purged = lock_session(inner)?.with_vault_mut(now, Vault::empty_trash)?;
            Ok(DaemonResponse::TrashEmptied { purged })
        }
        DaemonRequest::SetItemFavorite { id, favorite } => {
            let revision = lock_session(inner)?.with_vault_mut(now, |vault| {
                let mut record = vault.get_item(&id)?;
                record.favorite = favorite;
                vault.update_item(&id, &record)
            })?;
            Ok(DaemonResponse::ItemUpdated { revision })
        }
        DaemonRequest::Import1PuxFromPath {
            ref input_path,
            include_archived,
            include_trashed,
            create_vault_folders,
            dry_run,
        } => {
            lock_session(inner)?.with_vault(now, |_| Ok(()))?;
            let input_path = validate_1pux_input(inner, input_path, now)?;
            let report = lock_session(inner)?.with_vault_mut(now, |vault| {
                crate::import_1pux::import_1pux_from_path(
                    vault,
                    &input_path,
                    crate::import_1pux::OnePuxImportOptions {
                        include_archived,
                        include_trashed,
                        create_vault_folders,
                        dry_run,
                    },
                )
            })?;
            Ok(DaemonResponse::OnePuxImported { report })
        }
        DaemonRequest::ConfigureAutoSync {
            ref sync_dir,
            enabled,
        } => configure_auto_sync(inner, sync_dir.as_ref(), enabled, now),
        DaemonRequest::GetAutoSyncStatus => Ok(auto_sync_response(inner)),
        DaemonRequest::InitCloudSync {
            ref sync_dir,
            ref current,
            enable_auto_sync,
        } => init_cloud_sync(inner, sync_dir, current, enable_auto_sync, now),
        DaemonRequest::BootstrapVaultFromSyncDir {
            ref sync_dir,
            ref target_vault_path,
            ref recovery_qr_code,
            ref master_password,
            remember_in_keychain,
            ref keyfile_path,
            enroll_biometric,
            enable_auto_sync,
        } => bootstrap_vault_from_sync_dir(
            inner,
            BootstrapSyncOptions {
                sync_dir,
                target_vault_path,
                recovery_qr_code,
                master_password,
                remember_in_keychain,
                keyfile_path: keyfile_path.as_ref(),
                enroll_biometric_requested: enroll_biometric,
                enable_auto_sync,
            },
            now,
        ),

        DaemonRequest::RotateRecoveryKit { ref current } => {
            rotate_recovery_kit(inner, current, now)
        }
        DaemonRequest::CompactSyncDirectory { ref sync_dir } => {
            compact_sync_directory(inner, sync_dir.as_ref(), now)
        }
        DaemonRequest::CompactTombstones { max_age_ms } => {
            let count = lock_session(inner)?
                .with_vault_mut(now, |vault| vault.compact_tombstones(max_age_ms))?;
            Ok(DaemonResponse::Compacted { count })
        }
    };
    if response.is_ok() {
        if (local_mutation || unlocks)
            && let Ok(response) = &response
        {
            note_local_mutation(inner, &shared_mutation, response);
        }
        if let Ok(DaemonResponse::SyncReport { report }) = &response {
            note_sync_report(inner, report);
        }
    }
    response
}

fn inspect_vault(
    inner: &Arc<ServerInner>,
    vault_path: &Path,
) -> Result<DaemonResponse, VaultError> {
    let resolved_vault_path = if vault_path.parent().is_some_and(|parent| parent.exists()) {
        resolve_path_preserving_leaf(vault_path)?
    } else {
        vault_path.to_path_buf()
    };
    let vault_exists = resolved_vault_path.is_file();
    let detected_keyfile_path = [
        resolved_vault_path.with_extension("key"),
        resolved_vault_path
            .parent()
            .map(|parent| parent.join("coyote.key"))
            .unwrap_or_else(|| PathBuf::from("coyote.key")),
        inner.state_dir.join("coyote.key"),
    ]
    .into_iter()
    .find(|path| {
        path != &resolved_vault_path
            && fs::metadata(path).is_ok_and(|metadata| {
                metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_KEYFILE_BYTES
            })
    });
    let mut inspection = VaultInspectionView {
        vault_path: resolved_vault_path.clone(),
        vault_exists,
        valid_vault: false,
        biometric_available: inner.biometric.is_available(),
        biometric_backend: inner.biometric.backend_name().to_owned(),
        keychain_available: inner.keychain.is_available(),
        keychain_backend: inner.keychain.backend_name().to_owned(),
        keychain_key_enrolled: false,
        has_human_password_slot: false,
        biometric_enrolled: false,
        biometric_requires_yubikey: false,
        biometric_requires_fido2: false,
        detected_keyfile_path,
        password_requires_keyfile: false,
        password_only_yubikey: false,
        has_yubikey_slot: false,
        has_fido2_slot: false,
    };
    if vault_exists && let Ok(slots) = Vault::inspect_preauth_slots(&resolved_vault_path) {
        inspection.valid_vault = true;
        let enrolled = enrolled_biometric_slot_ids(&inner.state_dir);
        let biometric_slots = slots
            .iter()
            .filter(|slot| enrolled.contains(&slot.slot_id))
            .collect::<Vec<_>>();
        inspection.biometric_enrolled = !biometric_slots.is_empty();
        inspection.biometric_requires_yubikey =
            !biometric_slots.is_empty() && biometric_slots.iter().all(|slot| slot.requires_yubikey);
        inspection.biometric_requires_fido2 = !biometric_slots.is_empty()
            && biometric_slots
                .iter()
                .all(|slot| slot.requires_yubikey && slot.is_fido2);
        let non_bio_slots = slots
            .iter()
            .filter(|slot| !enrolled.contains(&slot.slot_id))
            .collect::<Vec<_>>();
        inspection.has_human_password_slot = !non_bio_slots.is_empty();
        inspection.keychain_key_enrolled = inner.keychain.is_available()
            && non_bio_slots
                .iter()
                .any(|slot| slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id));
        inspection.password_requires_keyfile =
            !non_bio_slots.is_empty() && non_bio_slots.iter().all(|slot| slot.requires_keyfile);
        inspection.password_only_yubikey = (!non_bio_slots.is_empty()
            && non_bio_slots.iter().all(|slot| slot.requires_yubikey))
            || (inspection.keychain_key_enrolled
                && non_bio_slots
                    .iter()
                    .filter(|slot| {
                        slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id)
                    })
                    .all(|slot| slot.requires_yubikey));
        inspection.has_yubikey_slot = slots.iter().any(|slot| slot.requires_yubikey);
        inspection.has_fido2_slot = slots.iter().any(|slot| slot.is_fido2);
    }
    Ok(DaemonResponse::VaultInspection { inspection })
}

enum VerifiedKeyfileSource {
    Disk,
    Keychain(Zeroizing<String>),
    None,
}

struct VerifiedHumanCredentials {
    slot: KeySlotSummary,
    prepared: PreparedCredentials,
    keyfile_source: VerifiedKeyfileSource,
}

fn verify_human_credentials_for_security_op(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<VerifiedHumanCredentials, VaultError> {
    let (_vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    let mut prepared = PreparedCredentials::new(current, inner.hardware_factory.as_ref())?;
    let mut disk_default = if current.keyfile_paths.is_empty() {
        prepared.default_keyfile.take()
    } else {
        None
    };
    let mut session = lock_session(inner)?;
    session.with_vault(now, |vault| {
        let active = vault.unlocked_via_slot_id();
        let mut candidates = vault
            .list_slots()?
            .into_iter()
            .filter(|slot| {
                !slot.label.starts_with("biometric:")
                    && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
            })
            .collect::<Vec<_>>();
        let requested_hardware = current.use_yubikey || current.yubikey_serial.is_some();
        let prefer_keychain = current.keyfile_paths.is_empty() && inner.keychain.is_available();
        candidates.sort_by_key(|slot| {
            (
                slot.slot_id != active,
                slot.yubikey_config.is_some() != requested_hardware,
                prefer_keychain
                    && !(slot.requires_keyfile && inner.keychain.has_slot_key(&slot.slot_id)),
                !slot.requires_keyfile,
                slot.created_at_unix,
                slot.slot_id,
            )
        });
        if candidates.is_empty() {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut last_error = VaultError::AuthenticationFailed;
        for slot in &candidates {
            prepared.use_yubikey = current.use_yubikey
                || current.yubikey_serial.is_some()
                || slot.yubikey_config.is_some();
            if prepared.keyfile.is_none()
                && current.keyfile_paths.is_empty()
                && slot.requires_keyfile
                && inner.keychain.is_available()
                && let Ok((factor, material)) =
                    load_slot_locked_key(inner.keychain.as_ref(), &slot.slot_id)
            {
                prepared.keyfile = Some(factor);
                match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                    Ok(_) => {
                        return Ok(VerifiedHumanCredentials {
                            slot: slot.clone(),
                            prepared,
                            keyfile_source: VerifiedKeyfileSource::Keychain(material),
                        });
                    }
                    Err(error) => {
                        last_error = error;
                        prepared.keyfile = None;
                        continue;
                    }
                }
            }
            if prepared.keyfile.is_some() && !slot.requires_keyfile {
                continue;
            }
            match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                Ok(_) => {
                    if slot.requires_keyfile && prepared.keyfile.is_none() {
                        prepared.keyfile = disk_default.take();
                    }
                    let keyfile_source = if slot.requires_keyfile {
                        VerifiedKeyfileSource::Disk
                    } else {
                        VerifiedKeyfileSource::None
                    };
                    return Ok(VerifiedHumanCredentials {
                        slot: slot.clone(),
                        prepared,
                        keyfile_source,
                    });
                }
                Err(error) => last_error = error,
            }
        }
        if prepared.keyfile.is_none()
            && current.keyfile_paths.is_empty()
            && disk_default.is_none()
            && !active_keyfiles.is_empty()
        {
            prepared.keyfile = derive_optional_keyfiles(&active_keyfiles)?;
            for slot in &candidates {
                if !slot.requires_keyfile {
                    continue;
                }
                prepared.use_yubikey = current.use_yubikey
                    || current.yubikey_serial.is_some()
                    || slot.yubikey_config.is_some();
                match vault.verify_slot(prepared.factors(Some(slot.slot_id))?) {
                    Ok(_) => {
                        return Ok(VerifiedHumanCredentials {
                            slot: slot.clone(),
                            prepared,
                            keyfile_source: VerifiedKeyfileSource::Disk,
                        });
                    }
                    Err(error) => last_error = error,
                }
            }
        }
        Err(last_error)
    })
}

fn generate_recovery_qr(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let slot_id = verified.slot.slot_id;
    let prepared = verified.prepared;
    let bundle = lock_session(inner)?.with_vault(now, |vault| {
        vault.export_recovery_qr(prepared.factors(Some(slot_id))?)
    })?;
    Ok(DaemonResponse::RecoveryQrGenerated {
        qr: recovery_qr_view(&bundle),
    })
}

fn recovery_qr_view(
    bundle: &coyote_vault_core::recovery_qr::RecoveryQrBundle,
) -> RecoveryQrExportView {
    RecoveryQrExportView {
        compact_code: SensitiveString::new(bundle.compact_code.as_str()),
        grouped_code: SensitiveString::new(bundle.grouped_code.as_str()),
        qr_size: bundle.qr_size,
        qr_modules: bundle.qr_modules.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
fn init_vault(
    inner: &Arc<ServerInner>,
    vault_path: PathBuf,
    master_password: SensitiveString,
    label: String,
    keyfile_path: Option<PathBuf>,
    generate_keyfile: bool,
    store_in_keychain: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_slot_label(&label)?;
    reject_reserved_biometric_label(&label)?;
    validate_master_password(&master_password)?;
    if store_in_keychain && keyfile_path.is_some() {
        return Err(VaultError::InvalidKeyfile(
            "keychain initialization cannot also write a disk keyfile".into(),
        ));
    }
    if store_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable; choose a separate disk keyfile".into(),
        ));
    }
    if lock_session(inner)?.status(now)?.state == SessionState::Unlocked {
        return Err(VaultError::Crypto(
            "lock the active vault before initialization",
        ));
    }
    let vault_path = resolve_path_preserving_leaf(&vault_path)?;
    let keyfile_path = keyfile_path
        .as_ref()
        .map(|path| resolve_path_preserving_leaf(path))
        .transpose()?;
    validate_parent_directory(&vault_path)?;
    if vault_path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("vault path already exists"));
    }
    if generate_keyfile && keyfile_path.is_none() {
        return Err(VaultError::InvalidKeyfile(
            "a generated keyfile requires an output path".into(),
        ));
    }
    if keyfile_path.as_ref() == Some(&vault_path) {
        return Err(VaultError::InvalidKeyfile(
            "vault and keyfile paths must differ".into(),
        ));
    }
    let runtime = resolve_path_preserving_leaf(&inner.runtime_dir)?;
    let biometrics =
        resolve_path_preserving_leaf(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let keychain_state = resolve_path_preserving_leaf(&keychain_directory(&inner.state_dir))?;
    if vault_path.starts_with(&runtime)
        || vault_path.starts_with(&biometrics)
        || vault_path.starts_with(&keychain_state)
        || keyfile_path.as_ref().is_some_and(|path| {
            path.starts_with(&runtime)
                || path.starts_with(&biometrics)
                || path.starts_with(&keychain_state)
        })
    {
        return Err(VaultError::Crypto(
            "initialization paths overlap protected daemon state",
        ));
    }
    if let Some(path) = &keyfile_path {
        if generate_keyfile {
            validate_parent_directory(path)?;
            if path.symlink_metadata().is_ok() {
                return Err(VaultError::Crypto("generated keyfile path already exists"));
            }
        } else {
            let _ = derive_keyfiles_factor(&[path])?;
        }
    }
    let mut generated = false;
    let mut initialized = false;
    let mut enrolled_keychain_slot = None;
    let outcome = (|| {
        let keychain_material = if store_in_keychain {
            Some(generate_keyfile_bytes()?)
        } else {
            None
        };
        if generate_keyfile
            && !store_in_keychain
            && let Some(path) = &keyfile_path
        {
            write_new_private_file(path, generate_keyfile_bytes()?.as_bytes())?;
            generated = true;
        }
        let keyfile = if let Some(material) = &keychain_material {
            Some(coyote_vault_core::keyfile::derive_keyfile_slices_factor(
                &[material.as_bytes()],
            )?)
        } else {
            keyfile_path
                .as_ref()
                .map(|path| derive_keyfiles_factor(&[path.as_path()]))
                .transpose()?
        };
        let password = SecretString::from(master_password.as_str().to_owned());
        let keyfile = keyfile
            .ok_or_else(|| VaultError::InvalidKeyfile("a 64-byte device key is required".into()))?;
        let vault = Vault::init_with_enrollment(
            &vault_path,
            NewSlotEnrollment {
                label,
                master_password: &password,
                keyfile_factor: &keyfile,
                yubikey: None,
                kdf_params: fresh_kdf_params(inner)?,
            },
        )?;
        initialized = true;
        if let Some(material) = &keychain_material {
            let slot_id = vault.unlocked_via_slot_id();
            inner.keychain.store_slot_key(&slot_id, material.as_str())?;
            enrolled_keychain_slot = Some(slot_id);
        }
        let public_key = RecipientKeyBundle::from_public_key(vault.public_key());
        let active_keyfile_paths = keyfile_path.iter().cloned().collect();
        let (slot_id, _) = lock_session(inner)?.adopt_vault(
            vault,
            vault_path.clone(),
            password,
            Some(keyfile),
            active_keyfile_paths,
            None,
            None,
            now,
        )?;
        Ok(DaemonResponse::Initialized {
            slot_id,
            keyfile_path: keyfile_path.clone(),
            stored_in_keychain: store_in_keychain,
            public_key,
        })
    })();
    if outcome.is_err() {
        if store_in_keychain {
            if let Some(slot_id) = enrolled_keychain_slot {
                let _ = inner.keychain.delete_slot_key(&slot_id);
            }
            let _ = zero_wipe_and_remove_file(&vault_path);
        } else if generated
            && !initialized
            && let Some(path) = keyfile_path
        {
            let _ = zero_wipe_and_remove_file(&path);
        }
    }
    outcome
}

struct PreparedCredentials {
    password: SecretString,
    keyfile: Option<LockedKey>,
    default_keyfile: Option<LockedKey>,
    provider: Arc<dyn HardwareKeyProvider>,
    use_yubikey: bool,
}

impl PreparedCredentials {
    fn new(
        credentials: &FactorCredentials,
        factory: &dyn HardwareProviderFactory,
    ) -> Result<Self, VaultError> {
        validate_master_password(&credentials.master_password)?;
        let pin = credentials
            .fido2_pin
            .as_ref()
            .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
        let keyfile = derive_optional_keyfiles(&credentials.keyfile_paths)?;
        let default_keyfile = if keyfile.is_none() {
            credentials.default_keyfile_path.as_ref().and_then(|path| {
                let valid = fs::symlink_metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.len() > 0 && metadata.len() <= MAX_KEYFILE_BYTES
                });
                if valid {
                    derive_keyfiles_factor(&[path]).ok()
                } else {
                    None
                }
            })
        } else {
            None
        };
        Ok(Self {
            password: SecretString::from(credentials.master_password.as_str().to_owned()),
            keyfile,
            default_keyfile,
            provider: factory.create(credentials.yubikey_serial, pin),
            use_yubikey: credentials.use_yubikey || credentials.yubikey_serial.is_some(),
        })
    }

    fn factors(&self, target_slot_id: Option<Uuid>) -> Result<UnlockFactors<'_>, VaultError> {
        let keyfile_factor = self
            .keyfile
            .as_ref()
            .or(self.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Ok(UnlockFactors {
            master_password: &self.password,
            keyfile_factor,
            hardware_provider: if self.use_yubikey {
                Some(self.provider.as_ref())
            } else {
                None
            },
            target_slot_id,
        })
    }
}

fn verified_device_key_bytes(
    current: &FactorCredentials,
    keychain_material: Option<&str>,
    expected_factor: &LockedKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let bytes = if let Some(material) = keychain_material {
        Zeroizing::new(material.as_bytes().to_vec())
    } else {
        let path = current
            .keyfile_paths
            .first()
            .or(current.default_keyfile_path.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() == 0
            || metadata.len() > 4096
        {
            return Err(VaultError::AuthenticationFailed);
        }
        let mut bytes = Zeroizing::new(Vec::new());
        std::io::Read::take(fs::File::open(path)?, 4097)
            .read_to_end(&mut bytes)
            .map_err(VaultError::Io)?;
        bytes
    };
    let factor = derive_keyfile_slices_factor(&[bytes.as_slice()])?;
    if !bool::from(
        factor
            .expose()
            .as_slice()
            .ct_eq(expected_factor.expose().as_slice()),
    ) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(bytes)
}

#[allow(clippy::too_many_arguments)]
fn add_unlock_slot(
    inner: &Arc<ServerInner>,
    label: &str,
    current: &FactorCredentials,
    new_keyfile_path: &Option<PathBuf>,
    generate_keyfile: bool,
    reuse_current_keyfiles: bool,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_slot_label(label)?;
    reject_reserved_biometric_label(label)?;
    if new_keyfile_path.is_none()
        && !reuse_current_keyfiles
        && yubikey_slot.is_none()
        && !yubikey_fido2
    {
        return Err(VaultError::Crypto(
            "a new unlock slot requires a possession factor",
        ));
    }
    if new_keyfile_path.is_some() && reuse_current_keyfiles {
        return Err(VaultError::Crypto(
            "choose either a new keyfile or the current keyfile",
        ));
    }
    if generate_keyfile && new_keyfile_path.is_none() {
        return Err(VaultError::InvalidKeyfile(
            "a generated keyfile requires an output path".into(),
        ));
    }
    let new_keyfile_path = new_keyfile_path
        .as_ref()
        .map(|path| resolve_path_preserving_leaf(path))
        .transpose()?;
    if generate_keyfile && let Some(path) = &new_keyfile_path {
        validate_parent_directory(path)?;
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::Crypto("generated keyfile path already exists"));
        }
    }
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let hardware = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let verified_slot = verified.slot;
    let keychain_material = match verified.keyfile_source {
        VerifiedKeyfileSource::Keychain(material) => Some(material),
        _ => None,
    };
    let prepared = verified.prepared;
    let backup_bytes = if generate_keyfile {
        let factor = prepared
            .keyfile
            .as_ref()
            .or(prepared.default_keyfile.as_ref())
            .ok_or(VaultError::AuthenticationFailed)?;
        Some(verified_device_key_bytes(
            current,
            keychain_material.as_deref().map(String::as_str),
            factor,
        )?)
    } else {
        None
    };
    let mut session = lock_session(inner)?;
    let vault_path = resolve_path_preserving_leaf(&session.current_vault_path(now)?)?;
    let runtime = resolve_path_preserving_leaf(&inner.runtime_dir)?;
    let biometrics =
        resolve_path_preserving_leaf(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let keychain_state = resolve_path_preserving_leaf(&keychain_directory(&inner.state_dir))?;
    let sidecars = ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut path = vault_path.as_os_str().to_os_string();
        path.push(suffix);
        PathBuf::from(path)
    });
    if let Some(path) = &new_keyfile_path
        && (path.starts_with(&runtime)
            || path.starts_with(&biometrics)
            || path.starts_with(&keychain_state)
            || path == &vault_path
            || sidecars.contains(path))
    {
        return Err(VaultError::Crypto(
            "keyfile path overlaps protected daemon state",
        ));
    }
    let slot_password = SecretString::from(current.master_password.as_str().to_owned());
    let mut generated = false;
    let outcome = session.with_vault_mut(now, |vault| {
        vault.add_slot_with(prepared.factors(Some(verified_slot.slot_id))?, || {
            let keyfile_factor = if let Some(path) = &new_keyfile_path {
                if generate_keyfile {
                    let bytes = backup_bytes
                        .as_deref()
                        .ok_or(VaultError::AuthenticationFailed)?;
                    write_new_private_file(path, bytes)?;
                    generated = true;
                }
                derive_keyfiles_factor(&[path.as_path()])?
            } else if reuse_current_keyfiles {
                let factor = prepared.keyfile.as_ref().ok_or_else(|| {
                    VaultError::InvalidKeyfile("the active keyfile is required to reuse it".into())
                })?;
                let mut copied = Zeroizing::new(*factor.expose());
                LockedKey::from_mut_array(&mut copied)?
            } else {
                return Err(VaultError::InvalidKeyfile(
                    "a 64-byte device key is required for every unlock slot".into(),
                ));
            };
            Ok(OwnedSlotEnrollment {
                label: label.to_owned(),
                master_password: slot_password,
                keyfile_factor,
                yubikey: hardware
                    .as_ref()
                    .map(|(config, provider)| (config.clone(), provider.as_ref())),
                kdf_params: fresh_kdf_params(inner)?,
            })
        })
    });
    if outcome.is_err()
        && generated
        && let Some(path) = &new_keyfile_path
    {
        let _ = zero_wipe_and_remove_file(path);
    }
    let slot_id = outcome?;
    if reuse_current_keyfiles
        && new_keyfile_path.is_none()
        && let Some(material) = &keychain_material
    {
        inner.keychain.store_slot_key(&slot_id, material.as_str())?;
    }
    Ok(DaemonResponse::SlotAdded {
        slot_id,
        keyfile_path: new_keyfile_path.clone(),
    })
}

fn rotate_master_password(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    new_password: &SensitiveString,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(new_password)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let vault_path = lock_session(inner)?.current_vault_path(now)?;
    distress::reject_distress_password(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        new_password.as_str(),
    )?;
    let prepared = verified.prepared;
    let slot = verified.slot;
    let current_keyfile = prepared
        .keyfile
        .as_ref()
        .or(prepared.default_keyfile.as_ref())
        .ok_or(VaultError::AuthenticationFailed)?;
    let mut session = lock_session(inner)?;
    let result = session.with_vault_mut(now, |vault| {
        let password = SecretString::from(new_password.as_str().to_owned());
        vault.rotate_slot_credentials(
            UnlockFactors {
                master_password: &prepared.password,
                keyfile_factor: current_keyfile,
                hardware_provider: Some(prepared.provider.as_ref()),
                target_slot_id: Some(slot.slot_id),
            },
            NewSlotEnrollment {
                label: slot.label,
                master_password: &password,
                keyfile_factor: current_keyfile,
                yubikey: slot
                    .yubikey_config
                    .as_ref()
                    .map(|config| (config, prepared.provider.as_ref())),
                kdf_params: fresh_kdf_params(inner)?,
            },
        )
    });
    if result.is_ok() {
        session.clear_soft_capsule();
    }
    let rotation = result?;
    let slot_id = rotation.slot_id;
    drop(session);
    if let Err(error) = flush_sync_capsule(inner, now, false)
        && let Ok(mut slot) = inner.last_sync_error.lock()
    {
        *slot = Some(error.to_string());
    }
    Ok(DaemonResponse::PasswordRotated { slot_id })
}

fn revoke_slot(
    inner: &Arc<ServerInner>,
    slot_id: Uuid,
    allow_active: bool,
    current: &FactorCredentials,
    now: Instant,
    biometric_request: bool,
) -> Result<(), VaultError> {
    let target_is_biometric = lock_session(inner)?.with_vault(now, |vault| {
        let active = vault.unlocked_via_slot_id();
        let slots = vault.list_slots()?;
        let target = slots
            .iter()
            .find(|slot| slot.slot_id == slot_id)
            .ok_or(VaultError::SlotNotFound(slot_id))?;
        let is_biometric = target.label.starts_with("biometric:")
            || biometric_file(&inner.state_dir, &slot_id).is_file();
        if biometric_request && !is_biometric {
            return Err(VaultError::Crypto(
                "target slot is not a biometric unlock slot",
            ));
        }
        if !is_biometric {
            let remaining_human = slots
                .iter()
                .filter(|slot| {
                    slot.slot_id != slot_id
                        && !slot.label.starts_with("biometric:")
                        && !biometric_file(&inner.state_dir, &slot.slot_id).is_file()
                })
                .collect::<Vec<_>>();
            if remaining_human.is_empty() {
                return Err(VaultError::LastUnlockSlot);
            }
            if active == slot_id && !allow_active {
                return Err(VaultError::Crypto(
                    "unlock with your backup method first before removing your active Master Password method",
                ));
            }
            if inner.keychain.has_slot_key(&slot_id)
                && !remaining_human.iter().any(|slot| {
                    !slot.requires_keyfile || inner.keychain.has_slot_key(&slot.slot_id)
                })
            {
                return Err(VaultError::Crypto(
                    "this slot holds the only OS Keychain device key usable for local Master Password unlock",
                ));
            }
        }
        Ok(is_biometric)
    })?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let mut session = lock_session(inner)?;
    let targets_active_slot = session.with_vault(now, |vault| {
        Ok(vault.unlocked_via_slot_id() == slot_id && allow_active)
    })?;
    let result = session.with_vault_mut(now, |vault| {
        let active = vault.unlocked_via_slot_id();
        if active == slot_id && !allow_active {
            return Err(VaultError::Crypto(
                "revoking the active slot requires explicit confirmation",
            ));
        }
        let factors = prepared.factors(Some(human_slot_id))?;
        if target_is_biometric {
            revoke_biometric_slot(
                vault,
                factors,
                &inner.state_dir,
                inner.biometric.as_ref(),
                &slot_id,
            )?;
        } else {
            vault.revoke_slot(factors, &slot_id)?;
        }
        Ok(())
    });
    if targets_active_slot {
        session.clear_soft_capsule();
    }
    result?;
    if !target_is_biometric {
        let _ = inner.keychain.delete_slot_key(&slot_id);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn enroll_biometric(
    inner: &Arc<ServerInner>,
    device_label: &str,
    current: &FactorCredentials,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
    new_yubikey_serial: Option<u32>,
    new_fido2_pin: &Option<SensitiveString>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    if !inner.biometric.is_available() {
        return Err(VaultError::Crypto("biometric unlock is unavailable"));
    }
    let new_pin = new_fido2_pin
        .as_ref()
        .map(|pin| Zeroizing::new(pin.as_str().to_owned()));
    let config = hardware_config(
        inner.hardware_factory.as_ref(),
        new_yubikey_serial,
        new_pin,
        yubikey_slot,
        yubikey_fido2,
    )?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let prepared = verified.prepared;
    let human_slot_id = verified.slot.slot_id;
    let slot_id = lock_session(inner)?.with_vault_mut(now, |vault| {
        let factors = prepared.factors(Some(human_slot_id))?;
        enroll_biometric_slot(
            vault,
            factors,
            &inner.state_dir,
            inner.biometric.as_ref(),
            device_label,
            config
                .as_ref()
                .map(|(config, provider)| (config, provider.as_ref())),
            fresh_kdf_params(inner)?,
        )
    })?;
    Ok(DaemonResponse::BiometricEnrolled { slot_id })
}

fn hardware_config(
    factory: &dyn HardwareProviderFactory,
    serial: Option<u32>,
    pin: Option<Zeroizing<String>>,
    yubikey_slot: Option<u8>,
    yubikey_fido2: bool,
) -> Result<HardwareEnrollment, VaultError> {
    if let Some(slot) = yubikey_slot {
        let slot = match slot {
            1 => YubiKeyOtpSlot::Slot1,
            2 => YubiKeyOtpSlot::Slot2,
            _ => return Err(VaultError::Crypto("YubiKey OTP slot must be 1 or 2")),
        };
        let config = YubiKeyConfig::OtpHmacSha1 { slot, serial };
        return Ok(Some((config, factory.create(serial, pin))));
    }
    if yubikey_fido2 {
        let (provider, credential_id) = factory.enroll_fido2(serial, pin, FIDO2_RP_ID)?;
        let config = YubiKeyConfig::Fido2HmacSecret {
            rp_id: FIDO2_RP_ID.into(),
            credential_id,
        };
        config.validate()?;
        return Ok(Some((config, provider)));
    }
    Ok(None)
}

fn reject_reserved_biometric_label(label: &str) -> Result<(), VaultError> {
    if label
        .trim()
        .get(..10)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("biometric:"))
    {
        return Err(VaultError::Crypto(
            "human unlock slot labels cannot start with biometric:",
        ));
    }
    Ok(())
}

fn validate_master_password(password: &SensitiveString) -> Result<(), VaultError> {
    if password.as_str().is_empty() || password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto("invalid master password length"));
    }
    Ok(())
}

fn input_secret(value: Option<&SensitiveString>, existing: Option<&String>) -> String {
    value
        .map(|value| value.as_str().to_owned())
        .or_else(|| existing.cloned())
        .unwrap_or_default()
}

fn optional_input_secret(
    value: Option<&SensitiveString>,
    existing: Option<&String>,
) -> Option<String> {
    let value = input_secret(value, existing);
    (!value.is_empty()).then_some(value)
}

fn details_from_input(
    input: Option<&ItemDetailsInput>,
    existing: Option<&ItemDetails>,
) -> Option<ItemDetails> {
    match input {
        Some(ItemDetailsInput::PaymentCard(card)) => {
            let existing = match existing {
                Some(ItemDetails::PaymentCard(card)) => Some(card),
                _ => None,
            };
            Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_number: input_secret(
                    card.card_number.as_ref(),
                    existing.map(|card| &card.card_number),
                ),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                cvv: optional_input_secret(
                    card.cvv.as_ref(),
                    existing.and_then(|card| card.cvv.as_ref()),
                ),
                pin: optional_input_secret(
                    card.pin.as_ref(),
                    existing.and_then(|card| card.pin.as_ref()),
                ),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetailsInput::Identity(identity)) => {
            let existing = match existing {
                Some(ItemDetails::Identity(identity)) => Some(identity),
                _ => None,
            };
            Some(ItemDetails::Identity(IdentityDetails {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                id_number: optional_input_secret(
                    identity.id_number.as_ref(),
                    existing.and_then(|identity| identity.id_number.as_ref()),
                ),
            }))
        }
        Some(ItemDetailsInput::SshKey(ssh)) => {
            let existing = match existing {
                Some(ItemDetails::SshKey(ssh)) => Some(ssh),
                _ => None,
            };
            Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: ssh.public_key.clone(),
                private_key: input_secret(
                    ssh.private_key.as_ref(),
                    existing.map(|ssh| &ssh.private_key),
                ),
                fingerprint: ssh.fingerprint.clone(),
                key_type: ssh.key_type.clone(),
            }))
        }
        Some(ItemDetailsInput::ApiCredential(api)) => {
            Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => existing.cloned(),
    }
}

fn custom_fields_from_input(
    input: &[crate::protocol::CustomFieldInput],
    existing: &[CustomField],
) -> Vec<CustomField> {
    input
        .iter()
        .map(|field| {
            let previous = if field.value.is_some() {
                None
            } else if let Some(index) = field.existing_index {
                existing
                    .get(index)
                    .filter(|candidate| candidate.kind == field.kind)
            } else {
                existing.iter().find(|candidate| {
                    candidate.label == field.label && candidate.kind == field.kind
                })
            };
            CustomField {
                label: field.label.clone(),
                kind: field.kind,
                value: input_secret(field.value.as_ref(), previous.map(|field| &field.value)),
            }
        })
        .collect()
}

fn details_view(details: Option<&ItemDetails>, reveal: bool) -> Option<ItemDetailsView> {
    match details {
        Some(ItemDetails::PaymentCard(card)) => {
            Some(ItemDetailsView::PaymentCard(CardDetailsView {
                cardholder_name: card.cardholder_name.clone(),
                brand: card.brand.clone(),
                card_last4: card_last4(&card.card_number),
                has_card_number: !card.card_number.is_empty(),
                card_number: reveal.then(|| SensitiveString::new(card.card_number.as_str())),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                has_cvv: card.cvv.as_ref().is_some_and(|value| !value.is_empty()),
                cvv: card
                    .cvv
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                has_pin: card.pin.as_ref().is_some_and(|value| !value.is_empty()),
                pin: card
                    .pin
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
                billing_zip: card.billing_zip.clone(),
            }))
        }
        Some(ItemDetails::Identity(identity)) => {
            Some(ItemDetailsView::Identity(IdentityDetailsView {
                full_name: identity.full_name.clone(),
                email: identity.email.clone(),
                phone: identity.phone.clone(),
                company: identity.company.clone(),
                address_line1: identity.address_line1.clone(),
                address_line2: identity.address_line2.clone(),
                city: identity.city.clone(),
                state_or_region: identity.state_or_region.clone(),
                postal_code: identity.postal_code.clone(),
                country: identity.country.clone(),
                has_id_number: identity
                    .id_number
                    .as_ref()
                    .is_some_and(|value| !value.is_empty()),
                id_number: identity
                    .id_number
                    .as_ref()
                    .filter(|_| reveal)
                    .map(|value| SensitiveString::new(value.as_str())),
            }))
        }
        Some(ItemDetails::SshKey(ssh)) => Some(ItemDetailsView::SshKey(SshKeyDetailsView {
            public_key: ssh.public_key.clone(),
            has_private_key: !ssh.private_key.is_empty(),
            private_key: reveal.then(|| SensitiveString::new(ssh.private_key.as_str())),
            fingerprint: ssh.fingerprint.clone(),
            key_type: ssh.key_type.clone(),
        })),
        Some(ItemDetails::ApiCredential(api)) => {
            Some(ItemDetailsView::ApiCredential(ApiCredentialDetailsView {
                access_key_id: api.access_key_id.clone(),
                scope: api.scope.clone(),
                expires_at_unix: api.expires_at_unix,
            }))
        }
        None => None,
    }
}

fn new_record(
    title: String,
    username: String,
    password: SensitiveString,
    url: Option<String>,
    notes: Option<String>,
    folder_id: Option<Uuid>,
) -> Result<VaultRecord, VaultError> {
    if title.is_empty()
        || title.chars().count() > 4096
        || username.chars().count() > 4096
        || title
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
        || username
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(VaultError::Crypto("invalid item title or username"));
    }
    if password.as_str().len() > MAX_MASTER_PASSWORD_BYTES {
        return Err(VaultError::Crypto(
            "entry password exceeds the size boundary",
        ));
    }
    if url.as_ref().is_some_and(|url| {
        url.chars().count() > 64 * 1024
            || url
                .chars()
                .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    }) {
        return Err(VaultError::Crypto("invalid item URL"));
    }
    if notes.as_ref().is_some_and(|notes| {
        notes.chars().count() > 64 * 1024
            || notes.chars().any(|character| {
                coyote_vault_core::envelope::is_bidi_control(character)
                    || (character.is_control() && character != '\n' && character != '\t')
            })
    }) {
        return Err(VaultError::Crypto("invalid item notes"));
    }
    Ok(VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username,
        password: password.as_str().to_owned(),
        item_type: coyote_vault_core::envelope::ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url,
        notes,
        updated_at_unix: current_unix_seconds()?,
        folder_id,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        hlc: HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
    })
}

fn file_view(file: coyote_vault_core::files::FileSummary) -> FileSummaryView {
    FileSummaryView {
        id: file.id,
        revision: file.revision,
        filename: file.filename.clone(),
        mime_type: file.mime_type.clone(),
        byte_len: file.byte_len,
        notes: file.notes.clone(),
        updated_at_unix: file.updated_at_unix,
        folder_id: file.folder_id,
        parent_id: file.parent_id,
        trashed_at_unix: file.trashed_at_unix,
    }
}

fn validate_sync_directory(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, _) = lock_session(inner)?.protected_paths(now)?;
    let sync_root = resolve_path_preserving_leaf(path)?;
    let metadata = fs::symlink_metadata(&sync_root)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(VaultError::Crypto("sync root must be a real directory"));
    }
    let sync_root = fs::canonicalize(sync_root)?;
    let resolved_state_dir = resolve_path_preserving_leaf(&inner.state_dir)?;
    let resolved_runtime_dir = resolve_path_preserving_leaf(&inner.runtime_dir)?;
    let protected = [
        resolved_state_dir,
        resolved_runtime_dir,
        resolve_path_preserving_leaf(&crate::biometrics::biometric_directory(&inner.state_dir))?,
        resolve_path_preserving_leaf(&keychain_directory(&inner.state_dir))?,
    ];
    if sync_root == resolve_path_preserving_leaf(&vault_path)?
        || protected.iter().any(|path| sync_root.starts_with(path))
    {
        return Err(VaultError::Crypto(
            "sync directory overlaps protected vault or daemon state",
        ));
    }
    Ok(sync_root)
}

fn current_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok())
        .unwrap_or(0)
}

fn auto_sync_response(inner: &ServerInner) -> DaemonResponse {
    let settings = inner
        .auto_sync
        .lock()
        .map(|value| value.clone())
        .unwrap_or_default();
    let last_synced = inner.last_synced_unix.load(Ordering::SeqCst);
    let last_error = inner
        .last_sync_error
        .lock()
        .ok()
        .and_then(|value| value.clone());
    DaemonResponse::AutoSyncConfigured {
        enabled: settings.enabled,
        sync_dir: settings.sync_dir,
        last_synced_unix: (last_synced != 0).then_some(last_synced),
        last_error,
    }
}

fn configure_auto_sync(
    inner: &Arc<ServerInner>,
    sync_dir: Option<&PathBuf>,
    enabled: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    lock_session(inner)?.with_vault(now, |_| Ok(()))?;
    let sync_dir = match (sync_dir, enabled) {
        (Some(path), true) => Some(validate_sync_directory(inner, path, now)?),
        (None, true) => return Err(VaultError::Crypto("automatic sync requires a directory")),
        (_, false) => None,
    };
    if enabled && !lock_session(inner)?.with_vault(now, |vault| Ok(vault.sync_status()?.0))? {
        return Err(VaultError::Crypto(
            "initialize cloud sync before enabling automatic sync",
        ));
    }
    let settings = AutoSyncSettings { enabled, sync_dir };
    store_auto_sync_settings(&inner.state_dir, &settings)?;
    let mut current = inner
        .auto_sync
        .lock()
        .map_err(|_| VaultError::Crypto("auto-sync settings are unavailable"))?;
    *current = settings.clone();
    drop(current);
    if let Ok(mut error) = inner.last_sync_error.lock() {
        *error = None;
    }
    if enabled {
        if let Ok(folders) = lock_session(inner)?.with_vault(now, Vault::list_shared_folders)
            && let Ok(mut dirty) = inner.dirty_shared_folders.lock()
        {
            dirty.extend(folders.into_iter().map(|folder| folder.folder_id));
        }
        inner.outbound_dirty.store(true, Ordering::SeqCst);
        inner
            .last_local_mutation_ms
            .store(current_millis(), Ordering::SeqCst);
    } else {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
    }
    Ok(auto_sync_response(inner))
}

fn request_mutates_vault(request: &DaemonRequest) -> bool {
    if let DaemonRequest::Import1PuxFromPath { dry_run, .. } = request {
        return !*dry_run;
    }
    matches!(
        request,
        DaemonRequest::InitVault { .. }
            | DaemonRequest::InitCloudSync { .. }
            | DaemonRequest::RotateRecoveryKit { .. }
            | DaemonRequest::AddItem { .. }
            | DaemonRequest::UpdateItem { .. }
            | DaemonRequest::DeleteItem { .. }
            | DaemonRequest::ClearPasswordHistory { .. }
            | DaemonRequest::TrashItem { .. }
            | DaemonRequest::RestoreItem { .. }
            | DaemonRequest::TrashFile { .. }
            | DaemonRequest::RestoreFile { .. }
            | DaemonRequest::EmptyTrash
            | DaemonRequest::SetItemFavorite { .. }
            | DaemonRequest::AddFileFromPath { .. }
            | DaemonRequest::DeleteFile { .. }
            | DaemonRequest::UpdateFileMetadata { .. }
            | DaemonRequest::ReplaceFileFromPath { .. }
            | DaemonRequest::CreatePersonalFolder { .. }
            | DaemonRequest::RenamePersonalFolder { .. }
            | DaemonRequest::DeletePersonalFolder { .. }
            | DaemonRequest::CreateSharedFolder { .. }
            | DaemonRequest::InviteFolderMemberToPath { .. }
            | DaemonRequest::RevokeFolderMemberToPath { .. }
            | DaemonRequest::AcceptFolderInviteFromPath { .. }
            | DaemonRequest::AddUnlockSlot { .. }
            | DaemonRequest::RotateMasterPassword { .. }
            | DaemonRequest::RevokeSlot { .. }
            | DaemonRequest::EnrollBiometricSlot { .. }
            | DaemonRequest::RevokeBiometricSlot { .. }
            | DaemonRequest::CompactTombstones { .. }
    )
}

enum SharedFolderMutation {
    None,
    Folders(BTreeSet<Uuid>),
    All,
}

fn shared_folder_mutation(
    inner: &Arc<ServerInner>,
    request: &DaemonRequest,
    now: Instant,
) -> Result<SharedFolderMutation, VaultError> {
    let requested = match request {
        DaemonRequest::AddItem { folder_id, .. }
        | DaemonRequest::AddFileFromPath { folder_id, .. }
        | DaemonRequest::UpdateFileMetadata { folder_id, .. } => Some(*folder_id),
        _ => None,
    };
    let mut folders = BTreeSet::new();
    if let Some(folder_id) = requested.flatten() {
        folders.insert(folder_id);
    }
    let item_id = match request {
        DaemonRequest::UpdateItem { id, .. }
        | DaemonRequest::DeleteItem { id }
        | DaemonRequest::ClearPasswordHistory { id }
        | DaemonRequest::TrashItem { id }
        | DaemonRequest::RestoreItem { id }
        | DaemonRequest::SetItemFavorite { id, .. } => Some(*id),
        _ => None,
    };
    if let Some(id) = item_id {
        let previous = lock_session(inner)?.with_vault(now, |vault| {
            Ok(vault.get_item(&id).ok().and_then(|record| record.folder_id))
        })?;
        folders.extend(previous);
    }
    let parent_id = match request {
        DaemonRequest::AddFileFromPath { parent_id, .. }
        | DaemonRequest::UpdateFileMetadata { parent_id, .. } => *parent_id,
        _ => None,
    };
    if let Some(parent_id) = parent_id {
        let folder_id = lock_session(inner)?.with_vault(now, |vault| {
            Ok(vault
                .get_item(&parent_id)
                .ok()
                .and_then(|record| record.folder_id))
        })?;
        folders.extend(folder_id);
    }
    let file_id = match request {
        DaemonRequest::TrashFile { file_id }
        | DaemonRequest::RestoreFile { file_id }
        | DaemonRequest::DeleteFile { file_id }
        | DaemonRequest::UpdateFileMetadata { file_id, .. } => Some(*file_id),
        _ => None,
    };
    if let Some(file_id) = file_id {
        let folder_id = lock_session(inner)?.with_vault(now, |vault| {
            Ok(vault
                .list_files()?
                .into_iter()
                .find(|file| file.id == file_id)
                .and_then(|file| file.folder_id))
        })?;
        folders.extend(folder_id);
    }
    if let DaemonRequest::InviteFolderMemberToPath { folder_id, .. }
    | DaemonRequest::RevokeFolderMemberToPath { folder_id, .. } = request
    {
        folders.insert(*folder_id);
    }
    if matches!(
        request,
        DaemonRequest::EmptyTrash | DaemonRequest::CompactTombstones { .. }
    ) {
        return Ok(SharedFolderMutation::All);
    }
    if folders.is_empty() {
        Ok(SharedFolderMutation::None)
    } else {
        Ok(SharedFolderMutation::Folders(folders))
    }
}

fn note_local_mutation(
    inner: &Arc<ServerInner>,
    shared: &SharedFolderMutation,
    response: &DaemonResponse,
) {
    inner.vault_generation.fetch_add(1, Ordering::SeqCst);
    if let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
        match shared {
            SharedFolderMutation::None => {}
            SharedFolderMutation::Folders(folders) => dirty.extend(folders.iter().copied()),
            SharedFolderMutation::All => {
                if let Ok(folders) = lock_session(inner).and_then(|mut session| {
                    session.with_vault_background(Instant::now(), Vault::list_shared_folders)
                }) {
                    dirty.extend(folders.into_iter().map(|folder| folder.folder_id));
                }
            }
        }
        if let DaemonResponse::FolderCreated { folder_id }
        | DaemonResponse::FolderAccepted { folder_id } = response
        {
            dirty.insert(*folder_id);
        }
    }
    if inner
        .auto_sync
        .lock()
        .is_ok_and(|settings| settings.enabled)
    {
        inner.outbound_dirty.store(true, Ordering::SeqCst);
        inner
            .last_local_mutation_ms
            .store(current_millis(), Ordering::SeqCst);
    }
}

fn note_sync_report(inner: &ServerInner, report: &SyncReportView) {
    if report.inserted > 0 || report.merged > 0 {
        inner.vault_generation.fetch_add(1, Ordering::SeqCst);
        if inner
            .auto_sync
            .lock()
            .is_ok_and(|settings| settings.enabled)
        {
            inner.outbound_dirty.store(true, Ordering::SeqCst);
        }
    }
}

fn sync_bootstrap_profile(inner: &ServerInner) -> BootstrapKdfProfile {
    if inner.kdf_params.m_cost_kib == coyote_vault_core::crypto::MIN_TEST_M_COST_KIB {
        BootstrapKdfProfile::Testing
    } else {
        BootstrapKdfProfile::Production
    }
}

fn set_distress_pin(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    pin: &SensitiveString,
    shred_vault_headers: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (vault_path, active_paths) = lock_session(inner)?.protected_paths(now)?;
    let mut paths = active_paths;
    paths.extend(current.keyfile_paths.iter().cloned());
    paths.extend(current.default_keyfile_path.iter().cloned());
    paths.sort();
    paths.dedup();
    let slots = lock_session(inner)?.with_vault(now, |vault| {
        Ok(vault
            .list_slots()?
            .into_iter()
            .map(|slot| slot.slot_id)
            .collect::<Vec<_>>())
    })?;
    distress::set_distress_pin(
        &inner.state_dir,
        inner.keychain.as_ref(),
        &vault_path,
        current.master_password.as_str(),
        pin.as_str(),
        shred_vault_headers,
        inner.kdf_params.clone(),
        slots,
        paths,
    )?;
    Ok(DaemonResponse::Ack)
}

fn clear_distress_pin(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let _verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let (vault_path, _) = lock_session(inner)?.protected_paths(now)?;
    distress::clear_distress_pin(&inner.state_dir, inner.keychain.as_ref(), &vault_path)?;
    Ok(DaemonResponse::Ack)
}

fn init_cloud_sync(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    current: &FactorCredentials,
    enable_auto_sync: bool,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let sync_dir = validate_sync_directory(inner, sync_dir, now)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let slot_id = verified.slot.slot_id;
    let prepared = verified.prepared;
    let profile = sync_bootstrap_profile(inner);
    let capsule = lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.init_sync_with_profile(prepared.factors(Some(slot_id))?, profile)
    })?;
    let transport = BlindSyncPool::new(sync_dir.clone())?;
    let channel = lock_session(inner)?.with_vault(now, Vault::sync_channel_id_hex)?;
    transport.write_object(&channel, &capsule)?;
    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let checkpoint =
        lock_session(inner)?.with_vault_mut(now, |vault| vault.export_sync_checkpoint(&[]))?;
    for blob in &checkpoint.blobs {
        transport.write_object(&channel, &blob.frame)?;
    }
    for frame in &checkpoint.frames {
        transport.write_object(&channel, frame)?;
    }
    lock_session(inner)?.with_vault_mut(now, |vault| vault.commit_sync_checkpoint(&checkpoint))?;
    transport.quantize(&channel)?;
    let settings = AutoSyncSettings {
        enabled: enable_auto_sync,
        sync_dir: Some(sync_dir.clone()),
    };
    store_auto_sync_settings(&inner.state_dir, &settings)?;
    if let Ok(mut current) = inner.auto_sync.lock() {
        *current = settings;
    }
    if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(DaemonResponse::CloudSyncInitialized {
        sync_dir,
        blind_channel_id: channel,
    })
}

fn rotate_recovery_kit(
    inner: &Arc<ServerInner>,
    current: &FactorCredentials,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    validate_master_password(&current.master_password)?;
    let sync_dir = inner
        .auto_sync
        .lock()
        .map_err(|_| VaultError::Crypto("auto-sync settings are unavailable"))?
        .sync_dir
        .clone()
        .ok_or(VaultError::Crypto(
            "configure a sync directory before recovery rotation",
        ))?;
    let sync_dir = validate_sync_directory(inner, &sync_dir, now)?;
    let verified = verify_human_credentials_for_security_op(inner, current, now)?;
    let slot_id = verified.slot.slot_id;
    let prepared = verified.prepared;
    let old_channel = lock_session(inner)?.with_vault(now, Vault::sync_channel_id_hex)?;
    let profile = sync_bootstrap_profile(inner);
    let rotation = lock_session(inner)?.with_vault_mut(now, |vault| {
        vault.rotate_recovery_kit(prepared.factors(Some(slot_id))?, profile)
    })?;
    let new_channel = lock_session(inner)?.with_vault(now, Vault::sync_channel_id_hex)?;
    let transport = BlindSyncPool::new(sync_dir.clone())?;
    if let Some(capsule) = &rotation.capsule {
        transport.write_object(&new_channel, capsule)?;
    }
    let checkpoint =
        lock_session(inner)?.with_vault_mut(now, |vault| vault.export_sync_checkpoint(&[]))?;
    for blob in &checkpoint.blobs {
        transport.write_object(&new_channel, &blob.frame)?;
    }
    for frame in &checkpoint.frames {
        transport.write_object(&new_channel, frame)?;
    }
    lock_session(inner)?.with_vault_mut(now, |vault| vault.commit_sync_checkpoint(&checkpoint))?;
    transport.quantize(&new_channel)?;
    if old_channel != new_channel {
        transport.purge_channel(&old_channel)?;
    }
    Ok(DaemonResponse::RecoveryKitRotated {
        qr: recovery_qr_view(&rotation.recovery_qr),
    })
}

fn validate_bootstrap_paths(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    target: &Path,
) -> Result<(PathBuf, PathBuf), VaultError> {
    let root = resolve_path_preserving_leaf(sync_dir)?;
    let metadata = fs::symlink_metadata(&root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(VaultError::Crypto("sync root must be a real directory"));
    }
    let root = fs::canonicalize(root)?;
    let target = resolve_path_preserving_leaf(target)?;
    validate_parent_directory(&target)?;
    if target.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("vault path already exists"));
    }
    let state = resolve_path_preserving_leaf(&inner.state_dir)?;
    let runtime = resolve_path_preserving_leaf(&inner.runtime_dir)?;
    if target.starts_with(&state)
        || target.starts_with(&runtime)
        || target.starts_with(&root)
        || root.starts_with(&state)
        || root.starts_with(&runtime)
    {
        return Err(VaultError::Crypto(
            "bootstrap paths overlap protected daemon state",
        ));
    }
    Ok((root, target))
}

fn bootstrap_keyfile_path(
    inner: &ServerInner,
    target: &Path,
    requested: Option<&PathBuf>,
    sync_dir: &Path,
) -> Result<PathBuf, VaultError> {
    let state_dir = resolve_path_preserving_leaf(&inner.state_dir)?;
    let path = if let Some(requested) = requested {
        resolve_path_preserving_leaf(requested)?
    } else if target.starts_with(&state_dir) {
        target.with_extension("key")
    } else {
        let stem = target
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|stem| !stem.is_empty())
            .ok_or(VaultError::InvalidKeyfile("invalid vault filename".into()))?;
        state_dir.join(format!("{stem}.key"))
    };
    validate_parent_directory(&path)?;
    if path.symlink_metadata().is_ok()
        || path == target
        || path.starts_with(sync_dir)
        || path.starts_with(resolve_path_preserving_leaf(&inner.runtime_dir)?)
        || path.starts_with(resolve_path_preserving_leaf(&keychain_directory(
            &inner.state_dir,
        ))?)
        || path.starts_with(resolve_path_preserving_leaf(
            &crate::biometrics::biometric_directory(&inner.state_dir),
        )?)
        || path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_none_or(|extension| !extension.eq_ignore_ascii_case("key"))
    {
        return Err(VaultError::InvalidKeyfile(
            "bootstrap requires a new, isolated .key path".into(),
        ));
    }
    Ok(path)
}

struct BootstrapSyncOptions<'a> {
    sync_dir: &'a Path,
    target_vault_path: &'a Path,
    recovery_qr_code: &'a SensitiveString,
    master_password: &'a SensitiveString,
    remember_in_keychain: bool,
    keyfile_path: Option<&'a PathBuf>,
    enroll_biometric_requested: bool,
    enable_auto_sync: bool,
}

fn bootstrap_vault_from_sync_dir(
    inner: &Arc<ServerInner>,
    options: BootstrapSyncOptions<'_>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let BootstrapSyncOptions {
        sync_dir,
        target_vault_path,
        recovery_qr_code,
        master_password,
        remember_in_keychain,
        keyfile_path: requested_keyfile_path,
        enroll_biometric_requested,
        enable_auto_sync,
    } = options;
    validate_master_password(master_password)?;
    if lock_session(inner)?.status(now)?.state != SessionState::ColdLocked {
        return Err(VaultError::Crypto("lock the active vault before bootstrap"));
    }
    if remember_in_keychain && !inner.keychain.is_available() {
        return Err(VaultError::InvalidKeyfile(
            "system keychain is unavailable".into(),
        ));
    }
    let (sync_dir, target) = validate_bootstrap_paths(inner, sync_dir, target_vault_path)?;
    let keyfile_path = bootstrap_keyfile_path(inner, &target, requested_keyfile_path, &sync_dir)?;
    let transport = BlindSyncPool::new(sync_dir.clone())?;
    let recovery_seed = open_recovery_qr(recovery_qr_code.as_str())?;
    let channel = SyncChannelSecrets::from_recovery_seed(recovery_seed.expose())?;
    let capsule = transport.read_capsule(&channel.sync_root_key)?;
    let profile = sync_bootstrap_profile(inner);
    let params = fresh_kdf_params(inner)?;
    let generated_material = generate_keyfile_bytes()?;
    let generated_factor =
        coyote_vault_core::keyfile::derive_keyfile_slices_factor(&[generated_material.as_bytes()])?;
    let mut vault = Vault::create_from_bootstrap_capsule_with_profile(
        &target,
        master_password.as_str().as_bytes(),
        &recovery_seed,
        &capsule,
        coyote_vault_core::storage::BootstrapOptions {
            kdf_params: params,
            keyfile_factor: &generated_factor,
            profile,
        },
    )?;
    let state = vault.sync_state()?;
    let channel = state
        .channel
        .as_ref()
        .ok_or(VaultError::AuthenticationFailed)?;
    let frames = transport.personal_frames(channel)?;
    let blobs = BTreeMap::new();
    vault.merge_sync_frames(&frames, &blobs)?;
    let pending = vault.sync_pending_blob_ids()?;
    let blobs = transport.read_blobs(&channel.blind_channel_id_hex()?, &pending)?;
    vault.retry_pending_files(&blobs)?;
    let imported_items = vault.list_summaries()?.len();
    let imported_files = vault.list_files()?.len();
    let slot_id = vault.unlocked_via_slot_id();
    let enrollment_result = (|| {
        if remember_in_keychain {
            inner
                .keychain
                .store_slot_key(&slot_id, generated_material.as_str())?;
        } else {
            write_new_private_file(&keyfile_path, generated_material.as_bytes())?;
        }
        Ok(())
    })();
    if let Err(error) = enrollment_result {
        let _ = zero_wipe_and_remove_file(&target);
        let _ = zero_wipe_and_remove_file(&keyfile_path);
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = target.as_os_str().to_os_string();
            sidecar.push(suffix);
            let _ = zero_wipe_and_remove_file(&PathBuf::from(sidecar));
        }
        return Err(error);
    }
    let active_paths = if remember_in_keychain {
        Vec::new()
    } else {
        vec![keyfile_path.clone()]
    };
    let password = SecretString::from(master_password.as_str().to_owned());
    lock_session(inner)?.adopt_vault(
        vault,
        target.clone(),
        password,
        Some(generated_factor),
        active_paths,
        None,
        None,
        now,
    )?;
    let mut biometric_enrolled = false;
    if enroll_biometric_requested {
        let current = FactorCredentials {
            master_password: SensitiveString::new(master_password.as_str()),
            keyfile_paths: if remember_in_keychain {
                Vec::new()
            } else {
                vec![keyfile_path.clone()]
            },
            default_keyfile_path: None,
            use_yubikey: false,
            yubikey_serial: None,
            fido2_pin: None,
        };
        biometric_enrolled = enroll_biometric(
            inner,
            "This device",
            &current,
            None,
            false,
            None,
            &None,
            now,
        )
        .is_ok();
    }
    let settings = AutoSyncSettings {
        enabled: enable_auto_sync,
        sync_dir: Some(sync_dir),
    };
    store_auto_sync_settings(&inner.state_dir, &settings)?;
    if let Ok(mut current) = inner.auto_sync.lock() {
        *current = settings;
    }
    inner.outbound_dirty.store(false, Ordering::SeqCst);
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(DaemonResponse::VaultBootstrappedFromSync {
        vault_path: target,
        imported_items,
        imported_files,
        used_keychain: remember_in_keychain,
        keyfile_path: (!remember_in_keychain).then_some(keyfile_path),
        biometric_enrolled,
    })
}

fn sync_shared_pool(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    folder_id: Uuid,
    background: bool,
    mut observed: Option<&mut ObservedPeers>,
    push: bool,
) -> Result<SyncReportView, VaultError> {
    let now = Instant::now();
    let transport = BlindSyncPool::new(sync_dir.to_path_buf())?;
    let (channel, discovery) = sync_read(inner, now, background, |vault| {
        Ok((
            vault.shared_folder_sync_channel_id(&folder_id)?.to_hex(),
            vault.shared_folder_discovery_key(&folder_id)?,
        ))
    })?;
    let incoming = if let Some(observed) = observed.as_deref_mut() {
        transport.stable_shared_frames(&channel, &discovery, &folder_id, observed)?
    } else {
        transport
            .shared_frames(&channel, &discovery, &folder_id)?
            .into_iter()
            .map(|frame| (frame, PathBuf::new()))
            .collect()
    };
    let paths = incoming
        .iter()
        .map(|(frame, path)| (frame.id, path.clone()))
        .collect::<BTreeMap<_, _>>();
    let frames = incoming
        .into_iter()
        .map(|(frame, _)| frame)
        .collect::<Vec<_>>();
    let objects = match coyote_vault_core::sync::open_shared_folder_objects(
        &discovery, &folder_id, &frames,
    ) {
        Ok(objects) => objects,
        Err(_) => {
            return Ok(SyncReportView {
                skipped_invalid: 1,
                ..SyncReportView::default()
            });
        }
    };
    let mut total = SyncReportView::default();
    let mut objects = objects;
    objects.sort_by_key(|object| {
        (
            object.bundle.recipient_grants.is_empty(),
            object.bundle.key_epoch,
        )
    });
    let local_epoch = sync_read(inner, now, background, |vault| {
        vault
            .shared_folder_record(&folder_id)?
            .shared_folder
            .as_ref()
            .map(|metadata| metadata.key_epoch)
            .ok_or(VaultError::AuthenticationFailed)
    })?;
    let mut merged_groups = Vec::new();
    for object in objects {
        if object.bundle.key_epoch < local_epoch {
            continue;
        }
        let result = sync_write(inner, now, background, |vault| {
            Ok(vault.merge_shared_folder_bundle(&object.bundle))
        })?;
        match result {
            Ok(report) => {
                accumulate_sync_report(&mut total, report);
                for id in &object.object_ids {
                    if let Some(path) = paths.get(id)
                        && !path.as_os_str().is_empty()
                        && let Some(observed) = observed.as_deref_mut()
                    {
                        transport.mark_object_observed(observed, Some(folder_id), path);
                    }
                }
                if object.object_ids.iter().any(|id| {
                    paths
                        .get(id)
                        .is_some_and(|path| !path.as_os_str().is_empty())
                }) {
                    merged_groups.push((
                        object.object_ids,
                        object.bundle.recipient_grants.is_empty(),
                        object.bundle.key_epoch,
                    ));
                }
            }
            Err(VaultError::AuthenticationFailed) => {}
            Err(error) if is_invalid_peer_bundle_error(&error) => {
                total.skipped_invalid = total.skipped_invalid.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
    if total.inserted > 0 || total.merged > 0 {
        inner.vault_generation.fetch_add(1, Ordering::SeqCst);
        if !push && let Ok(mut dirty) = inner.dirty_shared_folders.lock() {
            dirty.insert(folder_id);
        }
    }
    if push {
        let bundle = sync_read(inner, now, background, |vault| {
            vault.export_shared_folder_bundle(&folder_id)
        })?;
        let group_id = coyote_vault_core::sync::random_object_id()?;
        let frames = coyote_vault_core::sync::seal_shared_folder_objects(
            &discovery, &group_id, &bundle, true,
        )?;
        for frame in &frames {
            transport.write_object(&channel, frame)?;
        }
        for (ids, was_grantless, merged_epoch) in merged_groups {
            if !bundle.recipient_grants.is_empty()
                || (was_grantless && merged_epoch <= bundle.key_epoch)
            {
                let _ = transport.delete_objects(&channel, &ids)?;
            }
        }
        transport.quantize(&channel)?;
        if let Some(observed) = observed {
            for frame in frames {
                let path = transport.channel_path(&channel)?.join(format!(
                    "{}.bin",
                    coyote_vault_core::sync::hex_lower(&frame.id)
                ));
                if let Ok(metadata) = fs::symlink_metadata(&path) {
                    observed.insert(
                        (Some(folder_id), path),
                        (metadata.len(), metadata.modified().ok(), true),
                    );
                }
            }
        }
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(total)
}

fn flush_sync_capsule(
    inner: &Arc<ServerInner>,
    now: Instant,
    background: bool,
) -> Result<bool, VaultError> {
    let Some(sync_dir) = inner
        .auto_sync
        .lock()
        .ok()
        .and_then(|settings| settings.sync_dir.clone())
    else {
        return Ok(false);
    };
    let pending = sync_read(inner, now, background, Vault::pending_sync_capsule)?;
    if pending.is_none() {
        return Ok(false);
    }
    let transport = BlindSyncPool::new(sync_dir)?;
    let _ = compact_pool(inner, &transport, background, None)?;
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(true)
}

fn accumulate_binary_report(total: &mut CloudSyncMergeReport, report: CloudSyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
    total.imported_files = total.imported_files.saturating_add(report.imported_files);
    total.pending_files = total.pending_files.saturating_add(report.pending_files);
    total.applied_frames = total.applied_frames.saturating_add(report.applied_frames);
}

fn binary_report_view(report: &CloudSyncMergeReport) -> SyncReportView {
    SyncReportView {
        inserted: report.inserted,
        merged: report.merged,
        unchanged: report.unchanged,
        skipped_invalid: 0,
    }
}

fn sync_pool(
    inner: &Arc<ServerInner>,
    sync_dir: &Path,
    background: bool,
    observed: Option<&mut ObservedPeers>,
) -> Result<SyncReportView, VaultError> {
    let now = Instant::now();
    flush_sync_capsule(inner, now, background)?;
    let transport = BlindSyncPool::new(sync_dir.to_path_buf())?;
    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let (channel_id, applied, channel) = sync_read(inner, now, background, |vault| {
        let state = vault.sync_state()?;
        let channel = state
            .channel
            .clone()
            .ok_or(VaultError::Crypto("cloud sync has not been initialized"))?;
        Ok((
            channel.blind_channel_id_hex()?,
            state.applied_op_ids.clone(),
            channel,
        ))
    })?;
    let pending = sync_read(inner, now, background, Vault::sync_pending_blob_ids)?;
    let blob_frames = transport.read_blobs(&channel_id, &pending)?;
    let incoming = if let Some(observed) = observed {
        transport
            .stable_personal_frames(&channel, &applied, observed)
            .map_err(|error| sync_io_stage(error, "scan stable personal objects"))?
    } else {
        transport
            .personal_frames(&channel)
            .map_err(|error| sync_io_stage(error, "scan personal objects"))?
            .into_iter()
            .map(|frame| (frame, PathBuf::new()))
            .collect()
    };
    let valid = incoming
        .into_iter()
        .map(|(frame, _)| frame)
        .collect::<Vec<_>>();
    let mut total = sync_write(inner, now, background, |vault| {
        vault.merge_sync_frames(&valid, &blob_frames)
    })?;
    let pending = sync_read(inner, now, background, Vault::sync_pending_blob_ids)?;
    let blob_frames = transport.read_blobs(&channel_id, &pending)?;
    let has_empty_pending = sync_read(inner, now, background, |vault| {
        Ok(vault
            .sync_state()?
            .pending_file_manifests
            .values()
            .any(|manifest| manifest.total_size == 0))
    })?;
    if !blob_frames.is_empty() || has_empty_pending {
        let retried = sync_write(inner, now, background, |vault| {
            vault.retry_pending_files(&blob_frames)
        })?;
        accumulate_binary_report(&mut total, retried);
    }
    if total.inserted > 0 || total.merged > 0 {
        inner.vault_generation.fetch_add(1, Ordering::SeqCst);
    }
    if !background || inner.outbound_dirty.load(Ordering::SeqCst) {
        let export = sync_write(inner, now, background, Vault::export_sync_delta)?;
        if let Some(export) = export {
            for blob in &export.blobs {
                transport.write_object(&channel_id, &blob.frame)?;
            }
            for frame in &export.frames {
                transport.write_object(&channel_id, frame)?;
            }
            sync_write(inner, now, background, |vault| {
                vault.commit_sync_delta(&export.token)
            })?;
        }
    }
    transport
        .quantize(&channel_id)
        .map_err(|error| sync_io_stage(error, "quantize personal sync pool"))?;
    if background && inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok(binary_report_view(&total))
}

fn sync_io_stage(error: VaultError, stage: &'static str) -> VaultError {
    match error {
        VaultError::Io(error) => VaultError::Io(std::io::Error::new(error.kind(), stage)),
        error => error,
    }
}

fn compact_pool(
    inner: &Arc<ServerInner>,
    transport: &BlindSyncPool,
    background: bool,
    prepared_capsule: Option<coyote_vault_core::sync::PendingSyncCapsule>,
) -> Result<(usize, usize), VaultError> {
    let now = Instant::now();
    let (channel, old_capsule_id, applied) = sync_read(inner, now, background, |vault| {
        let state = vault.sync_state()?;
        Ok((
            vault.sync_channel_id_hex()?,
            state.capsule_object_id,
            state.applied_op_ids.clone(),
        ))
    })?;
    let candidates = transport
        .object_ids(&channel)
        .map_err(|error| sync_io_stage(error, "enumerate compaction objects"))?
        .into_iter()
        .filter(|id| *id != old_capsule_id && applied.contains(id))
        .collect::<Vec<_>>();
    let existing_blobs = transport.existing_blob_ids(&channel)?;
    let generation_at_start = inner.vault_generation.load(Ordering::SeqCst);
    let (export, referenced) = sync_write(inner, now, background, |vault| {
        vault.export_sync_checkpoint_skipping_blobs(&candidates, &existing_blobs)
    })?;
    for blob in &export.blobs {
        transport.write_object(&channel, &blob.frame)?;
    }
    for frame in &export.frames {
        transport.write_object(&channel, frame)?;
    }
    sync_write(inner, now, background, |vault| {
        vault.commit_sync_checkpoint(&export)
    })?;
    let pending = match prepared_capsule {
        Some(capsule) => Some(capsule),
        None => sync_read(inner, now, background, Vault::pending_sync_capsule)?,
    };
    let mut protected = transport.object_ids(&channel)?;
    for id in &candidates {
        protected.remove(id);
    }
    protected.extend(referenced);
    protected.extend(export.token.object_ids.iter().copied());
    let compacted = transport.delete_objects(&channel, &candidates)?;
    let reclaimed =
        transport.garbage_collect_blobs(&channel, &protected, inner.sync_blob_gc_grace)?;
    if let Some(capsule) = pending {
        transport
            .rotate_capsule(&channel, &old_capsule_id, &capsule, &protected)
            .map_err(|error| sync_io_stage(error, "rotate sync capsule"))?;
        sync_write(inner, now, background, |vault| {
            vault.commit_pending_sync_capsule(&capsule)
        })?;
    } else {
        transport.quantize(&channel)?;
    }
    if inner.vault_generation.load(Ordering::SeqCst) == generation_at_start {
        inner.outbound_dirty.store(false, Ordering::SeqCst);
    }
    inner
        .last_synced_unix
        .store(current_unix_seconds()?, Ordering::SeqCst);
    Ok((compacted, reclaimed))
}

fn compact_sync_directory(
    inner: &Arc<ServerInner>,
    sync_dir: Option<&PathBuf>,
    now: Instant,
) -> Result<DaemonResponse, VaultError> {
    let configured = inner
        .auto_sync
        .lock()
        .ok()
        .and_then(|settings| settings.sync_dir.clone());
    let path = sync_dir
        .cloned()
        .or(configured)
        .ok_or(VaultError::Crypto("compact requires a sync directory"))?;
    let root = validate_sync_directory(inner, &path, now)?;
    let _ = sync_pool(inner, &root, false, None)?;
    let transport = BlindSyncPool::new(root)?;
    let capsule =
        lock_session(inner)?.with_vault(now, |vault| vault.prepare_sync_capsule_compaction())?;
    let (compacted_ops, reclaimed_blobs) = compact_pool(inner, &transport, false, Some(capsule))
        .map_err(|error| match error {
            VaultError::Io(error) => VaultError::Io(std::io::Error::new(
                error.kind(),
                "compact pool operation failed",
            )),
            error => error,
        })?;
    Ok(DaemonResponse::SyncDirectoryCompacted {
        compacted_ops,
        reclaimed_blobs,
    })
}

fn run_auto_sync(inner: &Arc<ServerInner>, observed: &mut ObservedPeers) -> Result<(), VaultError> {
    let settings = inner
        .auto_sync
        .lock()
        .map_err(|_| VaultError::Crypto("auto-sync settings are unavailable"))?
        .clone();
    if !settings.enabled {
        return Ok(());
    }
    let sync_dir = settings
        .sync_dir
        .ok_or(VaultError::Crypto("automatic sync requires a directory"))?;
    let sync_dir = validate_sync_directory(inner, &sync_dir, Instant::now())?;
    let _report = sync_pool(inner, &sync_dir, true, Some(observed))?;
    let folders =
        lock_session(inner)?.with_vault_background(Instant::now(), Vault::list_shared_folders)?;
    for folder in folders {
        let dirty = inner
            .dirty_shared_folders
            .lock()
            .map_err(|_| VaultError::Crypto("shared-folder sync state is unavailable"))?
            .remove(&folder.folder_id);
        if let Err(error) = sync_shared_pool(
            inner,
            &sync_dir,
            folder.folder_id,
            true,
            Some(observed),
            dirty,
        ) {
            if dirty && let Ok(mut pending) = inner.dirty_shared_folders.lock() {
                pending.insert(folder.folder_id);
            }
            return Err(error);
        }
    }
    Ok(())
}

fn auto_sync_loop(inner: Arc<ServerInner>) {
    let mut observed = ObservedPeers::new();
    let mut last_run = Instant::now();
    while !inner.shutdown.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(50));
        if inner.shutdown.load(Ordering::SeqCst) {
            return;
        }
        if last_run.elapsed() < Duration::from_secs(3) {
            continue;
        }
        if inner.outbound_dirty.load(Ordering::SeqCst)
            && current_millis().saturating_sub(inner.last_local_mutation_ms.load(Ordering::SeqCst))
                < 1_500
        {
            continue;
        }
        last_run = Instant::now();
        match run_auto_sync(&inner, &mut observed) {
            Ok(()) => {
                if let Ok(mut error) = inner.last_sync_error.lock() {
                    *error = None;
                }
            }
            Err(VaultError::AuthenticationFailed) => {}
            Err(error) => {
                if let Ok(mut slot) = inner.last_sync_error.lock() {
                    *slot = Some(error.to_string());
                }
            }
        }
    }
}

fn sync_read<T>(
    inner: &Arc<ServerInner>,
    now: Instant,
    background: bool,
    operation: impl FnOnce(&Vault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    if background {
        lock_session(inner)?.with_vault_background(now, operation)
    } else {
        lock_session(inner)?.with_vault(now, operation)
    }
}

fn sync_write<T>(
    inner: &Arc<ServerInner>,
    now: Instant,
    background: bool,
    operation: impl FnOnce(&mut Vault) -> Result<T, VaultError>,
) -> Result<T, VaultError> {
    if background {
        lock_session(inner)?.with_vault_mut_background(now, operation)
    } else {
        lock_session(inner)?.with_vault_mut(now, operation)
    }
}

fn accumulate_sync_report(total: &mut SyncReportView, report: SyncMergeReport) {
    total.inserted = total.inserted.saturating_add(report.inserted);
    total.merged = total.merged.saturating_add(report.merged);
    total.unchanged = total.unchanged.saturating_add(report.unchanged);
}

fn fresh_kdf_params(inner: &ServerInner) -> Result<KdfParams, VaultError> {
    let template = &inner.kdf_params;
    KdfParams::with_costs(template.m_cost_kib, template.t_cost, template.p_cost)
}

fn derive_optional_keyfiles(paths: &[PathBuf]) -> Result<Option<LockedKey>, VaultError> {
    if paths.is_empty() {
        return Ok(None);
    }
    let paths: Vec<&Path> = paths.iter().map(PathBuf::as_path).collect();
    derive_keyfiles_factor(&paths).map(Some)
}

fn lock_session(
    inner: &Arc<ServerInner>,
) -> Result<std::sync::MutexGuard<'_, Session>, VaultError> {
    let guard = inner
        .session
        .lock()
        .map_err(|_| VaultError::AuthenticationFailed)?;
    if inner.shutdown.load(Ordering::SeqCst) {
        return Err(VaultError::AuthenticationFailed);
    }
    Ok(guard)
}

fn error_response(error: VaultError) -> DaemonResponse {
    let kind = match error {
        VaultError::AuthenticationFailed
        | VaultError::SlotNotFound(_)
        | VaultError::ItemNotFound(_)
        | VaultError::FileNotFound(_)
        | VaultError::FolderNotFound(_) => DaemonErrorKind::Authentication,
        VaultError::InvalidSyncRecoveryKey => DaemonErrorKind::InvalidInput,
        VaultError::Io(_) | VaultError::MemoryLock(_) | VaultError::Rng => {
            DaemonErrorKind::Unavailable
        }
        VaultError::Storage(_) | VaultError::Serialization => DaemonErrorKind::Internal,
        VaultError::InvalidPublicKey
        | VaultError::Crypto(_)
        | VaultError::InvalidKeyfile(_)
        | VaultError::HardwareKey(_)
        | VaultError::LastUnlockSlot => DaemonErrorKind::InvalidInput,
    };
    DaemonResponse::Error {
        kind,
        message: error.to_string(),
    }
}

fn client_error_to_vault(error: DaemonClientError) -> VaultError {
    match error {
        DaemonClientError::Vault(error) => error,
        DaemonClientError::Remote { kind, .. } => match kind {
            DaemonErrorKind::Authentication => VaultError::AuthenticationFailed,
            DaemonErrorKind::InvalidInput => VaultError::Crypto("daemon rejected the request"),
            DaemonErrorKind::Unavailable => VaultError::Crypto("daemon operation is unavailable"),
            DaemonErrorKind::Internal => VaultError::Crypto("daemon internal operation failed"),
        },
    }
}

pub(crate) fn resolve_path_preserving_leaf(path: &Path) -> Result<PathBuf, VaultError> {
    if path.as_os_str().is_empty()
        || path
            .as_os_str()
            .to_string_lossy()
            .chars()
            .any(char::is_control)
    {
        return Err(VaultError::Crypto("invalid target path"));
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let file_name = path
        .file_name()
        .ok_or(VaultError::Crypto("invalid target filename"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent)?;
    Ok(canonical_parent.join(file_name))
}

fn validate_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    let candidate = resolve_path_preserving_leaf(path)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "input overlaps protected vault material",
        ));
    }
    validate_binary_file_input(path)?;
    validate_binary_file_input(&candidate)?;
    Ok(candidate)
}

fn validate_1pux_input(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "input overlaps protected vault material",
        ));
    }
    let candidate = resolve_path_preserving_leaf(path)?;
    for input in [path, candidate.as_path()] {
        let metadata = fs::symlink_metadata(input)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() > crate::import_1pux::MAX_1PUX_ARCHIVE_BYTES as u64
        {
            return Err(VaultError::Crypto("invalid 1PUX input file"));
        }
    }
    if candidate
        .extension()
        .and_then(|extension| extension.to_str())
        .is_none_or(|extension| !extension.eq_ignore_ascii_case("1pux"))
    {
        return Err(VaultError::Crypto("input must be a .1pux file"));
    }
    Ok(candidate)
}

fn validate_new_output(
    inner: &Arc<ServerInner>,
    path: &Path,
    now: Instant,
) -> Result<PathBuf, VaultError> {
    let (vault_path, active_keyfiles) = lock_session(inner)?.protected_paths(now)?;
    if is_protected_path(inner, &vault_path, &active_keyfiles, path)? {
        return Err(VaultError::Crypto(
            "output overlaps protected vault material",
        ));
    }
    let candidate = resolve_path_preserving_leaf(path)?;
    if candidate.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    validate_new_output_path(path)?;
    reject_protected_extension(
        &candidate,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "kdbx",
            "auth",
            "sock",
        ],
    )?;
    Ok(candidate)
}

fn is_protected_path(
    inner: &ServerInner,
    vault_path: &Path,
    active_keyfiles: &[PathBuf],
    candidate_raw: &Path,
) -> Result<bool, VaultError> {
    let candidate = resolve_path_preserving_leaf(candidate_raw)?;
    let resolved_vault = resolve_path_preserving_leaf(vault_path)?;
    let resolved_bio =
        resolve_path_preserving_leaf(&crate::biometrics::biometric_directory(&inner.state_dir))?;
    let resolved_runtime = resolve_path_preserving_leaf(&inner.runtime_dir)?;
    let resolved_keychain = resolve_path_preserving_leaf(&keychain_directory(&inner.state_dir))?;
    let resolved_default_key = resolve_path_preserving_leaf(&inner.state_dir.join("coyote.key"))?;
    let resolved_desktop_prefs =
        resolve_path_preserving_leaf(&inner.state_dir.join("desktop-prefs.json"))?;
    let resolved_auto_sync = resolve_path_preserving_leaf(&inner.state_dir.join("auto-sync.json"))?;
    let resolved_vault_sibling_key = resolved_vault.parent().map(|dir| dir.join("coyote.key"));
    let vault_sidecars = ["-wal", "-shm", "-journal"]
        .iter()
        .map(|suffix| {
            let mut path = resolved_vault.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        })
        .collect::<Vec<_>>();
    if candidate == resolved_vault
        || vault_sidecars.contains(&candidate)
        || candidate == resolved_default_key
        || candidate == resolved_desktop_prefs
        || candidate == resolved_auto_sync
        || resolved_vault_sibling_key
            .as_ref()
            .is_some_and(|path| candidate == *path)
        || candidate.starts_with(&resolved_bio)
        || candidate.starts_with(&resolved_keychain)
        || candidate.starts_with(&resolved_runtime)
    {
        return Ok(true);
    }
    for keyfile in active_keyfiles {
        if candidate == resolve_path_preserving_leaf(keyfile)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn validate_binary_file_input(path: &Path) -> Result<(), VaultError> {
    reject_protected_extension(
        path,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "auth",
            "sock",
        ],
    )
}

fn validate_new_output_path(path: &Path) -> Result<(), VaultError> {
    validate_parent_directory(path)?;
    if path.symlink_metadata().is_ok() {
        return Err(VaultError::Crypto("refusing to overwrite an existing path"));
    }
    reject_protected_extension(
        path,
        &[
            "vault",
            "vault-wal",
            "vault-shm",
            "vault-journal",
            "key",
            "bio",
            "dpapi",
            "kdbx",
            "auth",
            "sock",
        ],
    )
}

fn reject_protected_extension(path: &Path, protected: &[&str]) -> Result<(), VaultError> {
    if path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|extension| {
            protected
                .iter()
                .any(|protected| extension.eq_ignore_ascii_case(protected))
        })
    {
        return Err(VaultError::Crypto("path uses a protected file extension"));
    }
    Ok(())
}

pub(crate) fn validate_parent_directory(path: &Path) -> Result<(), VaultError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !fs::metadata(parent).is_ok_and(|metadata| metadata.is_dir())
    {
        return Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "parent directory is unavailable",
        )));
    }
    Ok(())
}

fn read_file_bounded(path: &Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let pre_metadata = fs::symlink_metadata(path)?;
    if pre_metadata.file_type().is_symlink()
        || !pre_metadata.is_file()
        || pre_metadata.len() > maximum
    {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    let file = fs::File::open(path)?;
    let post_metadata = file.metadata()?;
    if !post_metadata.is_file() || post_metadata.len() > maximum {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_metadata.dev() != post_metadata.dev() || pre_metadata.ino() != post_metadata.ino() {
            return Err(VaultError::Crypto("input file changed during bounded read"));
        }
    }
    let capacity = usize::try_from(post_metadata.len()).map_err(|_| VaultError::Serialization)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        return Err(VaultError::Crypto("input exceeds the file size boundary"));
    }
    Ok(bytes)
}

fn read_json_bounded<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, VaultError> {
    let bytes = read_file_bounded(path, MAX_INPUT_FILE_BYTES)?;
    serde_json::from_slice(&bytes).map_err(|_| VaultError::AuthenticationFailed)
}

fn write_json_new<T: Serialize>(path: &Path, value: &T) -> Result<(), VaultError> {
    let mut serialized =
        Zeroizing::new(serde_json::to_vec_pretty(value).map_err(|_| VaultError::Serialization)?);
    serialized.push(b'\n');
    write_new_private_file(path, &serialized)
}

pub(crate) fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn random_uuid() -> Result<Uuid, VaultError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| VaultError::Rng)?;
    Ok(uuid::Builder::from_random_bytes(bytes).into_uuid())
}

fn current_unix_seconds() -> Result<i64, VaultError> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| VaultError::Crypto("system clock is before the Unix epoch"))?
        .as_secs();
    i64::try_from(seconds).map_err(|_| VaultError::Crypto("system timestamp exceeds range"))
}

use serde::Serialize;
