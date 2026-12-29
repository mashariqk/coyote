// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic Rust-API fault-injection hooks and Argon2id KDF counters for adversarial tests.
//!
//! Provides programmatic failure boundaries ([`CoreFailpoint`]) around SQLite transaction commits
//! and WAL truncation checkpoints so crash-durability tests can inject synthetic I/O errors or
//! synchronization callbacks ([`FailpointAction`]) and verify atomic rollback and cache-index
//! consistency. Each rule returns an RAII [`FailpointGuard`] and can be scoped to a specific
//! canonicalized SQLite database path so concurrent test threads never interfere with one another.
//!
//! Also tracks per-thread and process-wide Argon2id evaluations ([`thread_argon2_evaluations`] and
//! [`global_argon2_evaluations`]) so timing-parity and anti-enumeration tests can assert exact KDF
//! invocation counts across normal unlock, Emergency Distress PIN verification, and invalid slot
//! attempts. These hooks are strictly Rust-API constructs and are never wired to CLI flags,
//! configuration files, environment state, or IPC messages.

use std::{
    cell::Cell,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

use crate::VaultError;

/// Named storage lifecycle boundaries covered by deterministic fault-injection tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreFailpoint {
    /// Immediately prior to `Transaction::commit()`.
    BeforeSqliteCommit,
    /// Immediately after `Transaction::commit()` succeeds, prior to in-memory index refresh.
    AfterSqliteCommit,
    /// At the start of `PRAGMA wal_checkpoint(TRUNCATE)`.
    WalCheckpoint,
    /// Immediately after sealing an outbound delta batch (with `Session` unlocked) before `.bin` writes.
    BeforeSyncPoolWrite,
    /// Immediately before [`crate::storage::Vault::recovery_seed`] unwraps `SlotsManifest.recovery_seed`.
    BeforeRecoverySeedUnwrap,
    /// Immediately after `archive_worker` finishes parsing an archive while `Session` is unlocked.
    AfterArchiveWorkerParse,
}

/// Fault behavior executed when a matching [`CoreFailpoint`] fires.
#[derive(Clone)]
pub enum FailpointAction {
    /// Returns a synthetic `io::Error` once and then disarms itself.
    IoErrorOnce(&'static str),
    /// Returns a synthetic `io::Error` on every matching call until removed.
    IoErrorAlways(&'static str),
    /// Invokes a custom Rust test closure (for example, barriers or child-process `abort()`).
    Custom(Arc<dyn Fn() -> Result<(), VaultError> + Send + Sync>),
}

/// Internal registry entry pairing a unique rule identifier with its path filter and fault action.
struct FailpointRule {
    id: u64,
    target_path: Option<PathBuf>,
    point: CoreFailpoint,
    action: FailpointAction,
    remaining_once: bool,
}

/// Registry entry binding a unique guard ID and `.vault` database path to an atomic decrypt counter.
type DbDecryptCounterEntry = (u64, PathBuf, Arc<AtomicUsize>);
/// Registry entry binding a unique guard ID and `.vault` database path to an atomic `vault_blocks` read counter.
type DbBlockReadCounterEntry = (u64, PathBuf, Arc<AtomicUsize>);
/// Registry entry binding a unique guard ID and `.vault` database path to an atomic `vault_header` manifest-BLOB read counter.
type DbHeaderBlobReadCounterEntry = (u64, PathBuf, Arc<AtomicUsize>);

static NEXT_RULE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_ARGON2_EVALS: AtomicUsize = AtomicUsize::new(0);
static GLOBAL_RECORD_DECRYPTS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_DB_DECRYPT_COUNTERS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_DB_BLOCK_READ_COUNTERS: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_DB_HEADER_BLOB_READ_COUNTERS: AtomicUsize = AtomicUsize::new(0);
static RULES: OnceLock<Mutex<Vec<FailpointRule>>> = OnceLock::new();
static DB_DECRYPT_COUNTERS: OnceLock<Mutex<Vec<DbDecryptCounterEntry>>> = OnceLock::new();
static DB_BLOCK_READ_COUNTERS: OnceLock<Mutex<Vec<DbBlockReadCounterEntry>>> = OnceLock::new();
static DB_HEADER_BLOB_READ_COUNTERS: OnceLock<Mutex<Vec<DbHeaderBlobReadCounterEntry>>> =
    OnceLock::new();

thread_local! {
    static THREAD_ARGON2_EVALS: Cell<usize> = const { Cell::new(0) };
    static THREAD_RECORD_DECRYPTS: Cell<usize> = const { Cell::new(0) };
}

/// Lazily initializes and returns a reference to the process-wide failpoint rule registry mutex.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a `'static` reference to the [`Mutex`] protecting the active `FailpointRule` list.
fn rules_lock() -> &'static Mutex<Vec<FailpointRule>> {
    RULES.get_or_init(|| Mutex::new(Vec::new()))
}

/// Canonicalizes `path` directly when it exists on disk, or canonicalizes its existing parent
/// directory and re-attaches `path.file_name()` when `path` has not been created yet.
///
/// # Arguments
///
/// * `path` - Candidate file or directory path to normalize.
///
/// # Returns
///
/// Returns `Some(PathBuf)` with canonicalized ancestor components when `path` or its parent
/// exists on disk, or `None` otherwise.
fn canonicalize_or_parent(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let canon_parent = std::fs::canonicalize(path.parent()?).ok()?;
    Some(match path.file_name() {
        Some(name) => canon_parent.join(name),
        None => canon_parent,
    })
}

/// Compares a failpoint rule's target file or directory path against a candidate SQLite database
/// path, falling back to symmetric filesystem and parent-directory canonicalization so symlinked
/// temporary directories (such as `/var` vs `/private/var` on macOS) match reliably even before
/// either path is created on disk.
///
/// # Arguments
///
/// * `rule_target` - Target database file or parent directory path configured when the rule was installed.
/// * `candidate` - Database path currently reaching a [`CoreFailpoint`] boundary.
///
/// # Returns
///
/// Returns `true` if `candidate` equals or resides under `rule_target` verbatim or after
/// [`canonicalize_or_parent`], and `false` otherwise.
fn paths_match(rule_target: &Path, candidate: &Path) -> bool {
    if rule_target == candidate || candidate.starts_with(rule_target) {
        return true;
    }
    match (
        canonicalize_or_parent(rule_target),
        canonicalize_or_parent(candidate),
    ) {
        (Some(left), Some(right)) => left == right || right.starts_with(&left),
        _ => false,
    }
}

/// RAII handle that unregisters an installed failpoint rule on [`Drop`].
pub struct FailpointGuard {
    id: u64,
}

impl Drop for FailpointGuard {
    /// Removes the associated failpoint rule from the global registry when the guard goes out of
    /// scope, recovering gracefully even if another test thread panicked while holding the mutex.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - The [`FailpointGuard`] whose rule ID is being unregistered.
    ///
    /// # Returns
    ///
    /// Returns `()` after pruning any remaining rule matching `self.id`.
    fn drop(&mut self) {
        let mut guard = rules_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|rule| rule.id != self.id);
    }
}

/// Installs a deterministic failpoint rule scoped to `target_path` (or process-wide when `None`)
/// and returns an RAII [`FailpointGuard`] that automatically removes the rule when dropped.
///
/// # Arguments
///
/// * `target_path` - Optional SQLite `.vault` path restricting the rule to one database file, or
///   `None` to match every vault database in the current process.
/// * `point` - Storage lifecycle boundary ([`CoreFailpoint`]) at which `action` should fire.
/// * `action` - Fault behavior ([`FailpointAction`]) executed when the boundary is reached.
///
/// # Returns
///
/// Returns a [`FailpointGuard`] keeping the rule active until dropped (or consumed by
/// [`FailpointAction::IoErrorOnce`]).
pub fn install_failpoint(
    target_path: Option<PathBuf>,
    point: CoreFailpoint,
    action: FailpointAction,
) -> FailpointGuard {
    let id = NEXT_RULE_ID.fetch_add(1, Ordering::Relaxed);
    let remaining_once = matches!(action, FailpointAction::IoErrorOnce(_));
    let mut guard = rules_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.push(FailpointRule {
        id,
        target_path,
        point,
        action,
        remaining_once,
    });
    FailpointGuard { id }
}

/// Checks non-destructively whether at least one active failpoint rule currently matches
/// `(db_path, point)` without firing or disarming one-shot rules.
///
/// # Arguments
///
/// * `db_path` - Path to the SQLite `.vault` database querying failpoint state.
/// * `point` - Storage lifecycle boundary ([`CoreFailpoint`]) to probe.
///
/// # Returns
///
/// Returns `true` if a matching failpoint rule is currently armed for `(db_path, point)`, or
/// `false` when no rule matches.
pub fn is_armed(db_path: &Path, point: CoreFailpoint) -> bool {
    let guard = rules_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.iter().any(|rule| {
        rule.point == point
            && rule
                .target_path
                .as_deref()
                .is_none_or(|target| paths_match(target, db_path))
    })
}

/// Evaluates the first installed failpoint rule matching `(db_path, point)`, atomically removing
/// [`FailpointAction::IoErrorOnce`] rules before executing the configured fault outside the lock.
///
/// # Arguments
///
/// * `db_path` - Path to the SQLite `.vault` database reaching the lifecycle boundary.
/// * `point` - Storage lifecycle boundary ([`CoreFailpoint`]) currently being crossed.
///
/// # Returns
///
/// Returns `Ok(())` when no rule matches or when a custom callback returns `Ok(())`, or returns
/// the injected [`VaultError`] (such as [`VaultError::Io`]) when a fault fires.
pub fn check(db_path: &Path, point: CoreFailpoint) -> Result<(), VaultError> {
    let matched_action = {
        let mut guard = rules_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let position = guard.iter().position(|rule| {
            rule.point == point
                && rule
                    .target_path
                    .as_deref()
                    .is_none_or(|target| paths_match(target, db_path))
        });
        let Some(index) = position else {
            return Ok(());
        };
        let remove = guard.get(index).is_some_and(|rule| rule.remaining_once);
        if remove {
            Some(guard.remove(index).action)
        } else {
            guard.get(index).map(|rule| rule.action.clone())
        }
    };
    match matched_action {
        None => Ok(()),
        Some(FailpointAction::IoErrorOnce(msg) | FailpointAction::IoErrorAlways(msg)) => {
            Err(VaultError::Io(io::Error::other(msg)))
        }
        Some(FailpointAction::Custom(callback)) => callback(),
    }
}

/// Increments both the process-global atomic Argon2id evaluation counter and the calling OS
/// thread's saturating thread-local Argon2id evaluation counter.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `()` after recording the KDF invocation.
pub fn record_argon2_evaluation() {
    GLOBAL_ARGON2_EVALS.fetch_add(1, Ordering::Relaxed);
    THREAD_ARGON2_EVALS.with(|count| {
        count.set(count.get().saturating_add(1));
    });
}

/// Reads the cumulative number of Argon2id KDF derivations executed on the calling OS thread.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns the saturating `usize` count of Argon2id evaluations recorded on the current thread.
pub fn thread_argon2_evaluations() -> usize {
    THREAD_ARGON2_EVALS.with(Cell::get)
}

/// Reads the cumulative number of Argon2id KDF derivations executed across all threads in the
/// current process.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns the `usize` count of Argon2id evaluations recorded globally since process startup.
pub fn global_argon2_evaluations() -> usize {
    GLOBAL_ARGON2_EVALS.load(Ordering::Relaxed)
}

/// Increments both the process-global and thread-local `vault_items` record AEAD decryption
/// counters so scale and single-decrypt regression tests can assert exact row decryption counts.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `()` after recording the record decryption attempt.
pub fn record_item_decrypt_evaluation() {
    GLOBAL_RECORD_DECRYPTS.fetch_add(1, Ordering::Relaxed);
    THREAD_RECORD_DECRYPTS.with(|count| {
        count.set(count.get().saturating_add(1));
    });
}

/// Reads the cumulative number of `vault_items` record AEAD decryptions executed on the calling OS
/// thread since startup or the last [`reset_thread_record_decrypt_evaluations`] call.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns the saturating `usize` count of record decryptions recorded on the current thread.
pub fn thread_record_decrypt_evaluations() -> usize {
    THREAD_RECORD_DECRYPTS.with(Cell::get)
}

/// Resets the calling OS thread's `vault_items` record decryption counter back to `0`.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `()` after zeroing the thread-local record decryption counter.
pub fn reset_thread_record_decrypt_evaluations() {
    THREAD_RECORD_DECRYPTS.with(|count| count.set(0));
}

/// Reads the cumulative number of `vault_items` record AEAD decryptions executed across all threads
/// in the current process since startup or the last [`reset_global_record_decrypt_evaluations`] call.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns the `usize` count of record decryptions recorded globally.
pub fn global_record_decrypt_evaluations() -> usize {
    GLOBAL_RECORD_DECRYPTS.load(Ordering::Relaxed)
}

/// Resets the process-global `vault_items` record decryption counter back to `0`.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns `()` after resetting the global atomic record decryption counter.
pub fn reset_global_record_decrypt_evaluations() {
    GLOBAL_RECORD_DECRYPTS.store(0, Ordering::Relaxed);
}

/// Lazily initializes and returns the process-wide mutex guarding per-database decrypt counters.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a `'static` reference to the [`Mutex`] protecting active [`DbDecryptCounterEntry`] items.
fn db_decrypt_counters_lock() -> &'static Mutex<Vec<DbDecryptCounterEntry>> {
    DB_DECRYPT_COUNTERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// RAII handle tracking `vault_items` record decryptions scoped strictly to one SQLite `.vault` file
/// so parallel integration tests never contaminate each other's decryption counts.
pub struct DbDecryptCounterGuard {
    id: u64,
    counter: Arc<AtomicUsize>,
}

impl DbDecryptCounterGuard {
    /// Reads the number of `vault_items` decryptions recorded against this database since installation or reset.
    ///
    /// # Arguments
    ///
    /// * `&self` - Active per-database decrypt counter guard.
    ///
    /// # Returns
    ///
    /// Returns the `usize` count of `vault_items` decryptions recorded for the target `.vault` path.
    pub fn evaluations(&self) -> usize {
        self.counter.load(Ordering::SeqCst)
    }

    /// Resets this database's `vault_items` decryption counter back to `0`.
    ///
    /// # Arguments
    ///
    /// * `&self` - Active per-database decrypt counter guard.
    ///
    /// # Returns
    ///
    /// Returns `()` after resetting the atomic counter.
    pub fn reset(&self) {
        self.counter.store(0, Ordering::SeqCst);
    }
}

impl Drop for DbDecryptCounterGuard {
    /// Unregisters the per-database decrypt counter when the guard leaves scope.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - Guard being dropped.
    ///
    /// # Returns
    ///
    /// Returns `()` after pruning `self.id` and decrementing `ACTIVE_DB_DECRYPT_COUNTERS`.
    fn drop(&mut self) {
        let mut guard = db_decrypt_counters_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.len();
        guard.retain(|(id, _, _)| *id != self.id);
        let removed = before.saturating_sub(guard.len());
        if removed > 0 {
            ACTIVE_DB_DECRYPT_COUNTERS.fetch_sub(removed, Ordering::SeqCst);
        }
    }
}

/// Installs an isolated `vault_items` decryption counter scoped strictly to `target_path`.
///
/// # Arguments
///
/// * `target_path` - Path to the `.vault` SQLite database file to monitor.
///
/// # Returns
///
/// Returns an RAII [`DbDecryptCounterGuard`] whose counter increments only for decryptions on `target_path`.
pub fn install_db_decrypt_counter(target_path: PathBuf) -> DbDecryptCounterGuard {
    let id = NEXT_RULE_ID.fetch_add(1, Ordering::Relaxed);
    let counter = Arc::new(AtomicUsize::new(0));
    let mut guard = db_decrypt_counters_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.push((id, target_path, Arc::clone(&counter)));
    ACTIVE_DB_DECRYPT_COUNTERS.fetch_add(1, Ordering::SeqCst);
    DbDecryptCounterGuard { id, counter }
}

/// Adds `count` `vault_items` decryption evaluations to any active [`DbDecryptCounterGuard`]
/// matching `conn_path`, compiling down to a single relaxed atomic zero check in production.
///
/// # Arguments
///
/// * `conn_path` - Optional SQLite connection filename (`Connection::path()`).
/// * `count` - Number of `vault_items` rows decrypted in the operation or batch.
///
/// # Returns
///
/// Returns `()` after updating any matching per-database counter.
pub fn record_db_decrypt_evaluations(conn_path: Option<&str>, count: usize) {
    if count == 0 || ACTIVE_DB_DECRYPT_COUNTERS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(raw_path) = conn_path.filter(|s| !s.is_empty()) else {
        return;
    };
    let candidate = Path::new(raw_path);
    let guard = db_decrypt_counters_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (_, target, counter) in guard.iter() {
        if paths_match(target, candidate) {
            counter.fetch_add(count, Ordering::SeqCst);
        }
    }
}

/// Lazily initializes and returns the process-wide mutex guarding per-database `vault_blocks` read counters.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a `'static` reference to the [`Mutex`] protecting active [`DbBlockReadCounterEntry`] items.
fn db_block_read_counters_lock() -> &'static Mutex<Vec<DbBlockReadCounterEntry>> {
    DB_BLOCK_READ_COUNTERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// RAII handle tracking `vault_blocks` ciphertext row `SELECT` reads scoped strictly to one SQLite
/// `.vault` file so incremental `BlocksManifest` tests run isolated from parallel tests.
pub struct DbBlockReadCounterGuard {
    id: u64,
    counter: Arc<AtomicUsize>,
}

impl DbBlockReadCounterGuard {
    /// Reads the number of `vault_blocks` rows read from SQLite on this database since installation or reset.
    ///
    /// # Arguments
    ///
    /// * `&self` - Active per-database `vault_blocks` read counter guard.
    ///
    /// # Returns
    ///
    /// Returns the `usize` count of `vault_blocks` rows read from the target `.vault` path.
    pub fn reads(&self) -> usize {
        self.counter.load(Ordering::SeqCst)
    }

    /// Resets this database's `vault_blocks` row-read counter back to `0`.
    ///
    /// # Arguments
    ///
    /// * `&self` - Active per-database `vault_blocks` read counter guard.
    ///
    /// # Returns
    ///
    /// Returns `()` after zeroing the atomic counter.
    pub fn reset(&self) {
        self.counter.store(0, Ordering::SeqCst);
    }
}

impl Drop for DbBlockReadCounterGuard {
    /// Unregisters the per-database `vault_blocks` read counter when the guard leaves scope.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - Guard being dropped.
    ///
    /// # Returns
    ///
    /// Returns `()` after pruning `self.id` and decrementing `ACTIVE_DB_BLOCK_READ_COUNTERS`.
    fn drop(&mut self) {
        let mut guard = db_block_read_counters_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.len();
        guard.retain(|(id, _, _)| *id != self.id);
        let removed = before.saturating_sub(guard.len());
        if removed > 0 {
            ACTIVE_DB_BLOCK_READ_COUNTERS.fetch_sub(removed, Ordering::SeqCst);
        }
    }
}

/// Installs an isolated `vault_blocks` row-read counter scoped strictly to `target_path`.
///
/// # Arguments
///
/// * `target_path` - Path to the `.vault` SQLite database file to monitor.
///
/// # Returns
///
/// Returns an RAII [`DbBlockReadCounterGuard`] whose counter increments only for `vault_blocks`
/// ciphertext reads on `target_path`.
pub fn install_db_block_read_counter(target_path: PathBuf) -> DbBlockReadCounterGuard {
    let id = NEXT_RULE_ID.fetch_add(1, Ordering::Relaxed);
    let counter = Arc::new(AtomicUsize::new(0));
    let mut guard = db_block_read_counters_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.push((id, target_path, Arc::clone(&counter)));
    ACTIVE_DB_BLOCK_READ_COUNTERS.fetch_add(1, Ordering::SeqCst);
    DbBlockReadCounterGuard { id, counter }
}

/// Adds `count` `vault_blocks` ciphertext row reads to any active [`DbBlockReadCounterGuard`]
/// matching `conn_path`, compiling down to a single relaxed atomic zero check in production.
///
/// # Arguments
///
/// * `conn_path` - Optional SQLite connection filename (`Connection::path()`).
/// * `count` - Number of `vault_blocks` rows fetched in the query or batch.
///
/// # Returns
///
/// Returns `()` after updating any matching per-database `vault_blocks` read counter.
pub fn record_db_block_reads(conn_path: Option<&str>, count: usize) {
    if count == 0 || ACTIVE_DB_BLOCK_READ_COUNTERS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(raw_path) = conn_path.filter(|s| !s.is_empty()) else {
        return;
    };
    let candidate = Path::new(raw_path);
    let guard = db_block_read_counters_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (_, target, counter) in guard.iter() {
        if paths_match(target, candidate) {
            counter.fetch_add(count, Ordering::SeqCst);
        }
    }
}

/// Lazily initializes and returns the process-wide mutex guarding per-database `vault_header`
/// manifest-BLOB read counters.
///
/// # Arguments
///
/// * None.
///
/// # Returns
///
/// Returns a `'static` reference to the [`Mutex`] protecting active [`DbHeaderBlobReadCounterEntry`] items.
fn db_header_blob_read_counters_lock() -> &'static Mutex<Vec<DbHeaderBlobReadCounterEntry>> {
    DB_HEADER_BLOB_READ_COUNTERS.get_or_init(|| Mutex::new(Vec::new()))
}

/// RAII handle tracking full `vault_header` `wrapped_slots_manifest` / `wrapped_blocks_manifest`
/// BLOB fetches scoped strictly to one SQLite `.vault` file so warm-cache stamp tests run isolated
/// from parallel tests.
pub struct DbHeaderBlobReadCounterGuard {
    id: u64,
    counter: Arc<AtomicUsize>,
}

impl DbHeaderBlobReadCounterGuard {
    /// Reads the number of full `vault_header` manifest-BLOB fetches on this database since
    /// installation or reset.
    ///
    /// # Arguments
    ///
    /// * `&self` - Active per-database `vault_header` BLOB read counter guard.
    ///
    /// # Returns
    ///
    /// Returns the `usize` count of full `read_header` BLOB queries against the target `.vault` path.
    pub fn reads(&self) -> usize {
        self.counter.load(Ordering::SeqCst)
    }

    /// Resets this database's `vault_header` manifest-BLOB read counter back to `0`.
    ///
    /// # Arguments
    ///
    /// * `&self` - Active per-database `vault_header` BLOB read counter guard.
    ///
    /// # Returns
    ///
    /// Returns `()` after zeroing the atomic counter.
    pub fn reset(&self) {
        self.counter.store(0, Ordering::SeqCst);
    }
}

impl Drop for DbHeaderBlobReadCounterGuard {
    /// Unregisters the per-database `vault_header` BLOB read counter when the guard leaves scope.
    ///
    /// # Arguments
    ///
    /// * `&mut self` - Guard being dropped.
    ///
    /// # Returns
    ///
    /// Returns `()` after pruning `self.id` and decrementing `ACTIVE_DB_HEADER_BLOB_READ_COUNTERS`.
    fn drop(&mut self) {
        let mut guard = db_header_blob_read_counters_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = guard.len();
        guard.retain(|(id, _, _)| *id != self.id);
        let removed = before.saturating_sub(guard.len());
        if removed > 0 {
            ACTIVE_DB_HEADER_BLOB_READ_COUNTERS.fetch_sub(removed, Ordering::SeqCst);
        }
    }
}

/// Installs an isolated `vault_header` manifest-BLOB read counter scoped strictly to `target_path`.
///
/// # Arguments
///
/// * `target_path` - Path to the `.vault` SQLite database file to monitor.
///
/// # Returns
///
/// Returns an RAII [`DbHeaderBlobReadCounterGuard`] whose counter increments only when full
/// `wrapped_slots_manifest` / `wrapped_blocks_manifest` BLOBs are read on `target_path`.
pub fn install_db_header_blob_read_counter(target_path: PathBuf) -> DbHeaderBlobReadCounterGuard {
    let id = NEXT_RULE_ID.fetch_add(1, Ordering::Relaxed);
    let counter = Arc::new(AtomicUsize::new(0));
    let mut guard = db_header_blob_read_counters_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.push((id, target_path, Arc::clone(&counter)));
    ACTIVE_DB_HEADER_BLOB_READ_COUNTERS.fetch_add(1, Ordering::SeqCst);
    DbHeaderBlobReadCounterGuard { id, counter }
}

/// Adds `count` full `vault_header` manifest-BLOB reads to any active
/// [`DbHeaderBlobReadCounterGuard`] matching `conn_path`, compiling down to a single relaxed atomic
/// zero check in production.
///
/// # Arguments
///
/// * `conn_path` - Optional SQLite connection filename (`Connection::path()`).
/// * `count` - Number of full `vault_header` BLOB queries executed.
///
/// # Returns
///
/// Returns `()` after updating any matching per-database `vault_header` BLOB read counter.
pub fn record_db_header_blob_reads(conn_path: Option<&str>, count: usize) {
    if count == 0 || ACTIVE_DB_HEADER_BLOB_READ_COUNTERS.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(raw_path) = conn_path.filter(|s| !s.is_empty()) else {
        return;
    };
    let candidate = Path::new(raw_path);
    let guard = db_header_blob_read_counters_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (_, target, counter) in guard.iter() {
        if paths_match(target, candidate) {
            counter.fetch_add(count, Ordering::SeqCst);
        }
    }
}
