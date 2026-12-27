// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Deterministic Rust-API fault-injection hooks and KDF counters for adversarial tests.
//!
//! These hooks are never wired to environment variables, CLI flags, config files, or IPC commands
//! in production binaries; they can only be configured directly in Rust test code and are scoped
//! to explicit target database paths so concurrent tests remain isolated.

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

struct FailpointRule {
    id: u64,
    target_path: Option<PathBuf>,
    point: CoreFailpoint,
    action: FailpointAction,
    remaining_once: bool,
}

static NEXT_RULE_ID: AtomicU64 = AtomicU64::new(1);
static GLOBAL_ARGON2_EVALS: AtomicUsize = AtomicUsize::new(0);
static RULES: OnceLock<Mutex<Vec<FailpointRule>>> = OnceLock::new();

thread_local! {
    static THREAD_ARGON2_EVALS: Cell<usize> = const { Cell::new(0) };
}

fn rules_lock() -> &'static Mutex<Vec<FailpointRule>> {
    RULES.get_or_init(|| Mutex::new(Vec::new()))
}

fn paths_match(rule_target: &Path, candidate: &Path) -> bool {
    if rule_target == candidate {
        return true;
    }
    match (
        std::fs::canonicalize(rule_target),
        std::fs::canonicalize(candidate),
    ) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

/// RAII handle that unregisters an installed failpoint rule on [`Drop`].
pub struct FailpointGuard {
    id: u64,
}

impl Drop for FailpointGuard {
    fn drop(&mut self) {
        let mut guard = rules_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.retain(|rule| rule.id != self.id);
    }
}

/// Installs a deterministic failpoint rule scoped to `target_path` (or process-wide when `None`).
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

/// Returns `true` without consuming any one-shot rule if a failpoint is armed for `(db_path, point)`.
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

/// Evaluates any installed failpoint rule matching `(db_path, point)`.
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

/// Records one Argon2id invocation on both the current thread and the global counter.
pub fn record_argon2_evaluation() {
    GLOBAL_ARGON2_EVALS.fetch_add(1, Ordering::Relaxed);
    THREAD_ARGON2_EVALS.with(|count| {
        count.set(count.get().saturating_add(1));
    });
}

/// Returns the cumulative number of Argon2id evaluations executed on the current OS thread.
pub fn thread_argon2_evaluations() -> usize {
    THREAD_ARGON2_EVALS.with(Cell::get)
}

/// Returns the cumulative number of Argon2id evaluations executed across the process.
pub fn global_argon2_evaluations() -> usize {
    GLOBAL_ARGON2_EVALS.load(Ordering::Relaxed)
}
