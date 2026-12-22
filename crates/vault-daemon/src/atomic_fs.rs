// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! One well-tested primitive for atomically replacing a small private file.
//!
//! Every "write temp file, then swap it into place" path in Coyote (profile registry, distress
//! enrollment, keychain fallback files, device `.key` files, desktop preferences) goes through
//! [`replace_file`], so the behaviour is identical on every platform:
//!
//! - On Unix, `rename(2)` atomically replaces the destination.
//! - On Windows, Rust's `fs::rename` replaces an existing destination as well (it uses
//!   `FILE_RENAME_FLAG_REPLACE_IF_EXISTS` / `MOVEFILE_REPLACE_EXISTING`). Earlier code deleted the
//!   destination *before* renaming, which opened a window where a crash or power loss left **no**
//!   file at all (for a device `.key`, that means a lost unlock factor). This helper never deletes
//!   first.
//! - Windows can briefly refuse the rename with a sharing violation while an antivirus or indexer
//!   holds the destination open; those transient errors are retried for up to ~500 ms.

use std::{fs, io, path::Path, thread, time::Duration};

/// Atomically moves `temporary` over `destination`, replacing any existing file in one step.
///
/// The caller owns cleanup of `temporary` if this returns an error.
pub fn replace_file(temporary: &Path, destination: &Path) -> io::Result<()> {
    let attempts = if cfg!(windows) { 20 } else { 1 };
    let mut attempt = 0;
    loop {
        match fs::rename(temporary, destination) {
            Err(error) if is_transient_sharing_error(&error) && attempt + 1 < attempts => {
                attempt += 1;
                thread::sleep(Duration::from_millis(25));
            }
            result => return result,
        }
    }
}

/// `ERROR_ACCESS_DENIED` (5) or `ERROR_SHARING_VIOLATION` (32) on Windows; never on Unix.
fn is_transient_sharing_error(error: &io::Error) -> bool {
    cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32))
}

#[cfg(test)]
mod tests {
    use super::replace_file;

    #[test]
    fn replace_file_swaps_contents_and_never_leaves_destination_missing() {
        let directory =
            std::env::temp_dir().join(format!("coyote-atomic-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        let destination = directory.join("target.json");
        let temporary = directory.join(".target.tmp");
        std::fs::write(&destination, b"old").unwrap();
        std::fs::write(&temporary, b"new").unwrap();
        replace_file(&temporary, &destination).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), b"new");
        assert!(!temporary.exists());
        // Replacing into a path that does not exist yet also works.
        let fresh = directory.join("fresh.json");
        std::fs::write(&temporary, b"first").unwrap();
        replace_file(&temporary, &fresh).unwrap();
        assert_eq!(std::fs::read(&fresh).unwrap(), b"first");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
