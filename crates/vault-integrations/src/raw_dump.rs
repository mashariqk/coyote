// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Power-user offline HIBP raw-dump engine using positioned reads (`read_at` / `seek_read`) with
//! zero `mmap`, zero `unsafe`, a 4 KiB stack buffer, and a 64-step binary-search cap.

use std::{
    cmp::Ordering,
    fs::{self, File},
    path::{Component, Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{IntegrationError, PasswordBreachProvider};

const READ_WINDOW_BYTES: usize = 4096;
const MAX_BINARY_SEARCH_STEPS: usize = 64;
const MIN_MONOLITHIC_DUMP_BYTES: u64 = 42;
const MIN_SPLIT_RANGE_FILE_BYTES: u64 = 37;

const FORBIDDEN_FILE_NAMES: &[&str] = &[
    "coyoted.sock",
    "coyoted.auth",
    "profiles.json",
    "desktop-prefs.json",
    "preferences.json",
];

const FORBIDDEN_EXTENSIONS: &[&str] = &[
    "vault",
    "vault-wal",
    "vault-shm",
    "db",
    "db-wal",
    "db-shm",
    "key",
    "bio",
    "dpapi",
    "pem",
    "p12",
    "pfx",
];

#[derive(Debug, Clone)]
enum RawDumpLayout {
    MonolithicFile(PathBuf),
    SplitRangeDirectory(PathBuf),
}

/// Offline password breach checker operating directly on `haveibeenpwned-downloader` text outputs.
#[derive(Debug, Clone)]
pub struct RawDumpPasswordProvider {
    layout: RawDumpLayout,
    forbidden_roots: Vec<PathBuf>,
}

impl RawDumpPasswordProvider {
    /// Validates `path` (both raw and canonicalized) against Coyote's forbidden path and
    /// pseudo-filesystem blocklists before returning an offline provider handle.
    pub fn open(path: &Path, forbidden_roots: &[PathBuf]) -> Result<Self, IntegrationError> {
        let canonical = validate_raw_dump_target(path, forbidden_roots)?;
        let meta = fs::symlink_metadata(&canonical)
            .map_err(|_| IntegrationError::RawDump("raw dump path does not exist".into()))?;
        if meta.file_type().is_symlink() {
            return Err(IntegrationError::RawDump(
                "raw dump target resolved to a symlink".into(),
            ));
        }
        let layout = if meta.is_dir() {
            RawDumpLayout::SplitRangeDirectory(canonical)
        } else if meta.is_file() {
            let opened = File::open(&canonical)
                .map_err(|_| IntegrationError::RawDump("cannot open raw dump file".into()))?;
            let fd_meta = opened.metadata().map_err(|_| {
                IntegrationError::RawDump("cannot inspect raw dump descriptor".into())
            })?;
            if !fd_meta.is_file() || fd_meta.len() < MIN_MONOLITHIC_DUMP_BYTES {
                return Err(IntegrationError::RawDump(
                    "monolithic raw dump must be a regular file of at least 42 bytes".into(),
                ));
            }
            RawDumpLayout::MonolithicFile(canonical)
        } else {
            return Err(IntegrationError::RawDump(
                "raw dump path must be a regular file or directory".into(),
            ));
        };
        let mut canonical_forbidden = Vec::with_capacity(forbidden_roots.len() * 2);
        for root in forbidden_roots {
            canonical_forbidden.push(root.clone());
            if let Ok(resolved) = fs::canonicalize(root) {
                canonical_forbidden.push(resolved);
            }
        }
        Ok(Self {
            layout,
            forbidden_roots: canonical_forbidden,
        })
    }
}

impl PasswordBreachProvider for RawDumpPasswordProvider {
    fn check_sorted_sha1(&self, digests: &[[u8; 20]]) -> Result<Vec<u64>, IntegrationError> {
        for pair in digests.windows(2) {
            if let [left, right] = pair
                && left > right
            {
                return Err(IntegrationError::InvalidConfig(
                    "SHA-1 digests passed to check_sorted_sha1 must be sorted ascending".into(),
                ));
            }
        }
        match &self.layout {
            RawDumpLayout::MonolithicFile(path) => search_monolithic_file(path, digests),
            RawDumpLayout::SplitRangeDirectory(dir) => {
                search_split_directory(dir, &self.forbidden_roots, digests)
            }
        }
    }
}

/// Validates a candidate raw-dump file or folder path against symlinks to protected files,
/// `/proc`/`/sys`/`/dev` pseudo-filesystems, vault/key extensions, and active state/data roots.
pub fn validate_raw_dump_target(
    path: &Path,
    forbidden_roots: &[PathBuf],
) -> Result<PathBuf, IntegrationError> {
    let raw_str = path.to_string_lossy();
    if raw_str.is_empty()
        || raw_str
            .chars()
            .any(|ch| ch.is_control() || coyote_vault_core::envelope::is_bidi_control(ch))
    {
        return Err(IntegrationError::RawDump("invalid raw dump path".into()));
    }
    check_single_path_policy(path, forbidden_roots)?;
    let link_meta = fs::symlink_metadata(path)
        .map_err(|_| IntegrationError::RawDump("raw dump path is not accessible".into()))?;
    if link_meta.file_type().is_symlink() {
        return Err(IntegrationError::RawDump(
            "symlinked raw dump paths are rejected".into(),
        ));
    }
    let canonical = fs::canonicalize(path)
        .map_err(|_| IntegrationError::RawDump("cannot canonicalize raw dump path".into()))?;
    let mut expanded_roots = Vec::with_capacity(forbidden_roots.len() * 2);
    for root in forbidden_roots {
        expanded_roots.push(root.clone());
        if let Ok(canon_root) = fs::canonicalize(root) {
            expanded_roots.push(canon_root);
        }
    }
    check_single_path_policy(&canonical, &expanded_roots)?;
    Ok(canonical)
}

fn check_single_path_policy(
    candidate: &Path,
    forbidden_roots: &[PathBuf],
) -> Result<(), IntegrationError> {
    let mut components = candidate.components();
    if matches!(components.next(), Some(Component::RootDir))
        && let Some(Component::Normal(first)) = components.next()
    {
        let top = first.to_string_lossy().to_ascii_lowercase();
        if matches!(top.as_str(), "proc" | "sys" | "dev") {
            return Err(IntegrationError::RawDump(
                "pseudo-filesystem paths (/proc, /sys, /dev) are forbidden".into(),
            ));
        }
    }

    if let Some(name) = candidate.file_name().and_then(|n| n.to_str()) {
        let lower_name = name.to_ascii_lowercase();
        if FORBIDDEN_FILE_NAMES.contains(&lower_name.as_str())
            || lower_name.ends_with(".vault-wal")
            || lower_name.ends_with(".vault-shm")
            || lower_name.ends_with(".db-wal")
            || lower_name.ends_with(".db-shm")
        {
            return Err(IntegrationError::RawDump(
                "protected Coyote state/database files cannot be used as a raw dump".into(),
            ));
        }
    }
    if let Some(ext) = candidate.extension().and_then(|e| e.to_str()) {
        let lower_ext = ext.to_ascii_lowercase();
        if FORBIDDEN_EXTENSIONS.contains(&lower_ext.as_str()) {
            return Err(IntegrationError::RawDump(
                "protected vault/key file extension cannot be used as a raw dump".into(),
            ));
        }
    }

    for root in forbidden_roots {
        if paths_overlap_case_aware(candidate, root) {
            return Err(IntegrationError::RawDump(
                "raw dump path overlaps a protected Coyote state, runtime, or Vault Data Folder"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn paths_overlap_case_aware(a: &Path, b: &Path) -> bool {
    let fold = cfg!(any(target_os = "macos", target_os = "windows"));
    let norm = |p: &Path| -> Vec<String> {
        let mut stack: Vec<String> = Vec::new();
        let mut root_floor = 0usize;
        for comp in p.components() {
            match comp {
                Component::Prefix(prefix) => {
                    let raw = prefix.as_os_str().to_string_lossy();
                    let normalized = if let Some(unc_rest) = raw
                        .strip_prefix(r"\\?\UNC\")
                        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
                    {
                        format!(r"\\{unc_rest}")
                    } else {
                        raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned()
                    };
                    stack.push(if fold {
                        normalized.to_lowercase()
                    } else {
                        normalized
                    });
                    root_floor = stack.len();
                }
                Component::RootDir => {
                    stack.push("/".into());
                    root_floor = stack.len();
                }
                Component::Normal(part) => {
                    let s = part.to_string_lossy();
                    stack.push(if fold {
                        s.to_lowercase()
                    } else {
                        s.into_owned()
                    });
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    if stack.len() > root_floor {
                        stack.pop();
                    }
                }
            }
        }
        stack
    };
    let ca = norm(a);
    let cb = norm(b);
    if ca.is_empty() || cb.is_empty() {
        return false;
    }
    let prefix_len = ca.len().min(cb.len());
    ca.get(..prefix_len) == cb.get(..prefix_len)
}

fn verify_same_opened_file(
    link_meta: &fs::Metadata,
    fd_meta: &fs::Metadata,
) -> Result<(), IntegrationError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if link_meta.dev() != fd_meta.dev() || link_meta.ino() != fd_meta.ino() {
            return Err(IntegrationError::RawDump(
                "raw dump file changed during open".into(),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (link_meta, fd_meta);
    }
    Ok(())
}

fn positioned_read(file: &File, offset: u64, buf: &mut [u8]) -> Result<usize, IntegrationError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        file.read_at(buf, offset)
            .map_err(|_| IntegrationError::RawDump("positioned read failed".into()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        file.seek_read(buf, offset)
            .map_err(|_| IntegrationError::RawDump("positioned read failed".into()))
    }
}

fn upper_hex_40(digest: &[u8; 20]) -> Zeroizing<[u8; 40]> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Zeroizing::new([0u8; 40]);
    for (idx, byte) in digest.iter().copied().enumerate() {
        if let Some(hi) = out.get_mut(idx * 2)
            && let Some(ch) = HEX.get(usize::from(byte >> 4))
        {
            *hi = *ch;
        }
        if let Some(lo) = out.get_mut(idx * 2 + 1)
            && let Some(ch) = HEX.get(usize::from(byte & 0x0f))
        {
            *lo = *ch;
        }
    }
    out
}

fn search_monolithic_file(path: &Path, digests: &[[u8; 20]]) -> Result<Vec<u64>, IntegrationError> {
    if digests.is_empty() {
        return Ok(Vec::new());
    }
    let link_meta = fs::symlink_metadata(path)
        .map_err(|_| IntegrationError::RawDump("raw dump file disappeared".into()))?;
    if link_meta.file_type().is_symlink() {
        return Err(IntegrationError::RawDump(
            "symlinked monolithic raw dump rejected".into(),
        ));
    }
    let file = File::open(path)
        .map_err(|_| IntegrationError::RawDump("failed opening monolithic raw dump".into()))?;
    let meta = file
        .metadata()
        .map_err(|_| IntegrationError::RawDump("failed reading raw dump metadata".into()))?;
    verify_same_opened_file(&link_meta, &meta)?;
    if !meta.is_file() || meta.len() < MIN_MONOLITHIC_DUMP_BYTES {
        return Err(IntegrationError::RawDump(
            "monolithic raw dump descriptor is not a valid regular file".into(),
        ));
    }
    let file_len = meta.len();
    let mut lower_bound_offset = 0u64;
    let mut results = Vec::with_capacity(digests.len());
    for digest in digests {
        let hex40 = upper_hex_40(digest);
        let (count, next_lower_bound) =
            binary_search_sorted_lines(&file, file_len, lower_bound_offset, hex40.as_slice())?;
        lower_bound_offset = next_lower_bound;
        results.push(count);
    }
    Ok(results)
}

fn search_split_directory(
    dir: &Path,
    forbidden_roots: &[PathBuf],
    digests: &[[u8; 20]],
) -> Result<Vec<u64>, IntegrationError> {
    let mut results = vec![0u64; digests.len()];
    let mut idx = 0usize;
    while idx < digests.len() {
        let Some(first_digest) = digests.get(idx) else {
            break;
        };
        let full_first = upper_hex_40(first_digest);
        let Some(prefix_bytes) = full_first.get(..5) else {
            return Err(IntegrationError::RawDump(
                "prefix slice bounds error".into(),
            ));
        };
        let prefix_str = std::str::from_utf8(prefix_bytes)
            .map_err(|_| IntegrationError::RawDump("invalid hex prefix".into()))?;

        let mut group_end = idx + 1;
        while let Some(next_digest) = digests.get(group_end) {
            let next_hex = upper_hex_40(next_digest);
            if next_hex.get(..5) == Some(prefix_bytes) {
                group_end += 1;
            } else {
                break;
            }
        }

        let range_file_path = dir.join(format!("{prefix_str}.txt"));
        match fs::symlink_metadata(&range_file_path) {
            Ok(link_meta) => {
                if link_meta.file_type().is_symlink() {
                    return Err(IntegrationError::RawDump(
                        "symlinked split range file rejected".into(),
                    ));
                }
                let canonical_child = fs::canonicalize(&range_file_path).map_err(|_| {
                    IntegrationError::RawDump("cannot canonicalize split range file".into())
                })?;
                check_single_path_policy(&canonical_child, forbidden_roots)?;
                let canonical_link_meta = fs::symlink_metadata(&canonical_child).map_err(|_| {
                    IntegrationError::RawDump("failed inspecting canonical split range file".into())
                })?;
                if canonical_link_meta.file_type().is_symlink() {
                    return Err(IntegrationError::RawDump(
                        "symlinked split range file rejected".into(),
                    ));
                }
                let file = File::open(&canonical_child).map_err(|_| {
                    IntegrationError::RawDump("failed opening split range file".into())
                })?;
                let meta = file.metadata().map_err(|_| {
                    IntegrationError::RawDump("failed reading split range metadata".into())
                })?;
                verify_same_opened_file(&canonical_link_meta, &meta)?;
                if !meta.is_file() || meta.len() < MIN_SPLIT_RANGE_FILE_BYTES {
                    return Err(IntegrationError::RawDump(
                        "split range descriptor is not a valid regular file".into(),
                    ));
                }
                let file_len = meta.len();
                let mut lower_bound_offset = 0u64;
                for item_idx in idx..group_end {
                    let Some(digest) = digests.get(item_idx) else {
                        break;
                    };
                    let hex40 = upper_hex_40(digest);
                    let suffix35 = hex40
                        .get(5..)
                        .ok_or_else(|| IntegrationError::RawDump("suffix bounds error".into()))?;
                    let (count, next_low) =
                        binary_search_sorted_lines(&file, file_len, lower_bound_offset, suffix35)?;
                    lower_bound_offset = next_low;
                    if let Some(slot) = results.get_mut(item_idx) {
                        *slot = count;
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(IntegrationError::RawDump(
                    "failed inspecting split range file".into(),
                ));
            }
        }
        idx = group_end;
    }
    Ok(results)
}

/// Performs a bounded (`<= 64` iterations) positioned-read binary search for `target_upper_hex`
/// (`40` hex bytes in monolithic files, `35` hex bytes in split range files), returning
/// `(pwned_count, monotonic_lower_bound_offset)`.
fn binary_search_sorted_lines(
    file: &File,
    file_len: u64,
    initial_low: u64,
    target_upper_hex: &[u8],
) -> Result<(u64, u64), IntegrationError> {
    let mut low = initial_low.min(file_len);
    let mut high = file_len;
    let mut steps = 0usize;
    let mut buf = Zeroizing::new([0u8; READ_WINDOW_BYTES]);
    let mut last_less_line_start: Option<(u64, Zeroizing<Vec<u8>>)> = None;
    let mut last_greater_line_start: Option<(u64, Zeroizing<Vec<u8>>)> = None;

    while low < high {
        steps = steps.saturating_add(1);
        if steps > MAX_BINARY_SEARCH_STEPS {
            return Err(IntegrationError::RawDump(
                "binary search exceeded 64-iteration cap on raw dump".into(),
            ));
        }
        let mid = low + (high - low) / 2;
        let Some(DumpRecordLine {
            line_start,
            line_end,
            key_hex,
            count,
        }) = read_record_at_or_after(file, file_len, mid, target_upper_hex.len(), &mut buf)?
        else {
            // `mid` landed inside trailing newline/EOF after the last line; search `[low, mid)`.
            if mid == low {
                break;
            }
            high = mid;
            continue;
        };

        // Detect corrupted / unsorted ordering if a later offset carries a smaller key or an
        // earlier offset carries a larger key than previously observed anchors.
        if let Some((less_pos, ref less_key)) = last_less_line_start
            && ((line_start > less_pos && key_hex.as_slice() < less_key.as_slice())
                || (line_start < less_pos && key_hex.as_slice() > less_key.as_slice()))
        {
            return Err(IntegrationError::RawDump(
                "unsorted or corrupted records detected in raw dump".into(),
            ));
        }
        if let Some((greater_pos, ref greater_key)) = last_greater_line_start
            && ((line_start > greater_pos && key_hex.as_slice() < greater_key.as_slice())
                || (line_start < greater_pos && key_hex.as_slice() > greater_key.as_slice()))
        {
            return Err(IntegrationError::RawDump(
                "unsorted or corrupted records detected in raw dump".into(),
            ));
        }

        match key_hex.as_slice().cmp(target_upper_hex) {
            Ordering::Equal => return Ok((count, line_start)),
            Ordering::Less => {
                last_less_line_start = Some((line_start, key_hex));
                if line_end <= low {
                    return Err(IntegrationError::RawDump(
                        "non-advancing line boundary in raw dump".into(),
                    ));
                }
                low = line_end;
            }
            Ordering::Greater => {
                last_greater_line_start = Some((line_start, key_hex));
                if line_start >= high {
                    // `mid` was inside the record starting at `low` (`line_start <= mid`), or
                    // rounded into a line starting at/after `high`; step below `line_start`.
                    high = mid;
                } else {
                    high = line_start;
                }
            }
        }
    }

    // Verify local neighborhood monotonicity at the convergence boundary to catch out-of-order
    // small fixtures where binary search terminates in <= 2 probes.
    if let (Some((less_pos, less_key)), Some((greater_pos, greater_key))) =
        (&last_less_line_start, &last_greater_line_start)
        && less_pos < greater_pos
        && less_key.as_slice() > greater_key.as_slice()
    {
        return Err(IntegrationError::RawDump(
            "unsorted records detected at binary-search boundary".into(),
        ));
    }

    Ok((0, low))
}

struct DumpRecordLine {
    line_start: u64,
    line_end: u64,
    key_hex: Zeroizing<Vec<u8>>,
    count: u64,
}

/// Given an arbitrary byte probe `probe_offset` in `[0, file_len)`, locates the complete record
/// line starting at `probe_offset` (if `probe_offset == 0` or preceded by `\n`) or the very next
/// line after `probe_offset`, parses `<EXPECTED_HEX_LEN>:<COUNT>`, and returns
/// `Some(DumpRecordLine)` or `None` if no line begins at or after `probe_offset`.
fn read_record_at_or_after(
    file: &File,
    file_len: u64,
    probe_offset: u64,
    expected_hex_len: usize,
    buf: &mut [u8; READ_WINDOW_BYTES],
) -> Result<Option<DumpRecordLine>, IntegrationError> {
    if probe_offset >= file_len {
        return Ok(None);
    }
    let read_start = if probe_offset == 0 {
        0
    } else {
        probe_offset - 1
    };
    let n = fill_window(file, file_len, read_start, buf)?;
    if n == 0 {
        return Ok(None);
    }
    let window = buf
        .get(..n)
        .ok_or_else(|| IntegrationError::RawDump("read window slice error".into()))?;

    let rel_line_start = if probe_offset == 0 {
        0usize
    } else if window.first() == Some(&b'\n') {
        1usize
    } else {
        let after_prev = window.get(1..).unwrap_or(&[]);
        let Some(nl_idx) = after_prev.iter().position(|b| *b == b'\n') else {
            // No newline within 4 KiB -> malformed line (> 4 KiB in a 40-hex:count file).
            if read_start.saturating_add(n as u64) >= file_len {
                return Ok(None);
            }
            return Err(IntegrationError::RawDump(
                "raw dump line exceeds 4 KiB maximum record length".into(),
            ));
        };
        1 + nl_idx + 1
    };

    let line_start_offset = read_start.saturating_add(rel_line_start as u64);
    if line_start_offset >= file_len {
        return Ok(None);
    }

    // Re-center the 4 KiB read window at `line_start_offset` if less than 128 bytes remain in the
    // current buffer and we haven't hit EOF yet.
    let (line_slice, slice_base_offset) = if n.saturating_sub(rel_line_start) < 128
        && read_start.saturating_add(n as u64) < file_len
    {
        let fresh_n = fill_window(file, file_len, line_start_offset, buf)?;
        (
            buf.get(..fresh_n)
                .ok_or_else(|| IntegrationError::RawDump("recentered window error".into()))?,
            line_start_offset,
        )
    } else {
        (
            window
                .get(rel_line_start..)
                .ok_or_else(|| IntegrationError::RawDump("line slice error".into()))?,
            line_start_offset,
        )
    };

    if line_slice.is_empty() {
        return Ok(None);
    }

    let (raw_line, consumed_bytes) = match line_slice.iter().position(|b| *b == b'\n') {
        Some(nl_pos) => {
            let mut trimmed_end = nl_pos;
            if trimmed_end > 0 && line_slice.get(trimmed_end - 1) == Some(&b'\r') {
                trimmed_end -= 1;
            }
            (
                line_slice
                    .get(..trimmed_end)
                    .ok_or_else(|| IntegrationError::RawDump("line trim error".into()))?,
                nl_pos + 1,
            )
        }
        None => {
            if slice_base_offset.saturating_add(line_slice.len() as u64) < file_len {
                return Err(IntegrationError::RawDump(
                    "unterminated >4 KiB line in raw dump".into(),
                ));
            }
            let mut trimmed = line_slice;
            if trimmed.last() == Some(&b'\r') {
                trimmed = trimmed.get(..trimmed.len() - 1).unwrap_or(&[]);
            }
            if trimmed.is_empty() {
                return Ok(None);
            }
            (trimmed, line_slice.len())
        }
    };

    let (key_upper, count) = parse_dump_record_line(raw_line, expected_hex_len)?;
    let next_offset = slice_base_offset.saturating_add(consumed_bytes as u64);
    Ok(Some(DumpRecordLine {
        line_start: line_start_offset,
        line_end: next_offset,
        key_hex: Zeroizing::new(key_upper),
        count,
    }))
}

fn fill_window(
    file: &File,
    file_len: u64,
    start: u64,
    buf: &mut [u8; READ_WINDOW_BYTES],
) -> Result<usize, IntegrationError> {
    let max_to_read =
        usize::try_from((file_len.saturating_sub(start)).min(READ_WINDOW_BYTES as u64))
            .unwrap_or(READ_WINDOW_BYTES);
    let mut total = 0usize;
    while total < max_to_read {
        let target = buf
            .get_mut(total..max_to_read)
            .ok_or_else(|| IntegrationError::RawDump("buffer slice error".into()))?;
        let read = positioned_read(file, start.saturating_add(total as u64), target)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read);
    }
    Ok(total)
}

pub(crate) fn parse_dump_record_line(
    line: &[u8],
    expected_hex_len: usize,
) -> Result<(Vec<u8>, u64), IntegrationError> {
    let Some(colon_pos) = line.iter().position(|b| *b == b':') else {
        return Err(IntegrationError::RawDump(
            "malformed raw dump record (missing ':')".into(),
        ));
    };
    if colon_pos != expected_hex_len {
        return Err(IntegrationError::RawDump(
            "malformed raw dump record (unexpected SHA-1 hex length)".into(),
        ));
    }
    let hex_part = line
        .get(..colon_pos)
        .ok_or_else(|| IntegrationError::RawDump("hex slice error".into()))?;
    let count_part = line
        .get(colon_pos + 1..)
        .ok_or_else(|| IntegrationError::RawDump("count slice error".into()))?;
    if count_part.is_empty() || count_part.len() > 20 || !count_part.iter().all(u8::is_ascii_digit)
    {
        return Err(IntegrationError::RawDump(
            "malformed occurrence count in raw dump".into(),
        ));
    }

    let mut upper_hex = Vec::with_capacity(expected_hex_len);
    for byte in hex_part.iter().copied() {
        if byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte) {
            upper_hex.push(byte);
        } else if (b'a'..=b'f').contains(&byte) {
            upper_hex.push(byte.to_ascii_uppercase());
        } else {
            return Err(IntegrationError::RawDump(
                "non-hexadecimal character in raw dump SHA-1 field".into(),
            ));
        }
    }
    let count_str = std::str::from_utf8(count_part)
        .map_err(|_| IntegrationError::RawDump("invalid UTF-8 count".into()))?;
    let count = count_str
        .parse::<u64>()
        .map_err(|_| IntegrationError::RawDump("count overflow in raw dump".into()))?;
    Ok((upper_hex, count))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use sha1::{Digest, Sha1};
    use tempfile::TempDir;

    use super::{RawDumpPasswordProvider, upper_hex_40};
    use crate::PasswordBreachProvider;

    fn sha1_bytes(input: &[u8]) -> [u8; 20] {
        Sha1::digest(input).into()
    }

    #[test]
    fn monolithic_and_split_raw_dump_binary_search_crlf_lf_symlinks_and_corrupt_inputs() {
        let dir = TempDir::new().unwrap();
        let forbidden_state = dir.path().join("state");
        let forbidden_data = dir.path().join("data_dir");
        fs::create_dir_all(&forbidden_state).unwrap();
        fs::create_dir_all(&forbidden_data).unwrap();
        let vault_db = forbidden_state.join("profile.vault");
        fs::write(&vault_db, b"0".repeat(128)).unwrap();
        let key_file = dir.path().join("device.key");
        fs::write(&key_file, b"0".repeat(128)).unwrap();

        let forbidden_roots = vec![forbidden_state.clone(), forbidden_data.clone()];

        // Reject forbidden extensions and roots directly.
        assert!(RawDumpPasswordProvider::open(&vault_db, &forbidden_roots).is_err());
        assert!(RawDumpPasswordProvider::open(&key_file, &forbidden_roots).is_err());
        let inside_data = forbidden_data.join("pwnedpasswords.txt");
        fs::write(
            &inside_data,
            "0000000000000000000000000000000000000000:1\r\n",
        )
        .unwrap();
        assert!(RawDumpPasswordProvider::open(&inside_data, &forbidden_roots).is_err());

        #[cfg(unix)]
        {
            let link_to_key = dir.path().join("sneaky-dump.txt");
            std::os::unix::fs::symlink(&key_file, &link_to_key).unwrap();
            assert!(RawDumpPasswordProvider::open(&link_to_key, &forbidden_roots).is_err());
        }

        // Build deterministic sorted SHA-1 fixture (25 entries) testing CRLF, LF, first, middle,
        // last (without trailing newline), `:0` padded decoy rows, and missing digests.
        let mut entries: Vec<([u8; 20], u64)> = (0..25u32)
            .map(|i| {
                let count = if i == 12 { 0 } else { u64::from(i + 1) * 7 };
                (sha1_bytes(format!("pw-entry-{i}").as_bytes()), count)
            })
            .collect();
        entries.sort_by_key(|(digest, _)| *digest);

        let crlf_path = dir.path().join("pwned-crlf.txt");
        let lf_path = dir.path().join("pwned-lf.txt");
        let split_dir = dir.path().join("split-range");
        fs::create_dir_all(&split_dir).unwrap();

        let mut crlf_body = String::new();
        let mut lf_body = String::new();
        let mut split_files = std::collections::BTreeMap::<String, String>::new();
        for (idx, (digest, count)) in entries.iter().enumerate() {
            let hex = String::from_utf8(upper_hex_40(digest).to_vec()).unwrap();
            crlf_body.push_str(&format!("{hex}:{count}\r\n"));
            if idx + 1 == entries.len() {
                // Deliberately omit trailing newline on last LF entry.
                lf_body.push_str(&format!("{hex}:{count}"));
            } else {
                lf_body.push_str(&format!("{hex}:{count}\n"));
            }
            let prefix = &hex[..5];
            let suffix = &hex[5..];
            split_files
                .entry(prefix.to_owned())
                .or_default()
                .push_str(&format!("{suffix}:{count}\r\n"));
        }
        fs::write(&crlf_path, crlf_body.as_bytes()).unwrap();
        fs::write(&lf_path, lf_body.as_bytes()).unwrap();
        for (prefix, content) in split_files {
            fs::write(split_dir.join(format!("{prefix}.txt")), content.as_bytes()).unwrap();
        }

        let first = entries[0];
        let middle_zero_padded = entries[12];
        let middle_hit = entries[17];
        let last = entries[24];
        let missing_low = [0x00u8; 20];
        let missing_mid = sha1_bytes(b"definitely-not-in-fixture-mid");
        let missing_high = [0xFFu8; 20];

        let mut query = vec![
            first.0,
            middle_zero_padded.0,
            middle_hit.0,
            last.0,
            missing_low,
            missing_mid,
            missing_high,
        ];
        query.sort();

        let expected: Vec<u64> = query
            .iter()
            .map(|q| entries.iter().find(|(d, _)| d == q).map_or(0, |(_, c)| *c))
            .collect();

        for source_path in [&crlf_path, &lf_path, &split_dir] {
            let provider = RawDumpPasswordProvider::open(source_path, &forbidden_roots).unwrap();
            let actual = provider.check_sorted_sha1(&query).unwrap();
            assert_eq!(actual, expected, "mismatch on {source_path:?}");
        }

        // Corrupted / unsorted input must fail cleanly within <= 64 iterations without panicking.
        let unsorted_path = dir.path().join("unsorted.txt");
        let mut reversed_body = String::new();
        for (digest, count) in entries.iter().rev() {
            let hex = String::from_utf8(upper_hex_40(digest).to_vec()).unwrap();
            reversed_body.push_str(&format!("{hex}:{count}\n"));
        }
        fs::write(&unsorted_path, reversed_body.as_bytes()).unwrap();
        let bad_provider = RawDumpPasswordProvider::open(&unsorted_path, &forbidden_roots).unwrap();
        assert!(bad_provider.check_sorted_sha1(&[first.0, last.0]).is_err());

        let garbage_path = dir.path().join("corrupt.txt");
        fs::write(
            &garbage_path,
            b"NOT_HEX_DATA_AT_ALL_000000000000000000000000:abc\n",
        )
        .unwrap();
        let garbage_provider =
            RawDumpPasswordProvider::open(&garbage_path, &forbidden_roots).unwrap();
        assert!(garbage_provider.check_sorted_sha1(&[first.0]).is_err());

        // Lexical `..` parent traversal into a protected root must be rejected at `open`.
        let protected = dir.path().join("protected-vault-data");
        fs::create_dir_all(&protected).unwrap();
        let inside_protected = protected.join("leaked.txt");
        fs::write(&inside_protected, lf_body.as_bytes()).unwrap();
        let sibling = dir.path().join("innocent-sibling");
        fs::create_dir_all(&sibling).unwrap();
        let traversal = sibling
            .join("..")
            .join("protected-vault-data")
            .join("leaked.txt");
        assert!(matches!(
            RawDumpPasswordProvider::open(&traversal, std::slice::from_ref(&protected)),
            Err(crate::IntegrationError::InvalidConfig(_) | crate::IntegrationError::RawDump(_))
        ));
    }
}
