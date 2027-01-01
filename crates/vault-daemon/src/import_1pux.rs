// Copyright 2026 Mashariq Khan and Coyote Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-knowledge 1Password (`.1pux`) ZIP/JSON archive importer with strict resource bounds.
//!
//! Architectural boundary & DoS-resistance invariants:
//! - Exposes [`prepare_1pux_from_path`] so untrusted `.1pux` ZIP extraction and JSON parsing can
//!   execute in an isolated out-of-process worker without holding an open [`Vault`] or DEK.
//! - Rejects symlinks and archives over [`MAX_1PUX_ARCHIVE_BYTES`] (`512 MiB`), validates ZIP /
//!   ZIP64 central directories, path-traversal segments, compression methods, bounded Deflate
//!   streams, and CRC32 checksums in memory before reading entry payloads.
//! - Scrubs parsed `serde_json::Value` trees recursively via `ZeroizedJson` on drop, preserves
//!   Personal Folders, tags, password history, TOTP authenticators, SSH keys, cross-item UUID
//!   links, trashed state, and attachments up to Coyote's `8 x 12 MiB` per-item limit, and commits
//!   all imported records in a single batched sync mutation.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::Path,
};

use coyote_vault_core::{
    VaultError,
    envelope::{
        ApiCredentialDetails, CardDetails, CustomField, CustomFieldKind, IdentityDetails,
        ItemDetails, ItemType, MAX_CUSTOM_FIELDS, MAX_PASSWORD_HISTORY, PasswordHistoryEntry,
        RecordKind, SshKeyDetails, VaultRecord,
    },
    files::{MAX_ATTACHMENTS_PER_ITEM, MAX_FILE_BYTES, sanitize_imported_filename},
    ssh::inspect_openssh_key,
    storage::{PreparedImportEntry, Vault},
    sync::HlcTimestamp,
    totp::TotpConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Maximum raw `.1pux` archive byte size accepted on disk (`512 MiB`).
pub const MAX_1PUX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
/// Maximum decompressed JSON byte size accepted for `export.attributes` or `export.data` (`256 MiB`).
pub const MAX_1PUX_DATA_BYTES: usize = 256 * 1024 * 1024;
/// Maximum total items accepted from a single `.1pux` archive (`131,072`).
pub const MAX_1PUX_ITEMS: usize = 131_072;
/// Maximum cumulative decompressed attachment bytes accepted per `.1pux` import (`256 MiB`).
const MAX_1PUX_ATTACHMENT_TOTAL_BYTES: usize = 256 * 1024 * 1024;
/// Maximum central-directory entries accepted in a `.1pux` ZIP container (`262,144`).
const MAX_ZIP_ENTRIES: usize = 262_144;
/// Maximum trailing byte window searched for the ZIP End of Central Directory record (`65,557` bytes).
const EOCD_MAX_SEARCH: usize = 65_557;

/// RAII wrapper around `serde_json::Value` that recursively zeroizes all JSON keys and string values on drop.
struct ZeroizedJson(Value);

impl ZeroizedJson {
    /// Recursively scrubs string values, object keys, and nested array/object nodes inside `value`.
    ///
    /// # Arguments
    /// * `value` - Mutable [`Value`] tree to zeroize in place.
    ///
    /// # Returns
    /// * `()` after zeroizing every string/key allocation and resetting scalar nodes to `Value::Null`.
    fn scrub(value: &mut Value) {
        match value {
            Value::String(text) => text.zeroize(),
            Value::Array(values) => {
                for value in values {
                    Self::scrub(value);
                }
            }
            Value::Object(object) => {
                for (mut key, mut value) in std::mem::take(object) {
                    key.zeroize();
                    Self::scrub(&mut value);
                }
            }
            _ => *value = Value::Null,
        }
    }
}

impl Drop for ZeroizedJson {
    /// Recursively zeroizes the wrapped JSON document when dropped.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing `self.0`.
    fn drop(&mut self) {
        Self::scrub(&mut self.0);
    }
}

impl std::ops::Deref for ZeroizedJson {
    type Target = Value;

    /// Borrows the underlying `serde_json::Value` tree for read-only traversal.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Shared `&Value` reference to the parsed JSON root.
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Options controlling which items and vault folders are imported or previewed from a `.1pux` archive.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OnePuxImportOptions {
    pub include_archived: bool,
    pub include_trashed: bool,
    pub create_vault_folders: bool,
    pub dry_run: bool,
}

impl Default for OnePuxImportOptions {
    /// Returns default `.1pux` import options (`include_archived`, `include_trashed`, and `create_vault_folders` enabled; `dry_run: false`).
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * Default [`OnePuxImportOptions`].
    fn default() -> Self {
        Self {
            include_archived: true,
            include_trashed: true,
            create_vault_folders: true,
            dry_run: false,
        }
    }
}

/// Non-secret summary metrics produced by a `.1pux` dry-run preview or committed import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnePuxImportReport {
    pub imported_items: usize,
    pub created_folders: usize,
    pub resolved_links: usize,
    pub unresolved_links: usize,
    pub imported_attachments: usize,
    pub imported_trashed: usize,
    pub skipped_oversized_attachments: usize,
    pub skipped_excess_attachments: usize,
    pub passkey_notes_count: usize,
    pub truncated_fields: usize,
}

/// Constructs a generic non-session [`VaultError::Crypto`] for malformed or unsupported `.1pux` archives.
///
/// # Arguments
/// * None.
///
/// # Returns
/// * [`VaultError::Crypto`] indicating an invalid or unsupported 1Password archive.
fn invalid_archive() -> VaultError {
    VaultError::Crypto("invalid or unsupported 1Password archive")
}

/// Advances `input` by `length` bytes and returns the consumed prefix slice.
///
/// # Arguments
/// * `input` - Mutable cursor over a byte slice.
/// * `length` - Exact number of bytes to consume.
///
/// # Returns
/// * `Ok(&[u8])` prefix of length `length`, or `Err(VaultError::Crypto)` if `input` is shorter than `length`.
fn take_bytes<'a>(input: &mut &'a [u8], length: usize) -> Result<&'a [u8], VaultError> {
    if length > input.len() {
        return Err(invalid_archive());
    }
    let (prefix, remaining) = input.split_at(length);
    *input = remaining;
    Ok(prefix)
}

/// Consumes 2 bytes from `input` and decodes a little-endian `u16`.
///
/// # Arguments
/// * `input` - Mutable byte cursor.
///
/// # Returns
/// * `Ok(u16)` decoded value, or `Err(VaultError::Crypto)` on truncation.
fn read_u16(input: &mut &[u8]) -> Result<u16, VaultError> {
    let bytes: [u8; 2] = take_bytes(input, 2)?
        .try_into()
        .map_err(|_| invalid_archive())?;
    Ok(u16::from_le_bytes(bytes))
}

/// Consumes 4 bytes from `input` and decodes a little-endian `u32`.
///
/// # Arguments
/// * `input` - Mutable byte cursor.
///
/// # Returns
/// * `Ok(u32)` decoded value, or `Err(VaultError::Crypto)` on truncation.
fn read_u32(input: &mut &[u8]) -> Result<u32, VaultError> {
    let bytes: [u8; 4] = take_bytes(input, 4)?
        .try_into()
        .map_err(|_| invalid_archive())?;
    Ok(u32::from_le_bytes(bytes))
}

/// Consumes 8 bytes from `input` and decodes a little-endian `u64`.
///
/// # Arguments
/// * `input` - Mutable byte cursor.
///
/// # Returns
/// * `Ok(u64)` decoded value, or `Err(VaultError::Crypto)` on truncation.
fn read_u64(input: &mut &[u8]) -> Result<u64, VaultError> {
    let bytes: [u8; 8] = take_bytes(input, 8)?
        .try_into()
        .map_err(|_| invalid_archive())?;
    Ok(u64::from_le_bytes(bytes))
}

/// Returns a bounds-checked subslice `bytes[offset..offset + length]` without panicking or overflowing.
///
/// # Arguments
/// * `bytes` - Backing archive buffer.
/// * `offset` - Starting byte offset.
/// * `length` - Window length in bytes.
///
/// # Returns
/// * `Ok(&[u8])` subslice, or `Err(VaultError::Crypto)` on arithmetic overflow or out-of-bounds range.
fn checked_window(bytes: &[u8], offset: usize, length: usize) -> Result<&[u8], VaultError> {
    let end = offset.checked_add(length).ok_or_else(invalid_archive)?;
    bytes.get(offset..end).ok_or_else(invalid_archive)
}

/// Scans backwards across the trailing [`EOCD_MAX_SEARCH`] bytes of `bytes` for the `PK\x05\x06` End of Central Directory signature.
///
/// # Arguments
/// * `bytes` - Raw ZIP archive buffer.
///
/// # Returns
/// * `Ok(usize)` byte offset of the EOCD header, or `Err(VaultError::Crypto)` if absent.
fn find_end_record(bytes: &[u8]) -> Result<usize, VaultError> {
    let start = bytes.len().saturating_sub(EOCD_MAX_SEARCH);
    for index in (start..bytes.len().saturating_sub(3)).rev() {
        if checked_window(bytes, index, 4)? == b"PK\x05\x06" {
            return Ok(index);
        }
    }
    Err(invalid_archive())
}

/// Parses the ZIP64 EOCD locator (`PK\x06\x07`) and ZIP64 EOCD record (`PK\x06\x06`) immediately preceding `end_offset`.
///
/// # Arguments
/// * `bytes` - Raw ZIP archive buffer.
/// * `end_offset` - Byte offset of the standard `PK\x05\x06` EOCD header.
///
/// # Returns
/// * `Ok((central_size, central_offset, entry_count, zip64_record_offset))`, or `Err(VaultError::Crypto)` if multi-disk or malformed.
fn zip64_directory(
    bytes: &[u8],
    end_offset: usize,
) -> Result<(u64, u64, usize, usize), VaultError> {
    let locator_offset = end_offset.checked_sub(20).ok_or_else(invalid_archive)?;
    let mut locator = checked_window(bytes, locator_offset, 20)?;
    if take_bytes(&mut locator, 4)? != b"PK\x06\x07" {
        return Err(invalid_archive());
    }
    let disk = read_u32(&mut locator)?;
    let record_offset = usize::try_from(read_u64(&mut locator)?).map_err(|_| invalid_archive())?;
    if disk != 0 {
        return Err(invalid_archive());
    }
    let mut record = checked_window(bytes, record_offset, 56)?;
    if take_bytes(&mut record, 4)? != b"PK\x06\x06" {
        return Err(invalid_archive());
    }
    let record_size = read_u64(&mut record)?;
    if record_size < 44 {
        return Err(invalid_archive());
    }
    let _versions = take_bytes(&mut record, 4)?;
    if read_u32(&mut record)? != 0 || read_u32(&mut record)? != 0 {
        return Err(invalid_archive());
    }
    let entries_here = read_u64(&mut record)?;
    let entries_total = read_u64(&mut record)?;
    let central_size = read_u64(&mut record)?;
    let central_offset = read_u64(&mut record)?;
    if entries_here != entries_total {
        return Err(invalid_archive());
    }
    Ok((
        central_size,
        central_offset,
        usize::try_from(entries_total).map_err(|_| invalid_archive())?,
        record_offset,
    ))
}

/// Validated central-directory metadata for a single regular file entry inside a `.1pux` ZIP container.
struct ZipEntry {
    name: Zeroizing<String>,
    method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_offset: usize,
}

/// In-memory zeroizing ZIP reader enforcing central-directory bounds, path-traversal guards, and CRC32 integrity.
struct ZipArchive {
    bytes: Zeroizing<Vec<u8>>,
    entries: Vec<ZipEntry>,
    by_name: BTreeMap<String, usize>,
}

impl Drop for ZipArchive {
    /// Zeroizes central-directory entry filename keys in `by_name` when `ZipArchive` drops.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing every `String` key in `self.by_name`.
    fn drop(&mut self) {
        for (mut key, _) in std::mem::take(&mut self.by_name) {
            key.zeroize();
        }
    }
}

/// Drop guard zeroizing per-item `(filename, bytes)` attachment buffers if item conversion aborts mid-entry.
struct ZeroizeOnePuxAttachments(Vec<(String, Zeroizing<Vec<u8>>)>);

impl Drop for ZeroizeOnePuxAttachments {
    /// Zeroizes every attachment filename and byte buffer remaining inside the guard on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing attachment filenames and buffers.
    fn drop(&mut self) {
        for (name, bytes) in &mut self.0 {
            name.zeroize();
            bytes.zeroize();
        }
    }
}

impl ZipArchive {
    /// Verifies `path` is a non-symlink regular file within [`MAX_1PUX_ARCHIVE_BYTES`] (`>= 22` bytes),
    /// confirms `(dev, ino)` consistency on the opened handle, reads at most `MAX_1PUX_ARCHIVE_BYTES + 1`
    /// bytes, and parses its ZIP central directory.
    ///
    /// # Arguments
    /// * `path` - Filesystem path to the `.1pux` archive.
    ///
    /// # Returns
    /// * `Ok(ZipArchive)` holding the zeroizing archive buffer and validated entries, or `Err(VaultError)`.
    fn open(path: &Path) -> Result<Self, VaultError> {
        let pre_metadata = fs::symlink_metadata(path)?;
        if pre_metadata.file_type().is_symlink() || !pre_metadata.is_file() {
            return Err(VaultError::Crypto("1PUX input must be a regular file"));
        }
        let pre_len = usize::try_from(pre_metadata.len()).map_err(|_| invalid_archive())?;
        if pre_len > MAX_1PUX_ARCHIVE_BYTES {
            return Err(VaultError::Crypto("1PUX archive exceeds the size limit"));
        }
        if pre_len < 22 {
            return Err(VaultError::Crypto("invalid 1PUX ZIP structure"));
        }
        let file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(VaultError::Crypto("1PUX input must be a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if pre_metadata.dev() != metadata.dev() || pre_metadata.ino() != metadata.ino() {
                return Err(VaultError::Crypto("1PUX input must be a regular file"));
            }
        }
        let length = usize::try_from(metadata.len()).map_err(|_| invalid_archive())?;
        if length > MAX_1PUX_ARCHIVE_BYTES {
            return Err(VaultError::Crypto("1PUX archive exceeds the size limit"));
        }
        if length < 22 {
            return Err(VaultError::Crypto("invalid 1PUX ZIP structure"));
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(length.saturating_add(1)));
        file.take((MAX_1PUX_ARCHIVE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_1PUX_ARCHIVE_BYTES {
            return Err(VaultError::Crypto("1PUX archive exceeds the size limit"));
        }
        if bytes.len() < 22 {
            return Err(VaultError::Crypto("invalid 1PUX ZIP structure"));
        }
        Self::parse(bytes).map_err(|error| match error {
            VaultError::Crypto("invalid or unsupported 1Password archive") => {
                VaultError::Crypto("invalid 1PUX ZIP structure")
            }
            other => other,
        })
    }

    /// Parses and validates all central-directory records in `bytes`, rejecting encrypted entries,
    /// unsupported compression methods, duplicate names, absolute paths, and `..` traversal segments.
    ///
    /// # Arguments
    /// * `bytes` - Complete raw `.1pux` ZIP bytes wrapped in [`Zeroizing`].
    ///
    /// # Returns
    /// * `Ok(ZipArchive)` with validated regular-file entries, or `Err(VaultError::Crypto)` on malformed structure.
    fn parse(bytes: Zeroizing<Vec<u8>>) -> Result<Self, VaultError> {
        if bytes.len() < 22 || bytes.len() > MAX_1PUX_ARCHIVE_BYTES {
            return Err(invalid_archive());
        }
        let end_offset = find_end_record(&bytes)?;
        let mut end = checked_window(&bytes, end_offset, 22)?;
        if take_bytes(&mut end, 4)? != b"PK\x05\x06"
            || read_u16(&mut end)? != 0
            || read_u16(&mut end)? != 0
        {
            return Err(invalid_archive());
        }
        let entries_here = read_u16(&mut end)?;
        let entries_total = read_u16(&mut end)?;
        let central_size_u32 = read_u32(&mut end)?;
        let central_offset_u32 = read_u32(&mut end)?;
        let comment_length = usize::from(read_u16(&mut end)?);
        if end_offset.checked_add(22 + comment_length) != Some(bytes.len()) {
            return Err(invalid_archive());
        }
        let needs_zip64 = entries_here == u16::MAX
            || entries_total == u16::MAX
            || central_size_u32 == u32::MAX
            || central_offset_u32 == u32::MAX;
        let (central_size, central_offset, entry_count, central_end) = if needs_zip64 {
            zip64_directory(&bytes, end_offset)?
        } else {
            if entries_here != entries_total {
                return Err(invalid_archive());
            }
            (
                u64::from(central_size_u32),
                u64::from(central_offset_u32),
                usize::from(entries_total),
                end_offset,
            )
        };
        let central_offset = usize::try_from(central_offset).map_err(|_| invalid_archive())?;
        let central_size = usize::try_from(central_size).map_err(|_| invalid_archive())?;
        if entry_count > MAX_ZIP_ENTRIES
            || checked_window(&bytes, central_offset, central_size)?.len() != central_size
            || central_offset.checked_add(central_size) > Some(central_end)
        {
            return Err(invalid_archive());
        }
        let mut central = checked_window(&bytes, central_offset, central_size)?;
        let mut entries = Vec::with_capacity(entry_count.min(4096));
        let mut by_name = BTreeMap::<String, usize>::new();
        for _ in 0..entry_count {
            if take_bytes(&mut central, 4)? != b"PK\x01\x02" {
                return Err(invalid_archive());
            }
            let _versions = take_bytes(&mut central, 4)?;
            let flags = read_u16(&mut central)?;
            let method = read_u16(&mut central)?;
            let _times = take_bytes(&mut central, 4)?;
            let crc32 = read_u32(&mut central)?;
            let compressed_u32 = read_u32(&mut central)?;
            let uncompressed_u32 = read_u32(&mut central)?;
            let name_length = usize::from(read_u16(&mut central)?);
            let extra_length = usize::from(read_u16(&mut central)?);
            let comment_length = usize::from(read_u16(&mut central)?);
            let disk = read_u16(&mut central)?;
            let _internal = take_bytes(&mut central, 2)?;
            let external = read_u32(&mut central)?;
            let local_u32 = read_u32(&mut central)?;
            let name = Zeroizing::new(
                std::str::from_utf8(take_bytes(&mut central, name_length)?)
                    .map_err(|_| invalid_archive())?
                    .to_owned(),
            );
            let extra = take_bytes(&mut central, extra_length)?;
            let _comment = take_bytes(&mut central, comment_length)?;
            if flags & 1 != 0 || !matches!(method, 0 | 8) || disk != 0 {
                return Err(invalid_archive());
            }
            let file_kind = (external >> 16) & 0o170000;
            if name.starts_with('/')
                || name.starts_with('\\')
                || name.split(['/', '\\']).any(|segment| segment == "..")
            {
                return Err(invalid_archive());
            }
            let is_directory = file_kind == 0o040000
                || ((external & 0x10) != 0 && uncompressed_u32 == 0)
                || name.ends_with('/');
            if is_directory {
                if uncompressed_u32 != 0 {
                    return Err(invalid_archive());
                }
                continue;
            }
            if !matches!(file_kind, 0 | 0o100000) {
                return Err(invalid_archive());
            }
            if name.starts_with("__MACOSX/")
                || name.as_str() == ".DS_Store"
                || name.ends_with("/.DS_Store")
            {
                continue;
            }
            if by_name.contains_key(name.as_str()) {
                return Err(invalid_archive());
            }
            let mut compressed = u64::from(compressed_u32);
            let mut uncompressed = u64::from(uncompressed_u32);
            let mut local_offset = u64::from(local_u32);
            let mut remaining_extra = extra;
            while !remaining_extra.is_empty() {
                let tag = read_u16(&mut remaining_extra)?;
                let size = usize::from(read_u16(&mut remaining_extra)?);
                let data = take_bytes(&mut remaining_extra, size)?;
                if tag == 1 {
                    let mut zip64 = data;
                    if uncompressed_u32 == u32::MAX {
                        uncompressed = read_u64(&mut zip64)?;
                    }
                    if compressed_u32 == u32::MAX {
                        compressed = read_u64(&mut zip64)?;
                    }
                    if local_u32 == u32::MAX {
                        local_offset = read_u64(&mut zip64)?;
                    }
                }
            }
            let compressed_size = usize::try_from(compressed).map_err(|_| invalid_archive())?;
            let uncompressed_size = usize::try_from(uncompressed).map_err(|_| invalid_archive())?;
            let local_offset = usize::try_from(local_offset).map_err(|_| invalid_archive())?;
            checked_window(&bytes, local_offset, 30)?;
            checked_window(&bytes, local_offset, 30)?
                .get(..4)
                .filter(|signature| *signature == b"PK\x03\x04")
                .ok_or_else(invalid_archive)?;
            let slot_idx = entries.len();
            by_name.insert(name.as_str().to_owned(), slot_idx);
            entries.push(ZipEntry {
                name,
                method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_offset,
            });
        }
        if !central.is_empty() {
            return Err(invalid_archive());
        }
        Ok(Self {
            bytes,
            entries,
            by_name,
        })
    }

    /// Looks up a parsed [`ZipEntry`] by exact archive-relative path in `O(log E)`.
    ///
    /// # Arguments
    /// * `name` - Exact archive member path (such as `"export.attributes"` or `"export.data"`).
    ///
    /// # Returns
    /// * `Ok(&ZipEntry)` when present, or `Err(VaultError::Crypto)` if missing.
    fn entry(&self, name: &str) -> Result<&ZipEntry, VaultError> {
        self.by_name
            .get(name)
            .and_then(|&idx| self.entries.get(idx))
            .ok_or_else(invalid_archive)
    }

    /// Looks up a document attachment entry matching `expected` exactly or starting with `prefix`
    /// in `O(log E)`.
    ///
    /// # Arguments
    /// * `expected` - Exact `files/<documentId>__<filename>` path candidate.
    /// * `prefix` - Fallback `files/<documentId>_` prefix candidate.
    ///
    /// # Returns
    /// * `Some(&ZipEntry)` when a matching attachment member exists; `None` otherwise.
    fn find_document_entry(&self, expected: &str, prefix: &str) -> Option<&ZipEntry> {
        if let Some(&idx) = self.by_name.get(expected) {
            return self.entries.get(idx);
        }
        self.by_name
            .range(prefix.to_owned()..)
            .next()
            .filter(|(key, _)| key.starts_with(prefix))
            .and_then(|(_, &idx)| self.entries.get(idx))
    }

    /// Extracts and CRC32-verifies `entry` into a [`Zeroizing`] byte vector while enforcing a hard
    /// `maximum` decompressed byte ceiling against zip-bomb expansion.
    ///
    /// # Arguments
    /// * `entry` - Validated [`ZipEntry`] to extract.
    /// * `maximum` - Maximum allowed uncompressed size in bytes.
    ///
    /// # Returns
    /// * `Ok(Zeroizing<Vec<u8>>)` decompressed entry payload, or `Err(VaultError::Crypto)` on size cap, header mismatch, or CRC32 failure.
    fn extract(&self, entry: &ZipEntry, maximum: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if entry.uncompressed_size > maximum {
            return Err(VaultError::Crypto("decompressed entry exceeds its limit"));
        }
        let mut local = checked_window(&self.bytes, entry.local_offset, 30)?;
        if take_bytes(&mut local, 4)? != b"PK\x03\x04" {
            return Err(invalid_archive());
        }
        let _version = take_bytes(&mut local, 2)?;
        let flags = read_u16(&mut local)?;
        let method = read_u16(&mut local)?;
        let _times = take_bytes(&mut local, 4)?;
        let _integrity_and_sizes = take_bytes(&mut local, 12)?;
        let name_length = usize::from(read_u16(&mut local)?);
        let extra_length = usize::from(read_u16(&mut local)?);
        if flags & 1 != 0 || method != entry.method {
            return Err(invalid_archive());
        }
        let mut remainder = checked_window(
            &self.bytes,
            entry.local_offset,
            self.bytes.len().saturating_sub(entry.local_offset),
        )?;
        let local_name = take_bytes(&mut remainder, 30 + name_length)?;
        let actual_name = local_name.get(30..).ok_or_else(invalid_archive)?;
        if actual_name != entry.name.as_bytes() {
            return Err(invalid_archive());
        }
        let _extra = take_bytes(&mut remainder, extra_length)?;
        let compressed = take_bytes(&mut remainder, entry.compressed_size)?;
        let output = match entry.method {
            0 => Zeroizing::new(compressed.to_vec()),
            8 => {
                let decoder = flate2::read::DeflateDecoder::new(compressed);
                let initial_cap = entry
                    .uncompressed_size
                    .min(maximum)
                    .min(entry.compressed_size.saturating_mul(8).max(4096));
                let mut output = Zeroizing::new(Vec::with_capacity(initial_cap));
                decoder
                    .take((maximum as u64).saturating_add(1))
                    .read_to_end(&mut output)
                    .map_err(|_| invalid_archive())?;
                if output.len() > maximum {
                    return Err(invalid_archive());
                }
                output
            }
            _ => return Err(invalid_archive()),
        };
        if output.len() != entry.uncompressed_size {
            return Err(invalid_archive());
        }
        let mut crc = flate2::Crc::new();
        crc.update(output.as_slice());
        if crc.sum() != entry.crc32 {
            return Err(invalid_archive());
        }
        Ok(output)
    }

    /// Extracts archive member `name` up to [`MAX_1PUX_DATA_BYTES`] and deserializes it into a [`ZeroizedJson`] tree.
    ///
    /// # Arguments
    /// * `name` - JSON member path inside the `.1pux` archive.
    ///
    /// # Returns
    /// * `Ok(ZeroizedJson)` wrapping the parsed JSON document, or `Err(VaultError)` on missing entry, decompression cap, or JSON syntax error.
    fn json(&self, name: &str) -> Result<ZeroizedJson, VaultError> {
        let entry = self.entry(name)?;
        let bytes = self
            .extract(entry, MAX_1PUX_DATA_BYTES)
            .map_err(|error| match error {
                VaultError::Crypto("invalid or unsupported 1Password archive") => {
                    VaultError::Crypto("invalid 1PUX JSON payload")
                }
                other => other,
            })?;
        let value = serde_json::from_slice(bytes.as_slice()).map_err(|_| invalid_archive())?;
        Ok(ZeroizedJson(value))
    }
}

/// Coerces a JSON string, number, boolean, or `{"value": ...}` wrapper object into a zeroizing `String`.
///
/// # Arguments
/// * `value` - JSON [`Value`] node to inspect.
///
/// # Returns
/// * `Some(Zeroizing<String>)` textual representation for scalar or `{"value": ...}` nodes, or `None` for arrays/null/unwrapped objects.
fn value_text(value: &Value) -> Option<Zeroizing<String>> {
    match value {
        Value::String(value) => Some(Zeroizing::new(value.clone())),
        Value::Number(value) => Some(Zeroizing::new(value.to_string())),
        Value::Bool(value) => Some(Zeroizing::new(value.to_string())),
        Value::Object(value) => value.get("value").and_then(value_text),
        _ => None,
    }
}

/// Checks without heap allocation whether `value` contains a non-empty scalar or `{"value": ...}` string representation.
///
/// # Arguments
/// * `value` - JSON [`Value`] node to inspect.
///
/// # Returns
/// * `true` when `value_text(value)` would produce a non-empty string; `false` otherwise.
fn has_non_empty_value_text(value: &Value) -> bool {
    match value {
        Value::String(text) => !text.is_empty(),
        Value::Number(_) | Value::Bool(_) => true,
        Value::Object(map) => map.get("value").is_some_and(has_non_empty_value_text),
        _ => false,
    }
}

/// Walks `map`, nested `fields`, and `sections[*].fields[*]` in a single zero-allocation pass,
/// marking any candidate key from `candidates` that holds a non-empty scalar value as consumed.
///
/// # Arguments
/// * `map` - JSON object map (`details` or nested value object) to inspect.
/// * `candidates` - Static candidate field names/IDs recognized by `apply_category`.
/// * `consumed` - Destination set receiving matched candidate names.
///
/// # Returns
/// * `()` after recording all matched non-empty candidate keys into `consumed`.
fn mark_present_consumed_keys(
    map: &Map<String, Value>,
    candidates: &[&str],
    consumed: &mut BTreeSet<String>,
) {
    for &key in candidates {
        if map.get(key).is_some_and(has_non_empty_value_text) {
            consume(consumed, key);
        }
    }
    if let Some(fields) = map.get("fields").and_then(Value::as_object) {
        mark_present_consumed_keys(fields, candidates, consumed);
    }
    if let Some(sections) = map.get("sections").and_then(Value::as_array) {
        for field in sections
            .iter()
            .filter_map(|section| section.get("fields").and_then(Value::as_array))
            .flatten()
        {
            if let Some(id) = field
                .get("id")
                .or_else(|| field.get("name"))
                .and_then(Value::as_str)
                && candidates.contains(&id)
                && field.get("value").is_some_and(has_non_empty_value_text)
            {
                consume(consumed, id);
                continue;
            }
            if let Some(nested) = field.get("value").and_then(Value::as_object) {
                mark_present_consumed_keys(nested, candidates, consumed);
            }
        }
    }
}

/// Searches `map`, nested `fields` objects, and `sections[*].fields[*]` arrays for the first non-empty value matching `keys`.
///
/// # Arguments
/// * `map` - JSON object map (`overview`, `details`, or nested value object).
/// * `keys` - Candidate field names or IDs checked in priority order.
///
/// # Returns
/// * `Some(Zeroizing<String>)` for the first non-empty match, or `None`.
fn direct_value(map: &Map<String, Value>, keys: &[&str]) -> Option<Zeroizing<String>> {
    for key in keys {
        if let Some(value) = map.get(*key).and_then(value_text)
            && !value.is_empty()
        {
            return Some(value);
        }
    }
    map.get("fields")
        .and_then(Value::as_object)
        .and_then(|fields| direct_value(fields, keys))
        .or_else(|| {
            map.get("sections")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|section| section.get("fields").and_then(Value::as_array))
                .flatten()
                .find_map(|field| {
                    let matches = field
                        .get("id")
                        .or_else(|| field.get("name"))
                        .and_then(Value::as_str)
                        .is_some_and(|id| keys.contains(&id));
                    if matches {
                        return field.get("value").and_then(value_text);
                    }
                    field
                        .get("value")
                        .and_then(Value::as_object)
                        .and_then(|value| direct_value(value, keys))
                })
        })
}

/// Sanitizes up to `maximum` Unicode characters from `raw`, normalizing line endings, replacing
/// bidi and control characters with spaces, optionally retaining newlines/tabs, and trimming edges.
///
/// # Arguments
/// * `raw` - Untrusted UTF-8 text extracted from `.1pux` JSON.
/// * `maximum` - Maximum number of characters emitted before trimming.
/// * `multiline` - Whether `\n` line breaks are preserved (`true`) or collapsed to `' '` (`false`).
/// * `allow_tabs` - Whether `\t` tabs are preserved when `multiline` is `true`.
///
/// # Returns
/// * Sanitized and trimmed `String`.
fn sanitize_text_with_options(
    raw: &str,
    maximum: usize,
    multiline: bool,
    allow_tabs: bool,
) -> String {
    let mut normalized = String::with_capacity(raw.len().min(maximum.saturating_mul(4)));
    let mut chars = raw.chars().peekable();
    let mut count = 0usize;
    while let Some(character) = chars.next() {
        if count >= maximum {
            break;
        }
        let mapped = match character {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                if multiline { '\n' } else { ' ' }
            }
            '\n' => {
                if multiline {
                    '\n'
                } else {
                    ' '
                }
            }
            '\t' => {
                if multiline && allow_tabs {
                    '\t'
                } else {
                    ' '
                }
            }
            other if coyote_vault_core::envelope::is_bidi_control(other) || other.is_control() => {
                ' '
            }
            other => other,
        };
        normalized.push(mapped);
        count += 1;
    }
    normalized.trim().to_owned()
}

/// Sanitizes `raw` up to `maximum` characters with tabs normalized to spaces.
///
/// # Arguments
/// * `raw` - Input string to clean.
/// * `maximum` - Maximum character count retained.
/// * `multiline` - Whether `\n` newlines are preserved.
///
/// # Returns
/// * Sanitized `String`.
fn sanitize_text(raw: &str, maximum: usize, multiline: bool) -> String {
    sanitize_text_with_options(raw, maximum, multiline, false)
}

/// Sanitizes free-form item notes up to `maximum` characters while preserving `\n` and `\t`.
///
/// # Arguments
/// * `raw` - Raw notes string from `.1pux` JSON.
/// * `maximum` - Maximum character count retained.
///
/// # Returns
/// * Sanitized multiline notes `String`.
fn sanitize_notes_text(raw: &str, maximum: usize) -> String {
    sanitize_text_with_options(raw, maximum, true, true)
}

/// Clamps `raw` on a UTF-8 character boundary so its byte length never exceeds `MAX_ITEM_PASSWORD_BYTES`.
///
/// # Arguments
/// * `raw` - Raw password or credential secret string.
///
/// # Returns
/// * Valid UTF-8 `String` at most `MAX_ITEM_PASSWORD_BYTES` bytes long.
fn clamp_password_bytes(raw: &str) -> String {
    let max_bytes = coyote_vault_core::envelope::MAX_ITEM_PASSWORD_BYTES;
    if raw.len() <= max_bytes {
        return raw.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw.get(..end).unwrap_or_default().to_owned()
}

/// Formats a sanitized custom-field label (`<= 128` chars), prefixing meaningful section titles as `"<Section> — <Field>"`.
///
/// # Arguments
/// * `section` - Optional `.1pux` section title.
/// * `raw` - Optional field title, label, or identifier (defaults to `"Field"` when blank).
///
/// # Returns
/// * Non-empty single-line custom-field label `String`.
fn field_label(section: Option<&str>, raw: Option<&str>) -> String {
    let raw = sanitize_text(raw.unwrap_or("Field"), 128, false);
    let raw = if raw.is_empty() { "Field".into() } else { raw };
    match section.map(|section| sanitize_text(section, 96, false)) {
        Some(section)
            if !section.is_empty()
                && !["section", "fields", "details"].contains(&section.to_lowercase().as_str()) =>
        {
            sanitize_text(&format!("{section} — {raw}"), 128, false)
        }
        _ => raw,
    }
}

/// Appends sanitized `text` onto `record.notes` separated by a blank line and bounded to `65,536` chars.
///
/// # Arguments
/// * `record` - Target [`VaultRecord`] whose `notes` field is extended.
/// * `text` - Additional note paragraph (ignored when empty after sanitization).
///
/// # Returns
/// * `()` after updating `record.notes`.
fn append_note(record: &mut VaultRecord, text: &str) {
    if record
        .notes
        .as_ref()
        .is_some_and(|existing| existing.chars().count() >= 65_536)
    {
        return;
    }
    let text = sanitize_notes_text(text, 65_536);
    if text.is_empty() {
        return;
    }
    let mut notes = record.notes.take().unwrap_or_default();
    if !notes.is_empty() {
        notes.push_str("\n\n");
    }
    notes.push_str(&text);
    record.notes = Some(sanitize_notes_text(&notes, 65_536));
}

/// Extracts, sorts newest-first, and bounds `details.passwordHistory` to [`MAX_PASSWORD_HISTORY`] entries.
///
/// # Arguments
/// * `details` - Item `details` JSON object map.
///
/// # Returns
/// * `Vec<PasswordHistoryEntry>` ordered by `replaced_at_unix` descending.
fn parse_history(details: &Map<String, Value>) -> Vec<PasswordHistoryEntry> {
    let mut history = details
        .get("passwordHistory")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .filter_map(|entry| {
            let mut password = value_text(entry.get("value")?)?;
            if password.is_empty()
                || password.len() > coyote_vault_core::envelope::MAX_ITEM_PASSWORD_BYTES
            {
                return None;
            }
            Some(PasswordHistoryEntry {
                password: std::mem::take(&mut *password),
                replaced_at_unix: entry.get("time").and_then(value_text)?.parse().ok()?,
                replaced_hlc: HlcTimestamp::default(),
            })
        })
        .collect::<Vec<_>>();
    history.sort_by(|left, right| {
        right
            .replaced_at_unix
            .cmp(&left.replaced_at_unix)
            .then_with(|| right.password.cmp(&left.password))
    });
    history.truncate(MAX_PASSWORD_HISTORY);
    history
}

/// Returns the valid Gregorian calendar day count for `(year, month)`.
///
/// # Arguments
/// * `year` - Gregorian year (supporting leap-year rules).
/// * `month` - 1-based month number (`1..=12`).
///
/// # Returns
/// * `Some(days)` for months `1..=12`, or `None` if `month` is out of range.
fn days_in_month(year: i64, month: i64) -> Option<i64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
            29
        } else {
            28
        }),
        _ => None,
    }
}

/// Parses a non-negative Unix timestamp string or ISO-8601 `YYYY-MM-DD` (with optional `T...` suffix) into UTC Unix seconds.
///
/// # Arguments
/// * `raw` - Raw timestamp or date string from an API credential expiration field.
///
/// # Returns
/// * `Some(i64)` Unix epoch seconds, or `None` if invalid or negative.
fn date_to_unix(raw: &str) -> Option<i64> {
    if let Ok(seconds) = raw.parse::<i64>() {
        return (seconds >= 0).then_some(seconds);
    }
    let date = raw.split('T').next()?;
    let mut pieces = date.split('-');
    let year = pieces.next()?.parse::<i64>().ok()?;
    let month = pieces.next()?.parse::<i64>().ok()?;
    let day = pieces.next()?.parse::<i64>().ok()?;
    if pieces.next().is_some() || day < 1 || day > days_in_month(year, month)? {
        return None;
    }
    let adjusted_year = year - i64::from(month <= 2);
    let era = adjusted_year.div_euclid(400);
    let year_of_era = adjusted_year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    (era * 146_097 + day_of_era - 719_468).checked_mul(86_400)
}

/// Parses `YYYYMM`, `YYYY/MM`, `YYYY-MM`, or `MM/YYYY` payment card expiration values into `(month, year)`.
///
/// # Arguments
/// * `raw` - Optional raw card expiry string from `.1pux` details.
///
/// # Returns
/// * `(Some(month), Some(year))` when `month` is in `1..=12` and `year` is in `2000..=2200`, else `(None, None)`.
fn card_expiry(raw: Option<Zeroizing<String>>) -> (Option<u8>, Option<u16>) {
    let Some(raw) = raw else { return (None, None) };
    let digits = raw
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect::<String>();
    if let Some(year) = digits.get(..4).and_then(|year| year.parse::<u16>().ok())
        && let Some(month) = digits.get(4..6).and_then(|month| month.parse::<u8>().ok())
        && (2000..=2200).contains(&year)
        && (1..=12).contains(&month)
    {
        return (Some(month), Some(year));
    }
    let mut components = raw.split(['/', '-']);
    let first = components
        .next()
        .and_then(|value| value.parse::<u16>().ok());
    let second = components
        .next()
        .and_then(|value| value.parse::<u16>().ok());
    if let (Some(first), Some(second)) = (first, second) {
        let (year, month) = if first > 12 {
            (first, second)
        } else {
            (second, first)
        };
        if (2000..=2200).contains(&year) && (1..=12).contains(&month) {
            return (u8::try_from(month).ok(), Some(year));
        }
    }
    (None, None)
}

/// Initializes a default `RecordKind::Real` login [`VaultRecord`] with the given `title`.
///
/// # Arguments
/// * `title` - Sanitized non-empty item title.
///
/// # Returns
/// * Baseline [`VaultRecord`] ready for category-specific population.
fn base_record(title: String) -> VaultRecord {
    VaultRecord {
        kind: RecordKind::Real,
        revision: 1,
        title,
        username: String::new(),
        password: String::new(),
        item_type: ItemType::Login,
        totp: None,
        details: None,
        custom_fields: Vec::new(),
        password_history: Vec::new(),
        history_cleared_hlc: HlcTimestamp::default(),
        url: None,
        notes: None,
        updated_at_unix: 0,
        folder_id: None,
        favorite: false,
        personal_folder_id: None,
        tags: Vec::new(),
        trashed_at_unix: None,
        require_step_up: false,
        hlc: HlcTimestamp::default(),
        clocks: None,
        shared_folder: None,
        file: None,
        integration_settings: None,
        emergency_policy: None,
        guardian_pass: None,
        passkey: None,
    }
}

/// Marks a `.1pux` field key as already mapped onto structured [`VaultRecord`] fields so section scanning skips duplicates.
///
/// # Arguments
/// * `consumed` - Mutable set of consumed field keys/IDs.
/// * `key` - Field key to record.
///
/// # Returns
/// * `()` after inserting `key` into `consumed`.
fn consume(consumed: &mut BTreeSet<String>, key: &str) {
    consumed.insert(key.to_owned());
}

/// Maps 1Password `categoryUuid` codes (`001` Login, `002` Card, `003`/`006` Note, `004`/`103`..`108` Identity,
/// `005` Password, `112` API Credential, `114` SSH Key, plus heuristic fallback) onto `record`.
///
/// # Arguments
/// * `record` - Mutable [`VaultRecord`] being populated.
/// * `category` - `.1pux` `categoryUuid` string.
/// * `details` - Item `details` JSON object map.
///
/// # Returns
/// * `BTreeSet<String>` of field keys consumed into structured record properties.
fn apply_category(
    record: &mut VaultRecord,
    category: &str,
    details: &Map<String, Value>,
) -> BTreeSet<String> {
    let mut consumed = BTreeSet::new();
    let login_fields = |record: &mut VaultRecord| {
        if let Some(fields) = details.get("loginFields").and_then(Value::as_array) {
            for field in fields.iter().filter_map(Value::as_object) {
                let value = field.get("value").and_then(value_text).unwrap_or_default();
                let designation = field
                    .get("designation")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match designation {
                    "username" => record.username = sanitize_text(&value, 4096, false),
                    "password" => record.password = clamp_password_bytes(&value),
                    _ if !value.is_empty() => record.custom_fields.push(CustomField {
                        label: field_label(None, field.get("name").and_then(Value::as_str)),
                        kind: match field.get("fieldType").and_then(Value::as_str) {
                            Some("P") => CustomFieldKind::Hidden,
                            Some("U") => CustomFieldKind::Url,
                            _ => CustomFieldKind::Text,
                        },
                        value: sanitize_text(&value, 16_384, false),
                    }),
                    _ => {}
                }
            }
        }
        if category == "005" && record.password.is_empty() {
            record.password =
                clamp_password_bytes(&direct_value(details, &["password"]).unwrap_or_default());
        }
        if record.username.is_empty() {
            record.username = sanitize_text(
                &direct_value(details, &["username"]).unwrap_or_default(),
                4096,
                false,
            );
        }
        if record.password.is_empty() && category != "005" {
            record.password =
                clamp_password_bytes(&direct_value(details, &["password"]).unwrap_or_default());
        }
    };
    match category {
        "001" | "005" => login_fields(record),
        "002" => {
            let (expiry_month, expiry_year) =
                card_expiry(direct_value(details, &["expiry", "monthYear"]));
            record.item_type = ItemType::PaymentCard;
            record.details = Some(ItemDetails::PaymentCard(CardDetails {
                cardholder_name: sanitize_text(
                    &direct_value(details, &["cardholder", "cardholderName"]).unwrap_or_default(),
                    256,
                    false,
                ),
                brand: direct_value(details, &["type", "creditCardType"])
                    .map(|value| sanitize_text(&value, 64, false)),
                card_number: sanitize_text(
                    &direct_value(details, &["ccnum", "creditCardNumber"]).unwrap_or_default(),
                    64,
                    false,
                ),
                expiry_month,
                expiry_year,
                cvv: direct_value(details, &["cvv"]).map(|value| sanitize_text(&value, 16, false)),
                pin: direct_value(details, &["pin"]).map(|value| sanitize_text(&value, 32, false)),
                billing_zip: direct_value(details, &["zip", "billingZip"])
                    .map(|value| sanitize_text(&value, 32, false)),
            }));
            for key in [
                "cardholder",
                "cardholderName",
                "type",
                "creditCardType",
                "ccnum",
                "creditCardNumber",
                "expiry",
                "monthYear",
                "cvv",
                "pin",
                "zip",
                "billingZip",
            ] {
                consume(&mut consumed, key);
            }
        }
        "003" | "006" => {
            record.item_type = ItemType::SecureNote;
            record.notes = direct_value(details, &["notesPlain", "notes"])
                .map(|value| sanitize_notes_text(&value, 65_536));
        }
        "004" | "103" | "104" | "106" | "108" => {
            let first = direct_value(details, &["firstname", "firstName"]).unwrap_or_default();
            let initial = direct_value(details, &["initial", "middleName"]).unwrap_or_default();
            let last = direct_value(details, &["lastname", "lastName"]).unwrap_or_default();
            let full_name = Zeroizing::new(
                [first.as_str(), initial.as_str(), last.as_str()]
                    .into_iter()
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            let address = details.get("address").and_then(Value::as_object);
            let street = address.and_then(|value| direct_value(value, &["street", "address1"]));
            record.item_type = ItemType::Identity;
            record.details = Some(ItemDetails::Identity(IdentityDetails {
                full_name: sanitize_text(
                    &direct_value(details, &["fullname", "fullName", "name"]).unwrap_or(full_name),
                    256,
                    false,
                ),
                email: direct_value(details, &["email"])
                    .map(|value| sanitize_text(&value, 320, false)),
                phone: direct_value(details, &["defphone", "phone", "cellphone"])
                    .map(|value| sanitize_text(&value, 64, false)),
                company: direct_value(details, &["company"])
                    .map(|value| sanitize_text(&value, 256, false)),
                address_line1: street.map(|value| sanitize_text(&value, 512, false)),
                address_line2: address
                    .and_then(|value| direct_value(value, &["address2", "street2"]))
                    .map(|value| sanitize_text(&value, 512, false)),
                city: address
                    .and_then(|value| direct_value(value, &["city"]))
                    .map(|value| sanitize_text(&value, 128, false)),
                state_or_region: address
                    .and_then(|value| direct_value(value, &["state", "region"]))
                    .map(|value| sanitize_text(&value, 128, false)),
                postal_code: address
                    .and_then(|value| direct_value(value, &["zip", "postalCode"]))
                    .map(|value| sanitize_text(&value, 32, false)),
                country: address
                    .and_then(|value| direct_value(value, &["country"]))
                    .map(|value| sanitize_text(&value, 128, false)),
                id_number: direct_value(
                    details,
                    &[
                        "ssn",
                        "number",
                        "passport",
                        "driverLicense",
                        "licenseNumber",
                    ],
                )
                .map(|value| sanitize_text(&value, 128, false)),
            }));
        }
        "114" => {
            let private_key = direct_value(
                details,
                &["sshKey", "private_key", "privateKey", "concealed"],
            )
            .unwrap_or_default();
            let public_key =
                direct_value(details, &["publicKey", "public_key"]).unwrap_or_default();
            let sanitized_public = sanitize_text(&public_key, 32_768, true);
            let sanitized_private = sanitize_text(&private_key, 131_072, true);
            let inspected = inspect_openssh_key(
                (!sanitized_public.is_empty()).then_some(sanitized_public.as_str()),
                (!sanitized_private.is_empty()).then_some(sanitized_private.as_str()),
            )
            .ok();
            record.item_type = ItemType::SshKey;
            record.details = Some(ItemDetails::SshKey(SshKeyDetails {
                public_key: inspected
                    .as_ref()
                    .map(|key| sanitize_text(&key.public_key, 32_768, true))
                    .unwrap_or(sanitized_public),
                private_key: sanitized_private,
                fingerprint: direct_value(details, &["fingerprint"])
                    .or_else(|| {
                        inspected
                            .as_ref()
                            .map(|key| Zeroizing::new(key.fingerprint.clone()))
                    })
                    .map(|fp| sanitize_text(&fp, 256, false))
                    .filter(|fp| !fp.is_empty()),
                key_type: direct_value(details, &["keyType", "key_type"])
                    .or_else(|| {
                        inspected
                            .as_ref()
                            .map(|key| Zeroizing::new(key.key_type.clone()))
                    })
                    .map(|kt| sanitize_text(&kt, 64, false))
                    .filter(|kt| !kt.is_empty()),
                ssh_agent_enabled: false,
            }));
            for key in [
                "sshKey",
                "private_key",
                "privateKey",
                "concealed",
                "publicKey",
                "public_key",
                "fingerprint",
                "keyType",
                "key_type",
            ] {
                consume(&mut consumed, key);
            }
        }
        "112" => {
            let access_key_id = direct_value(
                details,
                &["username", "client_id", "clientId", "accessKeyId"],
            )
            .unwrap_or_default();
            record.username = sanitize_text(&access_key_id, 4096, false);
            record.password = clamp_password_bytes(
                &direct_value(details, &["credential", "password", "secret"]).unwrap_or_default(),
            );
            record.url = direct_value(details, &["hostname", "host"])
                .map(|value| sanitize_text(&value, 65_536, false))
                .filter(|value| !value.is_empty());
            record.item_type = ItemType::ApiCredential;
            record.details = Some(ItemDetails::ApiCredential(ApiCredentialDetails {
                access_key_id: sanitize_text(&access_key_id, 512, false),
                scope: direct_value(details, &["scope", "validFrom", "filename"])
                    .map(|value| sanitize_text(&value, 1024, true))
                    .filter(|value| !value.is_empty()),
                expires_at_unix: direct_value(details, &["expires", "expiresAt", "expiration"])
                    .and_then(|value| date_to_unix(&value)),
            }));
        }
        _ => {
            let has_identity = direct_value(
                details,
                &[
                    "ssn",
                    "number",
                    "passport",
                    "driverLicense",
                    "licenseNumber",
                ],
            )
            .is_some();
            let has_login =
                direct_value(details, &["password", "username", "credential"]).is_some();
            if has_identity {
                apply_category(record, "004", details);
            } else if has_login {
                login_fields(record);
            } else {
                record.item_type = ItemType::SecureNote;
                record.notes = direct_value(details, &["notesPlain", "notes"])
                    .map(|value| sanitize_notes_text(&value, 65_536));
            }
        }
    }
    if record.notes.is_none()
        && let Some(notes) = direct_value(details, &["notesPlain", "notes"])
    {
        let sanitized = sanitize_notes_text(&notes, 65_536);
        if !sanitized.is_empty() {
            record.notes = Some(sanitized);
        }
    }
    mark_present_consumed_keys(
        details,
        &[
            "username",
            "password",
            "credential",
            "notesPlain",
            "notes",
            "cardholder",
            "cardholderName",
            "type",
            "creditCardType",
            "ccnum",
            "creditCardNumber",
            "expiry",
            "monthYear",
            "cvv",
            "pin",
            "zip",
            "billingZip",
            "firstname",
            "firstName",
            "initial",
            "middleName",
            "lastname",
            "lastName",
            "fullname",
            "fullName",
            "name",
            "email",
            "defphone",
            "phone",
            "cellphone",
            "company",
            "address",
            "ssn",
            "number",
            "passport",
            "driverLicense",
            "licenseNumber",
            "sshKey",
            "private_key",
            "privateKey",
            "concealed",
            "publicKey",
            "public_key",
            "fingerprint",
            "keyType",
            "key_type",
            "client_id",
            "clientId",
            "accessKeyId",
            "secret",
            "hostname",
            "host",
            "scope",
            "validFrom",
            "filename",
            "expires",
            "expiresAt",
            "expiration",
        ],
        &mut consumed,
    );
    consumed
}

/// Pre-assigned Coyote UUID lookup table resolving `.1pux` cross-item `reference` fields within and across vaults.
#[derive(Default)]
struct GraphIds {
    by_position: BTreeMap<(usize, usize), Uuid>,
    by_vault: BTreeMap<(String, String), Uuid>,
    fallback: BTreeMap<String, Option<Uuid>>,
}

impl GraphIds {
    /// Registers a freshly assigned Coyote `id` for `(vault_index, item_index)` and `(vault_uuid, item_uuid)`,
    /// marking `fallback` ambiguous (`None`) if two distinct vaults reuse the same `item_uuid`.
    ///
    /// # Arguments
    /// * `position` - `(vault_index, item_index)` coordinates in `export.data`.
    /// * `vault_uuid` - Source `.1pux` vault identifier.
    /// * `item_uuid` - Source `.1pux` item identifier.
    /// * `id` - Assigned Coyote item [`Uuid`].
    ///
    /// # Returns
    /// * `()` after updating position, per-vault, and unambiguous global fallback maps.
    fn insert(&mut self, position: (usize, usize), vault_uuid: &str, item_uuid: &str, id: Uuid) {
        self.by_position.insert(position, id);
        let key = (vault_uuid.to_owned(), item_uuid.to_owned());
        self.by_vault.entry(key).or_insert(id);
        self.fallback
            .entry(item_uuid.to_owned())
            .and_modify(|existing| {
                if *existing != Some(id) {
                    *existing = None;
                }
            })
            .or_insert(Some(id));
    }

    /// Looks up the pre-assigned Coyote item [`Uuid`] for `(vault_index, item_index)`.
    ///
    /// # Arguments
    /// * `position` - `(vault_index, item_index)` tuple.
    ///
    /// # Returns
    /// * `Some(Uuid)` when the item at `position` was included in the import, or `None`.
    fn id_for_position(&self, position: (usize, usize)) -> Option<Uuid> {
        self.by_position.get(&position).copied()
    }

    /// Resolves a `.1pux` item reference `item_uuid` preferring the same `vault_uuid` before an unambiguous cross-vault match.
    ///
    /// # Arguments
    /// * `vault_uuid` - Source `.1pux` vault UUID of the referencing item.
    /// * `item_uuid` - Referenced `.1pux` target item UUID.
    ///
    /// # Returns
    /// * `Some(Uuid)` target Coyote item ID when uniquely resolved, or `None` if omitted or ambiguous.
    fn resolve(&self, vault_uuid: &str, item_uuid: &str) -> Option<Uuid> {
        self.by_vault
            .get(&(vault_uuid.to_owned(), item_uuid.to_owned()))
            .copied()
            .or_else(|| self.fallback.get(item_uuid).copied().flatten())
    }
}

/// Shared conversion context bundling the open [`ZipArchive`], link graph, mutable report,
/// running attachment byte total, and dry-run disposition.
struct Conversion<'a> {
    archive: &'a ZipArchive,
    ids: &'a GraphIds,
    report: &'a mut OnePuxImportReport,
    attachment_bytes: usize,
    dry_run: bool,
}

/// Locates, bounds-checks (`<= 12 MiB` per file, `<= 8` per item, `<= 256 MiB` total), extracts,
/// and filename-sanitizes a `files/<documentId>__*` attachment referenced by `attributes`, dropping
/// the decompressed buffer immediately when `conversion.dry_run == true`.
///
/// # Arguments
/// * `conversion` - Mutable [`Conversion`] context holding the ZIP archive, byte counters, and report.
/// * `attributes` - `.1pux` `file` or `documentAttributes` JSON object.
/// * `attachments` - Destination per-item `(sanitized_filename, Zeroizing<Vec<u8>>)` attachment list.
/// * `item_attachment_count` - Per-item accepted attachment counter (enforced across dry-run and live mode).
///
/// # Returns
/// * `Ok(())` after extracting or recording a skipped attachment, or `Err(VaultError)` on cumulative cap overflow or ZIP corruption.
fn attach_document(
    conversion: &mut Conversion<'_>,
    attributes: &Map<String, Value>,
    attachments: &mut Vec<(String, Zeroizing<Vec<u8>>)>,
    item_attachment_count: &mut usize,
) -> Result<(), VaultError> {
    let Some(document_id) = attributes
        .get("documentId")
        .or_else(|| attributes.get("document_id"))
        .or_else(|| attributes.get("id"))
        .and_then(Value::as_str)
    else {
        return Ok(());
    };
    if document_id.is_empty()
        || !document_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Ok(());
    }
    if *item_attachment_count >= MAX_ATTACHMENTS_PER_ITEM {
        conversion.report.skipped_excess_attachments += 1;
        return Ok(());
    }
    let filename = attributes
        .get("fileName")
        .or_else(|| attributes.get("filename"))
        .or_else(|| attributes.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("attachment.bin");
    let expected = format!("files/{document_id}__{filename}");
    let prefix = format!("files/{document_id}_");
    let Some(entry) = conversion.archive.find_document_entry(&expected, &prefix) else {
        return Ok(());
    };
    if entry.uncompressed_size > MAX_FILE_BYTES {
        conversion.report.skipped_oversized_attachments += 1;
        return Ok(());
    }
    let bytes = conversion.archive.extract(entry, MAX_FILE_BYTES)?;
    if bytes.len() > MAX_FILE_BYTES {
        conversion.report.skipped_oversized_attachments += 1;
        return Ok(());
    }
    conversion.attachment_bytes = conversion
        .attachment_bytes
        .checked_add(bytes.len())
        .ok_or(VaultError::Crypto("attachment total exceeds its limit"))?;
    if conversion.attachment_bytes > MAX_1PUX_ATTACHMENT_TOTAL_BYTES {
        return Err(VaultError::Crypto("attachment total exceeds its limit"));
    }
    *item_attachment_count += 1;
    if !conversion.dry_run {
        attachments.push((sanitize_imported_filename(filename), bytes));
    }
    conversion.report.imported_attachments += 1;
    Ok(())
}

/// Converts a single unconsumed `.1pux` section or detail field into an `ItemLink`, primary/secondary TOTP,
/// file attachment, or typed (`Hidden`, `Url`, `Text`) [`CustomField`] on `record`.
///
/// # Arguments
/// * `conversion` - Mutable [`Conversion`] state for link resolution, attachments, and report counters.
/// * `record` - Target [`VaultRecord`] receiving TOTP or custom fields.
/// * `vault_uuid` - Source `.1pux` vault UUID used when resolving cross-item references.
/// * `field` - JSON object representing the field (`id`/`name`, `title`/`label`, `value`).
/// * `section` - Optional enclosing section title prefixed onto custom-field labels.
/// * `consumed` - Set of field IDs already absorbed by [`apply_category`].
/// * `attachments` - Mutable per-item attachment vector.
/// * `item_attachment_count` - Per-item attachment counter shared with [`attach_document`].
///
/// # Returns
/// * `Ok(())` when the field is converted or skipped cleanly, or `Err(VaultError)` if an embedded document fails extraction.
#[allow(clippy::too_many_arguments)]
fn convert_section_field(
    conversion: &mut Conversion<'_>,
    record: &mut VaultRecord,
    vault_uuid: &str,
    field: &Map<String, Value>,
    section: Option<&str>,
    consumed: &BTreeSet<String>,
    attachments: &mut Vec<(String, Zeroizing<Vec<u8>>)>,
    item_attachment_count: &mut usize,
) -> Result<(), VaultError> {
    let id = field
        .get("id")
        .or_else(|| field.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if consumed.contains(id) {
        return Ok(());
    }
    let value = field.get("value").unwrap_or(&Value::Null);
    let object = value.as_object();
    let label = field_label(
        section,
        field
            .get("title")
            .or_else(|| field.get("label"))
            .and_then(Value::as_str)
            .or(if id.is_empty() { None } else { Some(id) }),
    );
    let reference = object
        .and_then(|value| value.get("reference"))
        .and_then(value_text);
    if let Some(target) = reference {
        if let Some(target_id) = conversion.ids.resolve(vault_uuid, &target) {
            record.custom_fields.push(CustomField {
                label,
                kind: CustomFieldKind::ItemLink,
                value: target_id.to_string(),
            });
            conversion.report.resolved_links += 1;
        } else {
            record.custom_fields.push(CustomField {
                label,
                kind: CustomFieldKind::Text,
                value: sanitize_text(
                    &format!("Unresolved 1Password item ({})", target.as_str()),
                    16_384,
                    false,
                ),
            });
            conversion.report.unresolved_links += 1;
        }
        return Ok(());
    }
    let totp = object
        .and_then(|value| value.get("totp"))
        .and_then(value_text)
        .or_else(|| id.starts_with("TOTP_").then(|| value_text(value)).flatten());
    if let Some(totp) = totp.filter(|value| !value.is_empty()) {
        if record.totp.is_none() && TotpConfig::parse(&totp).is_ok() {
            record.totp = Some(sanitize_text(&totp, 2048, false));
        } else {
            record.custom_fields.push(CustomField {
                label,
                kind: CustomFieldKind::Hidden,
                value: sanitize_text(&totp, 2048, false),
            });
        }
        return Ok(());
    }
    if let Some(attributes) = object
        .and_then(|value| value.get("file"))
        .and_then(Value::as_object)
    {
        return attach_document(conversion, attributes, attachments, item_attachment_count);
    }
    let hidden = [
        "concealed",
        "creditCardNumber",
        "sshKey",
        "password",
        "credential",
    ];
    let mut selected = None;
    for key in hidden {
        if let Some(value) = object
            .and_then(|object| object.get(key))
            .and_then(value_text)
        {
            selected = Some((CustomFieldKind::Hidden, value));
            break;
        }
    }
    if let Some(value) = object
        .and_then(|object| object.get("url"))
        .and_then(value_text)
    {
        selected = Some((CustomFieldKind::Url, value));
    }
    if selected.is_none()
        && let Some(object) = object
    {
        for key in [
            "address",
            "monthYear",
            "date",
            "string",
            "email",
            "phone",
            "menu",
            "gender",
            "creditCardType",
        ] {
            if let Some(value) = object.get(key) {
                let rendered =
                    value_text(value).unwrap_or_else(|| Zeroizing::new(value.to_string()));
                if !rendered.is_empty() {
                    selected = Some((CustomFieldKind::Text, rendered));
                    break;
                }
            }
        }
    }
    let (kind, text) = selected.unwrap_or_else(|| {
        (
            CustomFieldKind::Text,
            value_text(value).unwrap_or_else(|| Zeroizing::new(value.to_string())),
        )
    });
    let text = sanitize_text(&text, 16_384, false);
    if !text.is_empty() && text != "null" && text != "{}" {
        record.custom_fields.push(CustomField {
            label,
            kind,
            value: text,
        });
    }
    Ok(())
}

/// Scans `value` recursively for unexported passkey metadata objects and appends human-readable
/// re-enrollment reminders to `record.notes`.
///
/// # Arguments
/// * `value` - Item JSON subtree being inspected.
/// * `record` - Target [`VaultRecord`] receiving explanatory passkey notes.
/// * `report` - Mutable [`OnePuxImportReport`] incrementing `passkey_notes_count`.
///
/// # Returns
/// * `()` after recording any discovered passkey stubs.
fn preserve_passkeys(value: &Value, record: &mut VaultRecord, report: &mut OnePuxImportReport) {
    match value {
        Value::Array(values) => {
            for value in values {
                preserve_passkeys(value, record, report);
            }
        }
        Value::Object(object) => {
            let is_passkey = object.get("type").and_then(Value::as_str) == Some("passkey")
                || object.contains_key("relyingParty")
                || object.contains_key("rpId")
                || object.contains_key("relying_party");
            if is_passkey {
                let rp = direct_value(object, &["relyingParty", "rpId", "rp", "relying_party"])
                    .unwrap_or_else(|| Zeroizing::new("unknown site".into()));
                let username = direct_value(object, &["username", "userName", "user"])
                    .unwrap_or_else(|| Zeroizing::new("unknown user".into()));
                append_note(
                    record,
                    &format!(
                        "Passkey for {} ({}): the private key was not exported. Re-enroll this passkey after import.",
                        rp.as_str(),
                        username.as_str()
                    ),
                );
                report.passkey_notes_count += 1;
            }
            for value in object.values() {
                preserve_passkeys(value, record, report);
            }
        }
        _ => {}
    }
}

/// Prioritizes `ItemLink` and `Hidden` custom fields ahead of plain text/URLs when truncating at [`MAX_CUSTOM_FIELDS`],
/// spilling overflow non-secret `Text` and `Url` fields into `record.notes`.
///
/// # Arguments
/// * `record` - Mutable [`VaultRecord`] whose `custom_fields` vector is finalized.
/// * `report` - Mutable [`OnePuxImportReport`] incrementing `truncated_fields` on overflow.
///
/// # Returns
/// * `()` after sorting and bounding `record.custom_fields`.
fn finish_custom_fields(record: &mut VaultRecord, report: &mut OnePuxImportReport) {
    record.custom_fields.sort_by_key(|field| match field.kind {
        CustomFieldKind::ItemLink => 0,
        CustomFieldKind::Hidden => 1,
        _ => 2,
    });
    if record.custom_fields.len() > MAX_CUSTOM_FIELDS {
        for field in record.custom_fields.split_off(MAX_CUSTOM_FIELDS) {
            if matches!(field.kind, CustomFieldKind::Text | CustomFieldKind::Url) {
                append_note(record, &format!("{}: {}", field.label, field.value));
            }
            report.truncated_fields += 1;
        }
    }
}

/// Evaluates whether `item` inside `vault` should be imported under `options.include_archived` and `options.include_trashed`.
///
/// # Arguments
/// * `vault` - Enclosing `.1pux` vault JSON object.
/// * `item` - Candidate `.1pux` item JSON object.
/// * `options` - Active [`OnePuxImportOptions`].
///
/// # Returns
/// * `true` when `item` passes archived and trashed filters; `false` when excluded.
fn item_included(vault: &Value, item: &Value, options: OnePuxImportOptions) -> bool {
    let state = item
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let trashed = state == "trashed"
        || vault
            .pointer("/attrs/type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("trash"));
    (!state.eq("archived") || options.include_archived) && (!trashed || options.include_trashed)
}

/// Converts a single `.1pux` item JSON object into a validated [`PreparedImportEntry`] (`(Uuid, VaultRecord, attachments)`).
///
/// # Arguments
/// * `conversion` - Mutable [`Conversion`] context holding the archive, link graph, and report.
/// * `id` - Pre-assigned Coyote item [`Uuid`].
/// * `vault_uuid` - Source `.1pux` vault UUID used for same-vault link resolution.
/// * `vault` - Enclosing `.1pux` vault JSON object.
/// * `item` - `.1pux` item JSON object to map.
/// * `personal_folder_id` - Optional target Personal Folder [`Uuid`].
///
/// # Returns
/// * `Ok(PreparedImportEntry)` with validated record and zeroizing attachment payloads, or `Err(VaultError)`.
fn convert_item(
    conversion: &mut Conversion<'_>,
    id: Uuid,
    vault_uuid: &str,
    vault: &Value,
    item: &Value,
    personal_folder_id: Option<Uuid>,
) -> Result<PreparedImportEntry, VaultError> {
    let _ = vault_uuid;
    let empty_map = Map::new();
    let overview = item
        .get("overview")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let details = item
        .get("details")
        .and_then(Value::as_object)
        .unwrap_or(&empty_map);
    let title = direct_value(overview, &["title"]).unwrap_or_default();
    let title = sanitize_text(&title, 4096, false);
    let mut record = base_record(if title.is_empty() {
        "Untitled".into()
    } else {
        title
    });
    record.personal_folder_id = personal_folder_id;
    record.favorite = item
        .get("favIndex")
        .or_else(|| overview.get("favIndex"))
        .and_then(value_text)
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|value| value > 0);
    record.updated_at_unix = item
        .as_object()
        .and_then(|object| direct_value(object, &["updatedAt", "createdAt"]))
        .or_else(|| direct_value(overview, &["updatedAt", "createdAt"]))
        .and_then(|value| value.parse().ok())
        .unwrap_or_default();
    record.trashed_at_unix = (item.get("state").and_then(Value::as_str) == Some("trashed")
        || vault
            .pointer("/attrs/type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind.eq_ignore_ascii_case("trash")))
    .then_some(record.updated_at_unix);
    if record.trashed_at_unix.is_some() {
        conversion.report.imported_trashed += 1;
    }
    let mut tags = Vec::new();
    let mut seen_tags = BTreeSet::new();
    if item.get("state").and_then(Value::as_str) == Some("archived") {
        tags.push("archived".to_owned());
        seen_tags.insert("archived".to_owned());
    }
    let raw_tags = overview
        .get("tags")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for tag in raw_tags.iter().filter_map(Value::as_str) {
        let tag = sanitize_text(tag.trim_start_matches('#'), 64, false);
        if !tag.is_empty() && seen_tags.insert(tag.to_lowercase()) {
            if tags.len() < 16 {
                tags.push(tag);
            } else {
                append_note(&mut record, &format!("Additional tag: {tag}"));
            }
        }
    }
    record.tags = tags;
    let urls = overview
        .get("urls")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let primary_url = direct_value(overview, &["url"]).or_else(|| {
        urls.first()
            .and_then(|entry| direct_value(entry.as_object()?, &["url"]))
    });
    record.url = primary_url
        .as_ref()
        .map(|url| sanitize_text(url, 65_536, false));
    struct ZeroizeUrlSet(BTreeSet<String>);
    impl Drop for ZeroizeUrlSet {
        /// Zeroizes every URL string in `self.0` on drop.
        ///
        /// # Arguments
        /// * None.
        ///
        /// # Returns
        /// * `()` after draining and scrubbing all URL strings.
        fn drop(&mut self) {
            for mut u in std::mem::take(&mut self.0) {
                u.zeroize();
            }
        }
    }
    let mut seen_urls = ZeroizeUrlSet(BTreeSet::new());
    if let Some(url) = &record.url {
        seen_urls.0.insert(url.clone());
    }
    for entry in urls {
        if let Some(object) = entry.as_object()
            && let Some(url) = direct_value(object, &["url"])
            && seen_urls.0.insert(url.as_str().to_owned())
        {
            let raw_label = direct_value(object, &["label"]);
            record.custom_fields.push(CustomField {
                label: field_label(
                    None,
                    raw_label.as_ref().map(|s| s.as_str()).or(Some("Website")),
                ),
                kind: CustomFieldKind::Url,
                value: sanitize_text(&url, 16_384, false),
            });
        }
    }
    record.password_history = parse_history(details);
    let consumed = apply_category(
        &mut record,
        item.get("categoryUuid")
            .and_then(Value::as_str)
            .unwrap_or_default(),
        details,
    );
    let mut attachments = ZeroizeOnePuxAttachments(Vec::new());
    let mut item_attachment_count = 0usize;
    for (key, value) in details
        .get("fields")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if consumed.contains(key) {
            continue;
        }
        let mut field = Map::new();
        field.insert("id".into(), Value::String(key.clone()));
        field.insert("value".into(), value.clone());
        let field_guard = ZeroizedJson(Value::Object(field));
        let field_obj = field_guard.as_object().ok_or_else(invalid_archive)?;
        convert_section_field(
            conversion,
            &mut record,
            vault_uuid,
            field_obj,
            None,
            &consumed,
            &mut attachments.0,
            &mut item_attachment_count,
        )?;
    }
    for (key, value) in details {
        if consumed.contains(key)
            || [
                "fields",
                "loginFields",
                "passwordHistory",
                "sections",
                "documentAttributes",
                "notesPlain",
                "notes",
            ]
            .contains(&key.as_str())
        {
            continue;
        }
        let mut field = Map::new();
        field.insert("id".into(), Value::String(key.clone()));
        field.insert("value".into(), value.clone());
        let field_guard = ZeroizedJson(Value::Object(field));
        let field_obj = field_guard.as_object().ok_or_else(invalid_archive)?;
        convert_section_field(
            conversion,
            &mut record,
            vault_uuid,
            field_obj,
            None,
            &consumed,
            &mut attachments.0,
            &mut item_attachment_count,
        )?;
    }
    if let Some(sections) = details.get("sections").and_then(Value::as_array) {
        for section in sections.iter().filter_map(Value::as_object) {
            let section_title = section.get("title").and_then(Value::as_str);
            for field in section
                .get("fields")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_object)
            {
                convert_section_field(
                    conversion,
                    &mut record,
                    vault_uuid,
                    field,
                    section_title,
                    &consumed,
                    &mut attachments.0,
                    &mut item_attachment_count,
                )?;
            }
        }
    }
    if let Some(attributes) = details.get("documentAttributes").and_then(Value::as_object) {
        attach_document(
            conversion,
            attributes,
            &mut attachments.0,
            &mut item_attachment_count,
        )?;
    }
    preserve_passkeys(item, &mut record, conversion.report);
    finish_custom_fields(&mut record, conversion.report);
    record.validate_real_payload()?;
    Ok((id, record, std::mem::take(&mut attachments.0)))
}

/// Maps `.1pux` vault indices to resolved/planned Personal Folder UUIDs alongside newly created `(Uuid, name)` pairs.
struct FolderPlan {
    folders: BTreeMap<usize, Option<Uuid>>,
    create: Vec<(Uuid, String)>,
}

impl Drop for FolderPlan {
    /// Zeroizes any remaining planned Personal Folder names when `FolderPlan` drops on error or dry run.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after zeroizing every `(Uuid, String)` folder name remaining in `self.create`.
    fn drop(&mut self) {
        for (_, name) in &mut self.create {
            name.zeroize();
        }
    }
}

/// RAII wrapper zeroizing lowercased Personal Folder name lookup keys on drop.
struct ZeroizeOnePuxNameMap(BTreeMap<String, Uuid>);

impl Drop for ZeroizeOnePuxNameMap {
    /// Zeroizes every folder-name key in `self.0` on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after draining and scrubbing all map keys.
    fn drop(&mut self) {
        for (mut key, _) in std::mem::take(&mut self.0) {
            key.zeroize();
        }
    }
}

/// RAII wrapper zeroizing `(Uuid, String)` Personal Folder lists on drop across local import paths.
struct ZeroizeOnePuxFolders(Vec<(Uuid, String)>);

impl Drop for ZeroizeOnePuxFolders {
    /// Zeroizes every folder name stored in `self.0` on drop.
    ///
    /// # Arguments
    /// * None.
    ///
    /// # Returns
    /// * `()` after scrubbing all folder name allocations.
    fn drop(&mut self) {
        for (_, name) in &mut self.0 {
            name.zeroize();
        }
    }
}

/// Collects all vault JSON objects from `export.data` across either `accounts[*].vaults[*]` or top-level `vaults[*]`.
///
/// # Arguments
/// * `data` - Root `export.data` JSON [`Value`].
///
/// # Returns
/// * `Vec<&Value>` referencing every vault object in `data`.
fn collect_1pux_vaults(data: &Value) -> Vec<&Value> {
    let from_accounts = data
        .get("accounts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|account| account.get("vaults").and_then(Value::as_array))
        .flatten()
        .collect::<Vec<_>>();
    if !from_accounts.is_empty() {
        return from_accounts;
    }
    data.get("vaults")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .collect()
}

/// Verifies that `export.attributes.version` parses as a supported `.1pux` schema version (`1..=10`).
///
/// # Arguments
/// * `attributes` - Root JSON object parsed from `export.attributes`.
///
/// # Returns
/// * `true` when `version` is an integer in `1..=10`; `false` otherwise.
fn is_supported_1pux_version(attributes: &Map<String, Value>) -> bool {
    attributes
        .get("version")
        .and_then(value_text)
        .and_then(|text| text.trim().parse::<u32>().ok())
        .is_some_and(|version| (1..=10).contains(&version))
}

/// Validated, pre-commit output produced by [`prepare_1pux_from_path`].
pub type PreparedOnePuxOutput = (
    Vec<(Uuid, String)>,
    Vec<PreparedImportEntry>,
    OnePuxImportReport,
);

/// Plans Personal Folder reuse and creation for non-default `.1pux` vaults when `options.create_vault_folders` is enabled.
///
/// # Arguments
/// * `existing` - Existing `(folder_id, name)` Personal Folders in the destination Coyote vault.
/// * `vault_entries` - Slice of `.1pux` vault JSON objects from `export.data`.
/// * `options` - Active [`OnePuxImportOptions`].
///
/// # Returns
/// * `Ok(FolderPlan)` mapping each `.1pux` vault index to its optional Personal Folder UUID, or `Err(VaultError)` if a folder name fails validation.
fn plan_folders(
    existing: &[(Uuid, String)],
    vault_entries: &[&Value],
    options: OnePuxImportOptions,
) -> Result<FolderPlan, VaultError> {
    let empty_map = Map::new();
    let mut existing_by_lower = ZeroizeOnePuxNameMap(BTreeMap::new());
    for (existing_id, folder_name) in existing {
        existing_by_lower
            .0
            .insert(folder_name.to_ascii_lowercase(), *existing_id);
    }
    let mut planned = ZeroizeOnePuxNameMap(BTreeMap::new());
    let mut plan = FolderPlan {
        folders: BTreeMap::new(),
        create: Vec::new(),
    };
    for (vault_index, vault_value) in vault_entries.iter().enumerate() {
        let attributes = vault_value
            .get("attrs")
            .and_then(Value::as_object)
            .unwrap_or(&empty_map);
        let name = Zeroizing::new(sanitize_text(
            &direct_value(attributes, &["name"]).unwrap_or_default(),
            coyote_vault_core::envelope::MAX_PERSONAL_FOLDER_NAME_CHARS,
            false,
        ));
        let is_default_personal = attributes
            .get("default")
            .and_then(Value::as_bool)
            .unwrap_or(false)
            && direct_value(attributes, &["type"])
                .is_some_and(|kind| kind.eq_ignore_ascii_case("P"));
        let folder = if options.create_vault_folders && !name.is_empty() && !is_default_personal {
            coyote_vault_core::storage::validate_personal_folder_name(&name)?;
            let mut normalized = Zeroizing::new(name.to_ascii_lowercase());
            if let Some(&existing_id) = existing_by_lower.0.get(normalized.as_str()) {
                Some(existing_id)
            } else if let Some(id) = planned.0.get(normalized.as_str()) {
                Some(*id)
            } else {
                if existing_by_lower.0.len().saturating_add(plan.create.len())
                    >= coyote_vault_core::storage::MAX_INDEX_PERSONAL_FOLDERS
                {
                    return Err(VaultError::Crypto(
                        "1PUX personal folder limit exceeded (16,384)",
                    ));
                }
                let id = Uuid::new_v4();
                planned.0.insert(std::mem::take(&mut *normalized), id);
                let mut owned_name = name;
                plan.create.push((id, std::mem::take(&mut *owned_name)));
                Some(id)
            }
        } else {
            None
        };
        plan.folders.insert(vault_index, folder);
    }
    Ok(plan)
}

/// Validates and converts a `.1pux` archive without holding an open [`Vault`] handle.
///
/// # Arguments
/// * `existing_folders` - Existing `(folder_id, name)` Personal Folders in the destination vault.
/// * `path` - Filesystem path to the regular `.1pux` archive (`<= 512 MiB`).
/// * `options` - [`OnePuxImportOptions`] controlling archived/trashed items, folder creation, and dry-run mode.
///
/// # Returns
/// * `Ok(PreparedOnePuxOutput)` containing planned folders, prepared records/attachments (empty on `dry_run`), and [`OnePuxImportReport`], or `Err(VaultError)`.
pub fn prepare_1pux_from_path(
    existing_folders: &[(Uuid, String)],
    path: &Path,
    options: OnePuxImportOptions,
) -> Result<PreparedOnePuxOutput, VaultError> {
    let archive = ZipArchive::open(path)?;
    let attributes = archive.json("export.attributes")?;
    let attributes = attributes.as_object().ok_or_else(invalid_archive)?;
    if !is_supported_1pux_version(attributes) {
        return Err(invalid_archive());
    }
    let data = archive.json("export.data")?;
    let vault_entries = collect_1pux_vaults(&data);
    let mut ids = GraphIds::default();
    let mut item_count = 0usize;
    for (vault_index, vault_entry) in vault_entries.iter().enumerate() {
        let vault_uuid = vault_entry
            .pointer("/attrs/uuid")
            .and_then(Value::as_str)
            .unwrap_or_default();
        for (item_index, item) in vault_entry
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .enumerate()
        {
            item_count += 1;
            if item_count > MAX_1PUX_ITEMS {
                return Err(VaultError::Crypto("1PUX item limit exceeded"));
            }
            if !item_included(vault_entry, item, options) {
                continue;
            }
            let item_uuid = item
                .get("uuid")
                .or_else(|| item.get("itemUuid"))
                .and_then(Value::as_str)
                .ok_or_else(invalid_archive)?;
            ids.insert(
                (vault_index, item_index),
                vault_uuid,
                item_uuid,
                Uuid::new_v4(),
            );
        }
    }
    let mut folders = plan_folders(existing_folders, &vault_entries, options)?;
    let report_folder_count = folders.create.len();
    let mut report = OnePuxImportReport {
        created_folders: report_folder_count,
        ..OnePuxImportReport::default()
    };
    let (entries, imported_items) = {
        let mut conversion = Conversion {
            archive: &archive,
            ids: &ids,
            report: &mut report,
            attachment_bytes: 0,
            dry_run: options.dry_run,
        };
        let mut entries = crate::archive_worker::ZeroizePreparedGuard(Vec::new());
        let mut imported_items = 0usize;
        for (vault_index, vault_entry) in vault_entries.iter().enumerate() {
            let vault_uuid = vault_entry
                .pointer("/attrs/uuid")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let folder_id = if options.dry_run {
                None
            } else {
                folders.folders.get(&vault_index).copied().flatten()
            };
            for (item_index, item) in vault_entry
                .get("items")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if item_included(vault_entry, item, options) {
                    let target_id = ids
                        .id_for_position((vault_index, item_index))
                        .ok_or_else(invalid_archive)?;
                    let converted = convert_item(
                        &mut conversion,
                        target_id,
                        vault_uuid,
                        vault_entry,
                        item,
                        folder_id,
                    )?;
                    converted.1.validate_real_payload()?;
                    imported_items += 1;
                    if !options.dry_run {
                        entries.0.push(converted);
                    }
                }
            }
        }
        (std::mem::take(&mut entries.0), imported_items)
    };
    let mut entries = crate::archive_worker::ZeroizePreparedGuard(entries);
    report.imported_items = imported_items;
    if options.dry_run {
        Ok((Vec::new(), Vec::new(), report))
    } else {
        Ok((
            std::mem::take(&mut folders.create),
            std::mem::take(&mut entries.0),
            report,
        ))
    }
}

/// Validates, converts, and atomically imports (or dry-run previews) a `.1pux` archive into `vault`.
///
/// # Arguments
/// * `vault` - Mutable unlocked [`Vault`] receiving imported Personal Folders, items, and attachments.
/// * `path` - Filesystem path to the regular `.1pux` archive (`<= 512 MiB`).
/// * `options` - [`OnePuxImportOptions`] controlling archived/trashed items, folder creation, and dry-run mode.
///
/// # Returns
/// * `Ok(OnePuxImportReport)` summarizing imported or previewed counts, or `Err(VaultError)` on archive validation or SQLite commit failure.
pub fn import_1pux_from_path(
    vault: &mut Vault,
    path: &Path,
    options: OnePuxImportOptions,
) -> Result<OnePuxImportReport, VaultError> {
    let existing = ZeroizeOnePuxFolders(
        vault
            .list_personal_folders()?
            .into_iter()
            .map(|folder| (folder.folder_id, folder.name.clone()))
            .collect::<Vec<_>>(),
    );
    let (created_raw, entries_raw, report) = prepare_1pux_from_path(&existing.0, path, options)?;
    let created_folders = ZeroizeOnePuxFolders(created_raw);
    let entries = crate::archive_worker::ZeroizePreparedGuard(entries_raw);
    if !options.dry_run {
        vault.import_prepared_entries_with_folders(&created_folders.0, &entries.0)?;
    }
    Ok(report)
}
