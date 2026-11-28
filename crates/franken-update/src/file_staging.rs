//! Restartable, bounded staging on ordinary Unix files for the offline update owner.
//!
//! The directory holds three files: a checksummed capacity header, the admitted
//! manifest copy, and the payload. All handles stay exclusively locked until this
//! owner is dropped. A process exit releases the locks; no stale lock file needs
//! deleting. The engine still owns signature verification, admission, checkpoints,
//! and activation policy. The header checksum is corruption detection, not trust.
//!
//! Creation is explicit and exclusive: an existing directory is never adopted or
//! formatted. Opening checks exact header geometry and bounds before allocating,
//! refuses symlinks, special files and additional hard links, and never repairs a
//! file. Reset and truncation keep the same locked inodes. A successful sync covers
//! the files, their directory, and the parent directory entry before a journal
//! checkpoint can name the bytes. No payload-sized allocation is made here.
//!
//! The containing directory must belong to the cooperating update owner. As in
//! the speaker's regular-file journal medium, metadata checks and opens are
//! separate calls: device/inode comparisons detect replacement, but this is not
//! a hostile-directory sandbox. Locks are advisory. This backend performs no
//! device, flash, network, bootloader, or vendor-package operation. Host file sync
//! and process restart are not qualification of a target device's power-loss
//! behavior. A failed creation leaves any files it made for inspection.

use crate::UpdateError;
use crate::engine::Staging;
use crate::manifest::MAX_MANIFEST;
use std::cell::Cell;
use std::fs::{DirBuilder, File, Metadata, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

const MAGIC: [u8; 8] = *b"FFWSTAGE";
const FORMAT: u8 = 1;
const HEADER_BYTES: usize = 48;
const HEADER_NAME: &str = "staging.meta";
const MANIFEST_NAME: &str = "manifest.ffwm";
const ARTIFACT_NAME: &str = "artifact.bin";

/// A file-backed [`Staging`] owner. Only [`Self::create_new`] creates storage;
/// [`Self::open_existing`] reopens it without changing its contents.
#[derive(Debug)]
pub struct FileStaging {
    header: File,
    manifest: File,
    artifact: File,
    directory: File,
    parent: File,
    capacity: u32,
    poisoned: Cell<bool>,
}

fn same_file(named: &Metadata, opened: &Metadata) -> bool {
    named.dev() == opened.dev() && named.ino() == opened.ino()
}

fn open_directory(path: &Path) -> Result<File, UpdateError> {
    let named = std::fs::symlink_metadata(path).map_err(|_| UpdateError::StagingIo)?;
    if !named.file_type().is_dir() {
        return Err(UpdateError::StagingIo);
    }
    let file = File::open(path).map_err(|_| UpdateError::StagingIo)?;
    let opened = file.metadata().map_err(|_| UpdateError::StagingIo)?;
    if !opened.file_type().is_dir() || !same_file(&named, &opened) {
        return Err(UpdateError::StagingIo);
    }
    Ok(file)
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn create_file(path: &Path) -> Result<File, UpdateError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| UpdateError::StagingIo)?;
    file.try_lock().map_err(|_| UpdateError::StagingIo)?;
    Ok(file)
}

fn open_file(path: &Path) -> Result<File, UpdateError> {
    let named = std::fs::symlink_metadata(path).map_err(|_| UpdateError::StagingIo)?;
    if !named.file_type().is_file() || named.nlink() != 1 {
        return Err(UpdateError::StagingIo);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|_| UpdateError::StagingIo)?;
    file.try_lock().map_err(|_| UpdateError::StagingIo)?;
    let opened = file.metadata().map_err(|_| UpdateError::StagingIo)?;
    if !opened.file_type().is_file() || opened.nlink() != 1 || !same_file(&named, &opened) {
        return Err(UpdateError::StagingIo);
    }
    Ok(file)
}

fn encode_header(capacity: u32) -> [u8; HEADER_BYTES] {
    let mut header = [0u8; HEADER_BYTES];
    header[..8].copy_from_slice(&MAGIC);
    header[8] = FORMAT;
    header[12..16].copy_from_slice(&capacity.to_be_bytes());
    let digest = crate::sha256(&[&header[..16]]);
    header[16..].copy_from_slice(&digest);
    header
}

fn decode_header(header: &[u8; HEADER_BYTES]) -> Result<u32, UpdateError> {
    if header[..8] != MAGIC
        || header[8] != FORMAT
        || header[9..12] != [0, 0, 0]
        || header[16..] != crate::sha256(&[&header[..16]])
    {
        return Err(UpdateError::StagingIo);
    }
    let capacity = u32::from_be_bytes([header[12], header[13], header[14], header[15]]);
    if capacity == 0 || usize::try_from(capacity).is_err() {
        return Err(UpdateError::StagingIo);
    }
    Ok(capacity)
}

impl FileStaging {
    /// Create a new private directory and empty stage with a fixed payload limit.
    /// The limit does not preallocate an image or assert available flash capacity.
    ///
    /// # Errors
    /// [`UpdateError::InsufficientCapacity`] for a zero/unrepresentable capacity;
    /// [`UpdateError::StagingIo`] for an existing path, lock refusal or I/O error.
    /// Existing paths are untouched. A partially created directory is retained.
    pub fn create_new(path: &Path, capacity: u32) -> Result<Self, UpdateError> {
        if capacity == 0 || usize::try_from(capacity).is_err() {
            return Err(UpdateError::InsufficientCapacity);
        }
        let parent = open_directory(parent_of(path))?;
        DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|_| UpdateError::StagingIo)?;
        let directory = open_directory(path)?;
        let header = create_file(&path.join(HEADER_NAME))?;
        let manifest = create_file(&path.join(MANIFEST_NAME))?;
        let artifact = create_file(&path.join(ARTIFACT_NAME))?;
        header
            .write_all_at(&encode_header(capacity), 0)
            .map_err(|_| UpdateError::StagingIo)?;
        let mut staging = Self {
            header,
            manifest,
            artifact,
            directory,
            parent,
            capacity,
            poisoned: Cell::new(false),
        };
        staging.sync()?;
        Ok(staging)
    }

    /// Reopen this format, exclusively, without creating or changing any bytes.
    /// The complete header and bounded file lengths are checked before return.
    /// Signature and policy checks remain the responsibility of [`crate::engine::Engine`].
    ///
    /// # Errors
    /// [`UpdateError::StagingIo`] for a missing/foreign/malformed store, special
    /// file, symlink, additional hard link, lock refusal, or operating-system error.
    pub fn open_existing(path: &Path) -> Result<Self, UpdateError> {
        let parent = open_directory(parent_of(path))?;
        let directory = open_directory(path)?;
        // The immutable header is the stable ownership inode. Take its lock
        // before inspecting the manifest or payload, including their lengths.
        let header = open_file(&path.join(HEADER_NAME))?;
        if header.metadata().map_err(|_| UpdateError::StagingIo)?.len() != HEADER_BYTES as u64 {
            return Err(UpdateError::StagingIo);
        }
        let mut bytes = [0u8; HEADER_BYTES];
        header
            .read_exact_at(&mut bytes, 0)
            .map_err(|_| UpdateError::StagingIo)?;
        let capacity = decode_header(&bytes)?;
        let manifest = open_file(&path.join(MANIFEST_NAME))?;
        let artifact = open_file(&path.join(ARTIFACT_NAME))?;
        let staging = Self {
            header,
            manifest,
            artifact,
            directory,
            parent,
            capacity,
            poisoned: Cell::new(false),
        };
        staging.file_len(&staging.manifest, MAX_MANIFEST as u64)?;
        staging.file_len(&staging.artifact, u64::from(capacity))?;
        Ok(staging)
    }

    /// A failed read/write/sync makes the whole handle unusable until reopened.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned.get()
    }

    fn ready(&self) -> Result<(), UpdateError> {
        if self.poisoned.get() {
            Err(UpdateError::StagingPoisoned)
        } else {
            Ok(())
        }
    }

    fn fail(&self) -> UpdateError {
        self.poisoned.set(true);
        UpdateError::StagingIo
    }

    fn io<T>(&self, result: io::Result<T>) -> Result<T, UpdateError> {
        result.map_err(|_| self.fail())
    }

    fn file_len(&self, file: &File, limit: u64) -> Result<usize, UpdateError> {
        self.ready()?;
        let metadata = self.io(file.metadata())?;
        if !metadata.file_type().is_file() || metadata.nlink() != 1 || metadata.len() > limit {
            return Err(self.fail());
        }
        usize::try_from(metadata.len()).map_err(|_| self.fail())
    }
}

impl Staging for FileStaging {
    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn manifest(&self) -> Result<Option<Vec<u8>>, UpdateError> {
        let len = self.file_len(&self.manifest, MAX_MANIFEST as u64)?;
        if len == 0 {
            return Ok(None);
        }
        let mut bytes = vec![0u8; len];
        self.io(self.manifest.read_exact_at(&mut bytes, 0))?;
        Ok(Some(bytes))
    }

    fn put_manifest(&mut self, raw: &[u8]) -> Result<(), UpdateError> {
        self.ready()?;
        if raw.is_empty() {
            return Err(UpdateError::ManifestTooShort);
        }
        if raw.len() > MAX_MANIFEST {
            return Err(UpdateError::ManifestTooLong);
        }
        // No journal update may publish this replacement until sync succeeds.
        self.io(self.manifest.set_len(0))?;
        self.io(self.manifest.write_all_at(raw, 0))
    }

    fn reset(&mut self) -> Result<(), UpdateError> {
        self.ready()?;
        self.io(self.manifest.set_len(0))?;
        self.io(self.artifact.set_len(0))
    }

    fn write(&mut self, offset: usize, chunk: &[u8]) -> Result<(), UpdateError> {
        let len = self.staged_len()?;
        if offset > len {
            return Err(UpdateError::StagingGap);
        }
        let end = offset
            .checked_add(chunk.len())
            .filter(|end| *end <= self.capacity as usize)
            .ok_or(UpdateError::InsufficientCapacity)?;
        // The checked offset/end fit the persisted u32 capacity, including on
        // 32-bit targets. This never seeks past the currently staged prefix.
        debug_assert!(end <= self.capacity as usize);
        self.io(self.artifact.write_all_at(chunk, offset as u64))
    }

    fn sync(&mut self) -> Result<(), UpdateError> {
        self.ready()?;
        self.io(self.manifest.sync_all())?;
        self.io(self.artifact.sync_all())?;
        self.io(self.header.sync_all())?;
        self.io(self.directory.sync_all())?;
        self.io(self.parent.sync_all())
    }

    fn truncate(&mut self, len: usize) -> Result<(), UpdateError> {
        if len > self.staged_len()? {
            return Err(UpdateError::StagingGap);
        }
        self.io(self.artifact.set_len(len as u64))
    }

    fn staged_len(&self) -> Result<usize, UpdateError> {
        self.file_len(&self.artifact, u64::from(self.capacity))
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<usize, UpdateError> {
        let len = self.staged_len()?;
        if offset >= len || out.is_empty() {
            return Ok(0);
        }
        let n = out.len().min(len - offset);
        self.io(self.artifact.read_exact_at(&mut out[..n], offset as u64))?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
