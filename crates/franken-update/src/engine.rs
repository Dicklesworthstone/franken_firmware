//! The update state machine (`docs/contracts/u02.md` sections 4 and 5), persisted in U01's journal and a staging medium behind a trait.
//!
//! ```text
//! Idle --begin_stage--> Staging --finish_stage--> Staged --activate--> Trial --report_boot(healthy)--> Idle (new image installed, floor raised)
//!   ^                      |  ^                      |                    |
//!   |                      |  +-- write_chunk        +-- abort            +-- report_boot(unhealthy) x TRIAL_BOOTS --> Idle (rolled back)
//!   +----------------------+-------- abort ----------+
//! ```
//!
//! What is durable: the journal's record `u02.upd` (phase, the candidate's SHA-256, the staged checkpoint, the boots left), `u02.inst` (the
//! installed image's summary), `u02.fail` (the last candidate that failed, so it is not retried) and the mark `u02.floor` (the anti-rollback
//! floor). Every transition is ONE journal transaction, so recovery returns exactly the old or exactly the new state; the transition that
//! installs an image writes the image and raises the floor in the same frame. The floor is raised only there: staging, activating and a failed
//! trial never move it, so a failed trial rolls back to an image that is still above the floor.
//!
//! The staged bytes live on the staging medium, whose writes are not durable until `sync`. The journal records a checkpoint only after a sync,
//! so a restart resumes at the checkpoint and discards anything after it; the manifest copy that sits beside the staged bytes is untrusted and
//! is hashed against the journal's record and verified again before anything is resumed. Whole-artifact verification re-reads the medium at
//! `finish_stage`, `activate` and a healthy trial confirmation: a verdict remembered from before is not trusted over the bytes now there.

use franken_journal::{Journal, Namespace, Op, Storage};

use crate::UpdateError;
use crate::manifest::{MAX_MANIFEST, Manifest};
use crate::policy::{self, Admitted, Dynamic, Installed, Policy};

/// Bytes of staged artifact between two persisted checkpoints.
pub const CHECKPOINT: usize = 64;
/// Unhealthy or unreported reserved boots a trial image may have before it is rolled back.
pub const TRIAL_BOOTS: u8 = 3;
pub const KEY_INSTALLED: &[u8] = b"u02.inst";
pub const KEY_UPDATE: &[u8] = b"u02.upd";
pub const KEY_FAILED: &[u8] = b"u02.fail";
pub const MARK_FLOOR: &[u8] = b"u02.floor";
/// Never reset when a candidate is dropped, installed or rolled back.
pub const MARK_BOOT_SEQUENCE: &[u8] = b"u02.boot_seq";
const READ_BLOCK: usize = 256;
const UPDATE_LEN: usize = 39;
const FAILED_LEN: usize = 33;
const TRACKED_UPDATE_LEN: usize = UPDATE_LEN + 9;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Staging,
    Staged,
    Trial,
}

impl Phase {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Staging => "staging",
            Self::Staged => "staged",
            Self::Trial => "trial",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootOutcome {
    Committed,
    Retry,
    RolledBack,
}

impl BootOutcome {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Retry => "retry",
            Self::RolledBack => "rolled_back",
        }
    }
}

/// Identity of one durably reserved offline trial attempt.
///
/// The sequence fences late reports across attempts and candidates. This is a correlation
/// token for a trusted supervisor, not cryptographic proof of which image actually ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrialBootTicket {
    pub manifest_sha256: [u8; 32],
    pub sequence: u64,
}

/// A supervisor may start a candidate only after receiving `Reserved`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrialBootDecision {
    Reserved(TrialBootTicket),
    /// The last reserved attempt was never reported; the old installed image remains selected.
    RolledBack,
}

/// Retained after an unhealthy report so an opted-in trial cannot fall back to untracked reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BootRecord {
    ticket: TrialBootTicket,
    pending: bool,
}

impl BootRecord {
    fn pack(self, update: Upd) -> Vec<u8> {
        let mut out = update.pack();
        out[0] = 2;
        out.push(u8::from(self.pending));
        out.extend_from_slice(&self.ticket.sequence.to_be_bytes());
        out
    }

    fn unpack(raw: &[u8]) -> Option<Self> {
        if raw.len() != TRACKED_UPDATE_LEN || raw[0] != 2 || raw[39] > 1 {
            return None;
        }
        let mut sha = [0; 32];
        sha.copy_from_slice(&raw[2..34]);
        let sequence = u64::from_be_bytes(raw[40..48].try_into().ok()?);
        if sequence == 0 {
            return None;
        }
        Some(Self {
            ticket: TrialBootTicket {
                manifest_sha256: sha,
                sequence,
            },
            pending: raw[39] == 1,
        })
    }
}

/// The record of an update in progress (`u02.upd`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upd {
    pub phase: Phase,
    pub sha: [u8; 32],
    pub staged: u32,
    pub boots: u8,
}

impl Upd {
    #[must_use]
    pub fn pack(&self) -> Vec<u8> {
        let code = match self.phase {
            Phase::Idle => 0,
            Phase::Staging => 1,
            Phase::Staged => 2,
            Phase::Trial => 3,
        };
        let mut out = Vec::with_capacity(UPDATE_LEN);
        out.push(1);
        out.push(code);
        out.extend_from_slice(&self.sha);
        out.extend_from_slice(&self.staged.to_be_bytes());
        out.push(self.boots);
        out
    }

    #[must_use]
    pub fn unpack(raw: &[u8]) -> Option<Self> {
        let tracked = match (raw.len(), raw.first().copied()) {
            (UPDATE_LEN, Some(1)) => false,
            (TRACKED_UPDATE_LEN, Some(2)) if BootRecord::unpack(raw).is_some() => true,
            _ => return None,
        };
        if tracked && raw[1] != 3 {
            return None;
        }
        let phase = match raw[1] {
            1 => Phase::Staging,
            2 => Phase::Staged,
            3 => Phase::Trial,
            _ => return None,
        };
        let boots = raw[38];
        if (phase == Phase::Trial && !(1..=TRIAL_BOOTS).contains(&boots))
            || (phase != Phase::Trial && boots != 0)
        {
            return None;
        }
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&raw[2..34]);
        Some(Self {
            phase,
            sha,
            staged: u32::from_be_bytes([raw[34], raw[35], raw[36], raw[37]]),
            boots,
        })
    }
}

/// The record of the candidate that failed (`u02.fail`).
#[must_use]
pub fn pack_failed(sha: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FAILED_LEN);
    out.push(1);
    out.extend_from_slice(&sha);
    out
}

/// The staging medium: a bounded manifest slot and an artifact area whose changes become durable only after a successful `sync`.
///
/// An I/O error may follow a partial mutation. The engine stops using the medium after such a failure and must be reopened before retrying.
pub trait Staging {
    fn capacity(&self) -> u32;
    /// Read at most [`MAX_MANIFEST`] bytes, refusing an oversized stored manifest.
    ///
    /// # Errors
    /// [`UpdateError::ManifestTooLong`] or a staging I/O failure.
    fn manifest(&self) -> Result<Option<Vec<u8>>, UpdateError>;
    /// Replace the bounded manifest. Publication requires a subsequent successful [`Staging::sync`].
    ///
    /// # Errors
    /// [`UpdateError::ManifestTooShort`], [`UpdateError::ManifestTooLong`], or a staging I/O failure, possibly after a partial write.
    fn put_manifest(&mut self, raw: &[u8]) -> Result<(), UpdateError>;
    /// Forget the manifest copy and every staged byte.
    ///
    /// # Errors
    /// A staging I/O failure, possibly after a partial reset.
    fn reset(&mut self) -> Result<(), UpdateError>;
    /// Write `chunk` at `offset`, which may not be beyond the end of what is staged.
    ///
    /// # Errors
    /// [`UpdateError::StagingGap`] for an offset beyond the end, [`UpdateError::InsufficientCapacity`] for a write past capacity,
    /// or a staging I/O failure, possibly after a partial write.
    fn write(&mut self, offset: usize, chunk: &[u8]) -> Result<(), UpdateError>;
    /// Make all prior artifact, manifest and length changes durable before returning success.
    ///
    /// # Errors
    /// A staging I/O failure. The caller must treat durability as unknown and reopen.
    fn sync(&mut self) -> Result<(), UpdateError>;
    /// Discard bytes after `len`; never extend a short artifact with zeroes.
    ///
    /// # Errors
    /// [`UpdateError::StagingGap`] when `len` exceeds the current length, or a staging I/O failure.
    fn truncate(&mut self, len: usize) -> Result<(), UpdateError>;
    /// # Errors
    /// A staging I/O failure.
    fn staged_len(&self) -> Result<usize, UpdateError>;
    /// Copy up to `out.len()` bytes from `offset`; return how many were read, which must not exceed `out.len()`.
    ///
    /// # Errors
    /// A staging I/O failure.
    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<usize, UpdateError>;
}

/// An in-memory staging medium with the faults the tests inject: a power cut that keeps the synced bytes and a torn prefix of the rest,
/// bit rot in the staged bytes, and a damaged manifest copy.
#[derive(Debug, Clone, Default)]
pub struct MemStaging {
    capacity: u32,
    manifest: Option<Vec<u8>>,
    data: Vec<u8>,
    synced: usize,
}

impl MemStaging {
    #[must_use]
    pub fn new(capacity: u32) -> Self {
        Self {
            capacity,
            ..Self::default()
        }
    }

    /// A medium that already holds `data`, all of it synced.
    #[must_use]
    pub fn with_data(capacity: u32, data: &[u8]) -> Self {
        Self {
            capacity,
            manifest: None,
            data: data.to_vec(),
            synced: data.len(),
        }
    }

    /// Cut the power: keep the synced bytes and `keep` bytes of the rest; the last kept unsynced byte is torn.
    pub fn power_cut(&mut self, keep: usize) {
        let unsynced = self.data.len().saturating_sub(self.synced);
        let end = self.synced + keep.min(unsynced);
        self.data.truncate(end);
        if end > self.synced
            && let Some(last) = self.data.last_mut()
        {
            *last ^= 0x5A;
        }
        self.synced = self.synced.min(self.data.len());
    }

    /// Flip one bit of a staged byte, as bit rot would.
    pub fn corrupt(&mut self, at: usize, bit: u8) {
        if let Some(byte) = self.data.get_mut(at) {
            *byte ^= 1 << (bit & 7);
        }
    }

    /// Flip one bit of the manifest copy.
    pub fn tamper_manifest(&mut self, at: usize) {
        if let Some(byte) = self.manifest.as_mut().and_then(|raw| raw.get_mut(at)) {
            *byte ^= 1;
        }
    }

    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }
}

impl Staging for MemStaging {
    fn capacity(&self) -> u32 {
        self.capacity
    }

    fn manifest(&self) -> Result<Option<Vec<u8>>, UpdateError> {
        Ok(self.manifest.clone())
    }

    fn put_manifest(&mut self, raw: &[u8]) -> Result<(), UpdateError> {
        if raw.is_empty() {
            return Err(UpdateError::ManifestTooShort);
        }
        if raw.len() > MAX_MANIFEST {
            return Err(UpdateError::ManifestTooLong);
        }
        self.manifest = Some(raw.to_vec());
        Ok(())
    }

    fn reset(&mut self) -> Result<(), UpdateError> {
        self.manifest = None;
        self.data.clear();
        self.synced = 0;
        Ok(())
    }

    fn write(&mut self, offset: usize, chunk: &[u8]) -> Result<(), UpdateError> {
        if offset > self.data.len() {
            return Err(UpdateError::StagingGap);
        }
        let end = offset
            .checked_add(chunk.len())
            .ok_or(UpdateError::InsufficientCapacity)?;
        if end > self.capacity as usize {
            return Err(UpdateError::InsufficientCapacity);
        }
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        self.data[offset..end].copy_from_slice(chunk);
        Ok(())
    }

    fn sync(&mut self) -> Result<(), UpdateError> {
        self.synced = self.data.len();
        Ok(())
    }

    fn truncate(&mut self, len: usize) -> Result<(), UpdateError> {
        if len > self.data.len() {
            return Err(UpdateError::StagingGap);
        }
        self.data.truncate(len);
        self.synced = self.synced.min(len);
        Ok(())
    }

    fn staged_len(&self) -> Result<usize, UpdateError> {
        Ok(self.data.len())
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<usize, UpdateError> {
        let Some(rest) = self.data.get(offset..) else {
            return Ok(0);
        };
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
}

/// The staged bytes against the manifest: a short artifact, a long one and a wrong one are three different refusals.
///
/// # Errors
/// [`UpdateError::ArtifactTruncated`], [`UpdateError::ArtifactOversized`], [`UpdateError::ArtifactDigestMismatch`], or a staging I/O failure.
pub fn check_artifact<G: Staging + ?Sized>(m: &Manifest, staging: &G) -> Result<(), UpdateError> {
    use sha2::{Digest, Sha256};
    let total = staging.staged_len()?;
    let size = m.artifact_size as usize;
    if total < size {
        return Err(UpdateError::ArtifactTruncated);
    }
    if total > size {
        return Err(UpdateError::ArtifactOversized);
    }
    let mut hasher = Sha256::new();
    let mut block = [0u8; READ_BLOCK];
    let mut offset = 0;
    while offset < total {
        let want = READ_BLOCK.min(total - offset);
        let got = staging.read_at(offset, &mut block[..want])?;
        if got > want {
            return Err(UpdateError::StagingIo);
        }
        if got == 0 {
            return Err(UpdateError::ArtifactTruncated);
        }
        hasher.update(&block[..got]);
        offset += got;
    }
    let digest = hasher.finalize();
    if digest[..32] == m.artifact_sha256 {
        Ok(())
    } else {
        Err(UpdateError::ArtifactDigestMismatch)
    }
}

/// What is persisted, as a restart would find it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Persisted {
    pub phase: Phase,
    pub installed: Option<u32>,
    pub installed_security: Option<u32>,
    pub floor: u64,
    pub checkpoint: u32,
}

/// What a caller sees right now: the persisted phase and numbers, and the offset the next staged byte goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Snapshot {
    pub phase: Phase,
    pub installed: Option<u32>,
    pub floor: u64,
    pub next: usize,
}

pub struct Engine<S: Storage, G: Staging> {
    journal: Journal<S>,
    staging: G,
    policy: Policy,
    /// The candidate's parsed manifest, re-verified from the staging copy on every open.
    cache: Option<Manifest>,
    /// Bytes of the artifact written so far in this process.
    live: usize,
    /// A staging fault may have partially changed the medium. Only reopening can restore a known position.
    staging_poisoned: bool,
}

impl<S: Storage, G: Staging> Engine<S, G> {
    /// Open the engine over a journal that was just opened and a staging medium. This is also a restart, and a restart is an admission: an update
    /// in progress is resumed only if the manifest copy on the staging medium (untrusted, like everything on it) hashes to what the journal
    /// recorded AND [`policy::admit`] accepts it again under the policy this engine was opened with and the journal's current installed image,
    /// floor and failed candidate. A key revoked, a board or feature requirement changed, a floor raised, consent withdrawn or a capacity
    /// shrunk since the stage began therefore drops it. A dropped update leaves the installed image untouched and the engine idle. Admission
    /// never consults the update record, so a stage is not refused for being in progress.
    ///
    /// # Errors
    /// [`UpdateError::CorruptState`] for a record this code cannot read or an impossible checkpoint,
    /// [`UpdateError::ArtifactTruncated`] for a lost committed prefix, a staging failure, or a journal fault while dropping an unresumable update.
    pub fn open(journal: Journal<S>, staging: G, policy: Policy) -> Result<Self, UpdateError> {
        let mut engine = Self {
            journal,
            staging,
            policy,
            cache: None,
            live: 0,
            staging_poisoned: false,
        };
        engine.ensure_ready()?;
        engine.boot_record()?;
        let Some(update) = engine.update()? else {
            return Ok(engine);
        };
        let state = engine.dynamic()?;
        let resumed = engine
            .staging
            .manifest()?
            .filter(|copy| crate::sha256(&[copy.as_slice()]) == update.sha)
            .and_then(|copy| policy::admit(&engine.policy, &state, &copy).ok())
            .filter(|admitted| engine.fits_staging(&admitted.manifest));
        let Some(admitted) = resumed else {
            engine.commit(Vec::new(), &[KEY_UPDATE], None)?;
            return Ok(engine);
        };
        let m = admitted.manifest;
        if update.staged > m.artifact_size
            || (update.phase != Phase::Staging && update.staged != m.artifact_size)
        {
            return Err(UpdateError::CorruptState);
        }
        if update.phase == Phase::Staging {
            let checkpoint = update.staged as usize;
            if engine.staging.staged_len()? < checkpoint {
                return Err(UpdateError::ArtifactTruncated);
            }
            engine.staging.truncate(checkpoint)?;
            engine.staging.sync()?;
            engine.live = checkpoint;
        } else {
            engine.live = m.artifact_size as usize;
        }
        engine.cache = Some(m);
        Ok(engine)
    }

    #[must_use]
    pub fn into_parts(self) -> (Journal<S>, G, Policy) {
        (self.journal, self.staging, self.policy)
    }

    #[must_use]
    pub fn journal(&self) -> &Journal<S> {
        &self.journal
    }

    #[must_use]
    pub fn staging(&self) -> &G {
        &self.staging
    }

    pub fn staging_mut(&mut self) -> &mut G {
        &mut self.staging
    }

    #[must_use]
    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    // ---- what is persisted

    fn record(&self, key: &[u8]) -> Option<&Vec<u8>> {
        self.journal.state().records.get(key)
    }

    /// # Errors
    /// [`UpdateError::CorruptState`] if the record is present and unreadable.
    pub fn installed(&self) -> Result<Option<Installed>, UpdateError> {
        match self.record(KEY_INSTALLED) {
            None => Ok(None),
            Some(raw) => Installed::unpack(raw)
                .map(Some)
                .ok_or(UpdateError::CorruptState),
        }
    }

    #[must_use]
    pub fn floor(&self) -> u64 {
        self.journal
            .state()
            .marks
            .get(MARK_FLOOR)
            .copied()
            .unwrap_or(0)
    }

    /// # Errors
    /// [`UpdateError::CorruptState`] if the record is present and unreadable.
    pub fn update(&self) -> Result<Option<Upd>, UpdateError> {
        match self.record(KEY_UPDATE) {
            None => Ok(None),
            Some(raw) => Upd::unpack(raw).map(Some).ok_or(UpdateError::CorruptState),
        }
    }

    /// # Errors
    /// [`UpdateError::CorruptState`] if the record is present and unreadable.
    pub fn failed(&self) -> Result<Option<[u8; 32]>, UpdateError> {
        match self.record(KEY_FAILED) {
            None => Ok(None),
            Some(raw) if raw.len() == FAILED_LEN && raw[0] == 1 => {
                let mut sha = [0u8; 32];
                sha.copy_from_slice(&raw[1..]);
                Ok(Some(sha))
            }
            Some(_) => Err(UpdateError::CorruptState),
        }
    }

    fn boot_record(&self) -> Result<Option<BootRecord>, UpdateError> {
        let Some(raw) = self.record(KEY_UPDATE) else {
            return Ok(None);
        };
        if raw.first() != Some(&2) {
            return Ok(None);
        }
        let boot = BootRecord::unpack(raw).ok_or(UpdateError::CorruptState)?;
        let update = self.update()?.ok_or(UpdateError::CorruptState)?;
        if update.phase != Phase::Trial
            || update.sha != boot.ticket.manifest_sha256
            || self.journal.state().marks.get(MARK_BOOT_SEQUENCE).copied()
                != Some(boot.ticket.sequence)
            || (!boot.pending && update.boots == TRIAL_BOOTS)
        {
            return Err(UpdateError::CorruptState);
        }
        Ok(Some(boot))
    }

    /// Recover the identity needed to report an already reserved attempt after reopening.
    /// This observation does not reserve another boot or spend an attempt. A supervisor must
    /// call [`Self::begin_trial_boot`] before each new candidate launch, including after a crash.
    ///
    /// # Errors
    /// [`UpdateError::CorruptState`] for an inconsistent tracked-trial record.
    pub fn pending_trial_boot(&self) -> Result<Option<TrialBootTicket>, UpdateError> {
        Ok(self
            .boot_record()?
            .filter(|boot| boot.pending)
            .map(|boot| boot.ticket))
    }

    /// # Errors
    /// As [`Engine::update`].
    pub fn phase(&self) -> Result<Phase, UpdateError> {
        Ok(self.update()?.map_or(Phase::Idle, |u| u.phase))
    }

    fn dynamic(&self) -> Result<Dynamic, UpdateError> {
        Ok(Dynamic {
            installed: self.installed()?,
            floor: self.floor(),
            failed: self.failed()?,
        })
    }

    /// # Errors
    /// As [`Engine::installed`] and [`Engine::update`].
    pub fn persisted(&self) -> Result<Persisted, UpdateError> {
        let installed = self.installed()?;
        let update = self.update()?;
        Ok(Persisted {
            phase: update.map_or(Phase::Idle, |u| u.phase),
            installed: installed.as_ref().map(|i| i.version),
            installed_security: installed.as_ref().map(|i| i.security_version),
            floor: self.floor(),
            checkpoint: update
                .filter(|u| u.phase == Phase::Staging)
                .map_or(0, |u| u.staged),
        })
    }

    /// # Errors
    /// As [`Engine::persisted`].
    pub fn snapshot(&self) -> Result<Snapshot, UpdateError> {
        let persisted = self.persisted()?;
        Ok(Snapshot {
            phase: persisted.phase,
            installed: persisted.installed,
            floor: persisted.floor,
            next: if persisted.phase == Phase::Staging {
                self.live
            } else {
                0
            },
        })
    }

    fn fits_staging(&self, manifest: &Manifest) -> bool {
        u64::from(manifest.artifact_size) + u64::from(self.policy.reserve)
            <= u64::from(self.staging.capacity())
    }

    fn ensure_ready(&self) -> Result<(), UpdateError> {
        if self.staging_poisoned {
            return Err(UpdateError::StagingPoisoned);
        }
        if self.journal.is_poisoned() {
            return Err(franken_journal::JournalError::Poisoned.into());
        }
        Ok(())
    }

    fn staging_operation<T>(
        &mut self,
        operation: impl FnOnce(&mut G) -> Result<T, UpdateError>,
    ) -> Result<T, UpdateError> {
        let result = operation(&mut self.staging);
        if result.is_err() {
            self.staging_poisoned = true;
        }
        result
    }

    // ---- one journal transaction per transition

    fn commit(
        &mut self,
        puts: Vec<(&'static [u8], Vec<u8>)>,
        deletes: &[&'static [u8]],
        raise_floor: Option<u64>,
    ) -> Result<(), UpdateError> {
        let raise = raise_floor.map(|value| (MARK_FLOOR, value));
        self.commit_marks(puts, deletes, raise.as_slice())
    }

    fn commit_marks(
        &mut self,
        puts: Vec<(&'static [u8], Vec<u8>)>,
        deletes: &[&'static [u8]],
        raises: &[(&'static [u8], u64)],
    ) -> Result<(), UpdateError> {
        let mut ops = Vec::with_capacity(puts.len() + deletes.len() + raises.len());
        // Validation applies operations to a private copy before publication. Removing
        // retired records first lets a replacement fit a full bounded namespace without
        // requiring a transient extra slot; the transaction remains atomic on recovery.
        for key in deletes {
            if self.record(key).is_some() {
                ops.push(Op::Delete {
                    ns: Namespace::Records,
                    key: key.to_vec(),
                });
            }
        }
        for (key, value) in puts {
            ops.push(Op::Put {
                ns: Namespace::Records,
                key: key.to_vec(),
                value,
            });
        }
        for &(key, value) in raises {
            ops.push(Op::Raise {
                key: key.to_vec(),
                value,
            });
        }
        self.journal.commit(&ops)?;
        Ok(())
    }

    // ---- transitions

    /// Admit a candidate and open its stage. Nothing is written to the journal or the staging medium unless the candidate is admitted.
    ///
    /// # Errors
    /// [`UpdateError::UpdateInProgress`], any refusal of [`policy::admit`], a staging failure, or a journal fault.
    /// All transitions refuse [`UpdateError::StagingPoisoned`] after a staging failure until the engine is reopened.
    pub fn begin_stage(&mut self, raw: &[u8]) -> Result<Admitted, UpdateError> {
        self.ensure_ready()?;
        if self.update()?.is_some() {
            return Err(UpdateError::UpdateInProgress);
        }
        let state = self.dynamic()?;
        let admitted = policy::admit(&self.policy, &state, raw)?;
        if !self.fits_staging(&admitted.manifest) {
            return Err(UpdateError::InsufficientCapacity);
        }
        self.staging_operation(G::reset)?;
        self.staging_operation(|staging| staging.put_manifest(raw))?;
        self.staging_operation(G::sync)?;
        let record = Upd {
            phase: Phase::Staging,
            sha: admitted.manifest.sha256,
            staged: 0,
            boots: 0,
        };
        self.commit(vec![(KEY_UPDATE, record.pack())], &[], None)?;
        self.cache = Some(admitted.manifest.clone());
        self.live = 0;
        Ok(admitted)
    }

    /// Append the next bytes of the artifact. A checkpoint is persisted once `CHECKPOINT` bytes have been written since the last one.
    ///
    /// # Errors
    /// [`UpdateError::NotStaging`], [`UpdateError::ArtifactOversized`] (nothing is written), the staging medium's refusals, or a journal fault.
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), UpdateError> {
        self.ensure_ready()?;
        let update = self
            .update()?
            .filter(|u| u.phase == Phase::Staging)
            .ok_or(UpdateError::NotStaging)?;
        let size = self
            .cache
            .as_ref()
            .map(|m| m.artifact_size as usize)
            .ok_or(UpdateError::NotStaging)?;
        let next = self
            .live
            .checked_add(chunk.len())
            .filter(|&end| end <= size)
            .ok_or(UpdateError::ArtifactOversized)?;
        let offset = self.live;
        self.staging_operation(|staging| staging.write(offset, chunk))?;
        if next.saturating_sub(update.staged as usize) >= CHECKPOINT {
            self.staging_operation(G::sync)?;
            let staged = u32::try_from(next).map_err(|_| UpdateError::CorruptState)?;
            let record = Upd { staged, ..update };
            self.commit(vec![(KEY_UPDATE, record.pack())], &[], None)?;
        }
        self.live = next;
        Ok(())
    }

    /// Check the staged bytes against the manifest. A wrong artifact clears the stage and remembers the candidate as failed; a short one keeps
    /// the stage open so the missing bytes can be sent. An I/O failure cannot condemn a candidate: it preserves the journal and poisons this
    /// engine until it is reopened.
    fn verify_staged(&mut self, sha: [u8; 32], m: &Manifest) -> Result<(), UpdateError> {
        if let Err(error) = check_artifact(m, &self.staging) {
            match error {
                UpdateError::ArtifactOversized | UpdateError::ArtifactDigestMismatch => {
                    self.commit(vec![(KEY_FAILED, pack_failed(sha))], &[KEY_UPDATE], None)?;
                    self.cache = None;
                    self.live = 0;
                }
                UpdateError::ArtifactTruncated => {}
                _ => self.staging_poisoned = true,
            }
            return Err(error);
        }
        Ok(())
    }

    /// # Errors
    /// [`UpdateError::NotStaging`], [`UpdateError::ArtifactTruncated`], [`UpdateError::ArtifactOversized`],
    /// [`UpdateError::ArtifactDigestMismatch`], a staging failure, or a journal fault.
    pub fn finish_stage(&mut self) -> Result<(), UpdateError> {
        self.ensure_ready()?;
        let update = self
            .update()?
            .filter(|u| u.phase == Phase::Staging)
            .ok_or(UpdateError::NotStaging)?;
        let m = self.cache.clone().ok_or(UpdateError::NotStaging)?;
        self.staging_operation(G::sync)?;
        self.verify_staged(update.sha, &m)?;
        let record = Upd {
            phase: Phase::Staged,
            sha: update.sha,
            staged: m.artifact_size,
            boots: 0,
        };
        self.commit(vec![(KEY_UPDATE, record.pack())], &[], None)
    }

    /// Start the trial: the bytes now on the medium are verified again, then the trial begins with `TRIAL_BOOTS` boots left.
    ///
    /// # Errors
    /// [`UpdateError::NotStaged`], an artifact refusal (bit rot clears the stage), a staging failure, or a journal fault.
    pub fn activate(&mut self) -> Result<(), UpdateError> {
        self.ensure_ready()?;
        let update = self
            .update()?
            .filter(|u| u.phase == Phase::Staged)
            .ok_or(UpdateError::NotStaged)?;
        let m = self.cache.clone().ok_or(UpdateError::NotStaged)?;
        self.verify_staged(update.sha, &m)?;
        let record = Upd {
            phase: Phase::Trial,
            boots: TRIAL_BOOTS,
            ..update
        };
        self.commit(vec![(KEY_UPDATE, record.pack())], &[], None)
    }

    /// Durably reserve the next offline trial attempt before a supervisor starts the candidate.
    ///
    /// An unresolved reservation means the previous attempt never reported. This call charges
    /// that failure and reserves the next attempt in one transaction, or rolls back if all
    /// `TRIAL_BOOTS` attempts were spent. `boots` includes the pending attempt. Tracked state
    /// extends the same update record without consuming another Records slot; legacy v1
    /// records remain readable. An explicit unhealthy report already charged its attempt
    /// and is not charged a second time. Merely opening or inspecting an engine spends nothing.
    ///
    /// Each successful call requests a new launch: it is deliberately not an idempotent retry.
    /// A ticket is returned only after journal sync succeeds. An ambiguous journal failure
    /// requires reopening; never launch on an error or reuse an older ticket to launch again.
    /// No boot selector, process launch, watchdog or hardware operation is performed here.
    ///
    /// # Errors
    /// [`UpdateError::NotInTrial`], [`UpdateError::TrialSequenceExhausted`], an artifact refusal,
    /// a staging failure, an inconsistent tracked-trial record, or a journal fault.
    pub fn begin_trial_boot(&mut self) -> Result<TrialBootDecision, UpdateError> {
        self.ensure_ready()?;
        let mut update = self
            .update()?
            .filter(|u| u.phase == Phase::Trial)
            .ok_or(UpdateError::NotInTrial)?;
        let previous = self.boot_record()?;
        if previous.is_some_and(|boot| boot.pending) {
            if update.boots == 1 {
                self.rollback_trial(update.sha)?;
                return Ok(TrialBootDecision::RolledBack);
            }
            update.boots -= 1;
        }
        let sequence = self
            .journal
            .state()
            .marks
            .get(MARK_BOOT_SEQUENCE)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(UpdateError::TrialSequenceExhausted)?;
        let manifest = self.cache.clone().ok_or(UpdateError::NotInTrial)?;
        self.verify_staged(update.sha, &manifest)?;
        let ticket = TrialBootTicket {
            manifest_sha256: update.sha,
            sequence,
        };
        self.commit_marks(
            vec![(
                KEY_UPDATE,
                BootRecord {
                    ticket,
                    pending: true,
                }
                .pack(update),
            )],
            &[],
            &[(MARK_BOOT_SEQUENCE, sequence)],
        )?;
        Ok(TrialBootDecision::Reserved(ticket))
    }

    /// Report the one pending reserved attempt. Late, duplicate, wrong-candidate and unreserved
    /// reports leave every record unchanged. A healthy report still re-verifies the artifact and
    /// publishes the installed image and security floor in the same transaction.
    ///
    /// # Errors
    /// [`UpdateError::TrialTicketMismatch`] for a ticket that is not pending, an artifact refusal,
    /// a staging failure, an inconsistent tracked-trial record, or a journal fault.
    pub fn report_trial_boot(
        &mut self,
        ticket: TrialBootTicket,
        healthy: bool,
    ) -> Result<BootOutcome, UpdateError> {
        self.ensure_ready()?;
        let boot = self
            .boot_record()?
            .filter(|boot| boot.pending && boot.ticket == ticket)
            .ok_or(UpdateError::TrialTicketMismatch)?;
        self.finish_trial_report(healthy, Some(boot))
    }

    fn rollback_trial(&mut self, sha: [u8; 32]) -> Result<(), UpdateError> {
        self.commit(vec![(KEY_FAILED, pack_failed(sha))], &[KEY_UPDATE], None)?;
        self.cache = None;
        self.live = 0;
        Ok(())
    }

    /// Give up on a stage that has not started its trial. The candidate is not marked failed.
    ///
    /// # Errors
    /// [`UpdateError::NothingToAbort`], [`UpdateError::TrialInProgress`], or a journal fault.
    pub fn abort(&mut self) -> Result<(), UpdateError> {
        self.ensure_ready()?;
        match self.update()? {
            None => Err(UpdateError::NothingToAbort),
            Some(u) if u.phase == Phase::Trial => Err(UpdateError::TrialInProgress),
            Some(_) => {
                self.commit(Vec::new(), &[KEY_UPDATE], None)?;
                self.cache = None;
                self.live = 0;
                Ok(())
            }
        }
    }

    /// Report how a trial boot went. A healthy report re-verifies the staged image, then installs it and raises the floor in one transaction;
    /// an unhealthy one spends a boot, and the last one rolls back and remembers the candidate as failed.
    /// This compatibility API cannot account for an attempt that never reports. After the first
    /// [`Self::begin_trial_boot`], this trial requires [`Self::report_trial_boot`] instead.
    ///
    /// # Errors
    /// [`UpdateError::NotInTrial`], [`UpdateError::TrialTicketRequired`], an artifact refusal, a staging failure, or a journal fault.
    pub fn report_boot(&mut self, healthy: bool) -> Result<BootOutcome, UpdateError> {
        self.ensure_ready()?;
        if self.boot_record()?.is_some() {
            return Err(UpdateError::TrialTicketRequired);
        }
        self.finish_trial_report(healthy, None)
    }

    fn finish_trial_report(
        &mut self,
        healthy: bool,
        boot: Option<BootRecord>,
    ) -> Result<BootOutcome, UpdateError> {
        let update = self
            .update()?
            .filter(|u| u.phase == Phase::Trial)
            .ok_or(UpdateError::NotInTrial)?;
        let m = self.cache.clone().ok_or(UpdateError::NotInTrial)?;
        if healthy {
            self.verify_staged(update.sha, &m)?;
            let installed = Installed::of(&m).pack();
            self.commit(
                vec![(KEY_INSTALLED, installed)],
                &[KEY_UPDATE],
                Some(u64::from(m.security_version)),
            )?;
            self.cache = None;
            self.live = 0;
            return Ok(BootOutcome::Committed);
        }
        let boots = update.boots.saturating_sub(1);
        if boots > 0 {
            let record = Upd { boots, ..update };
            let packed = boot.map_or_else(
                || record.pack(),
                |boot| {
                    BootRecord {
                        pending: false,
                        ..boot
                    }
                    .pack(record)
                },
            );
            self.commit(vec![(KEY_UPDATE, packed)], &[], None)?;
            return Ok(BootOutcome::Retry);
        }
        self.rollback_trial(update.sha)?;
        Ok(BootOutcome::RolledBack)
    }
}
