//! Staging failures must not publish a manifest, checkpoint or ready artifact in the journal.
//! This fault model separates volatile staging bytes from durable bytes, including a failed sync
//! that may have persisted everything. The engine must recover from either outcome.

mod common;

use std::cell::Cell;

use common::{doc, fresh_engine, limits, unhex};
use franken_journal::{Journal, MemStorage, Namespace, Op};
use franken_update::UpdateError;
use franken_update::engine::{
    BootOutcome, CHECKPOINT, Engine, KEY_UPDATE, MemStaging, Phase, Staging, TRIAL_BOOTS, Upd,
};
use franken_update::manifest::{MAX_MANIFEST, Manifest};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Reset,
    ManifestWrite,
    ManifestRead,
    Write,
    SyncBefore,
    SyncAfter,
    Length,
    Read,
    OverRead,
    Truncate,
}

/// A sync failure leaves durability uncertain: SyncBefore loses the volatile changes, whereas
/// SyncAfter preserves all of them. Neither outcome authorizes a journal publication.
struct FaultyStaging {
    live: MemStaging,
    durable: MemStaging,
    fault: Cell<Option<Fault>>,
    reads: Cell<usize>,
    max_read: usize,
}

impl FaultyStaging {
    fn new(capacity: u32) -> Self {
        let live = MemStaging::new(capacity);
        Self {
            durable: live.clone(),
            live,
            fault: Cell::new(None),
            reads: Cell::new(0),
            max_read: usize::MAX,
        }
    }

    fn arm(&self, fault: Fault) {
        self.fault.set(Some(fault));
    }

    fn hit(&self, fault: Fault) -> bool {
        if self.fault.get() == Some(fault) {
            self.fault.set(None);
            true
        } else {
            false
        }
    }

    fn power_cut(&mut self) {
        self.live = self.durable.clone();
        self.fault.set(None);
    }
}

impl Staging for FaultyStaging {
    fn capacity(&self) -> u32 {
        self.live.capacity()
    }

    fn manifest(&self) -> Result<Option<Vec<u8>>, UpdateError> {
        if self.hit(Fault::ManifestRead) {
            return Err(UpdateError::StagingIo);
        }
        self.live.manifest()
    }

    fn put_manifest(&mut self, raw: &[u8]) -> Result<(), UpdateError> {
        if self.hit(Fault::ManifestWrite) {
            self.live.put_manifest(&raw[..raw.len() / 2])?;
            return Err(UpdateError::StagingIo);
        }
        self.live.put_manifest(raw)
    }

    fn reset(&mut self) -> Result<(), UpdateError> {
        self.live.reset()?;
        if self.hit(Fault::Reset) {
            return Err(UpdateError::StagingIo);
        }
        Ok(())
    }

    fn write(&mut self, offset: usize, chunk: &[u8]) -> Result<(), UpdateError> {
        if self.hit(Fault::Write) {
            self.live.write(offset, &chunk[..chunk.len().min(3)])?;
            return Err(UpdateError::StagingIo);
        }
        self.live.write(offset, chunk)
    }

    fn sync(&mut self) -> Result<(), UpdateError> {
        if self.hit(Fault::SyncBefore) {
            return Err(UpdateError::StagingIo);
        }
        self.live.sync()?;
        self.durable = self.live.clone();
        if self.hit(Fault::SyncAfter) {
            return Err(UpdateError::StagingIo);
        }
        Ok(())
    }

    fn truncate(&mut self, len: usize) -> Result<(), UpdateError> {
        self.live.truncate(len)?;
        if self.hit(Fault::Truncate) {
            return Err(UpdateError::StagingIo);
        }
        Ok(())
    }

    fn staged_len(&self) -> Result<usize, UpdateError> {
        if self.hit(Fault::Length) {
            return Err(UpdateError::StagingIo);
        }
        self.live.staged_len()
    }

    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<usize, UpdateError> {
        self.reads.set(self.reads.get() + 1);
        if self.hit(Fault::Read) {
            return Err(UpdateError::StagingIo);
        }
        if self.hit(Fault::OverRead) {
            return Ok(out.len() + 1);
        }
        let want = out.len().min(self.max_read);
        self.live.read_at(offset, &mut out[..want])
    }
}

type Eng = Engine<MemStorage, FaultyStaging>;

fn fresh() -> (Eng, Vec<u8>, Vec<u8>) {
    let d = doc();
    let e = fresh_engine(
        &d,
        &d["engine"][0]["ctx"],
        MemStorage::new(limits().segment_bytes),
    );
    let (journal, staging, policy) = e.into_parts();
    let e = Engine::open(journal, FaultyStaging::new(staging.capacity()), policy)
        .expect("open the fault-injecting staging backend");
    (
        e,
        unhex(&d["engine_assets"]["manifests"]["m1"]),
        unhex(&d["engine_assets"]["artifacts"]["a1"]),
    )
}

fn restart(e: Eng) -> Result<Eng, UpdateError> {
    let (journal, mut staging, policy) = e.into_parts();
    let image = journal.storage().durable().to_vec();
    let storage = MemStorage::from_image(limits().segment_bytes, &image);
    let (journal, _) = Journal::open(storage, limits()).expect("reopen durable journal");
    staging.power_cut();
    Engine::open(journal, staging, policy)
}

fn assert_poisoned(e: &mut Eng, manifest: &[u8]) {
    let journal_before = e.journal().storage().durable().to_vec();
    let bytes_before = e.staging().live.data().to_vec();
    let reads_before = e.staging().reads.get();
    assert_eq!(
        e.begin_stage(manifest).map(|_| ()),
        Err(UpdateError::StagingPoisoned)
    );
    assert_eq!(e.write_chunk(&[1]), Err(UpdateError::StagingPoisoned));
    assert_eq!(e.finish_stage(), Err(UpdateError::StagingPoisoned));
    assert_eq!(e.activate(), Err(UpdateError::StagingPoisoned));
    assert_eq!(e.abort(), Err(UpdateError::StagingPoisoned));
    assert_eq!(e.report_boot(true), Err(UpdateError::StagingPoisoned));
    assert_eq!(e.report_boot(false), Err(UpdateError::StagingPoisoned));
    assert_eq!(e.journal().storage().durable(), journal_before);
    assert_eq!(e.staging().live.data(), bytes_before);
    assert_eq!(e.staging().reads.get(), reads_before);
}

fn complete(mut e: Eng, artifact: &[u8]) -> Eng {
    let next = e.snapshot().expect("snapshot").next;
    e.write_chunk(&artifact[next..])
        .expect("append the remaining bytes");
    e.finish_stage().expect("verify the resumed artifact");
    e.activate().expect("activate the resumed artifact");
    assert_eq!(e.report_boot(true), Ok(BootOutcome::Committed));
    e
}

#[test]
fn begin_does_not_publish_until_reset_manifest_and_sync_have_succeeded() {
    for fault in [
        Fault::Reset,
        Fault::ManifestWrite,
        Fault::SyncBefore,
        Fault::SyncAfter,
    ] {
        let (mut e, manifest, artifact) = fresh();
        let before = e.journal().storage().durable().to_vec();
        e.staging().arm(fault);
        assert_eq!(
            e.begin_stage(&manifest).map(|_| ()),
            Err(UpdateError::StagingIo)
        );
        assert_eq!(e.phase(), Ok(Phase::Idle));
        assert_eq!(e.journal().storage().durable(), before, "{fault:?}");
        assert_poisoned(&mut e, &manifest);
        let mut e = restart(e).expect("no update was published");
        assert_eq!(e.phase(), Ok(Phase::Idle));
        e.begin_stage(&manifest).expect("retry after reopening");
        assert_eq!(complete(e, &artifact).phase(), Ok(Phase::Idle));
    }
}

#[test]
fn a_published_manifest_survives_immediate_power_loss() {
    let (mut e, manifest, _) = fresh();
    e.begin_stage(&manifest).expect("begin");
    let e = restart(e).expect("the durable manifest re-admits");
    assert_eq!(e.phase(), Ok(Phase::Staging));
    assert_eq!(e.snapshot().expect("snapshot").next, 0);
    assert_eq!(e.staging().manifest(), Ok(Some(manifest)));
}

#[test]
fn a_partial_write_poison_requires_reopen_at_the_last_durable_checkpoint() {
    let (mut e, manifest, artifact) = fresh();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact[..CHECKPOINT]).expect("checkpoint");
    e.write_chunk(&artifact[CHECKPOINT..CHECKPOINT + 16])
        .expect("volatile tail");
    let before = e.journal().storage().durable().to_vec();
    e.staging().arm(Fault::Write);
    assert_eq!(
        e.write_chunk(&artifact[CHECKPOINT + 16..CHECKPOINT + 32]),
        Err(UpdateError::StagingIo)
    );
    assert_eq!(e.staging().live.data().len(), CHECKPOINT + 19);
    assert_eq!(e.snapshot().expect("snapshot").next, CHECKPOINT + 16);
    assert_eq!(e.journal().storage().durable(), before);
    assert_poisoned(&mut e, &manifest);
    let e = restart(e).expect("reopen after partial write");
    assert_eq!(e.snapshot().expect("snapshot").next, CHECKPOINT);
    assert_eq!(e.staging().live.data(), &artifact[..CHECKPOINT]);
    complete(e, &artifact);
}

#[test]
fn a_failed_checkpoint_sync_never_advances_the_journal_or_acknowledged_offset() {
    for fault in [Fault::SyncBefore, Fault::SyncAfter] {
        let (mut e, manifest, artifact) = fresh();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact[..CHECKPOINT]).expect("checkpoint");
        e.write_chunk(&artifact[CHECKPOINT..CHECKPOINT + 16])
            .expect("volatile tail");
        let before = e.journal().storage().durable().to_vec();
        e.staging().arm(fault);
        assert_eq!(
            e.write_chunk(&artifact[CHECKPOINT + 16..2 * CHECKPOINT]),
            Err(UpdateError::StagingIo)
        );
        assert_eq!(
            e.persisted().expect("persisted").checkpoint,
            CHECKPOINT as u32
        );
        assert_eq!(e.snapshot().expect("snapshot").next, CHECKPOINT + 16);
        assert_eq!(e.journal().storage().durable(), before);
        assert_poisoned(&mut e, &manifest);
        let e = restart(e).expect("reopen either sync outcome");
        assert_eq!(e.snapshot().expect("snapshot").next, CHECKPOINT);
        assert_eq!(e.staging().live.data(), &artifact[..CHECKPOINT]);
        complete(e, &artifact);
    }
}

#[test]
fn a_failed_final_sync_cannot_publish_a_ready_artifact() {
    for fault in [Fault::SyncBefore, Fault::SyncAfter] {
        let (mut e, manifest, artifact) = fresh();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact[..2 * CHECKPOINT])
            .expect("checkpoint");
        e.write_chunk(&artifact[2 * CHECKPOINT..])
            .expect("volatile tail");
        let before = e.journal().storage().durable().to_vec();
        e.staging().arm(fault);
        assert_eq!(e.finish_stage(), Err(UpdateError::StagingIo));
        assert_eq!(e.phase(), Ok(Phase::Staging));
        assert_eq!(e.journal().storage().durable(), before);
        assert_poisoned(&mut e, &manifest);
        let e = restart(e).expect("reopen either final sync outcome");
        assert_eq!(e.snapshot().expect("snapshot").next, 2 * CHECKPOINT);
        complete(e, &artifact);
    }
}

#[test]
fn verification_io_errors_preserve_the_candidate_instead_of_blacklisting_it() {
    for activate in [false, true] {
        for fault in [Fault::Length, Fault::Read, Fault::OverRead] {
            let (mut e, manifest, artifact) = fresh();
            e.begin_stage(&manifest).expect("begin");
            e.write_chunk(&artifact).expect("all bytes");
            if activate {
                e.finish_stage().expect("finish");
            }
            let before = e.journal().storage().durable().to_vec();
            let failed_before = e.failed().expect("failed record");
            let phase_before = e.phase().expect("phase");
            e.staging().arm(fault);
            let result = if activate {
                e.activate()
            } else {
                e.finish_stage()
            };
            assert_eq!(result, Err(UpdateError::StagingIo), "{activate}: {fault:?}");
            assert_eq!(e.phase(), Ok(phase_before));
            assert_eq!(e.failed(), Ok(failed_before));
            assert_eq!(e.journal().storage().durable(), before);
            assert_poisoned(&mut e, &manifest);
            let mut e = restart(e).expect("reopen after read failure");
            if !activate {
                e.finish_stage().expect("retry verification");
            }
            e.activate().expect("retry activation");
            assert_eq!(e.report_boot(true), Ok(BootOutcome::Committed));
        }
    }
}

#[test]
fn verification_accepts_short_reads_and_hashes_every_byte() {
    let (mut e, manifest, artifact) = fresh();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact).expect("all bytes");
    e.staging_mut().max_read = 7;
    e.finish_stage().expect("short reads are not truncation");
    e.activate().expect("re-read through short reads");
    assert_eq!(e.staging().reads.get(), 2 * artifact.len().div_ceil(7));
    assert_eq!(e.report_boot(true), Ok(BootOutcome::Committed));
}

#[test]
fn recovery_io_failures_do_not_erase_the_update_record() {
    for fault in [
        Fault::ManifestRead,
        Fault::Length,
        Fault::Truncate,
        Fault::SyncBefore,
        Fault::SyncAfter,
    ] {
        let (mut e, manifest, artifact) = fresh();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact[..CHECKPOINT]).expect("checkpoint");
        e.write_chunk(&artifact[CHECKPOINT..CHECKPOINT + 16])
            .expect("tail");
        e.staging_mut()
            .sync()
            .expect("a durable but uncheckpointed tail");
        let (journal, mut staging, policy) = e.into_parts();
        let image = journal.storage().durable().to_vec();
        let mut disk = MemStorage::from_image(limits().segment_bytes, &image);
        staging.power_cut();
        staging.arm(fault);
        let (journal, _) = Journal::open(&mut disk, limits()).expect("journal reopens");
        let error = Engine::open(journal, staging, policy).err();
        assert_eq!(error, Some(UpdateError::StagingIo), "{fault:?}");
        assert_eq!(
            disk.durable(),
            image,
            "{fault:?}: recovery preserves the journal"
        );
    }
}

#[test]
fn a_missing_committed_prefix_is_reported_without_zero_filling_it() {
    let (mut e, manifest, artifact) = fresh();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact[..CHECKPOINT]).expect("checkpoint");
    e.staging_mut()
        .truncate(CHECKPOINT - 1)
        .expect("model lost stored bytes");
    e.staging_mut().sync().expect("persist the loss");
    assert!(matches!(restart(e), Err(UpdateError::ArtifactTruncated)));
}

#[test]
fn a_checkpoint_beyond_the_signed_size_is_corrupt_state() {
    let (mut e, manifest, _) = fresh();
    e.begin_stage(&manifest).expect("begin");
    let candidate = Manifest::parse(&manifest).expect("manifest");
    let (mut journal, staging, policy) = e.into_parts();
    journal
        .commit(&[Op::Put {
            ns: Namespace::Records,
            key: KEY_UPDATE.to_vec(),
            value: Upd {
                phase: Phase::Staging,
                sha: candidate.sha256,
                staged: candidate.artifact_size + 1,
                boots: 0,
            }
            .pack(),
        }])
        .expect("model an inconsistent record");
    assert!(matches!(
        Engine::open(journal, staging, policy),
        Err(UpdateError::CorruptState)
    ));
}

#[test]
fn admission_checks_the_actual_medium_capacity_before_mutating_anything() {
    let (e, manifest, artifact) = fresh();
    let (journal, _, policy) = e.into_parts();
    let capacity = u32::try_from(artifact.len()).expect("small fixture") + policy.reserve - 1;
    let mut e = Engine::open(journal, FaultyStaging::new(capacity), policy).expect("idle opens");
    let before = e.journal().storage().durable().to_vec();
    assert_eq!(
        e.begin_stage(&manifest).map(|_| ()),
        Err(UpdateError::InsufficientCapacity)
    );
    assert_eq!(e.staging().manifest(), Ok(None));
    assert_eq!(e.journal().storage().durable(), before);
    assert_eq!(e.abort(), Err(UpdateError::NothingToAbort));
}

#[test]
fn memory_backend_bounds_manifest_and_refuses_to_extend_an_artifact() {
    let mut staging = MemStaging::new(32);
    staging.put_manifest(&[1, 2, 3]).expect("bounded manifest");
    assert_eq!(
        staging.put_manifest(&[]),
        Err(UpdateError::ManifestTooShort)
    );
    assert_eq!(
        staging.put_manifest(&[0; MAX_MANIFEST + 1]),
        Err(UpdateError::ManifestTooLong)
    );
    assert_eq!(staging.manifest(), Ok(Some(vec![1, 2, 3])));
    staging.write(0, &[4, 5]).expect("two artifact bytes");
    assert_eq!(staging.truncate(3), Err(UpdateError::StagingGap));
    assert_eq!(staging.data(), &[4, 5]);
}

#[test]
fn a_poisoned_journal_prevents_even_a_write_smaller_than_a_checkpoint() {
    let (mut probe, manifest, artifact) = fresh();
    probe.begin_stage(&manifest).expect("begin");
    let cut = probe.journal().storage().ops_done();
    let d = doc();
    let mut disk = MemStorage::new(limits().segment_bytes);
    disk.cut_after_ops = Some(cut);
    let e = fresh_engine(&d, &d["engine"][0]["ctx"], disk);
    let (journal, staging, policy) = e.into_parts();
    let mut e = Engine::open(journal, FaultyStaging::new(staging.capacity()), policy)
        .expect("open fault-injecting engine");
    e.begin_stage(&manifest)
        .expect("begin precedes the journal cut");
    assert!(matches!(
        e.write_chunk(&artifact[..CHECKPOINT]),
        Err(UpdateError::Journal(_))
    ));
    assert!(e.journal().is_poisoned());
    let bytes_before = e.staging().live.data().to_vec();
    assert_eq!(e.write_chunk(&[1]), Err(UpdateError::Journal("poisoned")));
    assert_eq!(e.staging().live.data(), bytes_before);
    assert_eq!(e.abort(), Err(UpdateError::Journal("poisoned")));
}

#[test]
fn malformed_phase_counters_never_resume_or_confirm_an_update() {
    let (_, manifest, artifact) = fresh();
    let candidate = Manifest::parse(&manifest).expect("manifest");
    let size = candidate.artifact_size;
    for (phase, staged, boots) in [
        (Phase::Staging, 0, 1),
        (Phase::Staged, size, 1),
        (Phase::Trial, size, 0),
        (Phase::Trial, size, TRIAL_BOOTS + 1),
        (Phase::Staged, size - 1, 0),
        (Phase::Staged, size + 1, 0),
        (Phase::Trial, size - 1, TRIAL_BOOTS),
        (Phase::Trial, size + 1, TRIAL_BOOTS),
    ] {
        let (mut e, _, _) = fresh();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact).expect("complete bytes");
        let (mut journal, staging, policy) = e.into_parts();
        journal
            .commit(&[Op::Put {
                ns: Namespace::Records,
                key: KEY_UPDATE.to_vec(),
                value: Upd {
                    phase,
                    sha: candidate.sha256,
                    staged,
                    boots,
                }
                .pack(),
            }])
            .expect("model a malformed but journal-valid record");
        assert!(
            matches!(
                Engine::open(journal, staging, policy),
                Err(UpdateError::CorruptState)
            ),
            "{phase:?}, {staged}, {boots}"
        );
    }
}

#[test]
fn healthy_trial_read_failures_preserve_the_trial_and_never_raise_the_floor() {
    for fault in [Fault::Length, Fault::Read, Fault::OverRead] {
        let (mut e, manifest, artifact) = fresh();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact).expect("all bytes");
        e.finish_stage().expect("finish");
        e.activate().expect("trial");
        let before = e.journal().storage().durable().to_vec();
        let old_installed = e.installed().expect("installed record");
        let old_floor = e.floor();
        e.staging().arm(fault);
        assert_eq!(e.report_boot(true), Err(UpdateError::StagingIo));
        assert_eq!(e.phase(), Ok(Phase::Trial));
        assert_eq!(e.journal().storage().durable(), before);
        assert_eq!(e.installed(), Ok(old_installed));
        assert_eq!(e.floor(), old_floor);
        assert_poisoned(&mut e, &manifest);
        let mut e = restart(e).expect("recover uncertain I/O before confirmation");
        assert_eq!(e.report_boot(true), Ok(BootOutcome::Committed));
    }
}
