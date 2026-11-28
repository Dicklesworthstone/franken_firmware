//! Update-owner restart over actual ordinary staging files and the real journal codec.
//! Journal bytes are carried across restart by MemStorage; these tests do not qualify
//! a flash device, filesystem power loss, activation handoff, or a real boot.

#![cfg(unix)]

mod common;

use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{doc, fresh_engine, limits, unhex};
use franken_journal::{Journal, MemStorage};
use franken_update::UpdateError;
use franken_update::engine::{BootOutcome, CHECKPOINT, Engine, Phase, Staging, TRIAL_BOOTS};
use franken_update::file_staging::FileStaging;
use franken_update::manifest::Manifest;
use franken_update::policy::{self, Dynamic, Policy};

static NEXT: AtomicUsize = AtomicUsize::new(0);

type Eng = Engine<MemStorage, FileStaging>;

fn stage_path() -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "ffw-update-owner-{}-{stamp}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .expect("private test directory");
    root.join("stage")
}

fn fresh() -> (Eng, PathBuf, Vec<u8>, Vec<u8>) {
    let d = doc();
    let e = fresh_engine(
        &d,
        &d["engine"][0]["ctx"],
        MemStorage::new(limits().segment_bytes),
    );
    let (journal, staging, policy) = e.into_parts();
    let path = stage_path();
    let staging = FileStaging::create_new(&path, staging.capacity()).expect("new staging files");
    let e = Engine::open(journal, staging, policy).expect("new update owner");
    (
        e,
        path,
        unhex(&d["engine_assets"]["manifests"]["m1"]),
        unhex(&d["engine_assets"]["artifacts"]["a1"]),
    )
}

fn reopen_with(e: Eng, path: &Path, changed: Option<Policy>) -> Eng {
    let (journal, staging, policy) = e.into_parts();
    let image = journal.storage().durable().to_vec();
    drop(staging);
    let staging = FileStaging::open_existing(path).expect("reopen actual staging files");
    let disk = MemStorage::from_image(limits().segment_bytes, &image);
    let (journal, _) = Journal::open(disk, limits()).expect("reopen durable journal image");
    Engine::open(journal, staging, changed.unwrap_or(policy)).expect("reopen update owner")
}

#[test]
fn real_file_resume_discards_even_a_durable_uncheckpointed_suffix() {
    let (mut e, path, manifest, artifact) = fresh();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact[..CHECKPOINT]).expect("checkpoint");
    e.write_chunk(&artifact[CHECKPOINT..CHECKPOINT + 16])
        .expect("uncheckpointed suffix");
    e.staging_mut().sync().expect("make suffix durable on disk");
    assert_eq!(e.staging().staged_len(), Ok(CHECKPOINT + 16));
    let before = e.journal().storage().durable().to_vec();
    let mut e = reopen_with(e, &path, None);
    assert_eq!(e.snapshot().expect("snapshot").next, CHECKPOINT);
    assert_eq!(e.staging().staged_len(), Ok(CHECKPOINT));
    assert_eq!(e.journal().storage().durable(), before);
    let mut prefix = [0; CHECKPOINT];
    assert_eq!(e.staging().read_at(0, &mut prefix), Ok(CHECKPOINT));
    assert_eq!(prefix.as_slice(), &artifact[..CHECKPOINT]);
    e = reopen_with(e, &path, None);
    assert_eq!(e.staging().staged_len(), Ok(CHECKPOINT));
    e.write_chunk(&artifact[CHECKPOINT..])
        .expect("resume exact suffix");
    e.finish_stage().expect("verify complete artifact");
    assert_eq!(e.phase(), Ok(Phase::Staged));
}

#[test]
fn a_ready_file_reopens_and_the_floor_changes_only_after_a_healthy_trial() {
    let (mut e, path, manifest, artifact) = fresh();
    let candidate = Manifest::parse(&manifest).expect("manifest");
    let old_installed = e.installed().expect("installed record");
    let old_floor = e.floor();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact).expect("all bytes");
    e.finish_stage().expect("ready artifact");
    assert_eq!(e.floor(), old_floor);
    assert_eq!(e.installed(), Ok(old_installed.clone()));
    e = reopen_with(e, &path, None);
    assert_eq!(e.phase(), Ok(Phase::Staged));
    assert_eq!(e.staging().manifest(), Ok(Some(manifest)));
    e.activate().expect("re-verify actual file and enter trial");
    assert_eq!(e.floor(), old_floor);
    assert_eq!(e.installed(), Ok(old_installed.clone()));
    assert_eq!(e.report_boot(false), Ok(BootOutcome::Retry));
    e = reopen_with(e, &path, None);
    assert_eq!(e.phase(), Ok(Phase::Trial));
    assert_eq!(
        e.update().expect("update record").expect("trial").boots,
        TRIAL_BOOTS - 1
    );
    assert_eq!(e.floor(), old_floor);
    assert_eq!(e.installed(), Ok(old_installed));
    assert_eq!(e.report_boot(true), Ok(BootOutcome::Committed));
    assert_eq!(e.floor(), u64::from(candidate.security_version));
    e = reopen_with(e, &path, None);
    assert_eq!(e.phase(), Ok(Phase::Idle));
    assert_eq!(
        e.installed()
            .expect("installed record")
            .expect("new image")
            .sha,
        candidate.sha256
    );
    assert_eq!(e.floor(), u64::from(candidate.security_version));
}

#[test]
fn revoking_the_signing_key_drops_each_file_backed_phase_without_changing_the_installed_image() {
    for phase in [Phase::Staging, Phase::Staged, Phase::Trial] {
        let (mut e, path, manifest, artifact) = fresh();
        let old_installed = e.installed().expect("installed record");
        let old_failed = e.failed().expect("failed record");
        let old_floor = e.floor();
        let original_policy = e.policy().clone();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact).expect("all bytes");
        if phase != Phase::Staging {
            e.finish_stage().expect("finish");
        }
        if phase == Phase::Trial {
            e.activate().expect("trial");
        }
        let d = doc();
        let mut context = d["engine"][0]["ctx"].clone();
        for key in context["trust"].as_array_mut().expect("trust entries") {
            key["revoked"] = true.into();
        }
        let revoked = common::policy(&d, &context);
        let state = Dynamic {
            installed: old_installed.clone(),
            floor: old_floor,
            failed: old_failed,
        };
        assert_eq!(
            policy::admit(&revoked, &state, &manifest).map(|_| ()),
            Err(UpdateError::RevokedSigningKey)
        );
        e = reopen_with(e, &path, Some(revoked));
        assert_eq!(e.phase(), Ok(Phase::Idle), "{phase:?}");
        assert_eq!(e.installed(), Ok(old_installed.clone()));
        assert_eq!(e.failed(), Ok(old_failed));
        assert_eq!(e.floor(), old_floor);
        e = reopen_with(e, &path, Some(original_policy));
        assert_eq!(e.phase(), Ok(Phase::Idle), "the drop is durable");
        assert_eq!(e.installed(), Ok(old_installed));
        assert_eq!(e.failed(), Ok(old_failed));
        assert_eq!(e.floor(), old_floor);
    }
}

#[test]
fn lost_committed_file_bytes_are_refused_without_padding_or_a_journal_change() {
    let (mut e, path, manifest, artifact) = fresh();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact[..CHECKPOINT]).expect("checkpoint");
    e.staging_mut()
        .truncate(CHECKPOINT - 1)
        .expect("model lost file bytes");
    e.staging_mut().sync().expect("persist loss");
    let (journal, staging, policy) = e.into_parts();
    let before = journal.storage().durable().to_vec();
    drop(staging);
    let staging = FileStaging::open_existing(&path).expect("the shortened file opens");
    let mut disk = MemStorage::from_image(limits().segment_bytes, &before);
    let (journal, _) = Journal::open(&mut disk, limits()).expect("journal opens");
    let error = Engine::open(journal, staging, policy).err();
    assert_eq!(error, Some(UpdateError::ArtifactTruncated));
    assert_eq!(disk.durable(), before);
    let staging = FileStaging::open_existing(&path).expect("no open owner remains");
    assert_eq!(staging.staged_len(), Ok(CHECKPOINT - 1));
    assert_eq!(staging.manifest(), Ok(Some(manifest)));
}

#[test]
fn disk_corruption_after_verification_is_detected_before_trial_publication() {
    let (mut e, path, manifest, artifact) = fresh();
    let candidate = Manifest::parse(&manifest).expect("manifest");
    let old_installed = e.installed().expect("installed record");
    let old_floor = e.floor();
    e.begin_stage(&manifest).expect("begin");
    e.write_chunk(&artifact).expect("all bytes");
    e.finish_stage().expect("verified artifact");
    e.staging_mut()
        .write(0, &[artifact[0] ^ 1])
        .expect("simulate changed disk byte");
    e.staging_mut().sync().expect("persist corruption");
    e = reopen_with(e, &path, None);
    assert_eq!(e.activate(), Err(UpdateError::ArtifactDigestMismatch));
    assert_eq!(e.phase(), Ok(Phase::Idle));
    assert_eq!(e.failed(), Ok(Some(candidate.sha256)));
    assert_eq!(e.installed(), Ok(old_installed));
    assert_eq!(e.floor(), old_floor);
}

#[test]
fn lost_or_corrupted_trial_bytes_cannot_be_confirmed_or_raise_the_floor() {
    for truncated in [false, true] {
        let (mut e, path, manifest, artifact) = fresh();
        let old_installed = e.installed().expect("installed record");
        let old_floor = e.floor();
        e.begin_stage(&manifest).expect("begin");
        e.write_chunk(&artifact).expect("all bytes");
        e.finish_stage().expect("verified artifact");
        e.activate().expect("trial");
        if truncated {
            e.staging_mut()
                .truncate(artifact.len() - 1)
                .expect("model lost bytes");
        } else {
            e.staging_mut()
                .write(0, &[artifact[0] ^ 1])
                .expect("model corruption");
        }
        e.staging_mut().sync().expect("persist changed trial bytes");
        e = reopen_with(e, &path, None);
        assert_eq!(e.phase(), Ok(Phase::Trial));
        let before = e.journal().storage().durable().to_vec();
        assert_eq!(
            e.report_boot(true),
            Err(if truncated {
                UpdateError::ArtifactTruncated
            } else {
                UpdateError::ArtifactDigestMismatch
            })
        );
        assert_eq!(e.installed(), Ok(old_installed));
        assert_eq!(e.floor(), old_floor);
        if truncated {
            assert_eq!(e.journal().storage().durable(), before);
            assert_eq!(e.phase(), Ok(Phase::Trial));
        } else {
            assert_eq!(e.phase(), Ok(Phase::Idle));
            let candidate = Manifest::parse(&manifest).expect("manifest");
            assert_eq!(e.failed(), Ok(Some(candidate.sha256)));
        }
    }
}
