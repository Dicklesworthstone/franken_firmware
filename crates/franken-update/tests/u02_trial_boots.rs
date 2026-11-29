//! Durable trial reservations over the real journal. A launch is represented by a returned
//! ticket; no process, boot selector or hardware is started. Missing reports model crashes.

mod common;

use common::{Eng, doc, fresh_engine, limits, restart, unhex};
use franken_journal::{Journal, MemStorage, Namespace, Op, State};
use franken_update::UpdateError;
use franken_update::engine::{
    BootOutcome, Engine, KEY_FAILED, KEY_UPDATE, MARK_BOOT_SEQUENCE, MemStaging, Phase, Staging,
    TRIAL_BOOTS, TrialBootDecision, TrialBootTicket, pack_failed,
};
use franken_update::manifest::Manifest;

fn trial() -> Eng {
    let d = doc();
    let mut engine = fresh_engine(
        &d,
        &d["engine"][0]["ctx"],
        MemStorage::new(limits().segment_bytes),
    );
    stage(&mut engine, "m1");
    engine
}

fn stage(engine: &mut Eng, name: &str) {
    let d = doc();
    engine
        .begin_stage(&unhex(&d["engine_assets"]["manifests"][name]))
        .expect("admit candidate");
    engine
        .write_chunk(&unhex(&d["engine_assets"]["artifacts"]["a1"]))
        .expect("complete artifact");
    engine.finish_stage().expect("verify artifact");
    engine.activate().expect("enter offline trial");
}

fn reserve(engine: &mut Eng) -> TrialBootTicket {
    match engine.begin_trial_boot().expect("reserve attempt") {
        TrialBootDecision::Reserved(ticket) => ticket,
        TrialBootDecision::RolledBack => panic!("expected another attempt"),
    }
}

fn exact(engine: &Eng) -> State {
    // Include the marker and monotone sequence, not just the old lossy update summary.
    engine.journal().state().clone()
}

#[test]
fn three_unreported_attempts_roll_back_and_plain_reopens_spend_nothing() {
    let mut engine = trial();
    let old_image = engine.installed().expect("installed image");
    let old_floor = engine.floor();
    let candidate = engine.update().expect("record").expect("trial").sha;
    for attempt in 1..=TRIAL_BOOTS {
        let ticket = reserve(&mut engine);
        assert_eq!(ticket.sequence, u64::from(attempt));
        assert_eq!(ticket.manifest_sha256, candidate);
        assert_eq!(engine.pending_trial_boot(), Ok(Some(ticket)));
        assert_eq!(
            engine.update().expect("record").expect("trial").boots,
            TRIAL_BOOTS - attempt + 1
        );
        let before = exact(&engine);
        engine = restart(engine);
        engine = restart(engine);
        assert_eq!(exact(&engine), before, "opening is not a new launch");
        assert_eq!(engine.installed(), Ok(old_image.clone()));
        assert_eq!(engine.floor(), old_floor);
        // No health report arrives: the next reservation must account for this attempt.
    }
    assert_eq!(engine.begin_trial_boot(), Ok(TrialBootDecision::RolledBack));
    assert_eq!(engine.phase(), Ok(Phase::Idle));
    assert_eq!(engine.pending_trial_boot(), Ok(None));
    assert_eq!(engine.failed(), Ok(Some(candidate)));
    assert_eq!(engine.installed(), Ok(old_image));
    assert_eq!(engine.floor(), old_floor);
    let before = exact(&engine);
    engine = restart(engine);
    assert_eq!(exact(&engine), before);
    assert_eq!(engine.begin_trial_boot(), Err(UpdateError::NotInTrial));
    let d = doc();
    assert_eq!(
        engine
            .begin_stage(&unhex(&d["engine_assets"]["manifests"]["m1"]))
            .map(|_| ()),
        Err(UpdateError::CandidatePreviouslyFailed)
    );
}

#[test]
fn a_reserved_healthy_attempt_can_confirm_after_owner_restart() {
    let mut engine = trial();
    let ticket = reserve(&mut engine);
    engine = restart(engine);
    assert_eq!(engine.pending_trial_boot(), Ok(Some(ticket)));
    assert_eq!(
        engine.report_trial_boot(ticket, true),
        Ok(BootOutcome::Committed)
    );
    let manifest = Manifest::parse(&unhex(&doc()["engine_assets"]["manifests"]["m1"]))
        .expect("candidate manifest");
    assert_eq!(engine.phase(), Ok(Phase::Idle));
    assert_eq!(engine.pending_trial_boot(), Ok(None));
    assert_eq!(
        engine.installed().expect("record").expect("installed").sha,
        ticket.manifest_sha256
    );
    assert_eq!(engine.floor(), u64::from(manifest.security_version));
    let before = exact(&engine);
    engine = restart(engine);
    assert_eq!(exact(&engine), before);
    assert_eq!(
        engine.report_trial_boot(ticket, true),
        Err(UpdateError::TrialTicketMismatch)
    );
    assert_eq!(
        exact(&engine),
        before,
        "duplicate confirmation changes nothing"
    );
}

#[test]
fn explicit_failures_are_charged_once_and_cannot_downgrade_to_untracked_reports() {
    let mut engine = trial();
    let old_image = engine.installed().expect("installed image");
    let old_floor = engine.floor();
    for attempt in 1..=TRIAL_BOOTS {
        let ticket = reserve(&mut engine);
        let before = exact(&engine);
        for healthy in [false, true] {
            assert_eq!(
                engine.report_boot(healthy),
                Err(UpdateError::TrialTicketRequired)
            );
            assert_eq!(exact(&engine), before);
        }
        let outcome = if attempt < TRIAL_BOOTS {
            BootOutcome::Retry
        } else {
            BootOutcome::RolledBack
        };
        assert_eq!(engine.report_trial_boot(ticket, false), Ok(outcome));
        assert_eq!(engine.pending_trial_boot(), Ok(None));
        let before = exact(&engine);
        for healthy in [false, true] {
            assert_eq!(
                engine.report_trial_boot(ticket, healthy),
                Err(UpdateError::TrialTicketMismatch)
            );
            assert_eq!(exact(&engine), before, "late report after explicit failure");
        }
        engine = restart(engine);
        assert_eq!(exact(&engine), before);
        if attempt < TRIAL_BOOTS {
            assert_eq!(
                engine.report_boot(true),
                Err(UpdateError::TrialTicketRequired)
            );
            assert_eq!(
                engine.update().expect("record").expect("trial").boots,
                TRIAL_BOOTS - attempt
            );
        }
    }
    assert_eq!(engine.installed(), Ok(old_image));
    assert_eq!(engine.floor(), old_floor);
}

#[test]
fn wrong_candidate_sequence_unreserved_and_previous_attempt_reports_are_fenced() {
    let mut engine = trial();
    let ticket = reserve(&mut engine);
    let next = reserve(&mut engine);
    let mut wrong_candidate = next;
    wrong_candidate.manifest_sha256[0] ^= 1;
    let mut future = next;
    future.sequence += 1;
    let before = exact(&engine);
    for stale in [ticket, wrong_candidate, future] {
        for healthy in [false, true] {
            assert_eq!(
                engine.report_trial_boot(stale, healthy),
                Err(UpdateError::TrialTicketMismatch)
            );
            assert_eq!(exact(&engine), before);
        }
    }
    assert_eq!(
        engine.report_trial_boot(next, true),
        Ok(BootOutcome::Committed)
    );
}

fn drop_under_changed_policy(engine: Eng) -> Eng {
    let (journal, staging, original) = engine.into_parts();
    let mut changed = original.clone();
    changed.production = true; // Synthetic fixtures cannot pass production admission.
    let engine = Engine::open(journal, staging, changed).expect("drop unadmitted candidate");
    assert_eq!(engine.phase(), Ok(Phase::Idle));
    assert_eq!(engine.pending_trial_boot(), Ok(None));
    let (journal, staging, _) = engine.into_parts();
    Engine::open(journal, staging, original).expect("original policy restored")
}

#[test]
fn dropping_and_restaging_the_same_or_different_candidate_never_reuses_a_ticket() {
    for candidate in ["m1", "m2"] {
        let mut engine = trial();
        let old_ticket = reserve(&mut engine);
        let old_image = engine.installed().expect("installed image");
        let old_floor = engine.floor();
        engine = drop_under_changed_policy(engine);
        engine = restart(engine);
        assert_eq!(engine.installed(), Ok(old_image));
        assert_eq!(engine.floor(), old_floor);
        assert_eq!(
            engine.failed(),
            Ok(None),
            "a policy drop is not a failed candidate"
        );
        stage(&mut engine, candidate);
        let next = reserve(&mut engine);
        assert!(next.sequence > old_ticket.sequence);
        if candidate == "m1" {
            assert_eq!(next.manifest_sha256, old_ticket.manifest_sha256);
        } else {
            assert_ne!(next.manifest_sha256, old_ticket.manifest_sha256);
        }
        let before = exact(&engine);
        assert_eq!(
            engine.report_trial_boot(old_ticket, true),
            Err(UpdateError::TrialTicketMismatch)
        );
        assert_eq!(exact(&engine), before);
        assert_eq!(
            engine.report_trial_boot(next, true),
            Ok(BootOutcome::Committed)
        );
    }
}

#[test]
fn legacy_records_and_already_spent_legacy_attempts_keep_their_budget() {
    let mut engine = trial();
    assert_eq!(
        exact(&engine).records[KEY_UPDATE][0],
        1,
        "legacy format remains v1"
    );
    assert_eq!(engine.report_boot(false), Ok(BootOutcome::Retry));
    let before = exact(&engine);
    engine = restart(engine);
    assert_eq!(exact(&engine), before);
    let first = reserve(&mut engine);
    engine = restart(engine);
    let last = reserve(&mut engine);
    assert_ne!(first, last);
    assert_eq!(engine.update().expect("record").expect("trial").boots, 1);
    engine = restart(engine);
    assert_eq!(engine.begin_trial_boot(), Ok(TrialBootDecision::RolledBack));
}

#[test]
fn artifact_corruption_clears_the_tracked_trial_without_advancing_the_floor() {
    for confirm in [false, true] {
        let mut engine = trial();
        let ticket = reserve(&mut engine);
        let old_image = engine.installed().expect("installed image");
        let old_floor = engine.floor();
        engine.staging_mut().corrupt(47, 3);
        let result = if confirm {
            engine.report_trial_boot(ticket, true).map(|_| ())
        } else {
            engine.begin_trial_boot().map(|_| ())
        };
        assert_eq!(result, Err(UpdateError::ArtifactDigestMismatch));
        assert_eq!(engine.phase(), Ok(Phase::Idle));
        assert_eq!(engine.pending_trial_boot(), Ok(None));
        assert_eq!(engine.failed(), Ok(Some(ticket.manifest_sha256)));
        assert_eq!(engine.installed(), Ok(old_image));
        assert_eq!(engine.floor(), old_floor);
        engine = restart(engine);
        assert_eq!(engine.phase(), Ok(Phase::Idle));
    }
}

#[test]
fn missing_artifact_bytes_do_not_issue_a_new_ticket_or_confirm_an_old_one() {
    let mut engine = trial();
    let ticket = reserve(&mut engine);
    let before = exact(&engine);
    engine
        .staging_mut()
        .truncate(10)
        .expect("simulate missing bytes");
    assert_eq!(
        engine.begin_trial_boot(),
        Err(UpdateError::ArtifactTruncated)
    );
    assert_eq!(
        engine.report_trial_boot(ticket, true),
        Err(UpdateError::ArtifactTruncated)
    );
    assert_eq!(exact(&engine), before);
    let bytes = unhex(&doc()["engine_assets"]["artifacts"]["a1"]);
    engine
        .staging_mut()
        .write(10, &bytes[10..])
        .expect("restore bytes");
    engine.staging_mut().sync().expect("persist restoration");
    assert_eq!(
        engine.report_trial_boot(ticket, true),
        Ok(BootOutcome::Committed)
    );
}

fn with_sequence(engine: Eng, sequence: u64) -> Eng {
    let (mut journal, staging, policy) = engine.into_parts();
    journal
        .commit(&[Op::Raise {
            key: MARK_BOOT_SEQUENCE.to_vec(),
            value: sequence,
        }])
        .expect("establish prior global sequence");
    Engine::open(journal, staging, policy).expect("reopen")
}

#[test]
fn sequence_exhaustion_fails_closed_but_last_health_or_rollback_can_finish() {
    let mut engine = with_sequence(trial(), u64::MAX);
    let before = exact(&engine);
    assert_eq!(
        engine.begin_trial_boot(),
        Err(UpdateError::TrialSequenceExhausted)
    );
    assert_eq!(exact(&engine), before);

    let mut engine = with_sequence(trial(), u64::MAX - 1);
    let ticket = reserve(&mut engine);
    assert_eq!(ticket.sequence, u64::MAX);
    let before = exact(&engine);
    assert_eq!(
        engine.begin_trial_boot(),
        Err(UpdateError::TrialSequenceExhausted)
    );
    assert_eq!(exact(&engine), before);
    assert_eq!(
        engine.report_trial_boot(ticket, true),
        Ok(BootOutcome::Committed)
    );

    let mut engine = with_sequence(trial(), u64::MAX - u64::from(TRIAL_BOOTS));
    for _ in 0..TRIAL_BOOTS {
        reserve(&mut engine);
        engine = restart(engine);
    }
    assert_eq!(engine.begin_trial_boot(), Ok(TrialBootDecision::RolledBack));
}

#[derive(Clone, Copy, Debug)]
enum Action {
    Begin,
    Healthy,
    Unhealthy,
}

fn action(engine: &mut Eng, action: Action) -> Result<(), UpdateError> {
    match action {
        Action::Begin => engine.begin_trial_boot().map(|_| ()),
        Action::Healthy | Action::Unhealthy => {
            let ticket = engine.pending_trial_boot()?.expect("reserved attempt");
            engine
                .report_trial_boot(ticket, matches!(action, Action::Healthy))
                .map(|_| ())
        }
    }
}

fn at(prefix: &[Action]) -> Eng {
    let mut engine = trial();
    for &step in prefix {
        action(&mut engine, step).expect("prefix");
    }
    engine
}

#[test]
fn every_tracked_transition_recovers_exactly_old_or_new_at_every_storage_cut() {
    use Action::{Begin as B, Healthy as H, Unhealthy as U};
    let cases: &[(&[Action], Action)] = &[
        (&[], B),
        (&[B], B),
        (&[B, B], B),
        (&[B, B, B], B),
        (&[B], H),
        (&[B], U),
        (&[B, U], B),
        (&[B, U, B, U, B], U),
    ];
    let mut cuts = 0;
    for &(prefix, next) in cases {
        let mut probe = at(prefix);
        let before = exact(&probe);
        let first = probe.journal().storage().ops_done();
        action(&mut probe, next).expect("successful reference transition");
        let after = exact(&probe);
        let end = probe.journal().storage().ops_done();
        assert!(end > first, "every tested transition is durable");
        for point in first..end {
            for budget in [0, 7, 60, 100_000] {
                for reverse in [false, true] {
                    let engine = at(prefix);
                    let (mut journal, staging, policy) = engine.into_parts();
                    journal.storage_mut().cut_after_ops = Some(point);
                    journal.storage_mut().cut_budget = budget;
                    journal.storage_mut().cut_reverse = reverse;
                    let mut engine = Engine::open(journal, staging, policy).expect("arm fault");
                    assert!(matches!(
                        action(&mut engine, next),
                        Err(UpdateError::Journal(_))
                    ));
                    assert_eq!(
                        exact(&engine),
                        before,
                        "never publish an unacknowledged transaction"
                    );
                    assert_eq!(
                        engine.begin_trial_boot(),
                        Err(UpdateError::Journal("poisoned"))
                    );
                    engine = restart(engine);
                    let recovered = exact(&engine);
                    assert!(
                        recovered == before || recovered == after,
                        "{prefix:?} -> {next:?}, op {point}, budget {budget}, reverse {reverse}: {recovered:?}"
                    );
                    if let Some(installed) = engine.installed().expect("installed record") {
                        assert!(u64::from(installed.security_version) >= engine.floor());
                    }
                    let recovered = exact(&engine);
                    engine = restart(engine);
                    assert_eq!(
                        exact(&engine),
                        recovered,
                        "recovery does not charge an attempt"
                    );
                    cuts += 1;
                }
            }
        }
    }
    assert!(
        cuts >= cases.len() * 16,
        "both write and sync cut points for every transition"
    );
}

#[test]
fn malformed_tracked_records_are_rejected_before_recovery_mutates_state() {
    for defect in 0..8 {
        let mut engine = trial();
        reserve(&mut engine);
        let (mut journal, staging, policy) = engine.into_parts();
        let mut marker = journal.state().records[KEY_UPDATE].clone();
        let mut operations = Vec::new();
        match defect {
            0 => {
                marker.pop();
            }
            1 => marker[0] = 3,
            2 => marker[39] = 2,
            3 => marker[39] = 0, // No failure has been charged; an inactive marker is impossible.
            4 => marker[1] = 2,  // Tracked state is only valid in Trial.
            5 => marker[40..48].fill(0),
            6 => operations.push(Op::Raise {
                key: MARK_BOOT_SEQUENCE.to_vec(),
                value: 2,
            }),
            7 => marker[38] = 0,
            _ => unreachable!(),
        }
        operations.push(Op::Put {
            ns: Namespace::Records,
            key: KEY_UPDATE.to_vec(),
            value: marker,
        });
        journal
            .commit(&operations)
            .expect("write malformed but journal-valid state");
        let image = journal.storage().durable().to_vec();
        let mut storage = MemStorage::from_image(limits().segment_bytes, &image);
        let (journal, _) = Journal::open(&mut storage, limits()).expect("journal recovery");
        assert!(
            matches!(
                Engine::open(journal, staging, policy),
                Err(UpdateError::CorruptState)
            ),
            "defect {defect}"
        );
        assert_eq!(
            storage.durable(),
            image,
            "invalid metadata cannot trigger a boot or cleanup"
        );
    }
}

#[test]
fn tracked_trials_coexist_with_control_state_and_rollback_in_a_full_namespace() {
    for has_previous_failure in [false, true] {
        let engine = trial();
        let (mut journal, staging, policy) = engine.into_parts();
        let occupied_key = if has_previous_failure {
            KEY_FAILED
        } else {
            b"another.record"
        };
        let occupied_value = if has_previous_failure {
            pack_failed([0xD3; 32])
        } else {
            vec![7]
        };
        journal
            .commit(&[
                Op::Put {
                    ns: Namespace::Records,
                    key: b"n02.seq".to_vec(),
                    value: vec![0, 0, 0, 1],
                },
                Op::Put {
                    ns: Namespace::Records,
                    key: occupied_key.to_vec(),
                    value: occupied_value.clone(),
                },
            ])
            .expect("fill the standard four-record namespace");
        let mut engine = Engine::open(journal, staging, policy).expect("full namespace opens");
        assert_eq!(exact(&engine).records.len(), limits().records.entries);
        for _ in 0..TRIAL_BOOTS {
            reserve(&mut engine);
            assert_eq!(exact(&engine).records.len(), limits().records.entries);
            engine = restart(engine);
        }
        assert_eq!(engine.begin_trial_boot(), Ok(TrialBootDecision::RolledBack));
        assert_eq!(exact(&engine).records[b"n02.seq".as_slice()], [0, 0, 0, 1]);
        if !has_previous_failure {
            assert_eq!(exact(&engine).records[occupied_key], occupied_value);
            assert_eq!(
                exact(&engine).records.len(),
                limits().records.entries,
                "rollback replaces update with failed rather than requiring a fifth slot"
            );
        }
    }
}

struct ReadFault {
    inner: MemStaging,
    fail: bool,
}

impl Staging for ReadFault {
    fn capacity(&self) -> u32 {
        self.inner.capacity()
    }
    fn manifest(&self) -> Result<Option<Vec<u8>>, UpdateError> {
        self.inner.manifest()
    }
    fn put_manifest(&mut self, raw: &[u8]) -> Result<(), UpdateError> {
        self.inner.put_manifest(raw)
    }
    fn reset(&mut self) -> Result<(), UpdateError> {
        self.inner.reset()
    }
    fn write(&mut self, offset: usize, bytes: &[u8]) -> Result<(), UpdateError> {
        self.inner.write(offset, bytes)
    }
    fn sync(&mut self) -> Result<(), UpdateError> {
        self.inner.sync()
    }
    fn truncate(&mut self, len: usize) -> Result<(), UpdateError> {
        self.inner.truncate(len)
    }
    fn staged_len(&self) -> Result<usize, UpdateError> {
        self.inner.staged_len()
    }
    fn read_at(&self, offset: usize, out: &mut [u8]) -> Result<usize, UpdateError> {
        if self.fail {
            Err(UpdateError::StagingIo)
        } else {
            self.inner.read_at(offset, out)
        }
    }
}

#[test]
fn reservation_and_confirmation_read_errors_poison_without_spending_or_blacklisting() {
    for confirm in [false, true] {
        let mut engine = trial();
        let ticket = reserve(&mut engine);
        let before = exact(&engine);
        let (journal, staging, policy) = engine.into_parts();
        let mut engine = Engine::open(
            journal,
            ReadFault {
                inner: staging,
                fail: true,
            },
            policy,
        )
        .expect("manifest remains readable");
        let result = if confirm {
            engine.report_trial_boot(ticket, true).map(|_| ())
        } else {
            engine.begin_trial_boot().map(|_| ())
        };
        assert_eq!(result, Err(UpdateError::StagingIo));
        assert_eq!(engine.journal().state(), &before);
        assert_eq!(engine.begin_trial_boot(), Err(UpdateError::StagingPoisoned));
        assert_eq!(
            engine.report_trial_boot(ticket, true),
            Err(UpdateError::StagingPoisoned)
        );
        let (journal, staging, policy) = engine.into_parts();
        let image = journal.storage().durable().to_vec();
        let (journal, _) = Journal::open(
            MemStorage::from_image(limits().segment_bytes, &image),
            limits(),
        )
        .expect("reopen durable journal");
        let mut engine = Engine::open(journal, staging.inner, policy).expect("recover staging");
        assert_eq!(exact(&engine), before);
        assert_eq!(
            engine.report_trial_boot(ticket, true),
            Ok(BootOutcome::Committed)
        );
    }
}
