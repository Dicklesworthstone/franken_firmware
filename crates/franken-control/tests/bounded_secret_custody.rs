//! Default-build credential storage through actual N02 authority and U01 custody.
//! The medium and keys are public synthetic fixtures; no device or provider is contacted.

use franken_control::channel::custody::{CustodyError, Restored as RestoredPeers};
use franken_control::channel::endpoint::{FecHandled, Handled};
use franken_control::channel::owner::{BootError, FleetControlOwner};
use franken_control::channel::peer::{
    AdmitError, AuthFailure, PeerAuthority, PeerId, PeerRole, compute_proof,
};
use franken_control::channel::pipeline::{
    ChannelConfig, Outcome, Refusal, Rejection, SubmitResult,
};
use franken_control::channel::request::{ControlCommand, ControlRequest, RequestBody};
use franken_control::channel::wire::encode_request;
use franken_control::contracts::bounded_secret_store::{
    BoundedSecretStore, MAX_BOUNDED_SECRET_BYTES, MAX_BOUNDED_SECRET_HANDLES,
    SecretStoreConfigError, SecretStoreLimits,
};
use franken_control::contracts::secret_store::{
    Generation, SecretError, SecretHandle, SecretKind, SecretStore, SecretValue,
};
use franken_journal::{Limits, MemStorage};
use franken_session::{AuthorityToken, UnifiedGroupSession};

type Owner = FleetControlOwner<BoundedSecretStore, MemStorage>;
const EPOCH: u64 = 9;

fn store(handles: usize, bytes: usize) -> BoundedSecretStore {
    BoundedSecretStore::new(SecretStoreLimits::new(handles, bytes).unwrap())
}

fn handle(label: &str) -> SecretHandle {
    SecretHandle::new(SecretKind::ControlPeerKey, label).unwrap()
}

fn secret(bytes: &[u8]) -> SecretValue {
    SecretValue::new(bytes.to_vec()).unwrap()
}

fn read(store: &impl SecretStore, handle: &SecretHandle) -> (Generation, Vec<u8>) {
    store
        .with_secret(handle, |generation, bytes| (generation, bytes.to_vec()))
        .unwrap()
}

fn peer(label: &str) -> PeerId {
    PeerId::parse(label).unwrap()
}

fn key(label: &str) -> Vec<u8> {
    format!("public-bounded-store-fixture-{label}-0123456789abcdef").into_bytes()
}

fn blank() -> Owner {
    Owner::boot_bounded(
        MemStorage::new(Limits::fleet_control_development().segment_bytes),
        ChannelConfig::provisional(),
    )
    .unwrap()
    .0
}

fn reopen(owner: Owner) -> (Owner, RestoredPeers) {
    let mut medium = owner.into_storage();
    medium.restart();
    let (owner, status) = Owner::boot_bounded(medium, ChannelConfig::provisional()).unwrap();
    (owner, status.peers)
}

#[test]
fn limits_refuse_oversized_configuration_without_clamping() {
    assert!(matches!(
        SecretStoreLimits::new(MAX_BOUNDED_SECRET_HANDLES + 1, 0),
        Err(SecretStoreConfigError::HandleLimit { .. })
    ));
    assert!(matches!(
        SecretStoreLimits::new(1, MAX_BOUNDED_SECRET_BYTES + 1),
        Err(SecretStoreConfigError::ByteLimit { .. })
    ));
    let mut denied = store(0, 0);
    assert_eq!(
        denied.insert(&handle("controller"), secret(b"x")),
        Err(SecretError::StoreFull { max: 0 })
    );
    assert!(denied.list().is_empty());
    assert_eq!(denied.usage().slot_bytes, 0);
}

#[test]
fn values_and_identity_slots_have_independent_bounds() {
    let mut keys = store(3, 8);
    let a = handle("a");
    let b = handle("b");
    let c = handle("c");
    keys.insert(&a, secret(b"abcd")).unwrap();
    keys.insert(&b, secret(b"efgh")).unwrap();
    let before = keys.usage();
    assert_eq!(before.retained_secret_bytes, 8);
    assert_eq!(before.occupied_handles, 2);
    assert_eq!(
        keys.insert(&c, secret(b"i")),
        Err(SecretError::ByteBudgetExceeded {
            required: 9,
            max: 8
        })
    );
    assert_eq!(keys.usage(), before);
    assert_eq!(read(&keys, &a).1, b"abcd");
    keys.remove(&b).unwrap();
    keys.insert(&c, secret(b"ijkl")).unwrap();
    let usage = keys.usage();
    assert_eq!(
        (usage.live_entries, usage.tombstones, usage.occupied_handles),
        (2, 1, 3)
    );
    assert_eq!(usage.retained_secret_bytes, 8);
    assert_eq!(usage.slot_bytes, before.slot_bytes);
    assert_eq!(
        keys.insert(&handle("d"), secret(b"x")),
        Err(SecretError::StoreFull { max: 3 })
    );
}

#[test]
fn reserved_value_capacity_cannot_bypass_the_byte_budget() {
    let mut bytes = Vec::with_capacity(1024);
    bytes.push(1);
    let value = SecretValue::new(bytes).unwrap();
    let retained = value.retained_heap_bytes();
    assert!(retained >= 1024);
    assert_eq!(value.byte_len(), 1);
    let mut keys = store(1, 64);
    let before = keys.usage();
    assert_eq!(
        keys.insert(&handle("a"), value),
        Err(SecretError::ByteBudgetExceeded {
            required: retained,
            max: 64,
        })
    );
    assert_eq!(keys.usage(), before);
}

#[test]
fn rejected_replacement_preserves_key_generation_and_capacity() {
    let mut keys = store(2, 8);
    let a = handle("a");
    let first = keys.insert(&a, secret(b"original")).unwrap();
    let before = keys.usage();
    assert_eq!(
        keys.replace(&a, secret(b"too-large"), first),
        Err(SecretError::ByteBudgetExceeded {
            required: 9,
            max: 8
        })
    );
    assert_eq!(keys.usage(), before);
    assert_eq!(read(&keys, &a), (first, b"original".to_vec()));
    let next = keys.replace(&a, secret(b"new"), first).unwrap();
    assert_eq!(next.get(), first.get() + 1);
    keys.insert(&handle("b"), secret(b"12345")).unwrap();
    assert_eq!(keys.usage().retained_secret_bytes, 8);
    assert!(matches!(
        keys.replace(&a, secret(b"x"), first),
        Err(SecretError::StaleGeneration { .. })
    ));
    assert_eq!(read(&keys, &a), (next, b"new".to_vec()));
}

#[test]
fn revocation_cannot_reuse_a_generation_or_an_identity_slot() {
    let mut keys = store(1, 16);
    let a = handle("a");
    let old = keys.insert(&a, secret(b"old")).unwrap();
    keys.remove(&a).unwrap();
    assert!(keys.list().is_empty());
    assert!(matches!(
        keys.generation(&a),
        Err(SecretError::NotFound { .. })
    ));
    assert!(matches!(
        keys.with_secret(&a, |_, _| panic!("revoked value must not be exposed")),
        Err(SecretError::NotFound { .. })
    ));
    let tombstone = keys.usage();
    assert_eq!((tombstone.occupied_handles, tombstone.tombstones), (1, 1));
    assert_eq!(tombstone.retained_secret_bytes, 0);
    assert!(matches!(
        keys.insert(&handle("b"), secret(b"different-identity")),
        Err(SecretError::StoreFull { max: 1 })
    ));
    assert_eq!(keys.usage(), tombstone);
    let fresh = keys.insert(&a, secret(b"fresh")).unwrap();
    assert_eq!(fresh.get(), old.get() + 1);
    assert!(matches!(
        keys.replace(&a, secret(b"stale-write"), old),
        Err(SecretError::StaleGeneration {
            expected: 1,
            actual: 2,
            ..
        })
    ));
    assert_eq!(read(&keys, &a), (fresh, b"fresh".to_vec()));
}

#[test]
fn labels_are_sorted_and_kinds_have_separate_custody() {
    let mut keys = store(3, 32);
    let control = handle("same-slot");
    let provider = SecretHandle::new(SecretKind::SpotifyRefreshToken, "same-slot").unwrap();
    let removed = handle("earlier");
    keys.insert(&control, secret(b"control")).unwrap();
    keys.insert(&provider, secret(b"provider")).unwrap();
    keys.insert(&removed, secret(b"revoked")).unwrap();
    keys.remove(&removed).unwrap();
    let list = keys.list();
    assert_eq!(list.len(), 2);
    assert!(list[0].handle < list[1].handle);
    assert_eq!(read(&keys, &control).1, b"control");
    assert_eq!(read(&keys, &provider).1, b"provider");
    assert!(!list.iter().any(|entry| entry.handle == removed));
}

#[test]
fn repeated_credential_rotation_stays_inside_the_initial_slot_array() {
    let mut keys = store(1, 8);
    let a = handle("rotate");
    let initial_slots = keys.usage().slot_bytes;
    for expected in 1..=1024 {
        let generation = keys.insert(&a, secret(b"fixture")).unwrap();
        assert_eq!(generation.get(), expected);
        keys.remove(&a).unwrap();
        let usage = keys.usage();
        assert_eq!(usage.slot_bytes, initial_slots);
        assert_eq!(usage.occupied_handles, 1);
        assert_eq!(usage.retained_secret_bytes, 0);
    }
}

#[test]
fn diagnostics_never_contain_secret_values_or_store_labels() {
    const MARKER: &[u8] = b"SENSITIVE_FIXTURE_VALUE_NEVER_LOG";
    let mut keys = store(1, MARKER.len());
    let a = handle("private-label");
    keys.insert(&a, secret(MARKER)).unwrap();
    let debug = format!("{keys:?}");
    assert!(!debug.contains("SENSITIVE_FIXTURE"));
    assert!(!debug.contains(a.slot().as_str()));
    let error = keys
        .replace(
            &a,
            secret(b"a longer sensitive replacement fixture"),
            Generation::FIRST,
        )
        .unwrap_err();
    for text in [format!("{error:?}"), error.to_string()] {
        assert!(!text.contains("SENSITIVE_FIXTURE"));
        assert!(!text.contains("replacement fixture"));
    }
    assert_eq!(read(&keys, &a).1, MARKER);
}

#[test]
fn default_build_owner_authenticates_and_commits_one_wire_command() {
    let mut owner = blank();
    let controller = peer("controller");
    let secret = key("controller");
    owner
        .admit(&controller, PeerRole::Controller, &secret, Some(EPOCH), 1)
        .unwrap();
    let mut session = UnifiedGroupSession::new("group", "issuer", EPOCH);
    owner
        .install_lease(&session, AuthorityToken::issue(&session, 1_000_000_000), 0)
        .unwrap();
    let body = RequestBody::new(
        controller,
        1,
        EPOCH,
        Some(session.state_revision),
        ControlCommand::SetGroupVolume { volume: 37 },
    )
    .unwrap();
    let proof = compute_proof(&secret, &body.signing_bytes());
    let wire = encode_request(&ControlRequest::new(body, proof)).unwrap();
    assert!(matches!(
        owner.receive(1, &session, &wire).unwrap(),
        FecHandled::Control(Handled::Request {
            result: SubmitResult::Queued { .. },
            reply: Some(_)
        })
    ));
    let settled = owner.step(2, &mut session).unwrap();
    assert_eq!(settled.len(), 1);
    assert!(matches!(settled[0].outcome, Outcome::Committed { .. }));
    assert_eq!(session.group_master_volume, 37);
    let revision = session.state_revision;
    assert!(matches!(
        owner.receive(3, &session, &wire).unwrap(),
        FecHandled::Control(Handled::Request {
            result: SubmitResult::Settled(Outcome::Committed { .. }),
            reply: Some(_)
        })
    ));
    assert!(owner.step(4, &mut session).unwrap().is_empty());
    assert_eq!(session.state_revision, revision);
}

#[test]
fn restored_peer_keys_bindings_and_revocations_use_one_journal() {
    let mut owner = blank();
    let controller = peer("controller");
    let original = key("original");
    let request = b"public protocol authentication fixture";
    owner
        .admit(&controller, PeerRole::Controller, &original, Some(EPOCH), 1)
        .unwrap();
    assert_eq!(owner.rebind(&controller, Some(EPOCH + 1)).unwrap(), 2);
    let (mut owner, restored) = reopen(owner);
    assert_eq!(
        restored,
        RestoredPeers::Peers {
            live: 1,
            revoked: 0,
            skipped: 0
        }
    );
    let authenticated = owner
        .authority()
        .authenticate(&controller, request, &compute_proof(&original, request))
        .unwrap();
    assert_eq!(authenticated.version, 2);
    assert_eq!(authenticated.bound_epoch, Some(EPOCH + 1));
    assert!(!owner.lease_is_live(&UnifiedGroupSession::new("group", "issuer", EPOCH + 1), 0));
    owner.revoke(&controller).unwrap();
    assert_eq!(
        owner
            .authority()
            .authenticate(&controller, request, &compute_proof(&original, request)),
        Err(AuthFailure::Revoked)
    );
    let (mut owner, restored) = reopen(owner);
    assert_eq!(
        restored,
        RestoredPeers::Peers {
            live: 0,
            revoked: 1,
            skipped: 0
        }
    );
    assert!(matches!(
        owner.admit(
            &controller,
            PeerRole::Controller,
            &original,
            Some(EPOCH + 1),
            2
        ),
        Err(CustodyError::Admit(AdmitError::Resurrection { .. }))
    ));
    let fresh = key("fresh");
    owner
        .admit(
            &controller,
            PeerRole::Controller,
            &fresh,
            Some(EPOCH + 1),
            3,
        )
        .unwrap();
    assert_eq!(
        owner
            .authority()
            .authenticate(&controller, request, &compute_proof(&original, request)),
        Err(AuthFailure::BadProof)
    );
    let (owner, restored) = reopen(owner);
    assert_eq!(
        restored,
        RestoredPeers::Peers {
            live: 1,
            revoked: 0,
            skipped: 0
        }
    );
    assert_eq!(
        owner
            .authority()
            .authenticate(&controller, request, &compute_proof(&fresh, request))
            .unwrap()
            .version,
        3
    );
}

#[test]
fn revocation_invalidates_an_already_accepted_authenticated_command() {
    let mut owner = blank();
    let controller = peer("controller");
    let secret = key("controller");
    owner
        .admit(&controller, PeerRole::Controller, &secret, Some(EPOCH), 1)
        .unwrap();
    let mut session = UnifiedGroupSession::new("group", "issuer", EPOCH);
    owner
        .install_lease(&session, AuthorityToken::issue(&session, 1_000_000_000), 0)
        .unwrap();
    let body = RequestBody::new(
        controller.clone(),
        1,
        EPOCH,
        Some(session.state_revision),
        ControlCommand::SetGroupVolume { volume: 97 },
    )
    .unwrap();
    let proof = compute_proof(&secret, &body.signing_bytes());
    let wire = encode_request(&ControlRequest::new(body, proof)).unwrap();
    owner.receive(1, &session, &wire).unwrap();
    assert!(owner.has_pending_control());
    let before = session.clone();
    owner.revoke(&controller).unwrap();
    let settled = owner.step(2, &mut session).unwrap();
    assert_eq!(settled.len(), 1);
    assert_eq!(
        settled[0].outcome,
        Outcome::Refused(Refusal::AuthorityExpired)
    );
    assert_eq!(session, before);
    assert!(matches!(
        owner.receive(3, &session, &wire).unwrap(),
        FecHandled::Control(Handled::Request {
            result: SubmitResult::Rejected(Rejection::Unauthenticated(AuthFailure::Revoked)),
            reply: None,
        })
    ));
}

#[test]
fn full_fleet_keys_restore_without_a_test_only_store() {
    let mut owner = blank();
    let request = b"public full-fleet authentication fixture";
    // U01 admits at most 128 credential bytes, including the 11-byte custody header.
    for index in 0..33 {
        let id = peer(&format!("peer-{index}"));
        let role = if index == 32 {
            PeerRole::LocalUser
        } else {
            PeerRole::Controller
        };
        owner
            .admit(&id, role, &[index as u8; 117], Some(EPOCH), 1)
            .unwrap();
    }
    assert!(matches!(
        owner.admit(
            &peer("overflow"),
            PeerRole::Controller,
            &key("overflow"),
            Some(EPOCH),
            1
        ),
        Err(CustodyError::Admit(AdmitError::Full))
    ));
    let (owner, restored) = reopen(owner);
    assert_eq!(
        restored,
        RestoredPeers::Peers {
            live: 33,
            revoked: 0,
            skipped: 0
        }
    );
    for index in 0..33 {
        let id = peer(&format!("peer-{index}"));
        let proof = compute_proof(&[index as u8; 117], request);
        let authenticated = owner
            .authority()
            .authenticate(&id, request, &proof)
            .unwrap();
        assert_eq!(authenticated.version, 1);
        assert_eq!(authenticated.bound_epoch, Some(EPOCH));
    }
}

#[test]
fn an_undersized_supplied_store_cannot_boot_a_partially_restored_authority() {
    let mut owner = blank();
    for label in ["first", "second"] {
        owner
            .admit(
                &peer(label),
                PeerRole::Controller,
                &key(label),
                Some(EPOCH),
                1,
            )
            .unwrap();
    }
    let mut medium = owner.into_storage();
    medium.restart();
    assert!(matches!(
        Owner::boot(store(1, 128), medium.clone(), ChannelConfig::provisional()),
        Err(BootError::Peers(_))
    ));
    // The failed owner is never returned, and a properly bounded owner can still recover both keys.
    let (owner, restored) = Owner::boot_bounded(medium, ChannelConfig::provisional()).unwrap();
    assert_eq!(
        restored.peers,
        RestoredPeers::Peers {
            live: 2,
            revoked: 0,
            skipped: 0
        }
    );
    for label in ["first", "second"] {
        let request = b"public restored authority fixture";
        assert!(
            owner
                .authority()
                .authenticate(&peer(label), request, &compute_proof(&key(label), request))
                .is_ok()
        );
    }
}

#[test]
fn failed_revocation_sync_keeps_memory_revoked_and_reports_the_recovery_uncertainty() {
    for persists in [false, true] {
        let mut owner = blank();
        let controller = peer("controller");
        let secret = key("controller");
        let request = b"public uncertain sync fixture";
        let proof = compute_proof(&secret, request);
        owner
            .admit(&controller, PeerRole::Controller, &secret, Some(EPOCH), 1)
            .unwrap();
        let mut medium = owner.into_storage();
        // Reopening reads existing valid media without writes. The next revoke programs once and syncs.
        medium.sync_fail_at = Some(medium.ops_done() + 1);
        medium.sync_fail_persists = persists;
        let (mut owner, _) = Owner::boot_bounded(medium, ChannelConfig::provisional()).unwrap();
        assert!(matches!(
            owner.revoke(&controller),
            Err(CustodyError::NotDurable(_))
        ));
        assert_eq!(
            owner.authority().authenticate(&controller, request, &proof),
            Err(AuthFailure::Revoked)
        );
        let (owner, restored) = reopen(owner);
        if persists {
            assert_eq!(
                restored,
                RestoredPeers::Peers {
                    live: 0,
                    revoked: 1,
                    skipped: 0
                }
            );
            assert_eq!(
                owner.authority().authenticate(&controller, request, &proof),
                Err(AuthFailure::Revoked)
            );
        } else {
            assert_eq!(
                restored,
                RestoredPeers::Peers {
                    live: 1,
                    revoked: 0,
                    skipped: 0
                }
            );
            assert!(
                owner
                    .authority()
                    .authenticate(&controller, request, &proof)
                    .is_ok()
            );
        }
    }
}
