//! Real clock datagrams use the same credential custody while a command is
//! pending. Monotonic time, board calibration and HAL output remain fixtures.

use super::*;
use crate::network_render::ClockRefreshError;
use crate::settled_render::ClockServiceError;
use franken_clock::group::{ClockStatus, ProbeReject};
use franken_control::channel::clock_exchange::{
    ClockBinding, ClockExchangeError, REQUEST_LEN, RESPONSE_LEN, encode_response, verify_request,
};
use franken_control::channel::peer::PeerDirectory;
use std::time::Duration;

const COORDINATOR: &str = "coord";
const REQUESTER_ALIAS: &str = "clock-member";

fn channel_binding() -> ClockBinding {
    ClockBinding::new(
        "grp",
        test_peer(COORDINATOR),
        test_peer(REQUESTER_ALIAS),
        TEST_EPOCH,
        7,
    )
    .unwrap()
}

fn coordinator_directory() -> PeerDirectory<HarnessKeys> {
    let mut authority = PeerDirectory::with_store(HarnessKeys::new());
    authority
        .admit(
            &test_peer(REQUESTER_ALIAS),
            PeerRole::Controller,
            &test_key("pairwise-clock"),
            Some(TEST_EPOCH),
            1,
        )
        .unwrap();
    authority
}

fn clock_owner(member_id: &str, lease_expiry: u64) -> ControllerRig {
    let parts = prepared_parts(true, 2);
    let session = UnifiedGroupSession::new("grp", COORDINATOR, TEST_EPOCH);
    let token = AuthorityToken::issue(&session, lease_expiry);
    let (mut control, soap, storage_fail) = test_fleet_unleased();
    control
        .admit(
            &test_peer(COORDINATOR),
            PeerRole::Controller,
            &test_key("pairwise-clock"),
            Some(TEST_EPOCH),
            1,
        )
        .unwrap();
    let bundle = provision_bundle(control, token.clone()).unwrap();
    let mut member = pending_member();
    member.member_id = member_id.into();
    let mut owner =
        SettledRender::admit_fresh_group(bundle, soap, parts.network, member, 7).unwrap();
    owner
        .configure_clock_exchange(test_peer(REQUESTER_ALIAS))
        .unwrap();
    ControllerRig {
        owner,
        clock_fail: parts.clock_fail,
        local_now: parts.local_now,
        suppress_flush: parts.suppress_flush,
        flush_requests: parts.flush_requests,
        storage_fail,
        token,
        probe: parts.probe,
        socket: parts.socket,
        address: parts.address,
        sender: parts.sender,
        start_group_ns: parts.start_group_ns,
        start_local_ns: parts.start_local_ns,
    }
}

fn clock_reply(rig: &mut ControllerRig, offset_ns: u64) -> [u8; RESPONSE_LEN] {
    let t1 = rig.local_now.get();
    let wire = rig.owner.next_clock_probe().unwrap();
    let authority = coordinator_directory();
    let request = verify_request(&authority, &channel_binding(), &wire).unwrap();
    let response = encode_response(
        &authority,
        request,
        offset_ns + t1 + 400_000,
        offset_ns + t1 + 450_000,
    )
    .unwrap();
    rig.local_now.set(t1 + 850_000);
    response
}

#[test]
fn unconfigured_clock_is_optional_and_cannot_stop_an_existing_owner() {
    let mut rig = prepared_owner(true);
    let state = rig.owner.render_state();
    let held = rig.probe.pending_slots();
    assert!(matches!(
        rig.owner.next_clock_probe(),
        Err(ClockServiceError::Owner(OwnerError::Binding))
    ));
    assert!(matches!(
        rig.owner.receive_clock_response(&[0; RESPONSE_LEN]),
        Err(ClockServiceError::Owner(OwnerError::Binding))
    ));
    assert_eq!(rig.owner.render_state(), state);
    assert_eq!(rig.probe.pending_slots(), held);
    assert!(rig.owner.poll_media().is_ok());
}

#[test]
fn clock_credential_alias_does_not_restrict_existing_member_uuids() {
    // Membership identities and N02 key-slot labels are different namespaces.
    let mut rig = clock_owner("00000000-0000-4000-8000-00000000a001", u64::MAX);
    rig.owner
        .configure_clock_exchange(test_peer(REQUESTER_ALIAS))
        .unwrap();
    assert!(matches!(
        rig.owner.configure_clock_exchange(test_peer("replacement")),
        Err(ClockServiceError::Render(ClockRefreshError::Binding))
    ));
    let wire = clock_reply(&mut rig, CLOCK_ORIGIN);
    assert_eq!(
        rig.owner.receive_clock_response(&wire).unwrap().status,
        ClockStatus::Locked
    );
    assert!(rig.owner.poll_media().is_ok());
}

#[test]
fn localhost_clock_round_trip_remains_available_during_pending_durable_control() {
    let mut rig = clock_owner(TEST_MEMBER, u64::MAX);
    let _sid = subscribe_events(
        &mut rig,
        franken_control::fsonos::Service::GroupRenderingControl,
    );
    let control_wire = test_wire(
        TEST_CONTROLLER,
        1,
        Some(0),
        ControlCommand::AdjustGroupVolume { delta: 10 },
    );
    rig.owner.receive(&control_wire).unwrap();
    rig.owner.begin_pending_control().unwrap();
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(rig.owner.poll_pending_control(&mut cx).is_pending());
    assert!(matches!(
        rig.owner.step_control(),
        Err(OwnerError::ControlPending)
    ));

    let member = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let coordinator = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for socket in [&member, &coordinator] {
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
    }
    let t1 = rig.local_now.get();
    let request = rig.owner.next_clock_probe().unwrap();
    assert_eq!(
        member
            .send_to(&request, coordinator.local_addr().unwrap())
            .unwrap(),
        REQUEST_LEN
    );
    let mut received = [0; REQUEST_LEN + 1];
    let (n, sender) = coordinator.recv_from(&mut received).unwrap();
    assert_eq!(n, REQUEST_LEN);
    let authority = coordinator_directory();
    let verified = verify_request(&authority, &channel_binding(), &received[..n]).unwrap();
    let response = encode_response(
        &authority,
        verified,
        CLOCK_ORIGIN + t1 + 400_000,
        CLOCK_ORIGIN + t1 + 450_000,
    )
    .unwrap();
    assert_eq!(
        coordinator.send_to(&response, sender).unwrap(),
        RESPONSE_LEN
    );
    let mut received = [0; RESPONSE_LEN + 1];
    let (n, _) = member.recv_from(&mut received).unwrap();
    assert_eq!(n, RESPONSE_LEN);
    rig.local_now.set(t1 + 850_000);

    let held = rig.probe.pending_slots();
    let pcm = rig.probe.captured_submissions();
    let mut corrupted = response;
    corrupted[RESPONSE_LEN - 1] ^= 1;
    assert!(matches!(
        rig.owner.receive_clock_response(&corrupted),
        Err(ClockServiceError::Exchange(
            ClockExchangeError::Authentication(_)
        ))
    ));
    let accepted = rig.owner.receive_clock_response(&received[..n]).unwrap();
    assert_eq!(accepted.status, ClockStatus::Locked);
    assert_eq!(accepted.delay_ns, 800_000);
    assert!(matches!(
        rig.owner.receive_clock_response(&received[..n]),
        Err(ClockServiceError::Render(ClockRefreshError::Probe(
            ProbeReject::UnsolicitedOrReplayed
        )))
    ));
    assert_eq!(rig.probe.pending_slots(), held);
    assert_eq!(rig.probe.captured_submissions(), pcm);
    assert_eq!(rig.owner.received_frames_pulled(), 0);
    assert!(matches!(
        rig.owner.step_control(),
        Err(OwnerError::ControlPending)
    ));

    let mut completed = None;
    for _ in 0..100 {
        if let std::task::Poll::Ready(result) = rig.owner.poll_pending_control(&mut cx) {
            completed = Some(result.unwrap());
            break;
        }
    }
    let completion = completed.expect("clock exchange must preserve durable ownership");
    let settlements = completion.step.control.unwrap();
    assert_eq!(settlements.len(), 1);
    assert!(matches!(
        settlements[0].outcome,
        Outcome::Committed { revision: 1 }
    ));
    assert!(
        completion
            .step
            .notifications
            .iter()
            .any(|event| event.body.contains("<GroupVolume>60</GroupVolume>"))
    );
    assert!(rig.owner.poll_media().is_ok());
    assert_eq!(rig.probe.use_after_free(), 0);
    assert_eq!(rig.probe.modified_while_owned(), 0);
}

#[test]
fn authentic_refresh_does_not_extend_control_lease_or_revive_stopped_output() {
    let mut rig = clock_owner(TEST_MEMBER, CLOCK_ORIGIN + 100_000_000);
    rig.local_now.set(99_000_000);
    let wire = clock_reply(&mut rig, CLOCK_ORIGIN);
    // The response is still timely for N03, but its conservative current group
    // time exceeds the separate control lease. Refresh may never renew that.
    assert!(matches!(
        rig.owner.receive_clock_response(&wire),
        Err(ClockServiceError::Owner(OwnerError::LeaseExpired))
    ));
    assert_eq!(rig.owner.render_state(), RenderState::Draining);
    assert!(rig.owner.next_clock_probe().is_err());
    assert!(finish_drain(&mut rig.owner).acknowledged);
    assert!(rig.owner.receive_clock_response(&wire).is_err());
    assert!(!rig.probe.calls().contains(&FakeCall::Start));
    assert!(!rig.probe.calls().contains(&FakeCall::SetMute(false)));
    assert_eq!(rig.probe.use_after_free(), 0);
}

#[test]
fn clock_discontinuity_follows_owned_stop_without_releasing_retained_buffers_early() {
    let mut rig = clock_owner(TEST_MEMBER, u64::MAX);
    let held = rig.probe.pending_slots();
    let wire = clock_reply(&mut rig, CLOCK_ORIGIN + 10_000_000);
    assert!(matches!(
        rig.owner.receive_clock_response(&wire),
        Err(ClockServiceError::Render(ClockRefreshError::Probe(
            ProbeReject::Discontinuity
        )))
    ));
    assert_eq!(rig.owner.render_state(), RenderState::Draining);
    assert_eq!(rig.probe.pending_slots(), held);
    assert_eq!(rig.probe.kernel_touch_pending(), (held.len(), 0));
    assert!(finish_drain(&mut rig.owner).acknowledged);
    assert_eq!(rig.probe.pending(), 0);
    assert_eq!(rig.probe.use_after_free(), 0);
    assert_eq!(rig.probe.modified_while_owned(), 0);
}
