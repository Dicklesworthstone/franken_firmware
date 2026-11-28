//! Authenticated timing reaches the actual owned clock and protected renderer.
//! Public fixture keys, scripted monotonic time and the retained fake HAL only.

use super::*;
use crate::network_render::ClockRefreshError;
use franken_clock::group::{ClockStatus, ProbeReject, ProbeRequest};
use franken_control::channel::clock_exchange::{
    ClockBinding, ClockExchangeError, RESPONSE_LEN, VerifiedClockResponse, encode_request,
    encode_response, verify_request, verify_response,
};
use franken_control::channel::peer::{
    AuthFailure, AuthProof, Authenticated, PeerAuthority, PeerId, PeerRole, ReplyAuthority,
    ReplySigner, RequestSigner, compute_proof, compute_reply_tag, reply_tag_matches,
};

/// The authentication is real HMAC; only the admitted directory is a local
/// fixture. The clock codec's own tests exercise durable PeerDirectory custody.
struct ClockAuthority {
    key: [u8; 32],
    epoch: u64,
    version: Cell<u64>,
    revoked: Cell<bool>,
    authentication_delay: Option<(Rc<Cell<u64>>, u64)>,
}

impl ClockAuthority {
    fn new() -> Self {
        Self {
            key: [0x65; 32],
            epoch: 1,
            version: Cell::new(1),
            revoked: Cell::new(false),
            authentication_delay: None,
        }
    }

    fn snapshot(&self, peer: &PeerId) -> Result<Authenticated, AuthFailure> {
        if !["coordinator", "speaker", "other", "speaker-other"].contains(&peer.as_str()) {
            return Err(AuthFailure::UnknownPeer);
        }
        if self.revoked.get() {
            return Err(AuthFailure::Revoked);
        }
        Ok(Authenticated {
            peer: peer.clone(),
            role: PeerRole::Controller,
            bound_epoch: Some(self.epoch),
            version: self.version.get(),
        })
    }
}

impl PeerAuthority for ClockAuthority {
    fn authenticate(
        &self,
        peer: &PeerId,
        message: &[u8],
        proof: &AuthProof,
    ) -> Result<Authenticated, AuthFailure> {
        let auth = self.snapshot(peer)?;
        if compute_proof(&self.key, message).as_bytes() != proof.as_bytes() {
            return Err(AuthFailure::BadProof);
        }
        Ok(auth)
    }

    fn is_current(&self, auth: &Authenticated) -> bool {
        self.snapshot(&auth.peer).as_ref() == Ok(auth)
    }
}

impl ReplyAuthority for ClockAuthority {
    fn authenticate_reply(
        &self,
        peer: &PeerId,
        message: &[u8],
        proof: &AuthProof,
    ) -> Result<Authenticated, AuthFailure> {
        let auth = self.snapshot(peer)?;
        if !reply_tag_matches(&self.key, message, proof.as_bytes()) {
            return Err(AuthFailure::BadProof);
        }
        if let Some((now, delay)) = &self.authentication_delay {
            now.set(now.get().checked_add(*delay).unwrap());
        }
        Ok(auth)
    }
}

impl RequestSigner for ClockAuthority {
    fn sign_request(&self, peer: &PeerId, message: &[u8]) -> Option<AuthProof> {
        self.snapshot(peer).ok()?;
        Some(compute_proof(&self.key, message))
    }
}

impl ReplySigner for ClockAuthority {
    fn sign_reply(&self, peer: &PeerId, message: &[u8]) -> Option<AuthProof> {
        self.snapshot(peer).ok()?;
        Some(compute_reply_tag(&self.key, message))
    }
}

fn binding() -> ClockBinding {
    ClockBinding::new(
        "clock-group",
        PeerId::parse("coordinator").unwrap(),
        PeerId::parse("speaker").unwrap(),
        1,
        7,
    )
    .unwrap()
}

fn response_wire(
    authority: &ClockAuthority,
    binding: &ClockBinding,
    request: ProbeRequest,
    offset_ns: u64,
) -> [u8; RESPONSE_LEN] {
    let request_wire = encode_request(authority, binding, request).unwrap();
    let verified = verify_request(authority, binding, &request_wire).unwrap();
    encode_response(
        authority,
        verified,
        offset_ns + request.t1_local_ns + 400_000,
        offset_ns + request.t1_local_ns + 450_000,
    )
    .unwrap()
}

fn response(
    authority: &ClockAuthority,
    binding: &ClockBinding,
    request: ProbeRequest,
) -> VerifiedClockResponse {
    verify_response(
        authority,
        binding,
        &response_wire(authority, binding, request, CLOCK_ORIGIN),
    )
    .unwrap()
}

/// A deliberately tight, declared clock profile exposes expiry in less than a
/// second of simulated playback. It does not change the production defaults.
fn tight_clock_rig(final_frame: u64, authority_after_start_ns: u64) -> RunningFixture {
    let mut net = network_with_authority(authority_after_start_ns);
    let mut cfg = GroupClockConfig::standard().unwrap();
    cfg.fresh_ns = 20_000_000;
    cfg.lock_uncertainty_ns = 600_000;
    cfg.oscillator_bound_ppb = 1_000_000;
    cfg.catchup_ns = 1_000_000;
    let mut clock = GroupClock::new(cfg, 1, 7, 100).unwrap();
    for k in 1..=4_u64 {
        let t1 = k * 10_000_000;
        let request = clock.next_probe(t1);
        clock
            .on_response(
                ProbeResponse {
                    epoch: 1,
                    leader: 7,
                    seq: request.seq,
                    t1_echo_ns: t1,
                    t2_group_ns: CLOCK_ORIGIN + t1 + 400_000,
                    t3_group_ns: CLOCK_ORIGIN + t1 + 450_000,
                },
                t1 + 850_000,
            )
            .unwrap();
    }
    net.start_group_ns = clock.group_ns(net.now.get()).unwrap() + 20_000_000;
    let start_local_ns = clock
        .local_for_group(net.start_group_ns, net.now.get())
        .unwrap();
    clock
        .set_authority(1, start_local_ns + authority_after_start_ns, net.now.get())
        .unwrap();
    let (render, probe) = renderer_with_policy(0, false, false);
    let address = net.endpoint.carrier().media_addr().unwrap();
    let mapping = TickMapping {
        anchor_tick: render.next_slot().unwrap().presentation_tick,
        anchor_group_ns: net.start_group_ns,
        ns_numerator: 1_000_000,
        tick_denominator: 3,
        uncertainty_ns: 0,
        presentation_tolerance_ns: 1,
    };
    let mut owner = NetworkRender::admit(
        net.endpoint,
        net.platform,
        clock,
        render,
        NetworkRenderAdmission {
            schedule: StartSchedule {
                epoch: 1,
                start_group_ns: net.start_group_ns,
            },
            anchor_frame: 0,
            final_frame,
            mapping,
            capacity_frames: 1024,
            start: StartPreconditions {
                presentation_mapping_installed: true,
                safe_gain_installed: true,
            },
        },
    )
    .unwrap();
    owner.bind_clock_peer(binding()).unwrap();
    RunningFixture {
        owner,
        now: net.now,
        fail: net.fail,
        socket: net.socket,
        address,
        sender: net.sender,
        start_group_ns: net.start_group_ns,
        start_local_ns,
        probe,
    }
}

#[test]
fn clock_binding_is_required_pinned_and_exactly_idempotent() {
    let mut rig = running(512);
    let before = rig.owner.clock.stats();
    assert!(matches!(
        rig.owner.next_clock_probe(),
        Err(ClockRefreshError::Binding)
    ));
    let wrong = ClockBinding::new(
        "clock-group",
        PeerId::parse("coordinator").unwrap(),
        PeerId::parse("speaker").unwrap(),
        1,
        8,
    )
    .unwrap();
    assert!(matches!(
        rig.owner.bind_clock_peer(wrong),
        Err(ClockRefreshError::Binding)
    ));
    rig.owner.bind_clock_peer(binding()).unwrap();
    rig.owner.bind_clock_peer(binding()).unwrap();
    let replacement = ClockBinding::new(
        "other-group",
        PeerId::parse("coordinator").unwrap(),
        PeerId::parse("speaker").unwrap(),
        1,
        7,
    )
    .unwrap();
    assert!(matches!(
        rig.owner.bind_clock_peer(replacement),
        Err(ClockRefreshError::Binding)
    ));
    assert_eq!(rig.owner.clock.stats(), before);
    assert_eq!(rig.owner.clock_binding(), Some(&binding()));
}

#[test]
fn refresh_samples_the_owned_receive_clock_after_reauthentication() {
    let mut rig = running(512);
    rig.owner.bind_clock_peer(binding()).unwrap();
    let mut authority = ClockAuthority::new();
    let request = rig.owner.next_clock_probe().unwrap();
    assert_eq!(request.t1_local_ns, rig.now.get());
    let verified = response(&authority, &binding(), request);
    rig.now.set(request.t1_local_ns + 850_000);
    authority.authentication_delay = Some((Rc::clone(&rig.now), 50_000));
    let before = control_continuity(&rig);
    let accepted = rig.owner.refresh_clock(verified, &authority).unwrap();
    assert_eq!(
        accepted.delay_ns, 850_000,
        "verification cost is in the round trip"
    );
    assert_eq!(
        rig.owner.clock.report(rig.now.get()).last_accept_age_ns,
        Some(0)
    );
    assert_eq!(
        control_continuity(&rig),
        before,
        "refresh does not touch PCM or HAL custody"
    );
}

#[test]
fn periodic_authenticated_refresh_keeps_real_pcm_running_past_initial_holdover() {
    const BLOCKS: u64 = 80;
    let frames = BLOCKS * BLOCK_FRAMES;
    let mut rig = tight_clock_rig(frames, 10_000_000_000);
    let authority = ClockAuthority::new();
    let initial_expiry = rig
        .owner
        .clock
        .holdover(rig.now.get())
        .unwrap()
        .until_local_ns;
    for block in 0..BLOCKS {
        let wire = packet(&mut rig.sender, block, rig.start_group_ns, 256);
        rig.socket.send_to(&wire, rig.address).unwrap();
        assert_eq!(rig.owner.poll().unwrap().media_accepted, 1);
    }
    let mut timing = ScriptedTiming {
        default_cost: 1,
        ..ScriptedTiming::default()
    };
    let origin = rig.now.get();
    let mut next_probe_at = origin + 5_000_000;
    let mut pending: Option<ProbeRequest> = None;
    let mut refreshed = 0;
    let mut complete = false;
    for step in 0..12_000_u64 {
        let now = origin + step * 50_000;
        rig.now.set(now);
        if !rig.owner.is_terminal()
            && pending.is_some_and(|probe| now >= probe.t1_local_ns + 850_000)
        {
            let request = pending.take().unwrap();
            let verified = response(&authority, &binding(), request);
            assert_eq!(
                rig.owner
                    .refresh_clock(verified, &authority)
                    .unwrap()
                    .status,
                ClockStatus::Locked
            );
            refreshed += 1;
        }
        if !rig.owner.is_terminal() && now >= next_probe_at && pending.is_none() {
            pending = Some(rig.owner.next_clock_probe().unwrap());
            next_probe_at = now + 10_000_000;
        }
        if matches!(rig.owner.step(&mut timing).unwrap(), OwnerStep::Complete) {
            complete = true;
            break;
        }
    }
    assert!(
        complete,
        "the real protected renderer must drain the entire finite source"
    );
    assert!(rig.now.get() > initial_expiry);
    assert!(refreshed > 30);
    assert_eq!(rig.owner.received_frames_pulled(), frames);
    assert_eq!(rig.owner.concealed_frames_pulled(), 0);
    let (expected, expected_frames) = expected_protected(&signal(0, frames as usize), 0);
    assert_eq!(expected_frames, frames as usize);
    assert_eq!(rig.probe.captured_submissions(), expected);
    assert_eq!(rig.probe.use_after_free(), 0);
    assert_eq!(rig.probe.modified_while_owned(), 0);
}

#[test]
fn timely_refresh_recovers_holdover_without_rearming_or_extending_authority() {
    let mut rig = tight_clock_rig(4096, 150_000_000);
    let authority = ClockAuthority::new();
    let lease_expiry = rig.start_local_ns + 150_000_000;
    rig.now.set(100_000_000);
    assert_eq!(rig.owner.clock.status(rig.now.get()), ClockStatus::Holdover);
    let request = rig.owner.next_clock_probe().unwrap();
    rig.now.set(request.t1_local_ns + 850_000);
    let accepted = rig
        .owner
        .refresh_clock(response(&authority, &binding(), request), &authority)
        .unwrap();
    assert_eq!(accepted.status, ClockStatus::Locked);
    assert!(rig.owner.clock.output(rig.now.get()).is_audible());
    assert!(matches!(
        rig.owner.clock.output(lease_expiry),
        franken_clock::group::Output::Muted(_)
    ));
    assert_eq!(rig.owner.schedule.start_group_ns, rig.start_group_ns);
    assert_eq!(rig.owner.clock.epoch(), 1);
    assert_eq!(rig.owner.clock.leader(), 7);
    assert!(!rig.owner.is_terminal());
}

#[test]
fn replay_and_foreign_bindings_preserve_the_current_fit_and_pcm() {
    let mut rig = running(512);
    rig.owner.bind_clock_peer(binding()).unwrap();
    let authority = ClockAuthority::new();
    let request = rig.owner.next_clock_probe().unwrap();
    let wire = response_wire(&authority, &binding(), request, CLOCK_ORIGIN);
    rig.now.set(request.t1_local_ns + 850_000);
    rig.owner
        .refresh_clock(
            verify_response(&authority, &binding(), &wire).unwrap(),
            &authority,
        )
        .unwrap();
    let pcm = control_continuity(&rig);
    let accepted = rig.owner.clock.stats().accepted;
    assert!(matches!(
        rig.owner.refresh_clock(
            verify_response(&authority, &binding(), &wire).unwrap(),
            &authority
        ),
        Err(ClockRefreshError::Probe(ProbeReject::UnsolicitedOrReplayed))
    ));
    for (group, coordinator, requester, leader) in [
        ("other-group", "coordinator", "speaker", 7),
        ("clock-group", "other", "speaker", 7),
        ("clock-group", "coordinator", "speaker-other", 7),
        ("clock-group", "coordinator", "speaker", 8),
    ] {
        let foreign = ClockBinding::new(
            group,
            PeerId::parse(coordinator).unwrap(),
            PeerId::parse(requester).unwrap(),
            1,
            leader,
        )
        .unwrap();
        let token = response(&authority, &foreign, request);
        let stats = rig.owner.clock.stats();
        assert!(matches!(
            rig.owner.refresh_clock(token, &authority),
            Err(ClockRefreshError::Authentication(
                ClockExchangeError::Binding
            ))
        ));
        assert_eq!(
            rig.owner.clock.stats(),
            stats,
            "identity mismatch precedes estimator mutation"
        );
    }
    assert_eq!(rig.owner.clock.stats().accepted, accepted);
    assert_eq!(control_continuity(&rig), pcm);
    assert!(!rig.owner.is_terminal());
}

#[test]
fn revoked_changed_and_foreign_key_tokens_cannot_refresh_or_cancel_a_good_fit() {
    let mut rig = running(512);
    rig.owner.bind_clock_peer(binding()).unwrap();
    let authority = ClockAuthority::new();
    let request = rig.owner.next_clock_probe().unwrap();
    let stats = rig.owner.clock.stats();
    let token = response(&authority, &binding(), request);
    authority.revoked.set(true);
    assert!(matches!(
        rig.owner.refresh_clock(token, &authority),
        Err(ClockRefreshError::Authentication(_))
    ));
    authority.revoked.set(false);
    let token = response(&authority, &binding(), request);
    authority.version.set(2);
    assert!(matches!(
        rig.owner.refresh_clock(token, &authority),
        Err(ClockRefreshError::Authentication(
            ClockExchangeError::AdmissionChanged
        ))
    ));
    let mut foreign = ClockAuthority::new();
    foreign.key = [0x66; 32];
    foreign.version.set(2);
    let token = response(&foreign, &binding(), request);
    assert!(matches!(
        rig.owner.refresh_clock(token, &authority),
        Err(ClockRefreshError::Authentication(_))
    ));
    assert_eq!(rig.owner.clock.stats(), stats);
    assert!(!rig.owner.is_terminal());
    rig.now.set(request.t1_local_ns + 850_000);
    rig.owner
        .refresh_clock(response(&authority, &binding(), request), &authority)
        .unwrap();
}

#[test]
fn a_late_valid_response_cannot_revive_clock_or_output_authority_expiry() {
    for authority_span in [10_000_000_000, 100_000_000] {
        let mut rig = tight_clock_rig(4096, authority_span);
        let authority = ClockAuthority::new();
        let request = rig.owner.next_clock_probe().unwrap();
        let token = response(&authority, &binding(), request);
        let expiry = rig
            .owner
            .clock
            .holdover(rig.now.get())
            .unwrap()
            .until_local_ns;
        rig.now.set(expiry);
        let accepted = rig.owner.clock.stats().accepted;
        assert!(matches!(
            rig.owner.refresh_clock(token, &authority),
            Err(ClockRefreshError::Render(NetworkRenderError::Clock))
        ));
        assert!(rig.owner.is_terminal());
        assert_eq!(rig.owner.clock.stats().accepted, accepted);
        assert_eq!(rig.owner.queued_frames(), 0);
        assert!(matches!(
            rig.owner.next_clock_probe(),
            Err(ClockRefreshError::Render(NetworkRenderError::Ended))
        ));
        assert_eq!(rig.owner.clock.epoch(), 1);
        assert_eq!(rig.owner.clock.leader(), 7);
    }
}

#[test]
fn an_authenticated_clock_jump_cancels_busy_pcm_but_preserves_submitted_dma_and_protection() {
    let mut rig = running(4096);
    rig.owner.bind_clock_peer(binding()).unwrap();
    let authority = ClockAuthority::new();
    let mut timing = ScriptedTiming {
        default_cost: 1,
        ..ScriptedTiming::default()
    };
    start_busy_and_mute(&mut rig, &mut timing);
    let submitted = rig.probe.captured_submissions();
    let held = rig.probe.pending_slots();
    let thermal = rig.owner.render.dsp().thermal_level(0);
    let limiter = rig.owner.render.dsp().limiter_gain(0);
    let filter = rig.owner.render.dsp().section_state(0);
    let request = rig.owner.next_clock_probe().unwrap();
    let wire = response_wire(&authority, &binding(), request, CLOCK_ORIGIN + 10_000_000);
    rig.now.set(request.t1_local_ns + 850_000);
    let verified = verify_response(&authority, &binding(), &wire).unwrap();
    assert!(matches!(
        rig.owner.refresh_clock(verified, &authority),
        Err(ClockRefreshError::Probe(ProbeReject::Discontinuity))
    ));
    assert!(rig.owner.is_terminal());
    assert_eq!(rig.owner.render_state(), RenderState::Draining);
    assert!(!rig.owner.block_in_progress());
    assert_eq!(rig.owner.queued_frames(), 0);
    assert_eq!(rig.owner.render.dsp().thermal_level(0), thermal);
    assert_eq!(rig.owner.render.dsp().limiter_gain(0), limiter);
    assert_eq!(rig.owner.render.dsp().section_state(0), filter);
    assert_eq!(rig.probe.pending_slots(), held);
    assert_eq!(rig.probe.kernel_touch_pending(), (held.len(), 0));
    assert_eq!(rig.probe.captured_submissions(), submitted);
    for _ in 0..10 {
        if rig.owner.render_state() != RenderState::Draining {
            break;
        }
        rig.owner.drain_tick(&mut timing).unwrap();
    }
    assert_eq!(rig.owner.render_state(), RenderState::Stopped);
    assert_eq!(rig.probe.pending(), 0);
    assert_eq!(rig.probe.use_after_free(), 0);
    assert_eq!(rig.probe.modified_while_owned(), 0);
    assert_eq!(rig.owner.clock.epoch(), 1);
    assert_eq!(rig.owner.clock.leader(), 7);
}

#[test]
fn platform_failure_or_regression_cancels_refresh_without_accepting_the_response() {
    for regression in [false, true] {
        let mut rig = running(512);
        rig.owner.bind_clock_peer(binding()).unwrap();
        let authority = ClockAuthority::new();
        let request = rig.owner.next_clock_probe().unwrap();
        let token = response(&authority, &binding(), request);
        let accepted = rig.owner.clock.stats().accepted;
        if regression {
            rig.now.set(request.t1_local_ns - 1);
        } else {
            rig.fail.set(true);
        }
        assert!(matches!(
            rig.owner.refresh_clock(token, &authority),
            Err(ClockRefreshError::Render(NetworkRenderError::Clock))
        ));
        assert_eq!(rig.owner.clock.stats().accepted, accepted);
        assert!(rig.owner.is_terminal());
        assert_eq!(rig.owner.clock.sample_count(), 0);
        assert_eq!(rig.owner.clock.stats().resets, 1);
    }
}
