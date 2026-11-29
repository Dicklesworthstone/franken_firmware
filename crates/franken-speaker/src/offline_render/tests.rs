//! Real loopback datagrams, with explicitly synthetic clock and HAL fixtures.

use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::rc::Rc;

use franken_clock::group::{GroupClockConfig, ProbeResponse};
use franken_dsp::StereoAudioBlock;
use franken_dsp::protection::ProtectedOutput;
use franken_dsp::resample::SliceSource;
use franken_platform::abi::Abi;
use franken_platform::ops::Timespec;
use franken_stream::carrier::{HostUdp, ReceiverLimits};
use franken_stream::playout::frames_to_ns;
use franken_stream::{OutboundFrame, StreamId, StreamKey, StreamSender};

use super::*;

const CLOCK_ORIGIN: u64 = 100_000_000_000;

struct LocalClock {
    now: Rc<Cell<u64>>,
}

impl KernelOps for LocalClock {
    fn provenance(&self) -> Provenance {
        Provenance::Simulated
    }

    fn backend_abi(&self) -> Option<Abi> {
        None
    }

    fn clock_gettime_monotonic(&mut self, out: &mut Timespec) -> isize {
        out.secs = i64::try_from(self.now.get() / 1_000_000_000).unwrap();
        out.nanos = i64::try_from(self.now.get() % 1_000_000_000).unwrap();
        0
    }

    fn getrandom(&mut self, _buf: &mut [u8], _flags: u32) -> isize {
        -38
    }

    fn open_dev_random(&mut self, _flags: u32) -> isize {
        -38
    }

    fn eventfd2(&mut self, _initval: u32, _flags: u32) -> isize {
        7
    }

    fn pipe2(&mut self, _fds: &mut [i32; 2], _flags: u32) -> isize {
        -38
    }

    fn write(&mut self, _fd: i32, _buf: &[u8]) -> isize {
        -38
    }

    fn read(&mut self, _fd: i32, _buf: &mut [u8]) -> isize {
        -38
    }

    fn close(&mut self, _fd: i32) -> isize {
        0
    }
}

struct Provisioned {
    now: Rc<Cell<u64>>,
    platform: PlatformLayer<LocalClock>,
    clock: GroupClock,
    carrier: CarrierReceiver<HostUdp>,
    receiver: StreamReceiver,
    socket: UdpSocket,
    sender: StreamSender,
    address: SocketAddr,
    start_local_ns: u64,
    config: OfflineRenderConfig,
}

fn provision(board: OfflineBoard, frames: u64) -> Provisioned {
    let now = Rc::new(Cell::new(50_000_000));
    let matrix = crate::guest_evidence::for_abi(Abi::PowerPc32).matrix();
    let platform = franken_platform::sim::admit_simulated_layer(
        &matrix,
        LocalClock {
            now: Rc::clone(&now),
        },
    )
    .unwrap();
    let mut clock = GroupClock::new(GroupClockConfig::standard().unwrap(), 1, 7, 100).unwrap();
    for k in 1..=4_u64 {
        let t1 = k * 10_000_000;
        let request = clock.next_probe(t1);
        clock
            .on_response(
                ProbeResponse {
                    epoch: 1,
                    leader: 7,
                    seq: request.seq,
                    t1_echo_ns: request.t1_local_ns,
                    t2_group_ns: CLOCK_ORIGIN + t1 + 400_000,
                    t3_group_ns: CLOCK_ORIGIN + t1 + 450_000,
                },
                t1 + 850_000,
            )
            .unwrap();
    }
    let anchor = clock.group_ns(now.get()).unwrap() + 1_000_000_000;
    let start_local_ns = clock.local_for_group(anchor, now.get()).unwrap();
    clock
        .set_authority(1, start_local_ns + 3_000_000_000, now.get())
        .unwrap();
    let key = StreamKey::from_bytes([0x42; 32]);
    let stream = StreamId::new(0x5EED_0001).unwrap();
    let carrier = CarrierReceiver::bind(
        key.clone(),
        stream,
        1,
        ReceiverLimits::baseline(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
    )
    .unwrap();
    let address = carrier.media_addr().unwrap();
    Provisioned {
        now,
        platform,
        clock,
        carrier,
        receiver: StreamReceiver::new(key.clone(), stream, 1),
        socket: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        sender: StreamSender::new(key, stream, 1),
        address,
        start_local_ns,
        config: OfflineRenderConfig {
            board,
            schedule: StartSchedule {
                epoch: 1,
                start_group_ns: anchor,
            },
            final_frame: frames,
            mapping_uncertainty_ns: 1_000_000,
        },
    }
}

struct Rig {
    render: OfflineRender<HostUdp, LocalClock>,
    now: Rc<Cell<u64>>,
    socket: UdpSocket,
    address: SocketAddr,
    sender: StreamSender,
    start_local_ns: u64,
    config: OfflineRenderConfig,
}

impl Provisioned {
    fn admit(self, device: Option<FakeConfig>) -> Result<Rig, OfflineRenderError> {
        let render = OfflineRender::admit_with_device(
            self.carrier,
            self.receiver,
            self.platform,
            self.clock,
            self.config,
            device,
        )?;
        Ok(Rig {
            render,
            now: self.now,
            socket: self.socket,
            address: self.address,
            sender: self.sender,
            start_local_ns: self.start_local_ns,
            config: self.config,
        })
    }
}

fn signal(start: u64, frames: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(frames * 4);
    for index in 0..frames {
        let left = (((start + index as u64) % 101) as i16 - 50) * 220;
        bytes.extend_from_slice(&left.to_be_bytes());
        bytes.extend_from_slice(&(left / 2).to_be_bytes());
    }
    bytes
}

fn wire(sender: &mut StreamSender, start: u64, frames: usize, anchor: u64) -> Vec<u8> {
    let presentation = anchor + frames_to_ns(start);
    sender
        .send(OutboundFrame::media(
            start,
            presentation,
            presentation - 5_333_333,
            signal(start, frames),
        ))
        .unwrap()
}

fn feed_block(rig: &mut Rig, start: u64, frames: usize) {
    let bytes = wire(
        &mut rig.sender,
        start,
        frames,
        rig.config.schedule.start_group_ns,
    );
    rig.socket.send_to(&bytes, rig.address).unwrap();
    let report = rig.render.poll().unwrap();
    assert_eq!((report.media_read, report.media_accepted), (1, 1));
}

fn feed(rig: &mut Rig) {
    for start in (0..rig.config.final_frame).step_by(OUTPUT_BLOCK_FRAMES) {
        let frames = (rig.config.final_frame - start).min(OUTPUT_BLOCK_FRAMES as u64) as usize;
        feed_block(rig, start, frames);
    }
}

fn finish(rig: &mut Rig) {
    for tick in 0..10_000_u64 {
        rig.now
            .set(rig.start_local_ns - 45_000_000 + tick * 100_000);
        if matches!(rig.render.step().unwrap(), OwnerStep::Complete) {
            return;
        }
    }
    panic!("finite protected owner did not reach acknowledged completion");
}

/// Separate D03 and D02 instances compute every expected driver sample. The
/// independent process oracle also implements their scalar math in Python.
fn expected(board: OfflineBoard, frames: usize, gain: f32) -> Vec<Vec<u8>> {
    let pcm = signal(0, frames);
    let mut left = Vec::new();
    let mut right = Vec::new();
    for frame in pcm.as_chunks::<4>().0 {
        left.push(f32::from(i16::from_be_bytes([frame[0], frame[1]])) / 32768.0);
        right.push(f32::from(i16::from_be_bytes([frame[2], frame[3]])) / 32768.0);
    }
    left.extend([0.0; 2]);
    right.extend([0.0; 2]);
    let mut source = SliceSource::new(&left, &right).unwrap();
    let mut resampler = DriftResampler::new(ResamplerConfig::default()).unwrap();
    let profile = board.profile().unwrap();
    let calibration = synthetic_calibration_for(&profile);
    let mut dsp = ProtectedBoardDsp::admit(
        &profile,
        Some(&calibration),
        ProtectionAdmission::HostSimulation,
    );
    dsp.set_user_gain(gain);
    dsp.set_muted(false).unwrap();
    let channels = dsp.channel_count();
    let mut block = StereoAudioBlock::silence(0);
    let mut out = ProtectedOutput::new();
    let mut all = Vec::new();
    let mut emitted = 0;
    for index in 0..=frames.div_ceil(OUTPUT_BLOCK_FRAMES) {
        let report = resampler
            .render(
                &mut source,
                &mut block.left[..OUTPUT_BLOCK_FRAMES],
                &mut block.right[..OUTPUT_BLOCK_FRAMES],
            )
            .unwrap();
        if report.produced == 0 {
            break;
        }
        emitted += report.produced;
        block.left[report.produced..OUTPUT_BLOCK_FRAMES].fill(0.0);
        block.right[report.produced..OUTPUT_BLOCK_FRAMES].fill(0.0);
        block.frames = OUTPUT_BLOCK_FRAMES;
        block.start_frame = (index * OUTPUT_BLOCK_FRAMES) as u64;
        dsp.render_into(&block, &mut out);
        let mut bytes = Vec::new();
        for frame in 0..OUTPUT_BLOCK_FRAMES {
            for lane in out.samples.iter().take(channels) {
                bytes.extend_from_slice(&lane[frame].to_be_bytes());
            }
        }
        all.push(bytes);
        if report.underrun {
            break;
        }
    }
    assert_eq!(
        emitted, frames,
        "identity rate preserves the finite source length"
    );
    all
}

#[test]
fn both_boards_render_finite_pcm_to_every_driver_channel_and_settle() {
    for board in [OfflineBoard::Play1, OfflineBoard::Play5] {
        for frames in [1, 37, 256, 513, 2049] {
            let mut rig = provision(board, frames).admit(None).unwrap();
            assert!(matches!(
                rig.render.captured_submissions(),
                Err(OfflineRenderError::Unsettled)
            ));
            assert!(matches!(
                rig.render.require_complete(),
                Err(OfflineRenderError::Unsettled)
            ));
            feed(&mut rig);
            finish(&mut rig);
            rig.render.require_complete().unwrap();
            let actual = rig.render.captured_submissions().unwrap();
            assert_eq!(actual, expected(board, frames as usize, 1.0));
            let summary = rig.render.summary();
            assert_eq!(summary.state, RenderState::Stopped);
            assert!(summary.natural_complete && summary.stop_acknowledged);
            assert_eq!(summary.real_frames, frames);
            assert_eq!(summary.concealed_frames, 0);
            assert_eq!(summary.timeline_silence_frames, 0);
            assert_eq!(summary.final_padding_frames, 2);
            assert_eq!(summary.submitted_frames, frames.div_ceil(256) * 256);
            assert_eq!((summary.in_flight, summary.pending_buffers), (0, 0));
            assert_eq!(
                (summary.use_after_free, summary.modified_while_owned),
                (0, 0)
            );
            assert_eq!(summary.ingress.refused, 0);
            assert_eq!(summary.render.cpu_miss_blocks, 0);
            assert_eq!(summary.render.decode_delay_blocks, 0);
            assert_eq!(summary.render.ingress_loss_blocks, 0);
        }
    }
}

#[test]
fn initial_gain_reaches_the_real_protection_path() {
    let mut rig = provision(OfflineBoard::Play5, 2049).admit(None).unwrap();
    assert_eq!(rig.render.set_gain(0.25).unwrap(), 0.25);
    feed(&mut rig);
    finish(&mut rig);
    rig.render.require_complete().unwrap();
    let actual = rig.render.captured_submissions().unwrap();
    assert_eq!(actual, expected(OfflineBoard::Play5, 2049, 0.25));
    assert_ne!(actual, expected(OfflineBoard::Play5, 2049, 1.0));
}

#[test]
fn admission_refuses_unbounded_sources_and_mismatched_provisioning() {
    for frames in [0, MAX_CAPTURE_FRAMES + 1, u64::MAX] {
        assert!(matches!(
            provision(OfflineBoard::Play1, frames).admit(None),
            Err(OfflineRenderError::Configuration(_))
        ));
    }
    let mut mismatch = provision(OfflineBoard::Play1, 256);
    mismatch.config.schedule.epoch = 2;
    assert!(matches!(
        mismatch.admit(None),
        Err(OfflineRenderError::Configuration(_))
    ));
    let mut overflow = provision(OfflineBoard::Play1, 256);
    overflow.config.mapping_uncertainty_ns = u64::MAX;
    assert!(matches!(
        overflow.admit(None),
        Err(OfflineRenderError::Configuration(_))
    ));
}

#[test]
fn wrong_key_never_earns_credit_or_reaches_the_dsp() {
    let mut rig = provision(OfflineBoard::Play5, 256).admit(None).unwrap();
    let mut wrong = StreamSender::new(
        StreamKey::from_bytes([0x43; 32]),
        StreamId::new(0x5EED_0001).unwrap(),
        1,
    );
    let bytes = wire(&mut wrong, 0, 256, rig.config.schedule.start_group_ns);
    rig.socket.send_to(&bytes, rig.address).unwrap();
    let report = rig.render.poll().unwrap();
    assert_eq!((report.media_read, report.media_accepted), (1, 0));
    assert_eq!(rig.render.summary().ingress.refused, 1);
    rig.render.cancel().unwrap();
    for _ in 0..16 {
        if rig.render.state() != RenderState::Draining {
            break;
        }
        rig.render.drain_tick().unwrap();
    }
    let summary = rig.render.summary();
    assert_eq!(summary.state, RenderState::Stopped);
    assert!(!summary.natural_complete);
    assert_eq!(summary.real_frames, 0);
    assert_eq!(summary.submitted_frames, 0);
    assert!(rig.render.captured_submissions().unwrap().is_empty());
    assert!(matches!(
        rig.render.require_complete(),
        Err(OfflineRenderError::IncompleteSource(_))
    ));
}

#[test]
fn short_packet_timeline_silence_cannot_claim_complete_source() {
    let mut rig = provision(OfflineBoard::Play5, 512).admit(None).unwrap();
    feed_block(&mut rig, 0, 128);
    feed_block(&mut rig, 256, 256);
    finish(&mut rig);

    let summary = rig.render.summary();
    assert!(summary.natural_complete && summary.stop_acknowledged);
    assert_eq!(summary.state, RenderState::Stopped);
    assert_eq!(summary.real_frames, 384);
    assert_eq!(summary.timeline_silence_frames, 128);
    assert_eq!(summary.concealed_frames, 0);
    assert_eq!(summary.submitted_frames, 512);
    assert_eq!(summary.render.frames_generated, 512);
    assert_eq!((summary.in_flight, summary.pending_buffers), (0, 0));
    assert!(matches!(
        rig.render.require_complete(),
        Err(OfflineRenderError::IncompleteSource(_))
    ));
    let partial = rig.render.captured_submissions().unwrap();
    assert_eq!(partial.iter().map(Vec::len).sum::<usize>(), 512 * 5 * 2);
    assert_ne!(partial, expected(OfflineBoard::Play5, 512, 1.0));
}

#[test]
fn concealed_missing_middle_block_cannot_claim_complete_source() {
    let mut rig = provision(OfflineBoard::Play1, 768).admit(None).unwrap();
    feed_block(&mut rig, 0, 256);
    // Generate the middle datagram, advancing its real authenticated sequence,
    // then drop it before the socket. N04 must decide the missing timeline slot.
    let _dropped = wire(
        &mut rig.sender,
        256,
        256,
        rig.config.schedule.start_group_ns,
    );
    feed_block(&mut rig, 512, 256);
    finish(&mut rig);

    let summary = rig.render.summary();
    assert!(summary.natural_complete && summary.stop_acknowledged);
    assert_eq!(summary.state, RenderState::Stopped);
    assert_eq!(summary.real_frames, 512);
    assert_eq!(summary.concealed_frames, 256);
    assert_eq!(summary.timeline_silence_frames, 0);
    assert_eq!(summary.submitted_frames, 768);
    assert_eq!(summary.render.frames_generated, 768);
    assert_eq!((summary.in_flight, summary.pending_buffers), (0, 0));
    assert!(matches!(
        rig.render.require_complete(),
        Err(OfflineRenderError::IncompleteSource(_))
    ));
    let partial = rig.render.captured_submissions().unwrap();
    assert_eq!(partial.iter().map(Vec::len).sum::<usize>(), 768 * 2 * 2);
    assert_ne!(partial, expected(OfflineBoard::Play1, 768, 1.0));
}

#[test]
fn unacknowledged_stop_keeps_retained_bytes_owned_and_capture_unavailable() {
    let mut device = FakeConfig::retained();
    device.completion_delay_ticks = 1000;
    device.flush_ack_delay_ticks = None;
    let mut rig = provision(OfflineBoard::Play1, 513)
        .admit(Some(device))
        .unwrap();
    feed(&mut rig);
    for tick in 0..10_000_u64 {
        rig.now
            .set(rig.start_local_ns - 45_000_000 + tick * 100_000);
        rig.render.step().unwrap();
        if rig.render.summary().submitted_frames != 0 {
            break;
        }
    }
    assert_eq!(rig.render.probe.pending(), 1);
    rig.render.cancel().unwrap();
    for _ in 0..16 {
        if rig.render.state() != RenderState::Draining {
            break;
        }
        rig.render.drain_tick().unwrap();
    }
    let summary = rig.render.summary();
    assert_eq!(summary.state, RenderState::Faulted);
    assert!(!summary.stop_acknowledged && !summary.natural_complete);
    assert_eq!(rig.render.probe.kernel_touch_pending(), (1, 0));
    assert_eq!(
        (summary.use_after_free, summary.modified_while_owned),
        (0, 0)
    );
    assert!(matches!(
        rig.render.captured_submissions(),
        Err(OfflineRenderError::Unsettled)
    ));
    assert!(matches!(
        rig.render.require_complete(),
        Err(OfflineRenderError::Unsettled)
    ));
}

#[test]
fn exhausted_capture_cannot_be_exported_as_a_complete_run() {
    let mut rig = provision(OfflineBoard::Play1, 513).admit(None).unwrap();
    rig.render.probe.capture_submissions(0);
    feed(&mut rig);
    finish(&mut rig);
    assert!(rig.render.summary().natural_complete);
    assert_eq!(rig.render.summary().submitted_frames, 768);
    assert!(matches!(
        rig.render.captured_submissions(),
        Err(OfflineRenderError::Capture)
    ));
}
