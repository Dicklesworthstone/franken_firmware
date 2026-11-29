//! Explicit host-only receiver that drives the protected renderer to a fake
//! retained HAL. No device file, provider, or LAN discovery is involved.

use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::mpsc::TryRecvError;
use std::thread;
use std::time::{Duration, Instant};

use franken_clock::group::{GroupClock, GroupClockConfig, ProbeResponse, StartSchedule};
use franken_platform::abi::Abi;
use franken_platform::layer::PlatformLayer;
use franken_platform::ops::{KernelOps, Provenance, Timespec};
use franken_speaker::network_render::OwnerStep;
use franken_speaker::offline_render::{
    MAX_CAPTURE_FRAMES, OfflineBoard, OfflineRender, OfflineRenderConfig,
};
use franken_speaker::render::RenderState;
use franken_stream::carrier::{CarrierReceiver, ReceiverLimits};
use franken_stream::{StreamId, StreamKey, StreamReceiver};

use super::{HostClock, control_input, event, fixture_key, loopback_addr, next_control};

/// Only the clock is backed by host elapsed time. The wake descriptor is a
/// simulation token and every unused operation refuses. This declaration is
/// preserved by the platform layer and cannot qualify a legacy kernel.
struct HostRenderOps {
    clock: HostClock,
}

impl KernelOps for HostRenderOps {
    fn provenance(&self) -> Provenance {
        Provenance::Simulated
    }
    fn backend_abi(&self) -> Option<Abi> {
        None
    }
    fn clock_gettime_monotonic(&mut self, out: &mut Timespec) -> isize {
        let Ok(now) = self.clock.now() else {
            return -38;
        };
        out.secs = (now / 1_000_000_000) as i64;
        out.nanos = (now % 1_000_000_000) as i64;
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

fn host_fixture(
    clock: &HostClock,
    epoch: u64,
    timeout_ms: u64,
) -> Result<(PlatformLayer<HostRenderOps>, GroupClock), String> {
    let now = clock.now()?;
    let lifetime = timeout_ms
        .checked_mul(1_000_000)
        .and_then(|duration| duration.checked_add(1_000_000_000))
        .ok_or("fixture lifetime overflow")?;
    let mut config = GroupClockConfig::standard().map_err(|e| e.to_string())?;
    // Explicit same-host fixture inputs, not network probes or an oscillator
    // estimate. Real remote endpoints must maintain authenticated N03 exchange.
    config.timer_resolution_ns = clock.uncertainty_ns.div_ceil(2);
    config.lock_uncertainty_ns = 2_000_000;
    config.oscillator_bound_ppb = 0;
    config.wander_ppb = 0;
    config.fresh_ns = lifetime;
    let mut group = GroupClock::new(config, epoch, 1, 1).map_err(|e| e.to_string())?;
    for offset in [40_000_000, 30_000_000, 20_000_000, 10_000_000] {
        let t1 = now.checked_sub(offset).ok_or("fixture clock underflow")?;
        let request = group.next_probe(t1);
        group
            .on_response(
                ProbeResponse {
                    epoch,
                    leader: 1,
                    seq: request.seq,
                    t1_echo_ns: request.t1_local_ns,
                    t2_group_ns: t1 + 1,
                    t3_group_ns: t1 + 1,
                },
                t1 + 2,
            )
            .map_err(|e| format!("fixture clock: {e:?}"))?;
    }
    group
        .set_authority(
            epoch,
            now.checked_add(lifetime).ok_or("fixture expiry overflow")?,
            now,
        )
        .map_err(|e| e.to_string())?;
    let matrix = franken_speaker::guest_evidence::for_abi(Abi::PowerPc32).matrix();
    let platform = franken_platform::sim::admit_simulated_layer(
        &matrix,
        HostRenderOps {
            clock: clock.clone(),
        },
    )
    .map_err(|e| e.to_string())?;
    Ok((platform, group))
}

fn start(line: &str) -> Result<(SocketAddr, u64, u64), String> {
    let mut fields = line.split_whitespace();
    if fields.next() != Some("START") {
        return Err("expected START sender anchor frames".into());
    }
    let sender = loopback_addr(fields.next().ok_or("missing sender endpoint")?)?;
    let anchor = fields
        .next()
        .ok_or("missing presentation anchor")?
        .parse()
        .map_err(|_| "invalid presentation anchor")?;
    let frames = fields
        .next()
        .ok_or("missing finite frame count")?
        .parse()
        .map_err(|_| "invalid finite frame count")?;
    if fields.next().is_some() || frames == 0 || frames > MAX_CAPTURE_FRAMES {
        return Err("finite frame count or START fields outside bound".into());
    }
    Ok((sender, anchor, frames))
}

fn write_capture(
    file: &mut impl Write,
    blocks: &[Vec<u8>],
    channels: usize,
    anchor: u64,
) -> Result<u64, String> {
    let frame_bytes = channels.checked_mul(2).ok_or("capture channel overflow")?;
    if frame_bytes == 0 {
        return Err("capture has no channels".into());
    }
    let mut start_frame = 0_u64;
    for bytes in blocks {
        if bytes.is_empty() || bytes.len() % frame_bytes != 0 {
            return Err("invalid HAL capture geometry".into());
        }
        let frames = u64::try_from(bytes.len() / frame_bytes).map_err(|_| "capture overflow")?;
        let presentation = anchor
            .checked_add(franken_stream::playout::frames_to_ns(start_frame))
            .ok_or("capture timestamp overflow")?;
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            use std::fmt::Write as _;
            write!(&mut encoded, "{byte:02x}").map_err(|_| "capture encoding failed")?;
        }
        serde_json::to_writer(
            &mut *file,
            &serde_json::json!({
                "start_frame":start_frame, "presentation_ns":presentation,
                "frames":frames, "channels":channels, "pcm_be16_hex":encoded,
            }),
        )
        .map_err(|e| e.to_string())?;
        writeln!(file).map_err(|e| e.to_string())?;
        start_frame = start_frame
            .checked_add(frames)
            .ok_or("capture frame overflow")?;
    }
    file.flush().map_err(|e| e.to_string())?;
    Ok(start_frame)
}

pub(super) fn receive(
    output: &str,
    board: &str,
    timeout_ms: u64,
    stream: StreamId,
    epoch: u64,
    peer: u32,
) -> Result<(), String> {
    let board = match board {
        "play1" => OfflineBoard::Play1,
        "play5" => OfflineBoard::Play5,
        _ => return Err("offline board must be play1 or play5".into()),
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let input = control_input();
    let key: StreamKey = fixture_key(&next_control(&input, deadline)?)?;
    let mut carrier = CarrierReceiver::bind(
        key.clone(),
        stream,
        epoch,
        ReceiverLimits::baseline(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 9)),
    )
    .map_err(|e| e.to_string())?
    .with_peer_id(peer)
    .map_err(|e| e.to_string())?;
    event(serde_json::json!({"event":"ready", "peer_id":peer,
        "media":carrier.media_addr().map_err(|e| e.to_string())?.to_string(),
        "control":carrier.control_addr().map_err(|e| e.to_string())?.to_string(),
        "boundary":"host-process/synthetic-board/retained-HAL-model"}))?;
    let (sender, anchor, frames) = start(&next_control(&input, deadline)?)?;
    carrier.set_sender_control(sender);
    let clock = HostClock::sample()?;
    if anchor <= clock.now()?.saturating_add(100_000_000)
        || anchor > franken_stream::MAX_TIMESTAMP_NS
    {
        return Err("presentation anchor is unavailable or too close".into());
    }
    let (platform, group_clock) = host_fixture(&clock, epoch, timeout_ms)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .map_err(|e| e.to_string())?;
    let mut owner = OfflineRender::admit(
        carrier,
        StreamReceiver::new(key, stream, epoch),
        platform,
        group_clock,
        OfflineRenderConfig {
            board,
            schedule: StartSchedule {
                epoch,
                start_group_ns: anchor,
            },
            final_frame: frames,
            mapping_uncertainty_ns: clock.uncertainty_ns,
        },
    )
    .map_err(|e| format!("protected render admission: {e:?}"))?;
    let mut finish_permitted = false;
    let mut explicitly_stopped = false;
    let mut last_report = Instant::now();
    let mut result: Result<(), String> = (|| {
        event(serde_json::json!({"event":"started", "anchor_ns":anchor,
            "host_ns":clock.now()?, "uncertainty_ns":clock.uncertainty_ns,
            "expected_frames":frames, "hardware_channels":owner.summary().hardware_channels,
            "boundary":"host-process/synthetic-board/retained-HAL-model"}))?;
        loop {
            match input.try_recv() {
                Ok(Ok(command)) if command == "STOP" => {
                    explicitly_stopped = true;
                    return Ok(());
                }
                Ok(Ok(command)) if command.starts_with("END ") => {
                    let end: u64 = command[4..].parse().map_err(|_| "invalid END count")?;
                    if finish_permitted || end != frames {
                        return Err("END does not match the admitted finite stream".into());
                    }
                    finish_permitted = true;
                }
                Ok(Ok(_)) => return Err("unexpected protected receiver control".into()),
                Ok(Err(error)) => return Err(error),
                Err(TryRecvError::Disconnected) => return Err("control input closed".into()),
                Err(TryRecvError::Empty) => {}
            }
            if Instant::now() >= deadline {
                return Err("protected receiver timeout".into());
            }
            let waiting = if owner.state() == RenderState::Stopped {
                if !matches!(
                    owner
                        .step()
                        .map_err(|e| format!("finite completion: {e:?}"))?,
                    OwnerStep::Complete
                ) {
                    return Err("stopped renderer has no finite completion".into());
                }
                owner
                    .final_feedback()
                    .map_err(|e| format!("final credit: {e:?}"))?;
                if finish_permitted {
                    return Ok(());
                }
                true
            } else if owner.state() == RenderState::Draining {
                // Natural EOF revoked ingress. Keep the owner alive through
                // retained HAL completion; polling media now would be Ended.
                matches!(
                    owner.step().map_err(|e| format!("finite drain: {e:?}"))?,
                    OwnerStep::Waiting
                )
            } else {
                let polled = owner
                    .poll()
                    .map_err(|e| format!("protected ingress: {e:?}"))?;
                if polled.media_accepted != 0 || last_report.elapsed() >= Duration::from_millis(20)
                {
                    owner
                        .report()
                        .map_err(|e| format!("receiver credit: {e:?}"))?;
                    last_report = Instant::now();
                }
                let step = owner
                    .step()
                    .map_err(|e| format!("protected rendering: {e:?}"))?;
                if matches!(step, OwnerStep::Complete) && finish_permitted {
                    return Ok(());
                }
                matches!(step, OwnerStep::Waiting)
            };
            // A turn advances at most one device tick. More ticks may already
            // be due after a host wakeup; do not park between that bounded work.
            // The owner still checks the live clock and every original deadline.
            if waiting {
                thread::sleep(Duration::from_micros(250));
            }
        }
    })();
    // STOP and errors are not acknowledgements. Retain the owner and every
    // buffer through the bounded HAL drain.
    if owner.state() != RenderState::Stopped {
        if let Err(error) = owner.cancel() {
            result = Err(format!(
                "protected cancel: {error:?}; prior result: {result:?}"
            ));
        }
        for _ in 0..128 {
            if owner.state() != RenderState::Draining {
                break;
            }
            if let Err(error) = owner.drain_tick() {
                result = Err(format!(
                    "protected drain: {error:?}; prior result: {result:?}"
                ));
                break;
            }
        }
    }
    let summary = owner.summary();
    if !summary.stop_acknowledged || summary.in_flight != 0 || summary.pending_buffers != 0 {
        result = Err(format!(
            "HAL stop remains unacknowledged; prior result: {result:?}"
        ));
    }
    if !explicitly_stopped && result.is_ok() {
        result = owner
            .require_complete()
            .map_err(|error| format!("finite protected rendering is incomplete: {error:?}"));
    }
    if owner.state() == RenderState::Stopped {
        match owner.captured_submissions() {
            Ok(blocks) => {
                if let Err(error) =
                    write_capture(&mut file, &blocks, summary.hardware_channels, anchor)
                {
                    result = Err(error);
                }
            }
            Err(error) => result = Err(format!("HAL capture unavailable: {error:?}")),
        }
    }
    event(serde_json::json!({
        "event":if result.is_err() { "summary" } else if explicitly_stopped { "stopped" } else { "done" },
        "peer_id":peer, "finish_permitted":finish_permitted, "render":summary,
        "boundary":"host-process/synthetic-board/retained-HAL-model"
    }))?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finite_start_refuses_unbounded_or_remote_inputs() {
        assert_eq!(start("START 127.0.0.1:1234 1000000000 257").unwrap().2, 257);
        for line in [
            "START 192.0.2.1:1234 1000000000 257",
            "START 127.0.0.1:0 1000000000 257",
            "START 127.0.0.1:1234 1000000000 0",
            "START 127.0.0.1:1234 1000000000 18446744073709551615",
            "START 127.0.0.1:1234 1000000000 257 extra",
        ] {
            assert!(start(line).is_err());
        }
    }

    #[test]
    fn capture_preserves_every_driver_channel_and_partial_block() {
        let blocks = vec![vec![0, 1, 0, 2, 0, 3, 0, 4], vec![0, 5, 0, 6]];
        let mut output = Vec::new();
        assert_eq!(
            write_capture(&mut output, &blocks, 2, 1_000_000_000).unwrap(),
            3
        );
        let lines: Vec<serde_json::Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["frames"], 2);
        assert_eq!(lines[0]["pcm_be16_hex"], "0001000200030004");
        assert_eq!(lines[1]["start_frame"], 2);
        assert_eq!(lines[1]["presentation_ns"], 1_000_041_666_u64);
        assert!(write_capture(&mut Vec::new(), &[vec![1]], 2, 0).is_err());
        assert!(write_capture(&mut Vec::new(), &blocks, 0, 0).is_err());
    }
}
