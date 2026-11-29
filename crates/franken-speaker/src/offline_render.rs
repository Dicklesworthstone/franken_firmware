//! Explicit host-only adapter from authenticated network PCM to protected
//! driver output. The board calibration, retained HAL and device tick mapping
//! are synthetic fixtures; none qualifies a physical speaker or its timing.
//!
//! A finite owner runs the existing N04, D03, D02 and HAL paths together. It
//! keeps every retained buffer alive through acknowledged stop, and only then
//! makes a bounded copy of the bytes actually accepted by the fake device.

use std::sync::Arc;

use franken_board_profile::{BoardProfile, synthetic_test_fixture_catalog};
use franken_clock::group::{GroupClock, StartSchedule};
use franken_dsp::protection::{
    Admission as ProtectionAdmission, BoardStatus, ProtectedBoardDsp, synthetic_calibration_for,
};
use franken_dsp::resample::{DriftResampler, ResamplerConfig};
use franken_hal::abi::RawGeometry;
use franken_hal::backend::{FakeBackend, FakeConfig, FakeProbe};
use franken_hal::session::{HalSession, SessionConfig, StartPreconditions};
use franken_hal::slots::LeakLedger;
use franken_platform::MemoryBudgetLedger;
use franken_platform::layer::PlatformLayer;
use franken_platform::ops::{KernelOps, Provenance};
use franken_stream::StreamReceiver;
use franken_stream::carrier::{CarrierReceiver, DatagramPort, PollReport};
use franken_stream::playout::{PlayoutConfig, PlayoutProfile};
use serde::Serialize;

use crate::media_playout::MediaPlayout;
use crate::net_carrier::{EngineVerdicts, MediaEndpoint};
use crate::network_render::{
    FinalFeedbackConfig, FinalFeedbackOutcome, NetworkRender, NetworkRenderAdmission,
    NetworkRenderError, OwnerStep, TickMapping, TimingFault,
};
use crate::render::{
    RenderConfig, RenderCounters, RenderLoop, RenderState, ScriptedTiming, TickReport,
};

/// A finite process capture is bounded independently of its network peer.
pub const MAX_CAPTURE_FRAMES: u64 = 1_000_000;
/// The fixed output block of the two explicit synthetic board profiles.
pub const OUTPUT_BLOCK_FRAMES: usize = 256;

/// Only these synthetic profiles may be selected by the host harness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OfflineBoard {
    Play1,
    Play5,
}

impl OfflineBoard {
    fn profile(self) -> Result<BoardProfile, OfflineRenderError> {
        let model = match self {
            Self::Play1 => "S1",
            Self::Play5 => "S5",
        };
        synthetic_test_fixture_catalog()
            .into_iter()
            .find(|profile| profile.model_number == model)
            .ok_or(OfflineRenderError::Admission("synthetic board profile"))
    }
}

/// Trusted finite-source provisioning, supplied before any output is started.
/// Clock authority expiry remains the caller's responsibility and is enforced
/// by the owned `GroupClock` on every media and rendering turn.
#[derive(Debug, Clone, Copy)]
pub struct OfflineRenderConfig {
    pub board: OfflineBoard,
    pub schedule: StartSchedule,
    pub final_frame: u64,
    pub mapping_uncertainty_ns: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum OfflineRenderError {
    #[error("invalid offline render configuration: {0}")]
    Configuration(&'static str),
    #[error("offline render admission failed: {0}")]
    Admission(&'static str),
    #[error("protected render refused the operation: {0:?}")]
    Network(NetworkRenderError),
    #[error("retained output has not reached acknowledged stop")]
    Unsettled,
    #[error("finite source rendering is incomplete: {0}")]
    IncompleteSource(&'static str),
    #[error("retained capture is incomplete or violates its admitted bound")]
    Capture,
}

impl From<NetworkRenderError> for OfflineRenderError {
    fn from(error: NetworkRenderError) -> Self {
        Self::Network(error)
    }
}

/// Bounded counters describing this synthetic run, never acoustic evidence.
#[derive(Debug, Clone, Serialize)]
pub struct OfflineRenderSummary {
    pub board: OfflineBoard,
    pub expected_frames: u64,
    pub hardware_channels: usize,
    pub output_block_frames: usize,
    pub submitted_frames: u64,
    pub real_frames: u64,
    pub concealed_frames: u64,
    pub timeline_silence_frames: u64,
    pub final_padding_frames: u64,
    pub natural_complete: bool,
    pub stop_acknowledged: bool,
    pub state: RenderState,
    pub in_flight: usize,
    pub pending_buffers: usize,
    pub use_after_free: u32,
    pub modified_while_owned: u32,
    pub render: RenderCounters,
    pub ingress: EngineVerdicts,
    pub first_timing_fault: Option<TimingFault>,
}

/// Owns ingress, clock admission, protection and the retained model together.
/// The fake probe and mutable renderer are deliberately not exposed.
pub struct OfflineRender<P: DatagramPort, O: KernelOps> {
    owner: NetworkRender<P, O, FakeBackend>,
    probe: FakeProbe,
    timing: ScriptedTiming,
    config: OfflineRenderConfig,
    channels: usize,
    capture_limit: usize,
    natural_complete: bool,
}

impl<P: DatagramPort, O: KernelOps> OfflineRender<P, O> {
    /// Admit an explicit host fixture. Native platform operations and mismatched
    /// stream/epoch provisioning are refused before preparing any output.
    pub fn admit(
        carrier: CarrierReceiver<P>,
        receiver: StreamReceiver,
        platform: PlatformLayer<O>,
        clock: GroupClock,
        config: OfflineRenderConfig,
    ) -> Result<Self, OfflineRenderError> {
        Self::admit_with_device(carrier, receiver, platform, clock, config, None)
    }

    fn admit_with_device(
        carrier: CarrierReceiver<P>,
        receiver: StreamReceiver,
        platform: PlatformLayer<O>,
        clock: GroupClock,
        config: OfflineRenderConfig,
        device: Option<FakeConfig>,
    ) -> Result<Self, OfflineRenderError> {
        if platform.provenance() != Provenance::Simulated || platform.ops().backend_abi().is_some()
        {
            return Err(OfflineRenderError::Configuration(
                "host simulation required",
            ));
        }
        if !(1..=MAX_CAPTURE_FRAMES).contains(&config.final_frame) {
            return Err(OfflineRenderError::Configuration(
                "finite source frame bound",
            ));
        }
        if carrier.stream_id() != receiver.stream_id()
            || carrier.epoch() != receiver.active_epoch()
            || carrier.epoch() != config.schedule.epoch
            || clock.epoch() != config.schedule.epoch
        {
            return Err(OfflineRenderError::Configuration(
                "stream or epoch mismatch",
            ));
        }
        let tolerance = config.mapping_uncertainty_ns.checked_add(1).ok_or(
            OfflineRenderError::Configuration("presentation uncertainty overflow"),
        )?;
        if tolerance > clock.config().lock_uncertainty_ns {
            return Err(OfflineRenderError::Configuration(
                "presentation uncertainty bound",
            ));
        }

        let profile = config.board.profile()?;
        let calibration = synthetic_calibration_for(&profile);
        let dsp = ProtectedBoardDsp::admit(
            &profile,
            Some(&calibration),
            ProtectionAdmission::HostSimulation,
        );
        if !matches!(dsp.status(), BoardStatus::Active) {
            return Err(OfflineRenderError::Admission("synthetic protection"));
        }
        let channels = dsp.channel_count();
        let mut device = device.unwrap_or_else(FakeConfig::retained);
        device.geometry = RawGeometry {
            ring_depth: 4,
            frames_per_block: OUTPUT_BLOCK_FRAMES as u32,
            channels: u32::try_from(channels)
                .map_err(|_| OfflineRenderError::Admission("hardware channels"))?,
            bytes_per_sample: 2,
        };
        device.min_submission_lead_ticks = Some(6);
        let (backend, probe) = FakeBackend::new(device);
        let mut render_config = RenderConfig::standard(OUTPUT_BLOCK_FRAMES);
        // This fixture window admits both sides of the clock uncertainty.
        // It does not measure CPU cost or a real audio driver's deadline.
        render_config.window_ticks = 8;
        let blocks = config.final_frame.div_ceil(OUTPUT_BLOCK_FRAMES as u64);
        let capture_limit = usize::try_from(
            blocks
                .checked_mul(u64::from(render_config.max_submit_attempts))
                .ok_or(OfflineRenderError::Configuration("capture count overflow"))?,
        )
        .map_err(|_| OfflineRenderError::Configuration("capture count overflow"))?;
        probe.capture_submissions(capture_limit);
        let session_config = SessionConfig::with_ledger(Arc::new(LeakLedger::new(64)), 2);
        let mut session = HalSession::open(profile, backend, session_config)
            .map_err(|_| OfflineRenderError::Admission("retained HAL open"))?;
        session
            .prepare()
            .map_err(|_| OfflineRenderError::Admission("retained HAL preparation"))?;
        let resampler = DriftResampler::new(ResamplerConfig::default())
            .map_err(|_| OfflineRenderError::Admission("identity-rate resampler"))?;
        let render = RenderLoop::new(session, dsp, resampler, render_config)
            .map_err(|_| OfflineRenderError::Admission("protected render loop"))?;
        let first = render
            .next_slot()
            .ok_or(OfflineRenderError::Admission("initial render slot"))?;
        let mapping = TickMapping {
            anchor_tick: first.presentation_tick,
            anchor_group_ns: config.schedule.start_group_ns,
            ns_numerator: 4_000_000,
            tick_denominator: 3,
            uncertainty_ns: config.mapping_uncertainty_ns,
            presentation_tolerance_ns: tolerance,
        };
        // Explicit host budget, independent of a real board's memory claims.
        // Capture is separately bounded above; it is not jitter-buffer credit.
        let ledger = MemoryBudgetLedger {
            nominal_ram_bytes: 128 * 1024 * 1024,
            kernel_and_driver_reserved_bytes: 16 * 1024 * 1024,
            dma_ring_reserved_bytes: 1024 * 1024,
            core_runtime_peak_bytes: 32 * 1024 * 1024,
            stream_and_jitter_bytes: 8 * 1024 * 1024,
            native_integrations_bytes: 0,
            required_safety_floor_bytes: MemoryBudgetLedger::MIN_SAFETY_FLOOR_BYTES,
        };
        let media = MediaPlayout::new(
            receiver,
            PlayoutProfile::MUSIC,
            PlayoutConfig {
                work_ns: 20_000_000,
                lead_ns: 20_000_000,
                tolerance_ns: 0,
            },
            &ledger,
            0,
        )
        .map_err(|_| OfflineRenderError::Admission("media playout"))?;
        let endpoint = MediaEndpoint::new(carrier, media);
        let mut owner = NetworkRender::admit(
            endpoint,
            platform,
            clock,
            render,
            NetworkRenderAdmission {
                schedule: config.schedule,
                anchor_frame: 0,
                final_frame: config.final_frame,
                mapping,
                capacity_frames: 1024,
                start: StartPreconditions {
                    presentation_mapping_installed: true,
                    safe_gain_installed: true,
                },
            },
        )?;
        owner.enable_final_feedback(FinalFeedbackConfig {
            interval_ns: 100_000_000,
            grace_ns: 2_000_000_000,
            max_reports: 16,
        })?;
        Ok(Self {
            owner,
            probe,
            timing: ScriptedTiming {
                default_cost: 1,
                ..ScriptedTiming::default()
            },
            config,
            channels,
            capture_limit,
            natural_complete: false,
        })
    }

    pub fn poll(&mut self) -> Result<PollReport, OfflineRenderError> {
        self.owner.poll().map_err(Into::into)
    }

    pub fn report(&mut self) -> Result<(), OfflineRenderError> {
        self.owner.report().map_err(Into::into)
    }

    pub fn step(&mut self) -> Result<OwnerStep, OfflineRenderError> {
        let result = self.owner.step(&mut self.timing)?;
        if matches!(result, OwnerStep::Complete) {
            self.natural_complete = true;
        }
        Ok(result)
    }

    pub fn final_feedback(&mut self) -> Result<FinalFeedbackOutcome, OfflineRenderError> {
        self.owner.final_feedback().map_err(Into::into)
    }

    pub fn cancel(&mut self) -> Result<(), OfflineRenderError> {
        self.owner.cancel().map_err(Into::into)
    }

    pub fn drain_tick(&mut self) -> Result<TickReport, OfflineRenderError> {
        self.owner.drain_tick(&mut self.timing).map_err(Into::into)
    }

    #[must_use]
    pub fn state(&self) -> RenderState {
        self.owner.render_state()
    }

    pub fn set_gain(&mut self, gain: f32) -> Result<f32, OfflineRenderError> {
        self.owner.set_gain(gain).map_err(Into::into)
    }

    pub fn mute(&mut self) -> Result<(), OfflineRenderError> {
        self.owner.mute().map_err(Into::into)
    }

    pub fn unmute(&mut self) -> Result<(), OfflineRenderError> {
        self.owner.unmute().map_err(Into::into)
    }

    fn require_settled(&self) -> Result<(), OfflineRenderError> {
        if self.state() != RenderState::Stopped
            || !self.owner.stop_report().acknowledged
            || self.owner.in_flight() != 0
            || self.probe.pending() != 0
        {
            return Err(OfflineRenderError::Unsettled);
        }
        if self.probe.use_after_free() != 0 || self.probe.modified_while_owned() != 0 {
            return Err(OfflineRenderError::Capture);
        }
        Ok(())
    }

    /// Require the complete admitted source to have reached protected output
    /// and acknowledged stop. N04 can finish a finite timeline with concealment
    /// or silence filling a short packet; those runs remain incomplete sources.
    /// Capture export separately validates the retained diagnostic bytes.
    pub fn require_complete(&self) -> Result<(), OfflineRenderError> {
        self.require_settled()?;
        if !self.natural_complete {
            return Err(OfflineRenderError::IncompleteSource(
                "natural end of source was not observed",
            ));
        }
        if self.owner.received_frames_pulled() != self.config.final_frame
            || self.owner.concealed_frames_pulled() != 0
            || self.owner.timeline_silence_pulled() != 0
        {
            return Err(OfflineRenderError::IncompleteSource(
                "the admitted source contains missing, concealed or substituted frames",
            ));
        }
        // Admission bounded final_frame, so rounding to the physical block
        // cannot overflow. This includes only the final DSP block's padding.
        let expected = self.config.final_frame.div_ceil(OUTPUT_BLOCK_FRAMES as u64)
            * OUTPUT_BLOCK_FRAMES as u64;
        let render = self.owner.render_counters();
        if render.frames_generated != expected || render.frames_submitted != expected {
            return Err(OfflineRenderError::IncompleteSource(
                "generated and submitted output do not match the complete finite source",
            ));
        }
        Ok(())
    }

    /// Export only after the HAL acknowledged stop and returned every retained
    /// buffer. Settled partial runs remain available for STOP/error diagnostics;
    /// callers use `require_complete` before claiming finite-source success.
    /// Never treat a capture cap or a missing fragment as a complete capture.
    pub fn captured_submissions(&self) -> Result<Vec<Vec<u8>>, OfflineRenderError> {
        self.require_settled()?;
        let blocks = self.probe.captured_submissions();
        let stride = self
            .channels
            .checked_mul(2)
            .ok_or(OfflineRenderError::Capture)?;
        let max_bytes = stride
            .checked_mul(OUTPUT_BLOCK_FRAMES)
            .ok_or(OfflineRenderError::Capture)?;
        if blocks.len() > self.capture_limit || stride == 0 {
            return Err(OfflineRenderError::Capture);
        }
        let mut bytes = 0_u64;
        for block in &blocks {
            if block.is_empty() || block.len() > max_bytes || block.len() % stride != 0 {
                return Err(OfflineRenderError::Capture);
            }
            bytes = bytes
                .checked_add(u64::try_from(block.len()).map_err(|_| OfflineRenderError::Capture)?)
                .ok_or(OfflineRenderError::Capture)?;
        }
        let expected_bytes = self
            .owner
            .render_counters()
            .frames_submitted
            .checked_mul(u64::try_from(stride).map_err(|_| OfflineRenderError::Capture)?)
            .ok_or(OfflineRenderError::Capture)?;
        if bytes != expected_bytes {
            return Err(OfflineRenderError::Capture);
        }
        Ok(blocks)
    }

    /// Read outside the render deadline path: ingress codes are a small fixed
    /// vocabulary, but cloning their diagnostic map can allocate.
    #[must_use]
    pub fn summary(&self) -> OfflineRenderSummary {
        let render = self.owner.render_counters();
        OfflineRenderSummary {
            board: self.config.board,
            expected_frames: self.config.final_frame,
            hardware_channels: self.channels,
            output_block_frames: OUTPUT_BLOCK_FRAMES,
            submitted_frames: render.frames_submitted,
            real_frames: self.owner.received_frames_pulled(),
            concealed_frames: self.owner.concealed_frames_pulled(),
            timeline_silence_frames: self.owner.timeline_silence_pulled(),
            final_padding_frames: self.owner.final_padding_pulled(),
            natural_complete: self.natural_complete,
            stop_acknowledged: self.owner.stop_report().acknowledged,
            state: self.state(),
            in_flight: self.owner.in_flight(),
            pending_buffers: self.probe.pending(),
            use_after_free: self.probe.use_after_free(),
            modified_while_owned: self.probe.modified_while_owned(),
            render,
            ingress: self.owner.verdicts().clone(),
            first_timing_fault: self.owner.first_timing_fault(),
        }
    }
}

#[cfg(test)]
mod tests;
