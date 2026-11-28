//! Clock maintenance through the same owner as durable control and rendering.
//!
//! The transport sends one fixed-size request and delivers one response at a
//! time. It must service this channel before the next render turn, independently
//! of a pending journal operation. No socket, retry task or response queue is
//! created here. The renderer keeps its original hardware tick mapping, source
//! schedule, authority expiry and protected output ownership.

use super::*;
use franken_clock::group::Accepted;
use franken_control::channel::clock_exchange::{
    self, ClockBinding, ClockExchangeError, REQUEST_LEN,
};
use franken_control::channel::peer::PeerId;

/// Authentication/format refusal is separate from a failed owner or clock.
/// None of these errors contains key material or caller-supplied text.
#[derive(Debug)]
pub enum ClockServiceError {
    Owner(OwnerError),
    Exchange(ClockExchangeError),
    Render(ClockRefreshError),
}

impl<K: SecretStore, S: Storage, P: DatagramPort, O: KernelOps, B: DeviceBackend>
    SettledRender<K, S, P, O, B>
{
    /// Opt this owner into the provisioned clock channel before joining. The
    /// requester is the member's enrolled credential alias at the coordinator,
    /// not its membership UUID or display name. The coordinator key alias is
    /// this group's canonical coordinator identity. Its pairwise key must be
    /// independently provisioned at both ends; this call never enrolls a key.
    ///
    /// Existing admitted sources need not support this wire profile. The new
    /// channel's bounded label requirements apply only when explicitly enabled,
    /// and never restrict the original owner constructor's membership IDs.
    pub fn configure_clock_exchange(&mut self, requester: PeerId) -> Result<(), ClockServiceError> {
        if self.active || self.stopping || self.join.is_some() || self.render.is_terminal() {
            return Err(ClockServiceError::Owner(OwnerError::JoinState));
        }
        if !self.control.fresh_group_is_healthy() {
            return Err(ClockServiceError::Owner(OwnerError::Binding));
        }
        let coordinator = PeerId::parse(&self.session.coordinator_id)
            .map_err(|_| ClockServiceError::Exchange(ClockExchangeError::Peer))?;
        let binding = ClockBinding::new(
            &self.session.group_id,
            coordinator,
            requester,
            self.session.current_epoch,
            self.render.bound_clock_leader(),
        )
        .map_err(ClockServiceError::Exchange)?;
        self.render
            .bind_clock_peer(binding)
            .map_err(ClockServiceError::Render)
    }

    // This check performs no time sampling or peer authentication. Pending
    // journal custody exposes the identical immutable directory; it does not
    // permit another control mutation while the transaction is suspended.
    fn clock_owner_healthy(&mut self) -> Result<(), ClockServiceError> {
        if self.stopping || self.render.is_terminal() {
            return Err(ClockServiceError::Owner(OwnerError::JoinState));
        }
        let Some(binding) = self.render.clock_binding() else {
            return Err(ClockServiceError::Owner(OwnerError::Binding));
        };
        let identity_matches = {
            binding.group() == self.session.group_id
                && binding.peer().as_str() == self.session.coordinator_id
                && binding.epoch() == self.session.current_epoch
                && binding.epoch() == self.render.bound_epoch()
                && binding.leader() == self.render.bound_clock_leader()
        };
        if !identity_matches
            || !self.control.fresh_group_is_healthy()
            || self.session.control_sequence_exhausted()
            || self.control.session_sequence_exhausted(&self.session)
        {
            let _ = self.request_stop();
            return Err(ClockServiceError::Owner(OwnerError::Binding));
        }
        Ok(())
    }

    // Refreshing the clock is not renewing the canonical membership/control
    // lease. Recheck after the refit because the conservative group-time bound
    // may have advanced, even when the new sample is completely authentic.
    fn clock_owner_lease(&mut self) -> Result<(), ClockServiceError> {
        let bounds = self.bounds(false).map_err(ClockServiceError::Owner)?;
        if !self
            .membership
            .lease_is_live(&self.session, &self.authority, bounds.latest_ns)
            || !self.control.lease_is_live(&self.session, bounds.latest_ns)
            || self.join.as_ref().is_some_and(|(_, token)| {
                !self
                    .membership
                    .lease_is_live(&self.session, token, bounds.latest_ns)
            })
        {
            let _ = self.request_stop();
            return Err(ClockServiceError::Owner(OwnerError::LeaseExpired));
        }
        Ok(())
    }

    /// Produce one authenticated N03 request using this member's pairwise key
    /// under its pinned coordinator identity. `t1` comes from the renderer's
    /// platform clock; callers cannot backdate it. Send promptly and pace calls
    /// within the admitted network budget. Outstanding probes remain bounded
    /// by the clock configuration, without occupying durable-command slots.
    ///
    /// This remains available while a journal transaction is pending. A clock
    /// refresh cannot renew any lease, clear a stop, or change a source epoch.
    pub fn next_clock_probe(&mut self) -> Result<[u8; REQUEST_LEN], ClockServiceError> {
        self.clock_owner_healthy()?;
        self.clock_owner_lease()?;
        let request = match self.render.next_clock_probe() {
            Ok(request) => request,
            Err(error) => {
                if self.render.is_terminal() {
                    let _ = self.request_stop();
                }
                return Err(ClockServiceError::Render(error));
            }
        };
        let binding = self
            .render
            .clock_binding()
            .ok_or(ClockServiceError::Owner(OwnerError::Binding))?;
        let authority = self.control.authority().map_err(ClockServiceError::Owner)?;
        clock_exchange::encode_request(authority, binding, request)
            .map_err(ClockServiceError::Exchange)
    }

    /// Authenticate a clock-channel response and refresh the owned renderer.
    /// Deliver it directly, before the next render/service turn; do not defer
    /// it behind the durable command queue or supply a cached receipt time.
    /// `t4` is sampled by `NetworkRender` after its final authentication check.
    ///
    /// Invalid packets preserve the current fit. A platform failure, elapsed
    /// clock/output authority or discontinuity follows the existing stop/drain
    /// path. New timing never rearms a stopped owner or extends an output grant.
    pub fn receive_clock_response(&mut self, bytes: &[u8]) -> Result<Accepted, ClockServiceError> {
        self.clock_owner_healthy()?;
        let binding = self
            .render
            .clock_binding()
            .ok_or(ClockServiceError::Owner(OwnerError::Binding))?;
        let authority = self.control.authority().map_err(ClockServiceError::Owner)?;
        let response = clock_exchange::verify_response(authority, binding, bytes)
            .map_err(ClockServiceError::Exchange)?;
        let accepted = match self.render.refresh_clock(response, authority) {
            Ok(accepted) => accepted,
            Err(error) => {
                if self.render.is_terminal() {
                    let _ = self.request_stop();
                }
                return Err(ClockServiceError::Render(error));
            }
        };
        self.clock_owner_lease()?;
        Ok(accepted)
    }
}
