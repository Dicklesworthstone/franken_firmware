"""Deferred CLI cancellation and bounded, independently observed group shutdown.

Importing this module installs no signal handlers. Library callers opt in to
Cancellation explicitly. Receiver STOP acknowledgments require terminal process
and ownership evidence; sending a command never counts as a stopped member.
"""
from __future__ import annotations

import os
import signal
import time

import protected
from pcm import BLOCK_FRAMES
from run_group import good_receiver, sender_views


STOP_TIMEOUT_SECONDS = 5.0
_TERMINALS = {"done", "stopped", "summary"}


class PlaybackCancelled(KeyboardInterrupt):
    def __init__(self, signum):
        self.signum = int(signum)
        super().__init__(f"playback cancelled by signal {self.signum}")


class Cancellation:
    """Record the first SIGINT/SIGTERM and raise only at explicit checkpoints."""

    def __init__(self):
        self.signum = None
        self._suspended = False
        self._handlers = None

    def _record(self, signum, _frame):
        if self.signum is None:
            self.signum = signum

    def __enter__(self):
        if self._handlers is not None:
            raise RuntimeError("cancellation context is already active")
        self._handlers = {}
        try:
            for signum in (signal.SIGINT, signal.SIGTERM):
                old = signal.signal(signum, self._record)
                self._handlers[signum] = old
        except BaseException:
            for signum, old in self._handlers.items():
                signal.signal(signum, old)
            self._handlers = None
            raise
        return self

    def check(self):
        if self.signum is not None and not self._suspended:
            raise PlaybackCancelled(self.signum)

    def suspend(self):
        """Keep recording signals while owned shutdown runs without interruption."""
        self._suspended = True

    def __exit__(self, _kind, _value, _traceback):
        try:
            for signum, old in self._handlers.items():
                signal.signal(signum, old)
        finally:
            self._handlers = None
        return False


def _terminal(child):
    rows = [row for row in child["events"] if row.get("event") in _TERMINALS]
    if len(rows) != 1:
        raise ValueError("missing or ambiguous terminal")
    return rows[0]


def _integer(value, low=0, high=None):
    return type(value) is int and value >= low and (high is None or value <= high)


def _receiver_result(children, receiver, member, profile, frames, end_permitted):
    final = _terminal(receiver)
    if not _integer(final.get("peer_id"), 1) or final["peer_id"] != member:
        raise ValueError("invalid receiver identity")
    if profile == "prepared":
        if (final["event"] != "done" or not _integer(final.get("expected_frames"), 1)
                or final["expected_frames"] != frames
                or not _integer(final.get("captured_frames"), 0, frames)):
            raise ValueError("invalid prepared stop horizon")
        for field in ("real_blocks", "muted_blocks", "concealed_blocks", "playout_rejected"):
            if field in final and not _integer(final[field]):
                raise ValueError("invalid prepared accounting")
        if final.get("finish_permitted") is False:
            return "stopped"
        if final.get("finish_permitted") is not True or member not in end_permitted:
            raise ValueError("unpermitted prepared completion")
        # Both exit and diagnostic EOF have already been observed by the caller,
        # so these existing completion checks cannot wait behind another peer.
        good_receiver(children, receiver, member, frames)
        if final.get("muted_blocks") != 0:
            raise ValueError("prepared completion contains muted output")
        return "completed"
    if profile not in protected.BOARD_CHANNELS:
        raise ValueError("unknown receiver profile")
    summary = final.get("render")
    if (not isinstance(summary, dict)
            or any(not _integer(summary.get(field), 1)
                   for field in ("expected_frames", "hardware_channels", "output_block_frames"))):
        raise ValueError("invalid protected stop geometry")
    if final["event"] == "done":
        if member not in end_permitted:
            raise ValueError("unpermitted protected completion")
        protected.validate_done(final, peer=member, board=profile, frames=frames)
        return "completed"
    if final["event"] != "stopped":
        raise ValueError("protected receiver did not stop")
    if final.get("finish_permitted") is False:
        protected.validate_stop(final, peer=member, board=profile, frames=frames)
    elif final.get("finish_permitted") is True and member in end_permitted:
        # STOP may follow END while the render loop is still draining. Preserve
        # the truthful permission bit and require the same complete buffer-custody
        # proof as an ordinary STOP, without weakening validate_stop globally.
        protected.require_stopped(final, frames, profile)
    else:
        raise ValueError("unpermitted protected stop")
    return "stopped"


def _receiver_position(receiver, profile, frames, outcome):
    """Retain the acknowledged software boundary without inventing an audible one.

    Prepared captures count real PCM decisions. Their count is a source cursor
    only when it describes a complete prefix with no skipped/concealed blocks.
    A protected renderer instead reports input pulled through its resampler and
    output submitted to the HAL. Stop may flush that output, so neither count
    establishes where an audible program stopped.
    """
    final = _terminal(receiver)
    result = {"profile": profile, "state": outcome, "source_frame": None}
    if profile != "prepared":
        summary = final["render"]
        result.update(basis="protected_source_consumption", reason="output_position_unknown")
        for field, reported in (("source_frames_pulled", "real_frames"),
                                ("submitted_frames", "submitted_frames")):
            value = summary.get(reported)
            result[field] = value if _integer(value, high=(1 << 64) - 1) else None
        return result

    result.update(basis="prepared_pcm_prefix", captured_frames=final["captured_frames"],
                  reason="incomplete_prepared_accounting")
    counts = ("real_blocks", "muted_blocks", "concealed_blocks", "playout_rejected")
    if any(not _integer(final.get(field)) for field in counts):
        return result
    result.update({field: final[field] for field in counts})
    if any(final[field] != 0 for field in counts[1:]):
        result["reason"] = "nonreal_prepared_output"
        return result
    blocks = final["real_blocks"]
    if (blocks > (frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES
            or final["captured_frames"] != min(blocks * BLOCK_FRAMES, frames)):
        result["reason"] = "inconsistent_prepared_prefix"
        return result
    result.update(source_frame=final["captured_frames"], reason="clean_prepared_prefix")
    return result


def resume_position(report, started):
    """Qualify one shared software cursor only after every active stop is proven."""
    positions = report["member_positions"]
    known = [row["source_frame"] for row in positions.values()
             if type(row.get("source_frame")) is int]
    result = {"status": "unknown", "source_frame": None, "reason": "stop_unconfirmed",
              "min_source_frame": min(known) if known else None,
              "max_source_frame": max(known) if known else None,
              "basis": "software_preparation_prefix"}
    if not report["stop_confirmed"]:
        return result
    if not started:
        result.update(status="exact", source_frame=0, reason="not_started",
                      min_source_frame=0, max_source_frame=0)
        return result
    if len(known) != len(started) or set(positions) != {str(member) for member in started}:
        result["reason"] = "member_position_unknown"
    elif min(known) != max(known):
        result["reason"] = "nonuniform_member_positions"
    else:
        result.update(status="exact", source_frame=known[0], reason="clean_prepared_prefix")
    return result


def _sender_result(sender, peer_ids, frames, anchor_ns, requested, code):
    result = {"state": "incomplete", "stop_requested": requested, "exit_code": code}
    try:
        final = _terminal(sender)
        published = final.get("published_frames")
        if _integer(published, 0, frames):
            result["published_frames"] = published
        if final["event"] == "summary":
            result["error"] = "sender_incomplete"
            return result
        if code != 0:
            result["error"] = "sender_exit_failed"
            return result
        if final["event"] == "stopped":
            if ((sender.get("go_sent") is True and not _integer(published, 0, frames))
                    or ("published_frames" in final and not _integer(published, 0, frames))):
                raise ValueError("invalid sender stop horizon")
            result["state"] = "stopped"
            return result
        if (not _integer(final.get("anchor_ns")) or final["anchor_ns"] != anchor_ns
                or not _integer(published, 1, frames) or published != frames):
            raise ValueError("invalid sender completion")
        sender_views(final, tuple(peer_ids), frames, anchor_ns)
        result["state"] = "completed"
        return result
    except (ValueError, TypeError, KeyError):
        result["error"] = "invalid_sender_terminal"
        return result


def stop_group(children, receivers, profiles, frames, anchor_ns, started_members,
               end_permitted, sender=None):
    """Request all active stops, then observe every member on one five-second budget.

    ``started_members`` records successful START writes, even when a receiver's
    started event has not arrived. ``end_permitted`` records successful END
    writes. A compressed sender carries ``go_sent=True`` after its GO write.
    This helper neither reaps nor signals processes; Children keeps exclusive
    process-group ownership through its context teardown.
    """
    started = set(started_members)
    permitted = set(end_permitted)
    report = {"started_members": sorted(started), "stopped_members": [],
              "completed_members": [], "unstarted_members": sorted(set(receivers) - started),
              "member_errors": {}, "member_positions": {},
              "sender": {"state": "not_started", "stop_requested": False},
              "stop_confirmed": False}
    pending = {member: receivers[member] for member in started if member in receivers}
    for member in started - set(receivers):
        report["member_errors"][str(member)] = "receiver_unavailable"
    request_errors, observation_errors = {}, {}
    sender_requested = False
    sender_pending = sender is not None
    sender_observation_error = None
    previous_deadline = children.deadline
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    children.deadline = deadline
    try:
        # Command every member and the producer before waiting for any response.
        for member, receiver in pending.items():
            try:
                if (children.status(receiver) is None
                        and not any(row.get("event") in _TERMINALS for row in receiver["events"])):
                    children.command(receiver, "STOP\n")
            except (OSError, ValueError):
                request_errors[member] = "stop_request_failed"
        if sender is not None:
            try:
                if (children.status(sender) is None
                        and not any(row.get("event") in _TERMINALS for row in sender["events"])):
                    children.command(sender, "STOP\n")
                    sender_requested = True
            except (OSError, ValueError):
                sender_observation_error = "stop_request_failed"
            report["sender"] = {"state": "incomplete", "stop_requested": sender_requested}

        while pending or sender_pending:
            for member, receiver in tuple(pending.items()):
                try:
                    status = children.status(receiver)
                except (OSError, ValueError):
                    report["member_errors"][str(member)] = "process_status_unavailable"
                    pending.pop(member)
                    continue
                if status is None or receiver["open"]:
                    continue
                pending.pop(member)
                code = status.si_status if status.si_code == os.CLD_EXITED else -status.si_status
                if code != 0:
                    report["member_errors"][str(member)] = "receiver_exit_failed"
                elif member in observation_errors:
                    report["member_errors"][str(member)] = observation_errors[member]
                else:
                    try:
                        outcome = _receiver_result(children, receiver, member, profiles[member], frames, permitted)
                        report["member_positions"][str(member)] = _receiver_position(
                            receiver, profiles[member], frames, outcome)
                        report[f"{outcome}_members"].append(member)
                    except (ValueError, OSError, TypeError, KeyError):
                        report["member_errors"][str(member)] = "invalid_receiver_terminal"
            if sender_pending:
                try:
                    status = children.status(sender)
                except (OSError, ValueError):
                    report["sender"]["error"] = "process_status_unavailable"
                    sender_pending = False
                else:
                    if status is not None and not sender["open"]:
                        sender_pending = False
                        code = status.si_status if status.si_code == os.CLD_EXITED else -status.si_status
                        report["sender"] = _sender_result(sender, sorted(receivers), frames,
                                                          anchor_ns, sender_requested, code)
                        if sender_observation_error == "observation_failed":
                            report["sender"].update(state="incomplete", error=sender_observation_error)
            if not pending and not sender_pending:
                break
            if time.monotonic() >= deadline:
                break
            try:
                children.pump()
            except (OSError, ValueError) as error:
                # A malformed child must not prevent observing another child's
                # valid stop. Children names are internal; only stable codes are
                # retained, never the raw diagnostic exception or source paths.
                message = str(error)
                matched = False
                for member, receiver in pending.items():
                    if message.startswith(receiver["name"] + " "):
                        observation_errors[member] = "observation_failed"
                        matched = True
                if sender_pending and message.startswith(sender["name"] + " "):
                    sender_observation_error = "observation_failed"
                    matched = True
                if not matched and time.monotonic() < deadline:
                    observation_errors.update((member, "observation_failed") for member in pending)
                    if sender_pending:
                        sender_observation_error = "observation_failed"
        for member in pending:
            report["member_errors"][str(member)] = observation_errors.get(
                member, request_errors.get(member, "stop_deadline"))
        if sender_pending:
            report["sender"]["error"] = sender_observation_error or "stop_deadline"
    finally:
        children.deadline = previous_deadline
    report["stopped_members"].sort()
    report["completed_members"].sort()
    report["stop_confirmed"] = (not report["member_errors"]
                                and set(report["stopped_members"] + report["completed_members"]) == started
                                and report["sender"]["state"] in {"not_started", "stopped", "completed"})
    report["resume_position"] = resume_position(report, started)
    return report
