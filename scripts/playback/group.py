#!/usr/bin/env python3
"""Run a finite local source or gapless playlist through localhost group transport."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time

# The development coordinator and the existing source-runtime process suites use
# the same owned-child supervisor and the same per-member final-credit contract.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tests/source_runtime"))
from run_group import good_receiver, require_peer_drained, sender_views
from run_loopback import Children, loopback_address
import protected
import playlist
from cancellation import Cancellation, PlaybackCancelled, resume_position, stop_group
from decoder import DecodedSource, DecoderError
from live_mix import LiveMix, control_pipe
from mix import MixPlan, read_plan
from program_control import ProgramLiveWindow
from pcm import BLOCK_FRAMES, MAX_FRAMES, RATE, export_capture, validate_horizon
from rooms import read_group
from rtp_source import read_l16, stage_rate_conversion
from source import MAX_SOURCE_BYTES, inspect_source
from wave_source import WaveTransferError, publish, publish_stream, read_wave

CHILD_TIMEOUT_MS = 60_000


class _CancellableChildren(Children):
    """Observe requests at owned-process boundaries, never inside a signal handler."""

    def __init__(self, artifacts, timeout, checkpoint):
        super().__init__(artifacts, timeout)
        self.checkpoint = checkpoint

    def pump(self):
        self.checkpoint()
        super().pump()
        self.checkpoint()

    def event(self, *args, **kwargs):
        self.checkpoint()
        return super().event(*args, **kwargs)

    def completed(self, *args, **kwargs):
        self.checkpoint()
        return super().completed(*args, **kwargs)


class _RunControl:
    """Track the child protocol stage needed to stop failed or cancelled playback."""

    def __init__(self, cancellation, on_started=None, on_progress=None, target_anchor_ns=None):
        self.cancellation = cancellation
        self.directory = None
        self.group = None
        self.phase = "preparing"
        self.frames = self.anchor_ns = None
        self.receivers, self.profiles = {}, {}
        self.started_members, self.end_permitted, self.completed_members = set(), set(), set()
        self.sender = None
        self.stopped = None
        self.on_started = on_started
        self.on_progress = on_progress
        self.target_anchor_ns = target_anchor_ns
        self.stream_id = None

    def check(self):
        if self.cancellation is not None:
            self.cancellation.check()

    def suspend(self):
        if self.cancellation is not None:
            self.cancellation.suspend()

    @contextmanager
    def children(self, directory):
        self.phase = "provisioning"
        supervisor = (Children(directory, CHILD_TIMEOUT_MS / 1000 + 5)
                      if self.cancellation is None else
                      _CancellableChildren(directory, CHILD_TIMEOUT_MS / 1000 + 5, self.check))
        failure = None
        try:
            with supervisor as children:
                try:
                    self.check()
                    yield children
                except PlaybackCancelled:
                    self.suspend()
                    self.stopped = stop_group(children, self.receivers, self.profiles,
                                              self.frames, self.anchor_ns, self.started_members,
                                              self.end_permitted, sender=self.sender)
                    raise
                except (ValueError, OSError, subprocess.SubprocessError) as error:
                    failure = error
                    # An ordinary source/protocol failure owns the terminal
                    # result. Later signals must not interrupt its bounded STOP
                    # observations or turn process retirement into output proof.
                    self.suspend()
                    self.stop_after_failure(children)
                    raise
        finally:
            if failure is not None:
                # Children has now retired its owned process groups and retained
                # any cleanup failures. Keep those separate from STOP evidence.
                try:
                    self.record_failure(failure)
                except OSError:
                    failure.failure_report = None

    def stop_after_failure(self, children):
        try:
            self.stopped = stop_group(children, self.receivers, self.profiles,
                                      self.frames, self.anchor_ns, self.started_members,
                                      self.end_permitted, sender=self.sender)
        except Exception:
            # A broken observer must neither replace the original failure nor
            # grant success based on the cleanup that follows this handler.
            self.stopped = {
                "started_members": sorted(self.started_members), "stopped_members": [],
                "completed_members": [],
                "unstarted_members": sorted(set(self.receivers) - self.started_members),
                "member_errors": {str(member): "stop_observation_failed"
                                  for member in self.started_members},
                "sender": {"state": "not_started" if self.sender is None else "incomplete",
                           "stop_requested": False},
                "stop_confirmed": False, "stop_observation_failed": True,
            }

    def record_failure(self, error):
        if self.directory is None:
            return
        # Retain stable categories, never a free-form exception containing source
        # paths, subprocess argv, credentials, or unbounded child diagnostics.
        kind = ("decoder_failed" if isinstance(error, DecoderError) else
                "transport_failed" if isinstance(error, WaveTransferError) else
                "io_failed" if isinstance(error, OSError) else
                "process_failed" if isinstance(error, subprocess.SubprocessError) else
                "validation_failed")
        report = {"schema": "ffw.host-group-failure-stop.v1", "failure_kind": kind,
                  "phase": self.phase, "frames": self.frames, "anchor_ns": self.anchor_ns,
                  **self.stopped}
        if getattr(error, "cleanup_failed", False) or (self.directory / "cleanup-errors.json").exists():
            report["cleanup_failed"] = True
            report["stop_confirmed"] = False
        if self.group is not None:
            report["group"] = self.group.metadata()
        error.failure_report = report
        with (self.directory / "failure-stop.json").open("x", encoding="utf-8") as output:
            json.dump(report, output, sort_keys=True)
            output.write("\n")

    def terminal_report(self, error):
        """Describe an observed STOP or a boundary outside the child context."""
        report = self.stopped
        if report is None:
            # Before admission there is no renderer output to stop. After the
            # normal child context, only validated completions may qualify.
            missing = self.started_members - self.completed_members
            positions = {}
            for member in sorted(self.completed_members & self.started_members):
                profile = self.profiles[member]
                prepared = profile == "prepared"
                positions[str(member)] = {
                    "profile": profile, "state": "completed",
                    "source_frame": self.frames if prepared else None,
                    "basis": "prepared_pcm_prefix" if prepared else "protected_source_consumption",
                    "reason": "clean_prepared_prefix" if prepared else "output_position_unknown",
                }
                if prepared:
                    # completed_members is populated only after the receiver's
                    # exact finite capture and terminal exit are validated.
                    positions[str(member)]["captured_frames"] = self.frames
            report = {"started_members": sorted(self.started_members), "stopped_members": [],
                      "completed_members": sorted(self.completed_members),
                      "unstarted_members": sorted(set(self.receivers) - self.started_members),
                      "member_positions": positions,
                      "member_errors": {str(member): "stop_unconfirmed" for member in missing},
                      "sender": {"state": "not_started" if self.sender is None else "completed",
                                 "stop_requested": False},
                      "stop_confirmed": not missing}
        report = dict(report)
        if (getattr(error, "cleanup_failed", False)
                or self.directory is not None and (self.directory / "cleanup-errors.json").exists()):
            report["cleanup_failed"] = True
            report["stop_confirmed"] = False
        return report

    def record_cancellation(self, error):
        self.suspend()
        report = {"schema": "ffw.host-group-cancellation.v1",
                  "signal": signal.Signals(error.signum).name, "phase": self.phase,
                  "frames": self.frames, "anchor_ns": self.anchor_ns, **self.terminal_report(error)}
        report["resume_position"] = resume_position(report, self.started_members)
        if self.group is not None:
            report["group"] = self.group.metadata()
        error.report = report
        if self.directory is None:
            return
        with (self.directory / "cancellation.json").open("x", encoding="utf-8") as output:
            json.dump(report, output, sort_keys=True)
            output.write("\n")


def snapshot(source: Path, target: Path, *, checkpoint=None) -> None:
    """Bound the owned input before exposing it to the inspector and sender."""
    flags = os.O_RDONLY | os.O_NONBLOCK
    with os.fdopen(os.open(source, flags), "rb") as reader:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_SOURCE_BYTES:
            raise ValueError("expected a nonempty regular source of at most 32 MiB")
        left = before.st_size
        with target.open("xb") as writer:
            while left:
                if checkpoint is not None:
                    checkpoint()
                chunk = reader.read(min(left, 64 * 1024))
                if not chunk:
                    raise ValueError("source shortened during snapshot")
                writer.write(chunk)
                left -= len(chunk)
        after = os.fstat(reader.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("source changed during snapshot")
    target.chmod(0o400)


def endpoint(value):
    host, port = loopback_address(value).split(":")
    if host != "127.0.0.1":
        raise ValueError("receiver must bind the IPv4 localhost address")
    return host, int(port)


def validate_session(frames, anchor, profiles):
    if "prepared" in profiles.values():
        validate_horizon(frames, anchor)
    total = (frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES * BLOCK_FRAMES
    if not 1 <= frames <= MAX_FRAMES or anchor + total * 10**9 // RATE > 1 << 62:
        raise ValueError("group timeline is outside the receiver limits")


def provision_receivers(children, binary, profiles, run, key, options, *, session=None,
                        before_launch=None):
    peers, receivers, endpoints = {}, {} if session is None else session.receivers, set()
    for member, profile in profiles.items():
        if session is not None:
            session.check()
        if before_launch is not None:
            before_launch()
        mode = (["--source-loopback-receive"] if profile == "prepared" else
                ["--source-loopback-render", "--board", profile])
        receiver = children.spawn(f"member-{member}", [
            str(binary), *mode, "--output", str(run / f"member-{member}.jsonl"),
            "--peer-id", str(member), *options])
        receivers[member] = receiver
        member_key = key if isinstance(key, bytes) else key[member]
        children.command(receiver, f"KEY {member_key.hex()}\n")
    # Let all provisioned processes initialize in parallel. Serializing each
    # launch behind the previous READY consumes the next window's START lead.
    # No receiver gets START until every identity and endpoint is validated.
    for member, profile in profiles.items():
        if session is not None:
            session.check()
        receiver = receivers[member]
        ready = children.event(receiver, "ready")
        if type(ready.get("peer_id")) is not int or ready["peer_id"] != member:
            raise ValueError("invalid receiver identity")
        if profile != "prepared" and ready.get("boundary") != protected.BOUNDARY:
            raise ValueError(f"member {member} did not select the protected render path")
        media, control = (endpoint(ready.get(field)) for field in ("media", "control"))
        if media == control or media in endpoints or control in endpoints:
            raise ValueError("receiver endpoints alias")
        endpoints.update((media, control))
        peers[member] = media, control
    return peers, receivers


def start_timeline(children, receivers, control, frames, profiles, *, session=None):
    now = time.time_ns()
    anchor = getattr(session, "target_anchor_ns", None)
    if anchor is None:
        anchor = now + 2_000_000_000
    elif type(anchor) is not int or not now + 100_000_000 < anchor <= now + 3_000_000_000:
        # The prepared receiver requires >100 ms of lead. Never rebase a
        # missed segment on the local clock or exceed the sender timeout.
        raise ValueError("program segment outside the START window")
    validate_session(frames, anchor, profiles)
    if session is not None:
        session.check()
        session.anchor_ns = anchor
        session.phase = "playback"
    for member, receiver in receivers.items():
        if session is not None:
            session.check()
            # Conservatively include a child even if a pipe write fails after
            # exposing part of START. STOP is ordered behind that same input.
            session.started_members.add(member)
        children.command(receiver, f"START {control[0]}:{control[1]} {anchor} {frames}\n")
    for member, receiver in receivers.items():
        started = children.event(receiver, "started")
        profile = profiles[member]
        if profile != "prepared" and (started.get("boundary") != protected.BOUNDARY or
                                      started.get("hardware_channels") != protected.BOARD_CHANNELS[profile]):
            raise ValueError(f"member {member} admitted the wrong render geometry")
        if (started.get("expected_frames") != frames or started.get("anchor_ns") != anchor
                or type(started.get("host_ns")) is not int or not 0 < started["host_ns"] < anchor
                or type(started.get("uncertainty_ns")) is not int
                or not 0 < started["uncertainty_ns"] <= 2_000_000):
            raise ValueError("receiver did not admit the common timeline")
    if session is not None and session.on_started is not None:
        session.check()
        session.on_started({"schema": "ffw.host-group-started.v1", "event": "started",
                            "stream_id": session.stream_id, "epoch": 1,
                            "frames": frames, "anchor_ns": anchor,
                            "members": [{"id": member, "profile": profiles[member]}
                                        for member in receivers]})
    return anchor


def send_container(children, binary, source, info, receivers, peers, key, options, profiles,
                   *, session=None):
    if session is not None:
        session.check()
    routes = [f"{member}@{media[0]}:{media[1]}@{control[0]}:{control[1]}"
              for member, (media, control) in peers.items()]
    # A stalled sender must reach its terminal summary while healthy receivers
    # still have time to acknowledge END and release their captured output.
    sender_options = options.copy()
    sender_options[sender_options.index("--timeout-ms") + 1] = str(
        min(CHILD_TIMEOUT_MS, (info.frames * 1000 + RATE - 1) // RATE + 10_000))
    sender = children.spawn("sender", [str(binary), "--source-loopback-send", "--input", str(source),
                            "--codec", info.codec, "--peers", ",".join(routes), *sender_options])
    if session is not None:
        session.sender = sender
    children.command(sender, f"KEY {key.hex()}\n")
    ready = children.event(sender, "ready")
    control = endpoint(ready.get("control"))
    if ready.get("peer_ids") != list(peers) or any(control in pair for pair in peers.values()):
        raise ValueError("sender did not admit the provisioned group")
    anchor = start_timeline(children, receivers, control, info.frames, profiles, session=session)
    if session is not None:
        session.check()
    children.command(sender, f"GO {anchor}\n")
    sender["go_sent"] = True
    while (status := children.status(sender)) is None or sender["open"]:
        children.pump()
    if status.si_code == os.CLD_EXITED and status.si_status == 2:
        # The receiver can have authenticated earlier packets yet still be
        # missing the tail. Both an EOF credit event and its terminal peer
        # counters must account for all blocks before granting that member END.
        summary = children.event(sender, "summary")
        rows = summary.get("peers")
        if (summary.get("anchor_ns") != anchor or type(summary.get("published_frames")) is not int
                or not 0 <= summary["published_frames"] <= info.frames or not isinstance(rows, list)
                or any(not isinstance(row, dict) or type(row.get("peer")) is not int for row in rows)
                or sorted(row["peer"] for row in rows) != sorted(peers)):
            raise ValueError("invalid incomplete-sender group summary")
        views = {row["peer"]: row for row in rows}
        eligible = set()
        if summary["published_frames"] == info.frames:
            for event in sender["events"]:
                if event["event"] != "peer_drained" or event.get("peer_id") not in peers:
                    continue
                member = event["peer_id"]
                try:
                    require_peer_drained(event, member, info.frames, anchor)
                    require_peer_drained({**event, "peer": views[member]}, member, info.frames, anchor)
                except ValueError:
                    continue
                eligible.add(member)
        settle_partial(children, receivers, profiles, info.frames, anchor, source.parent, eligible,
                       {"reason": "compressed source group did not drain", "sender_exit": 2,
                        "published_frames": summary["published_frames"], "peers": views}, session=session)
        raise ValueError("compressed source group did not drain")
    children.completed(sender)
    sent = children.event(sender, "done")
    sender_views(sent, tuple(peers), info.frames, anchor)
    for member in peers:
        require_peer_drained(children.event(sender, "peer_drained", member), member, info.frames, anchor)
    return anchor


def check_prepared(children, member, receiver, frames):
    captured = children.event(receiver, "capture_state")
    blocks = (frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES
    expected = {"expected_frames": frames, "decided_blocks": blocks, "captured_frames": frames,
                "real_blocks": blocks, "muted_blocks": 0, "concealed_blocks": 0}
    if any(type(captured.get(k)) is not int or captured[k] != v for k, v in expected.items()):
        raise ValueError(f"member {member} did not prepare the complete source")


def check_completion(children, member, receiver, profile, frames):
    if profile == "prepared":
        final = good_receiver(children, receiver, member, frames)
        if final.get("finish_permitted") is not True or final.get("muted_blocks") != 0:
            raise ValueError(f"member {member} did not acknowledge the complete program")
    else:
        done = children.event(receiver, "done")
        children.completed(receiver)
        protected.validate_done(done, peer=member, board=profile, frames=frames)


def finish_receivers(children, receivers, frames, profiles, *, session=None):
    if session is not None:
        session.phase = "finishing"
        session.check()
    for member, receiver in receivers.items():
        if profiles[member] == "prepared":
            check_prepared(children, member, receiver, frames)
    for member, receiver in receivers.items():
        if session is not None:
            session.check()
            session.end_permitted.add(member)
        children.command(receiver, f"END {frames}\n")
    for member, receiver in receivers.items():
        check_completion(children, member, receiver, profiles[member], frames)
        if session is not None:
            session.completed_members.add(member)


def export_member(directory, staged, member, profile, frames, anchor, source_pcm_sha256=None, *,
                  checkpoint=None):
    name = f"member-{member}"
    capture, wav = directory / f"{name}.jsonl", staged / f"{name}.wav"
    if profile == "prepared":
        output = export_capture(capture, wav, frames=frames, anchor_ns=anchor, checkpoint=checkpoint)
        if source_pcm_sha256 is not None and output["pcm_sha256"] != source_pcm_sha256:
            raise ValueError("receiver samples differ from the source PCM")
    else:
        output = protected.export_capture(capture, wav, frames=frames, anchor_ns=anchor, board=profile)
    return {"file": wav.name, "profile": profile, **output}


def _member_pcm_hashes(counts, frames):
    """Admit only complete transformed-input expectations, never delivery alone."""
    result = {}
    for member, row in counts.items():
        digest = row.get("expected_pcm_sha256")
        if (type(row.get("mixed_frames")) is int and row["mixed_frames"] == frames
                and isinstance(digest, str) and len(digest) == 64
                and all(char in "0123456789abcdef" for char in digest)):
            result[member] = digest
    return result


def _observe_partial(children, receivers, errors, *, session=None):
    """Observe each terminal process independently before validating its output.

    All END/STOP decisions have already been sent. In particular, eligible
    members retain their whole completion window without an early STOP.
    """
    previous_deadline = children.deadline
    children.deadline = min(previous_deadline, time.monotonic() + 5.0)
    pending = {member for member in receivers if str(member) not in errors}
    try:
        while pending:
            if session is not None:
                session.check()
            for member in tuple(pending):
                receiver = receivers[member]
                try:
                    status = children.status(receiver)
                except (ValueError, OSError):
                    errors[str(member)] = "receiver_status_unavailable"
                    pending.remove(member)
                    continue
                if status is not None and receiver["open"] == 0:
                    # Existing completion validators now either succeed or fail
                    # immediately; none can block behind another member.
                    pending.remove(member)
            if not pending or time.monotonic() >= children.deadline:
                break
            try:
                children.pump()
            except (ValueError, OSError) as error:
                # The shared pump can fail on any producer. Do not attach its
                # diagnostic to the healthy member currently being recovered.
                # Include already failed members: another malformed line from
                # the same child must not poison the remaining pending peers.
                message = str(error)
                matched = False
                for member, receiver in receivers.items():
                    if message.startswith(receiver["name"] + " "):
                        errors.setdefault(str(member), "receiver_observation_failed")
                        pending.discard(member)
                        matched = True
                if not matched:
                    if time.monotonic() < children.deadline:
                        for member in pending:
                            errors[str(member)] = "receiver_observation_failed"
                        pending.clear()
                    break
        for member in pending:
            errors[str(member)] = "receiver_completion_deadline"
    finally:
        children.deadline = previous_deadline


def settle_partial(children, receivers, profiles, frames, anchor, directory, eligible,
                   diagnostic, source_pcm_sha256=None, *, session=None, member_pcm_sha256=None):
    """Settle only verified peers after a sender failure. The group still fails."""
    settled, errors, stopped = {}, {}, []
    # Issue each member's decision before waiting for any one process.
    # Even an unresponsive member cannot withhold END from healthy siblings.
    for member, receiver in receivers.items():
        if session is not None:
            session.check()
            if member in eligible:
                session.end_permitted.add(member)
        command = f"END {frames}\n" if member in eligible else "STOP\n"
        try:
            children.command(receiver, command)
        except (ValueError, OSError):
            errors[str(member)] = "control_request_failed"
    _observe_partial(children, receivers, errors, session=session)
    if eligible:
        staged, partial = directory / "partial-preparing", directory / "partial"
        staged.mkdir(mode=0o700)
        partial.mkdir(mode=0o700)
        candidates = {}
        for member in sorted(eligible):
            if str(member) in errors:
                continue
            profile = profiles[member]
            try:
                if profile == "prepared":
                    check_prepared(children, member, receivers[member], frames)
                check_completion(children, member, receivers[member], profile, frames)
                expected = source_pcm_sha256
                if member_pcm_sha256 is not None:
                    expected = member_pcm_sha256.get(member)
                    if expected is None:
                        raise ValueError("missing complete member PCM expectation")
                candidates[member] = export_member(directory, staged, member, profile, frames,
                                                   anchor, expected)
                if member_pcm_sha256 is not None:
                    candidates[member]["expected_pcm_sha256"] = expected
            except (ValueError, OSError) as error:
                errors[str(member)] = f"member completion failed: {error}"
    for member, receiver in receivers.items():
        if member not in eligible and str(member) not in errors:
            try:
                children.completed(receiver)
                if profiles[member] == "prepared":
                    done = children.event(receiver, "done")
                    if (done.get("finish_permitted") is not False or
                            type(done.get("peer_id")) is not int or done["peer_id"] != member):
                        raise ValueError("prepared receiver did not confirm cancellation")
                else:
                    protected.validate_stop(children.event(receiver, "stopped"), peer=member,
                                            board=profiles[member], frames=frames)
                stopped.append(member)
            except (ValueError, OSError):
                errors[str(member)] = "receiver_stop_incomplete"
    # Finish every interruptible observation before publishing any partial
    # capture. Once these renames begin, the preceding transport failure owns
    # the terminal result; a later signal cannot relabel it as cancellation.
    if session is not None:
        session.check()
    if eligible:
        hashes = {v["pcm_sha256"] for v in candidates.values() if v["profile"] == "prepared"}
        for member, result in candidates.items():
            if member_pcm_sha256 is None and result["profile"] == "prepared" and len(hashes) > 1:
                errors[str(member)] = "prepared_members_disagree"
                continue
            (staged / result["file"]).rename(partial / result["file"])
            settled[str(member)] = result
    if session is not None and session.group is not None:
        diagnostic = {**diagnostic, "group": session.group.metadata()}
    with (directory / "transport-failure.json").open("x", encoding="utf-8") as report:
        json.dump({**diagnostic, "anchor_ns": anchor, "frames": frames,
                   "source_pcm_sha256": source_pcm_sha256,
                   "settled_members": settled, "stopped_members": stopped, "member_errors": errors}, report, sort_keys=True)
        report.write("\n")


def _mix_details(plan):
    report = {"mix": plan.metadata(), "authentication": "per-member"}
    if isinstance(plan, LiveMix):
        report["mix_control"] = plan.receipt()
    return report


def send_pcm(children, clip, pipe, frames, peers, receivers, profiles, key, stream, directory, details,
             *, copies=1, service=None, complete_source=None, session=None, mix=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        anchor = start_timeline(children, receivers, sock.getsockname(), frames, profiles, session=session)
        # Includes the future anchor and final feedback, also for a full 1M-frame
        # protected run that lasts longer than the publisher's short-run default.
        timing = {"key": key, "stream": stream, "epoch": 1, "anchor_ns": anchor,
                  "timeout": frames / RATE + 6.0, "copies": copies, "service": service, "mix": mix}
        if session is not None and session.on_progress is not None:
            timing["on_progress"] = session.on_progress

        def reject_source(error):
            # Receiving all declared bytes cannot turn a failed or unterminated
            # decoder into an admitted source. No member can publish its capture.
            details.pop("source_pcm_sha256", None)
            diagnostic = {"reason": "decoded source did not complete", "source_failure": str(error),
                          "peers": details.get("transport", {})}
            if mix is not None:
                diagnostic.update(_mix_details(mix))
            settle_partial(children, receivers, profiles, frames, anchor, directory, set(),
                           diagnostic, session=session)

        try:
            if pipe is None:
                details["transport"] = publish(sock, clip, peers, **timing)
            else:
                digest, counts = publish_stream(sock, pipe, frames, peers, **timing)
                details.update(source_pcm_sha256=digest, transport=counts)
        except WaveTransferError as error:
            blocks = (frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES
            eligible = {member for member, counts in error.peers.items()
                        if counts["failure"] is None and counts["sent_frames"] == frames and
                        counts["sent_packets"] == counts["consumed_next"] == blocks and
                        counts["accepted_reports"] > 0}
            digest = clip.sha256 if clip is not None else getattr(error, "source_pcm_sha256", None)
            diagnostic = {"reason": str(error), "peers": error.peers}
            expected = None
            if mix is not None:
                expected = _member_pcm_hashes(error.peers, frames)
                eligible.intersection_update(expected)
                diagnostic.update(_mix_details(mix))
            if "playlist" in details:
                diagnostic["playlist"] = details["playlist"]
            if complete_source is not None:
                try:
                    diagnostic["decoder"] = complete_source()
                except DecoderError as source_error:
                    diagnostic["source_failure"] = str(source_error)
                    digest = None
            # Without all original samples, raw captures cannot be verified.
            settle_partial(children, receivers, profiles, frames, anchor, directory,
                           eligible if digest is not None else set(),
                           diagnostic, digest, session=session, member_pcm_sha256=expected)
            raise
        except DecoderError as error:
            reject_source(error)
            raise
        if complete_source is not None:
            try:
                details["decoder"] = complete_source()
            except DecoderError as error:
                reject_source(error)
                raise
    return anchor


def play(binary: Path, source: Path | None, members: int | None, directory: Path, *,
         cancellation=None, mix_control_fd=None, on_started=None, on_mix_applied=None,
         on_mix_rejected=None, on_progress=None, expected_catalog_sha256=None,
         target_anchor_ns=None, **options) -> dict:
    """Publish a finite group, observing admission only after every START ack.

    ``on_started`` receives the common timeline and fresh transport identity.
    It acknowledges receiver admission, not delivered samples or completion.
    For PCM publishing, ``on_progress`` observes advances in the smallest
    authenticated transport credit across all members, in attempt-relative
    frames. Credit may skip packets and precede playout. Keep callbacks brief.
    A prepared WAV segment can request an exact future target_anchor_ns.
    Missing that admission window fails the run without moving the timeline.
    An admitted catalog digest binds the bytes parsed before any receiver is
    provisioned; an earlier caller-side pathname check cannot replace it.
    """
    observers = (on_mix_applied, on_mix_rejected)
    if any(observer is not None and not callable(observer) for observer in observers):
        raise ValueError("mix observers must be callable")
    if mix_control_fd is None and any(observer is not None for observer in observers):
        raise ValueError("mix observers require a control pipe")
    if on_started is not None and not callable(on_started):
        raise ValueError("group started observer must be callable")
    if on_progress is not None and not callable(on_progress):
        raise ValueError("group progress observer must be callable")
    session = _RunControl(cancellation, on_started, on_progress, target_anchor_ns)
    try:
        with control_pipe(mix_control_fd, options.get("pcm_input")):
            return _play(binary, source, members, directory, session=session,
                         mix_control_fd=mix_control_fd, on_mix_applied=on_mix_applied,
                         on_mix_rejected=on_mix_rejected,
                         expected_catalog_sha256=expected_catalog_sha256, **options)
    except PlaybackCancelled as error:
        # Owned child and decoder contexts have retired their processes before
        # this record becomes visible. Cancellation never publishes audio.
        try:
            session.record_cancellation(error)
        except OSError:
            error.report = None
        raise
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        # A sibling can interrupt a program window before provision or after
        # every validated exit, while the capture is still being exported.
        # Neither phase enters the active receivers' STOP handler. Never infer
        # retirement from a missing report inside the child context.
        if session.target_anchor_ns is not None and (
                session.phase == "preparing" and not session.started_members
                or session.phase == "exporting" and session.started_members == session.completed_members):
            try:
                error.window_retirement = session.terminal_report(error)
            except OSError:
                error.window_retirement = None
        raise


def _play(binary: Path, source: Path | None, members: int | None, directory: Path, *, session,
         wav_start_frame=None, wav_frames=None, profiles=None, pcm_input=None, pcm_frames=None,
         pcm_copies=1, decode_frames=None, decode_start_frame=None, decoder_binary=None,
         playlist_path=None, mix_path=None, mix_control_fd=None, room_catalog=None, group_id=None,
         expected_source_sha256=None, expected_catalog_sha256=None, room_ids=None,
         rtp_path=None, rtp_rate=None, rtp_payload_type=None, program_mix=None,
         on_mix_applied=None, on_mix_rejected=None, program_export_checkpoint=None,
         program_before_launch=None) -> dict:
    group = None
    for callback in (program_export_checkpoint, program_before_launch):
        if callback is not None and (session.target_anchor_ns is None or not callable(callback)):
            raise ValueError("program checkpoint requires a program window")
    if expected_catalog_sha256 is not None and room_catalog is None:
        raise ValueError("an admitted catalog digest requires a room catalog")
    if room_catalog is not None or group_id is not None or room_ids is not None:
        if room_catalog is None or group_id is None or members is not None or profiles is not None:
            raise ValueError("--room-catalog and --group go together and supply the members and profiles")
        group = read_group(room_catalog, group_id, expected_sha256=expected_catalog_sha256, room_ids=room_ids)
        by_member = {room.id: room.profile for room in group.rooms}
    else:
        if members is None:
            members = len(profiles) if profiles is not None else 2
        if type(members) is not int or not 1 <= members <= 8:
            raise ValueError("member count must be between 1 and 8")
        selected = tuple(profiles) if profiles is not None else ("prepared",) * members
        if len(selected) != members or any(p not in {"prepared", *protected.BOARD_CHANNELS} for p in selected):
            raise ValueError("select one profile per member from prepared, play1, play5")
        by_member = dict(enumerate(selected, 1))
    session.group = group
    session.profiles = by_member
    session.check()
    if sum(value is not None for value in (source, pcm_input, playlist_path, rtp_path)) != 1:
        raise ValueError("choose a source file, PCM pipe, RTP capture or playlist")
    if rtp_path is None and (rtp_rate is not None or rtp_payload_type is not None):
        raise ValueError("RTP profile options require --rtp-l16")
    if rtp_path is not None and (wav_start_frame is not None or wav_frames is not None):
        raise ValueError("RTP captures supply a complete packet timeline")
    if playlist_path is not None and any(value is not None for value in (
            wav_start_frame, wav_frames, pcm_frames, decode_frames, decode_start_frame)):
        raise ValueError("a playlist declares its own track ranges; no WAV, PCM or decode range flags")
    if pcm_input is not None and (type(pcm_frames) is not int or
                                  wav_frames is not None or wav_start_frame is not None):
        raise ValueError("a PCM pipe requires --pcm-frames and accepts no WAV range")
    if pcm_input is None and pcm_frames is not None:
        raise ValueError("--pcm-frames requires --pcm-stdin")
    convert_rtp = rtp_path is not None and rtp_rate == 44_100
    decoded = decode_frames is not None
    if decoded:
        if (source is None or pcm_input is not None or wav_start_frame is not None
                or wav_frames is not None):
            raise ValueError("--decode-frames requires a source file and accepts no WAV range or PCM pipe")
        if type(decode_frames) is not int or not 1 <= decode_frames <= MAX_FRAMES:
            raise ValueError("decoded frame count outside receiver limit")
        if decode_start_frame is None:
            decode_start_frame = 0
        if (type(decode_start_frame) is not int or decode_start_frame < 0
                or decode_start_frame > (1 << 63) - 1 - decode_frames):
            raise ValueError("decoded source start outside supported range")
    elif decode_start_frame is not None or (decoder_binary is not None and playlist_path is None and not convert_rtp):
        raise ValueError("--decode-start-frame requires --decode-frames; --decoder-binary requires decoding or a playlist")
    if type(pcm_copies) is not int or pcm_copies not in (1, 2):
        raise ValueError("PCM delivery requires one or two copies")
    if pcm_copies == 2 and any(profile != "prepared" for profile in by_member.values()):
        # Protected render summaries currently combine benign replay refusals
        # with other ingress failures. Preserve their strict acceptance gate.
        raise ValueError("--pcm-copies 2 requires prepared receivers")
    wave_input = not decoded and source is not None and (source.suffix.lower() in {".wav", ".wave"} or
                  wav_start_frame is not None or wav_frames is not None)
    if expected_source_sha256 is not None and not wave_input:
        raise ValueError("an admitted source digest requires WAV input")
    pcm_source = wave_input or decoded or any(value is not None for value in (pcm_input, playlist_path, rtp_path))
    if session.target_anchor_ns is not None and (
            type(session.target_anchor_ns) is not int or not wave_input
            or set(by_member.values()) != {"prepared"}):
        raise ValueError("a fixed anchor requires prepared WAV receivers")
    if not pcm_source and session.on_progress is not None:
        raise ValueError("progress observation requires a PCM source")
    if not pcm_source and (mix_path is not None or mix_control_fd is not None):
        raise ValueError("--mix requires PCM input; use --decode-frames for a compressed source")
    if not pcm_source and pcm_copies != 1:
        raise ValueError("--pcm-copies requires a WAV source, --rtp-l16, --decode-frames, --pcm-stdin or --playlist")
    if playlist_path is not None:
        specification = playlist.read_manifest(playlist_path)
        # Reject a playlist that cannot fit every selected receiver before any
        # decoder is launched or private run directory is created.
        validate_session(specification.frames, time.time_ns() + 2_000_000_000, by_member)
    if rtp_path is not None:
        rtp_clip, rtp_clock = read_l16(rtp_path, rate=rtp_rate, payload_type=rtp_payload_type,
                                       checkpoint=session.check)
        rtp_frames = (rtp_clip.frames * RATE + rtp_rate - 1) // rtp_rate
        validate_session(rtp_frames, time.time_ns() + 2_000_000_000, by_member)
    binary = binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("expected an executable franken-speaker binary")
    directory = directory.absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    session.directory = directory
    session.check()
    clip = None
    if playlist_path is not None:
        session.frames = specification.frames
        prepared = playlist.prepare(specification, directory,
                                    executable="ffmpeg" if decoder_binary is None else decoder_binary,
                                    checkpoint=session.check)
        clip = prepared.clip
        frames = clip.frames
        details = {"codec": "pcm-s16le", "input": "playlist", "source_pcm_sha256": clip.sha256,
                   "playlist": prepared.metadata()}
    elif rtp_path is not None:
        frames = rtp_frames
        details = {"codec": "pcm-s16le", "input": "rtpdump-l16", "rtp": rtp_clock}
        if convert_rtp:
            owned = directory / "capture-input.wav"
            rtp_clock["conversion_input_sha256"] = stage_rate_conversion(owned, rtp_clip, rtp_rate)
            rtp_clock["native_pcm_sha256"] = rtp_clip.sha256
        else:
            clip = rtp_clip
            details["source_pcm_sha256"] = clip.sha256
    elif pcm_input is not None:
        frames = pcm_frames
        details = {"codec": "pcm-s16le", "input": "stdin"}
    elif decoded:
        owned = directory / "source.container"
        snapshot(source, owned, checkpoint=session.check)
        frames = decode_frames
        with owned.open("rb") as handle:
            source_digest = hashlib.file_digest(handle, "sha256").hexdigest()
        details = {"codec": "pcm-s16le", "input": "managed-decoder", "source_sha256": source_digest}
    elif wave_input:
        clip = read_wave(source, start_frame=0 if wav_start_frame is None else wav_start_frame,
                         frame_count=wav_frames, expected_sha256=expected_source_sha256)
        frames = clip.frames
        details = {"codec": "pcm-s16le", "source_pcm_sha256": clip.sha256,
                   "source_start_frame": clip.start_frame, "source_frames": clip.source_frames}
    else:
        owned = directory / "source.container"
        snapshot(source, owned, checkpoint=session.check)
        info = inspect_source(owned)
        frames = info.frames
        details = {"codec": info.codec, "source_sha256": info.sha256}
    validate_session(frames, time.time_ns() + 2_000_000_000, by_member)
    session.frames = frames
    session.check()
    if group is not None:
        details["group"] = group.metadata()
    ids = tuple(by_member)
    plan = None if mix_path is None else read_plan(mix_path, members=ids, frames=frames)
    if program_mix is not None:
        if (session.target_anchor_ns is None or plan is not None or mix_control_fd is not None
                or type(program_mix) not in (MixPlan, ProgramLiveWindow)
                or program_mix.members != tuple(sorted(ids))
                or program_mix.frames != frames):
            raise ValueError("program mix does not match the prepared receiver window")
        plan = program_mix
    if mix_control_fd is not None:
        plan = LiveMix(mix_control_fd, plan, ids, frames,
                       on_applied=on_mix_applied, on_rejected=on_mix_rejected)
    stream = secrets.randbelow(2**64 - 1) + 1
    session.stream_id = stream
    key = (secrets.token_bytes(32) if plan is None else
           {member: secrets.token_bytes(32) for member in ids})
    if plan is not None and len(set(key.values())) != len(ids):
        raise ValueError("distinct room authentication keys could not be provisioned")
    options = ["--timeout-ms", str(CHILD_TIMEOUT_MS), "--stream-id", str(stream), "--epoch", "1"]
    with session.children(directory) as children:
        peers, receivers = provision_receivers(children, binary, by_member, directory, key, options,
                                              session=session, before_launch=program_before_launch)
        if decoded or convert_rtp:
            expected = rtp_clock["conversion_input_sha256"] if convert_rtp else details["source_sha256"]
            with DecodedSource(owned, frames=frames, start_frame=0 if convert_rtp else decode_start_frame,
                               executable="ffmpeg" if decoder_binary is None else decoder_binary,
                               checkpoint=session.check, expected_sha256=expected) as decoder:
                anchor = send_pcm(children, None, decoder.pipe, frames, peers, receivers, by_member,
                                  key, stream, directory, details, copies=pcm_copies,
                                  service=decoder.service, complete_source=decoder.finish, session=session, mix=plan)
        elif pcm_input is not None or clip is not None:
            anchor = send_pcm(children, clip, pcm_input, frames, peers, receivers, by_member,
                              key, stream, directory, details, copies=pcm_copies,
                              service=session.check, session=session, mix=plan)
        else:
            anchor = send_container(children, binary, owned, info, receivers, peers, key, options, by_member,
                                    session=session)
        finish_receivers(children, receivers, frames, by_member, session=session)
    session.phase = "exporting"
    session.check()
    if "source_sha256" in details:
        with owned.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != details["source_sha256"]:
                raise ValueError("owned input changed during playback")

    # A whole group becomes visible together. Failed runs retain private
    # diagnostics and partial staging data but never publish a completed group.
    staged = directory / "preparing"
    staged.mkdir(mode=0o700)
    outputs = {}
    expected = None if plan is None else _member_pcm_hashes(details["transport"], frames)
    if expected is not None and set(expected) != set(by_member):
        raise ValueError("missing complete per-member PCM expectations")
    for member, profile in by_member.items():
        session.check()
        digest = details.get("source_pcm_sha256") if expected is None else expected[member]
        outputs[f"member-{member}"] = export_member(directory, staged, member, profile, frames, anchor,
                                                    digest, checkpoint=program_export_checkpoint)
        if expected is not None:
            outputs[f"member-{member}"]["expected_pcm_sha256"] = expected[member]
    prepared_hashes = {row["pcm_sha256"] for row in outputs.values() if row["profile"] == "prepared"}
    if plan is None and len(prepared_hashes) > 1:
        raise ValueError("group members prepared different samples")
    if plan is not None:
        details.update(_mix_details(plan))
    result = {"schema": "ffw.host-group.v1", **details, "frames": frames, "anchor_ns": anchor, "members": outputs}
    with (staged / "session.json").open("x", encoding="utf-8") as out:
        json.dump(result, out, sort_keys=True)
        out.write("\n")
    session.check()
    staged.rename(directory / "audio")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", type=Path, help="finite MP3, Ogg Vorbis, or PCM WAV")
    inputs.add_argument("--pcm-stdin", action="store_true", help="stream headerless 48 kHz stereo S16LE from a pipe")
    inputs.add_argument("--playlist", type=Path, help="local JSON playlist of exact excerpts on one gapless timeline")
    inputs.add_argument("--rtp-l16", type=Path, help="finite offline rtpdump with stereo L16 media")
    parser.add_argument("--rtp-rate", type=int, help="negotiated RTP L16 sample rate")
    parser.add_argument("--rtp-payload-type", type=int, help="negotiated RTP L16 payload type")
    parser.add_argument("--pcm-frames", type=int, help="exact finite frame horizon for --pcm-stdin")
    parser.add_argument("--decode-frames", type=int,
                        help="decode this exact number of 48 kHz stereo frames from a local file with FFmpeg")
    parser.add_argument("--decode-start-frame", type=int,
                        help="first frame after conversion to 48 kHz stereo (default zero)")
    parser.add_argument("--decoder-binary", type=Path, help="explicit FFmpeg executable (default ffmpeg on PATH)")
    parser.add_argument("--pcm-copies", type=int, choices=(1, 2), default=1,
                        help="one PCM packet or two identical copies spaced 10 ms apart")
    parser.add_argument("--mix", type=Path,
                        help="bounded JSON plan for sample-timed master/room gain, mute and channel routing")
    parser.add_argument("--mix-control-fd", type=int,
                        help="inherited local pipe carrying live master/room gain and mute JSON lines")
    parser.add_argument("--room-catalog", type=Path, help="local catalog of stable rooms and groups")
    parser.add_argument("--group", help="group ID to select from --room-catalog")
    parser.add_argument("--members", type=int, help="number of receivers (default two, or profile count)")
    parser.add_argument("--profiles", help="one comma-separated profile per member: prepared, play1, play5")
    parser.add_argument("--output-dir", required=True, type=Path, help="new private run directory")
    parser.add_argument("--wav-start-frame", type=int, help="first stereo frame of a PCM WAV excerpt")
    parser.add_argument("--wav-frames", type=int, help="number of stereo frames in the WAV excerpt")
    args = parser.parse_args(argv)
    try:
        profiles = args.profiles.split(",") if args.profiles is not None else None
        with Cancellation() as cancellation:
            result = play(args.binary, args.input, args.members, args.output_dir, profiles=profiles,
                          room_catalog=args.room_catalog, group_id=args.group,
                          wav_start_frame=args.wav_start_frame, wav_frames=args.wav_frames,
                          pcm_input=sys.stdin.buffer if args.pcm_stdin else None, pcm_frames=args.pcm_frames,
                          pcm_copies=args.pcm_copies, decode_frames=args.decode_frames,
                          decode_start_frame=args.decode_start_frame, decoder_binary=args.decoder_binary,
                          rtp_path=args.rtp_l16, rtp_rate=args.rtp_rate, rtp_payload_type=args.rtp_payload_type,
                          playlist_path=args.playlist, mix_path=args.mix, mix_control_fd=args.mix_control_fd,
                          cancellation=cancellation)
    except PlaybackCancelled as error:
        report = getattr(error, "report", None)
        detail = ("stop confirmed" if report and report["stop_confirmed"] else
                  "stop confirmation incomplete; inspect retained diagnostics")
        print(f"group playback cancelled: {detail}", file=sys.stderr)
        return 128 + error.signum
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"group playback failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
