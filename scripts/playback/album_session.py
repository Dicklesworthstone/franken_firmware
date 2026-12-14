"""Interactive continuous albums under the existing local session protocol."""
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import signal
import subprocess
import sys
import time
from threading import Event, Thread

from album import prepare_album
import album_checkpoint
from album_evidence import RunEvidence
from album_groups import AlbumGroups
from album_recovery import retryable_failure
from album_view import PreparedAlbum
from cancellation import Cancellation, PlaybackCancelled
import continuous
from live_mix import control_pipe
from mix import SCHEMA as MIX_SCHEMA, parse_program_plan, read_program_plan
from program_control import ProgramControl
from program_output import ProgramGroup
import session
from session_groups import SessionGroupError, _read_catalog
from session_mix import SessionMix, SessionMixError
from session_queue import QueueError
from session_recovery import RecoveryBudget, recovery_limit
from session_sources import PreparedTrack


MAX_SEQUENCE = (1 << 53) - 1
MAX_RESULTS = 128
MAX_ATTEMPTS = 256
_FIELDS = {
    "play": set(), "resume": set(), "pause": set(), "halt": set(), "stop": set(),
    "status": set(), "result": {"result_seq"}, "programs": {"offset", "queue_revision"},
    "seek": {"frame"}, "seek_queue": {"frame", "queue_revision"},
    "seek_program": {"frame", "program", "queue_revision"},
    "select_program": {"program", "queue_revision"},
    "next": set(), "previous": set(), "next_program": {"queue_revision"},
    "previous_program": {"queue_revision"},
    "mix": {"ramp_frames", "master", "members", "active_rooms"},
    "group": {"group_id", "rooms"},
}


class _Stop:
    def __init__(self):
        self.event = Event()

    def check(self):
        if self.event.is_set():
            raise PlaybackCancelled(signal.SIGTERM)


@dataclass
class _Job:
    number: int
    start: int
    directory: Path
    reader: int
    initial_mix: dict
    stop: _Stop = field(default_factory=_Stop)
    notices: Queue = field(default_factory=lambda: Queue(maxsize=32))
    evidence: object = None
    result: object = None
    error: object = None
    thread: object = None
    announced: bool = False


class AlbumSession:
    """One command owner, with independent cancellation for two media workers."""

    def __init__(self, binary, directory, album, members, room_group, mixer, commands, events, signals,
                 *, start_frame=0, pcm_copies=1, groups=None, restored_state=None,
                 recover_attempts=0, clock=time.monotonic):
        self.binary, self.directory, self.album = Path(binary), Path(directory), album
        mapping = album.playlist
        if mapping.get("first_song", 1) != 1 or mapping.get("first_song_offset_frames", 0) != 0:
            raise session.SessionError("complete_album_required")
        self.members, self.room_group, self.mixer = tuple(sorted(members)), room_group, mixer
        self.groups, self.pending_group = groups, None
        self.commands, self.events, self.signals = commands, events, signals
        self.pcm_copies = pcm_copies
        self.recovery = RecoveryBudget(recover_attempts, clock=clock)
        self.cursor = start_frame
        self.current_program = album.song_at(start_frame)[0]
        self.revision = 1
        self.state, self.done, self.exit_code = "paused", False, 0
        self.sequence = self.attempt = self.failure_count = 0
        self.last_failure = None
        self.results = OrderedDict()
        self.job = self.mix_context = self.transition = self.start_command = None
        self.credit = self.verified = 0
        self.output_stop_confirmed = True
        self.input_closed = False
        self.previous_exit_code = None
        if restored_state is not None:
            # The checkpoint reader has validated this complete selection.
            # Restore intent only: attempts, sequences, pending commands and
            # live output authority all belong to this new paused owner.
            self.cursor = restored_state["cursor"]
            self.current_program = restored_state["current_program"]
            history = restored_state["history"]
            self.failure_count = history["failure_count"]
            self.last_failure = deepcopy(history["last_failure"])
            self.previous_exit_code = history["exit_code"]

    def _song(self, frame):
        song, _ = self.album.song_at(frame)
        if song != self.current_program:
            self.current_program, self.revision = song, self.revision + 1

    def position(self):
        frame = self.cursor if self.state in {"paused", "ended", "stopped"} else None
        song = self.current_program
        mapping = self.album.playlist["programs"][song - 1]
        offset = None if frame is None else frame - mapping["start_frame"]
        return {"mode": "album", "state": self.state, "repeat": "off",
                "program": song, "track": song - 1, "entry": song, "queue_index": song - 1,
                "queue_revision": self.revision, "frame": offset, "program_frame": offset,
                "program_frames": mapping["frames"], "queue_frame": frame,
                "queue_frames": self.album.frames,
                "group_id": None if self.room_group is None else self.room_group.selection.id,
                "resume_available": self.state in {"paused", "ended"} and frame is not None}

    def snapshot(self):
        transport = None
        if self.job is not None:
            transport = {"basis": "transport_credit", "attempt_start_frame": self.job.start,
                         "attempt_frames": self.album.frames - self.job.start,
                         "credit_frames": self.credit, "verified_frames": self.verified}
        result = {**self.position(), "attempt": self.attempt, "sequence": self.sequence,
                  "done": self.done, "exit_code": self.exit_code, "sources": self.album.song_count,
                  "mix": self.mixer.metadata(), "transport": transport,
                  "failure_count": self.failure_count, "last_failure": self.last_failure,
                  "previous_exit_code": self.previous_exit_code,
                  "recovery": self.recovery.metadata(),
                  "source_import": None, "capabilities": sorted(_FIELDS)}
        if self.room_group is not None:
            selected = self.room_group.selection
            result["group"] = {"id": selected.id, "label": selected.label,
                               "members": [{"id": room.id, "profile": room.profile}
                                           for room in selected.rooms]}
        return deepcopy(result)

    def _emit(self, event, **fields):
        self.events.emit({"event": event, **fields})

    def _reply(self, event, command, **fields):
        record = {"event": event, "seq": command.get("seq"), "command": command.get("command"),
                  **self.position(), **fields}
        if command.get("seq") in self.results:
            self.results[command["seq"]]["response"] = deepcopy(record)
            self.results.move_to_end(command["seq"])
        self.events.emit(record)

    def _result(self, sequence):
        row = self.results.get(sequence)
        if row is None:
            return None
        return {k: deepcopy(v) for k, v in row["response"].items() if k != "result"}

    def program_page(self, offset=0, queue_revision=None):
        if type(offset) is not int or not 0 <= offset < 128 or offset % 4:
            raise QueueError("invalid_program_offset")
        if offset and queue_revision is None:
            raise QueueError("program_revision_required")
        if queue_revision is not None and (type(queue_revision) is not int or queue_revision != self.revision):
            raise QueueError("queue_revision_mismatch")
        songs = self.album.playlist["programs"]
        rows = [{"program": i + 1, "source_program": i + 1, "entries": [i + 1], "tracks": [i],
                 "frames": s["frames"], "queue_start_frame": s["start_frame"],
                 "queue_end_frame": s["start_frame"] + s["frames"]}
                for i, s in enumerate(songs) if offset <= i < offset + 4]
        return {"mode": "album", "queue_revision": self.revision, "current_program": self.current_program,
                "offset": offset, "next_offset": offset + 4 if offset + 4 < len(songs) else None,
                "programs": rows}

    def catalog_page(self, offset=0):
        if self.groups is None:
            raise SessionGroupError("group_catalog_required")
        return self.groups.catalog_page(offset)

    def _select_group(self, selection):
        # Stage the retained mix before changing the catalog selection. Failure
        # of either admission leaves the previous group and room targets intact.
        if self.job is not None or self.mix_context is not None:
            raise SessionGroupError("group_transition_still_active")
        mixer = SessionMix.restore_state(self.mixer.export_state())
        mixer.select_members(selection.member_ids)
        replacement = self.groups.commit(selection)
        self.mixer, self.room_group = mixer, replacement
        self.members = replacement.member_ids

    def _group(self, command):
        if self.groups is None:
            raise SessionGroupError("group_catalog_required")
        if "rooms" in command and type(command["rooms"]) is not list:
            raise SessionGroupError("invalid_group_rooms")
        selection = self.groups.prepare(command.get("group_id"), command.get("rooms"))
        if self.groups.is_current(selection):
            self._reply("completed", command, effect="group_unchanged")
        elif self.job is None:
            self._select_group(selection)
            self.cancel_recovery("playback_command", command)
            self.state = "paused"
            self._reply("completed", command, effect="group_selected", stop_confirmed=True,
                        outcome="paused" if self.cursor is not None else "position_unknown")
        else:
            self.cancel_recovery("playback_command", command)
            self._reply("accepted", command, target_group_id=selection.group_id)
            self.pending_group = selection
            self.transition = (command, None, True)
            self.job.stop.event.set()

    def _admit(self, command):
        if (type(command) is not dict or type(command.get("seq")) is not int
                or not 1 <= command["seq"] <= MAX_SEQUENCE or type(command.get("command")) is not str
                or command["command"] not in _FIELDS
                or not command.keys() <= _FIELDS[command["command"]] | {"command", "seq"}):
            self._emit("rejected", seq=command.get("seq") if type(command) is dict else None,
                       reason="invalid_album_command")
            return False
        fingerprint = hashlib.sha256(json.dumps(command, sort_keys=True).encode()).hexdigest()
        seq = command["seq"]
        if seq in self.results:
            saved = self.results[seq]
            if fingerprint == saved["fingerprint"]:
                self.events.emit({**saved["response"], "replayed": True})
            else:
                self._emit("rejected", seq=seq, reason="sequence_conflict")
            return False
        if seq <= self.sequence:
            self._emit("rejected", seq=seq, reason="stale_sequence")
            return False
        self.sequence = seq
        self.results[seq] = {"fingerprint": fingerprint, "response": {"event": "accepted", "seq": seq,
                                                                     "command": command["command"]}}
        while len(self.results) > MAX_RESULTS:
            oldest = next((key for key, row in self.results.items()
                           if row["response"]["event"] in {"completed", "rejected"}), None)
            if oldest is None:
                raise session.SessionError("pending_result_limit")
            del self.results[oldest]
        return True

    def _target(self, command):
        kind = command["command"]
        revision = command.get("queue_revision", self.revision)
        if type(revision) is not int or revision != self.revision:
            raise QueueError("queue_revision_mismatch")
        if kind == "seek_queue":
            target = command.get("frame")
        elif kind in {"next", "next_program", "previous", "previous_program"}:
            number = self.current_program + (1 if kind.startswith("next") else -1)
            target = self.album.locate_song(number)
        elif kind in {"select_program", "seek_program", "seek"}:
            number = command.get("program", self.current_program)
            if kind == "select_program" and "program" not in command:
                raise ValueError("missing_program")
            target = self.album.locate_song(number, command.get("frame", 0))
            if kind in {"seek", "seek_program"} and "frame" not in command:
                raise ValueError("missing_frame")
        elif kind == "halt":
            target = self.album.locate_song(self.current_program)
        else:
            target = self.cursor
        if type(target) is not int or not 0 <= target <= self.album.frames:
            raise ValueError("invalid_album_position")
        return target

    def poll(self):
        try:
            command = self.commands.read()
        except session.SessionError as error:
            self._emit("rejected", reason=error.code, seq=None)
            return True
        if command is None:
            # The line decoder can retire an oversized record without yielding
            # a command. A complete following pause still owns this turn.
            return b"\n" in getattr(self.commands, "buffer", b"")
        if command is session.EOF:
            self.input_closed = True
            self._stop_owner({"command": "eof"})
            return True
        requested = self._result(command.get("result_seq")) if (
            type(command) is dict and type(command.get("result_seq")) is int) else None
        if not self._admit(command):
            return True
        kind = command["command"]
        try:
            if kind == "result":
                if requested is None:
                    raise ValueError("result_unavailable")
                self._reply("completed", command, result=requested)
            elif kind == "status":
                self._reply("completed", command, **self.snapshot())
            elif kind == "programs":
                page = self.program_page(command.get("offset", 0), command.get("queue_revision"))
                self._reply("completed", command, **page)
            elif kind == "stop":
                self._reply("accepted", command)
                self._stop_owner(command)
            elif self.transition is not None:
                raise ValueError("transition_pending")
            elif kind == "group":
                self._group(command)
            elif kind == "mix":
                record = self.mixer.normalize(command)
                if self.job is None:
                    self.mixer.update(record)
                    self._reply("completed", command, effect="stored_for_next_start")
                else:
                    self.mixer.queue(command["seq"], record)
                    self._reply("accepted", command)
            elif kind in {"play", "resume"}:
                if self.job is not None:
                    raise ValueError("already_playing")
                if self.cursor is None:
                    raise ValueError("resume_position_unknown")
                self.cancel_recovery("playback_command", command)
                start = 0 if self.cursor == self.album.frames else self.cursor
                self._reply("accepted", command)
                self._start(command, start_frame=start)
            elif kind == "pause":
                self.cancel_recovery("playback_command", command)
                if self.job is None:
                    self._reply("completed", command, stop_confirmed=True)
                else:
                    self._reply("accepted", command)
                    self.transition = (command, None, False)
                    self.job.stop.event.set()
            else:
                target = self._target(command)
                self.cancel_recovery("playback_command", command)
                self._reply("accepted", command, target_queue_frame=target)
                if self.job is None:
                    self.cursor, self.state = target, "paused"
                    self._song(target)
                    self._reply("completed", command, stop_confirmed=True)
                else:
                    self.transition = (command, target, kind != "halt")
                    self.job.stop.event.set()
        except (ValueError, SessionMixError, QueueError) as error:
            self._reply("rejected", command, reason=getattr(error, "code", str(error)))
        return True

    def _work(self, job):
        try:
            job.directory.mkdir(mode=0o700)
            view = self.album.select(job.directory, start_frame=job.start, checkpoint=job.stop.check)
            job.evidence = RunEvidence(view.tracks, self.members)
            plan = parse_program_plan(job.initial_mix, members=self.members, frames=view.frames)
            with control_pipe(job.reader, None):
                control = ProgramControl(job.reader, plan, self.members, view.frames,
                                         on_applied=lambda row: job.notices.put_nowait(("applied", row)),
                                         on_rejected=lambda row: job.notices.put_nowait(("rejected", row)))
                job.result = continuous.schedule(
                    self.binary, job.directory, view.tracks, len(self.members), job.stop,
                    mix=control, playlist=view.playlist, room_group=self.room_group, album=True,
                    pcm_copies=self.pcm_copies, progress=job.evidence, attempt=job.evidence)
        except BaseException as error:
            job.error = error

    def _start(self, command, *, start_frame=None):
        if self.attempt >= MAX_ATTEMPTS:
            raise session.SessionError("attempt_limit")
        start = self.cursor if start_frame is None else start_frame
        self.attempt += 1
        context = self.mixer.attempt(self.directory, self.attempt, self.album.frames - start)
        entered = False
        try:
            config = context.__enter__()
            entered = True
            job = _Job(self.attempt, start, self.directory / f"attempt-{self.attempt:04}",
                       config["mix_control_fd"], self.mixer.metadata())
            job.thread = Thread(target=self._work, args=(job,), name="album-playback")
            job.thread.start()
        except (OSError, ValueError, RuntimeError):
            if entered:
                context.__exit__(None, None, None)
            raise session.SessionError("album_start_unavailable") from None
        # Publish ownership only after the worker has started. Failed setup
        # burns an attempt number but cannot leave a phantom active receiver.
        # An end-of-album rewind is committed with that ownership, so rejected
        # setup preserves a coherent stopped song/cursor for checkpointing.
        self.mix_context, self.job = context, job
        self.cursor = start
        self._song(self.cursor)
        self.state = "starting"
        self.credit = self.verified = 0
        self.output_stop_confirmed = False
        self.start_command = command

    def _notices(self, job):
        for _ in range(32):
            try:
                kind, row = job.notices.get_nowait()
            except Empty:
                break
            if kind == "applied":
                seq, frame, ramp = self.mixer.applied(row)
                self._reply("completed", {"command": "mix", "seq": seq}, effect="source_mix",
                            attempt=job.number, applied_frame=job.start + frame, ramp_frames=ramp)
            else:
                seq, reason = self.mixer.rejected(row)
                self._reply("rejected", {"command": "mix", "seq": seq}, reason=reason)

    def service_job(self):
        job = self.job
        if job is None:
            return
        if job.evidence is not None:
            view = job.evidence.snapshot()
            self.credit, self.verified = view["credit_frames"], view["verified_frames"]
            self._song(min(self.album.frames, job.start + self.credit))
            if view["started"] is not None and not job.announced:
                job.announced = True
                self.state = "playing"
                self._emit("started", attempt=job.number, queue_start_frame=job.start,
                           **{k: v for k, v in view["started"].items() if k not in {"event", "schema"}})
                if self.start_command is not None:
                    details = ({"effect": "group_selected", "stop_confirmed": True}
                               if self.start_command["command"] == "group" else {})
                    self._reply("completed", self.start_command, attempt=job.number, **details)
                    self.start_command = None
        self._notices(job)
        if job.thread.is_alive():
            return
        job.thread.join()
        self._notices(job)
        retired = ({"stop_confirmed": True, "source_frame": 0, "reason": "not_started"}
                   if job.evidence is None else job.evidence.retirement())
        # An accepted mute or attenuation still in flight must prevent replay
        # at its old gain. Capture this before unfinished() clears that intent.
        retry = retryable_failure(
            job.error, retired, remaining_frames=self.album.frames - job.start,
            announced=job.announced,
            pending_intent=(self.transition is not None or self.start_command is not None
                            or self.pending_group is not None),
            pending_mix=bool(self.mixer.pending))
        self.output_stop_confirmed = retired["stop_confirmed"]
        for seq in self.mixer.unfinished():
            self._reply("rejected", {"seq": seq, "command": "mix"}, reason="mix_not_applied",
                        stop_confirmed=self.output_stop_confirmed)
        self.mix_context.__exit__(None, None, None)
        self.mix_context = self.job = None
        if self.start_command is not None:
            if isinstance(job.error, PlaybackCancelled) and self.output_stop_confirmed:
                self._reply("completed", self.start_command, outcome="interrupted", stop_confirmed=True)
            else:
                reason = ("stop_unconfirmed" if not self.output_stop_confirmed else
                          getattr(job.error, "code", "playback_start_failed"))
                self._reply("rejected", self.start_command, reason=reason,
                            stop_confirmed=self.output_stop_confirmed)
            self.start_command = None
        if not self.output_stop_confirmed:
            self.cancel_recovery("session_failed")
            self.state, self.done, self.exit_code = "failed", True, 1
            if self.transition is not None:
                self._reply("rejected", self.transition[0], reason="stop_unconfirmed", stop_confirmed=False)
            self._emit("failed", reason="stop_unconfirmed", stop_confirmed=False)
            return
        cursor = retired["source_frame"]
        self.cursor = None if cursor is None else job.start + cursor
        self.state = "paused"
        if self.cursor is not None:
            self._song(self.cursor)
        if self.transition is not None:
            if job.error is not None and not isinstance(job.error, PlaybackCancelled):
                self._failure(job.error, job.number)
            command, target, play = self.transition
            self.transition = None
            if command["command"] in {"stop", "eof", "signal"}:
                self._finish(command)
            else:
                details = {}
                if command["command"] == "group":
                    selection, self.pending_group = self.pending_group, None
                    try:
                        self._select_group(selection)
                    except (SessionGroupError, SessionMixError) as error:
                        self._reply("rejected", command, reason=error.code, stop_confirmed=True)
                        return
                    details["effect"] = "group_selected"
                if target is not None:
                    self.cursor = target
                    self._song(target)
                if play and self.cursor is not None and self.cursor != self.album.frames:
                    try:
                        self._start(command)
                    except session.SessionError as error:
                        self._reply("rejected", command, reason=error.code, stop_confirmed=True)
                else:
                    self._reply("completed", command, stop_confirmed=True,
                                outcome="paused" if self.cursor is not None else "position_unknown",
                                **details)
        elif job.error is None:
            self.cursor, self.state = self.album.frames, "ended"
            self._song(self.cursor)
            self._emit("queue_ended", attempt=job.number, **self.position())
        else:
            self._failure(job.error, job.number)
            if retry and self.attempt < MAX_ATTEMPTS and self.recovery.schedule(self.recovery_selection()):
                pending = self.recovery.pending
                self._emit("recovery_scheduled", retry=pending.retry, delay_ms=pending.delay_ms,
                           recovery=self.recovery.metadata(), **self.position())

    def _failure(self, error, attempt):
        self.failure_count = min(MAX_SEQUENCE, self.failure_count + 1)
        if self.exit_code not in {130, 143}:
            self.exit_code = 1
        reason = getattr(error, "code", "playback_failed")
        if type(reason) is not str or re.fullmatch(r"[a-z][a-z0-9_]{0,63}", reason) is None:
            reason = "playback_failed"
        self.last_failure = {"reason": reason, "attempt": attempt}
        self._emit("playback_failed", reason=reason, recoverable=True, stop_confirmed=True,
                   attempt=attempt, failure_count=self.failure_count, **self.position())

    def recovery_selection(self):
        """A retry belongs to the exact stopped source, cursor and room group."""
        selected = self.room_group
        return (self.album, self.cursor, None if selected is None else selected.selection.id,
                None if selected is None else selected.digest, self.members)

    def cancel_recovery(self, reason, command=None):
        pending = self.recovery.cancel()
        if pending is not None:
            self._emit("recovery_cancelled", retry=pending.retry, reason=reason,
                       seq=None if command is None else command.get("seq"),
                       recovery=self.recovery.metadata(), **self.position())

    def service_recovery(self):
        pending = self.recovery.pending
        if pending is None:
            return
        if (self.done or self.state != "paused" or self.job is not None or self.mix_context is not None
                or not self.output_stop_confirmed or self.transition is not None
                or self.pending_group is not None or self.attempt >= MAX_ATTEMPTS
                or self.recovery_selection() != pending.selection):
            self.cancel_recovery("selection_changed")
            return
        selected = self.recovery.take()
        if selected is not None:
            # Dispatch is not an observed START and completes no user command.
            self._emit("recovery_retry", retry=selected.retry,
                       recovery=self.recovery.metadata(), **self.position())
            try:
                self._start(None)
            except session.SessionError as error:
                # Setup failures retain the stopped owner for explicit action;
                # they cannot authorize another automatic attempt.
                self._failure(error, self.attempt)

    def save_stopped(self):
        """Publish settled intent after all receiver and control ownership ends."""
        if (not self.done or self.state != "stopped" or not self.output_stop_confirmed
                or self.job is not None or self.mix_context is not None
                or self.transition is not None or self.pending_group is not None):
            raise session.SessionError("checkpoint_stop_unconfirmed")
        selection = {"members": len(self.members), "profiles": ["prepared"] * len(self.members),
                     "group_id": None, "catalog": None}
        try:
            if self.room_group is not None:
                chosen = self.room_group
                selection = {"members": None, "profiles": None, "group_id": chosen.selection.id,
                             "catalog": {"path": str(chosen.path.relative_to(self.directory)),
                                         "sha256": chosen.digest}}
                if chosen.room_ids is not None:
                    selection["room_ids"] = list(chosen.room_ids)
            tracks = [{"path": str(track.path.relative_to(self.directory)), "start_frame": 0,
                       "frames": track.frames, "source_sha256": track.wav_sha256,
                       "pcm_sha256": track.pcm_sha256} for track in self.album.tracks]
        except ValueError:
            raise session.SessionError("invalid_artifact_path") from None
        state = {"schema": album_checkpoint.SCHEMA, "tracks": tracks,
                 "playlist": self.album.playlist, "selection": selection,
                 "mix": self.mixer.export_state(), "cursor": self.cursor,
                 "current_program": self.current_program,
                 "history": {"failure_count": self.failure_count, "last_failure": self.last_failure,
                             "exit_code": self.exit_code}}
        try:
            return album_checkpoint.save_checkpoint(self.directory, state)
        except album_checkpoint.CheckpointError as error:
            raise session.SessionError(error.code) from None

    def _finish(self, command):
        self.cancel_recovery("session_stopped", command)
        self.state, self.done = "stopped", True
        if "seq" in command:
            self._reply("completed", command, stop_confirmed=True)
        self._emit("stopped", stop_confirmed=True, **self.position())

    def _stop_owner(self, command):
        self.cancel_recovery("session_stopped", command)
        self.pending_group = None
        if self.job is None:
            self._finish(command)
        else:
            if self.transition is not None and "seq" in self.transition[0]:
                self._reply("rejected", self.transition[0], reason="superseded_by_stop")
            self.transition = (command, None, False)
            self.job.stop.event.set()

    def run(self):
        self._emit("ready", **self.snapshot())
        try:
            while not self.done:
                try:
                    self.signals.check()
                except PlaybackCancelled as error:
                    self.exit_code = 128 + error.signum
                    self.signals.suspend()
                    self._stop_owner({"command": "signal"})
                self.events.service()
                self.service_job()
                if not self.done:
                    consumed = False
                    if not self.input_closed:
                        consumed = self.poll()
                    if not self.done and not consumed:
                        # Drain queued commands before a due retry. A status
                        # request cannot let START overtake a pause behind it.
                        self.service_recovery()
                    if self.input_closed and self.job is not None:
                        # EOF stays readable forever. Wait on the owned worker
                        # so a closed input cannot spin or flood result events.
                        self.job.thread.join(timeout=0.05)
                    elif not self.done:
                        self.commands.wait()
        finally:
            self.recovery.cancel()
            # The owner retains all pipes until both receiver supervisors have
            # observed STOP and retired, even if the client transport fails.
            if self.job is not None:
                self.signals.suspend()
                self.job.stop.event.set()
                self.job.thread.join()
                self.mixer.unfinished()
                self.mix_context.__exit__(None, None, None)
                self.job = self.mix_context = None
        return self.exit_code


def prepare(args, signals):
    recovery_limit(args.recover_attempts)
    if args.frames is not None or args.compact_restore:
        raise session.SessionError("album_has_own_ranges")
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        raise session.SessionError("binary_unavailable")
    profiles = None if args.profiles is None else tuple(args.profiles.split(","))
    members = session._selection(args.members, profiles, args.room_catalog, args.group)
    if any(profile != "prepared" for profile in members.values()):
        raise session.SessionError("continuous_album_requires_prepared")
    directory = args.output_dir.absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    room_group = None
    if args.room_catalog is not None:
        data = _read_catalog(args.room_catalog)
        path = directory / "rooms.json"
        with path.open("xb") as output:
            output.write(data)
        path.chmod(0o400)
        room_group = ProgramGroup.read(path, args.group)
        members = dict.fromkeys(room_group.member_ids, "prepared")
    source = directory / "sources"
    source.mkdir(mode=0o700)
    decoder = (args.decoder_binary or "ffmpeg") if args.decode else None
    if args.decoder_binary is not None and not args.decode:
        raise session.SessionError("explicit_decode_required")
    tracks, mapping = prepare_album(source, args.album, members, decoder, signals.check)
    album = PreparedAlbum(tracks, mapping)
    if type(args.start_frame) is not int or not 0 <= args.start_frame <= album.frames:
        raise session.SessionError("invalid_album_position")
    plan = ({"schema": MIX_SCHEMA} if args.mix is None else
            read_program_plan(args.mix, members=members, frames=album.frames).metadata())
    mixer = SessionMix(members, plan)
    groups = None if room_group is None else AlbumGroups(room_group.path, tracks, args.group)
    if groups is not None:
        if groups.current != room_group:
            raise SessionGroupError("group_catalog_changed")
        room_group = groups.current
    return album, members, room_group, mixer, groups


def restore(args, signals):
    """Admit a stopped album into fresh custody before exposing a controller."""
    if (args.frames is not None or args.start_frame != 0 or args.decode
            or args.decoder_binary is not None or args.members is not None or args.profiles is not None
            or args.room_catalog is not None or args.group is not None or args.mix is not None
            or args.compact_restore):
        raise session.SessionError("checkpoint_has_own_configuration")
    recovery_limit(args.recover_attempts)
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        raise session.SessionError("binary_unavailable")
    directory = args.output_dir.absolute()
    try:
        state = album_checkpoint.restore_checkpoint(args.restore_album, directory,
                                                    checkpoint=signals.check)
    except album_checkpoint.CheckpointError as error:
        raise session.SessionError(error.code) from None
    tracks = tuple(PreparedTrack(directory / row["path"], row["frames"], row["source_sha256"],
                                 row["pcm_sha256"]) for row in state["tracks"])
    album = PreparedAlbum(tracks, state["playlist"])
    mixer = SessionMix.restore_state(state["mix"])
    selection = state["selection"]
    groups = None
    if selection["catalog"] is not None:
        catalog = selection["catalog"]
        groups = AlbumGroups(directory / catalog["path"], tracks, selection["group_id"],
                             room_ids=selection.get("room_ids"))
        if groups.current.digest != catalog["sha256"]:
            raise SessionGroupError("group_catalog_changed")
    return album, mixer.members, None if groups is None else groups.current, mixer, groups, state


def main(args, *, service=False):
    commands = events = owner = None
    code = 1
    cleanup_succeeded = False
    try:
        with Cancellation() as signals:
            try:
                try:
                    restored = None
                    if getattr(args, "restore_album", None) is not None:
                        album, members, room_group, mixer, groups, restored = restore(args, signals)
                    else:
                        album, members, room_group, mixer, groups = prepare(args, signals)
                    owner = AlbumSession(args.binary.resolve(), args.output_dir.absolute(), album, members,
                                         room_group, mixer, None, None, signals, start_frame=args.start_frame,
                                         groups=groups, restored_state=restored,
                                         recover_attempts=args.recover_attempts)
                    if service:
                        from session_socket import SCHEMA, SocketControl
                        path = (args.socket or args.output_dir / "control.sock").absolute()
                        commands = events = SocketControl(
                            path, snapshot=owner.snapshot, result=owner._result,
                            programs=owner.program_page, lease_seconds=args.lease_seconds,
                            catalog=None if groups is None else owner.catalog_page)
                        print(json.dumps({"schema": SCHEMA, "event": "service_ready",
                                          "session": commands.incarnation, "socket": str(path)}), flush=True)
                    else:
                        commands = session.Commands(sys.stdin.fileno())
                        events = session.Events(sys.stdout.fileno())
                    owner.commands, owner.events = commands, events
                    code = owner.run()
                finally:
                    # Receiver retirement happens inside run(). Repeated
                    # signals cannot interrupt control drain or publication.
                    signals.suspend()
                    if service and commands is not None:
                        commands.drain(timeout=1.0)
                cleanup_succeeded = True
            finally:
                try:
                    if service:
                        if commands is not None:
                            commands.close()
                    else:
                        try:
                            if events is not None:
                                events.close()
                        finally:
                            if commands is not None:
                                commands.close()
                except (OSError, ValueError):
                    print("album session failed (control_cleanup_failed)", file=sys.stderr)
                    cleanup_succeeded, code = False, 1
            # The old controller can no longer accept commands. A STOP event
            # alone is not durable success: callers must await process exit.
            if args.checkpoint_on_stop and cleanup_succeeded and owner.state == "stopped":
                owner.save_stopped()
    except PlaybackCancelled as error:
        code = 128 + error.signum
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"album session failed ({getattr(error, 'code', type(error).__name__)})", file=sys.stderr)
        code = 1
    return code
