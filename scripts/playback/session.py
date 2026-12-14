#!/usr/bin/env python3
"""Control a bounded queue of local audio excerpts through observed group stops.

Commands arrive as JSON lines on stdin; state changes are JSON lines on stdout.
Each play/resume/seek uses a new group transport identity and presentation anchor.
This is a host loopback controller, not a native provider or a device driver.
"""
from __future__ import annotations

import argparse
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import group
import session_checkpoint
from cancellation import Cancellation, PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA, parse_plan, read_plan
from pcm import MAX_FRAMES
from rooms import read_group
from rtp_source import validate_rtp_metadata
from session_sources import SessionSourceError, prepare_tracks
from session_program import SEGMENT_FRAMES, prepare_program
from session_playlist import (PROGRAM_SCHEMA, SessionPlaylistError,
                              read_manifest as read_session_playlist)
from session_mix import SessionMix, SessionMixError
from session_queue import MAX_ENTRIES, PlaybackQueue, QueueError
from session_programs import ProgramCatalog, ProgramError
from session_groups import SessionGroups, SessionGroupError
from session_imports import (LocalSourceImporter, PreparedImport, PreparedProgram, PreparedPlaylist,
                             SourceImportError, validate_import)
from session_import_worker import SourceImportWorker
from session_recovery import RecoveryBudget, RecoveryError, recovery_limit
from wave_source import read_wave

SCHEMA = "ffw.playback-session.v1"
MAX_TRACKS = 32
MAX_COMMAND_BYTES = 2048
# Lifetime command accounting is diagnostic, not a lease on the owner's life.
# Per-poll work and transport/result/output capacities enforce the live bounds.
MAX_COMMAND_COUNT = (1 << 53) - 1
MAX_RESULTS = 128
MAX_ATTEMPTS = 256
MAX_SEQUENCE = (1 << 53) - 1
MAX_MANIFEST_BYTES = 64 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
EOF = object()
QUEUE_COMMANDS = frozenset({"enqueue", "remove", "move", "select", "clear_queue"})
PROGRAM_COMMANDS = frozenset({"next_program", "previous_program", "select_program", "seek_program"})
PROGRAM_EDIT_COMMANDS = frozenset({"enqueue_program", "move_program", "remove_program", "replace_programs"})
PLAYLIST_IMPORTS = frozenset({"import_playlist", "replace_playlist"})
BATCH_IMPORTS = frozenset({"import_program", "replace_program"}) | PLAYLIST_IMPORTS
REPLACEMENTS = frozenset({"replace_program", "replace_playlist"})
COMMAND_FIELDS = {
    "play": set(), "resume": set(), "pause": set(), "halt": set(), "stop": set(),
    "next": set(), "previous": set(), "status": set(), "queue": set(),
    "seek": {"frame"}, "seek_queue": {"frame", "queue_revision"}, "result": {"result_seq"},
    "mix": {"ramp_frames", "master", "members", "active_rooms"},
    "enqueue": {"track", "after"}, "remove": {"entry"},
    "move": {"entry", "before"}, "select": {"entry"},
    "group": {"group_id", "rooms"},
    "import": {"path", "frames", "start_frame", "decode", "after"},
    "import_program": {"path", "decode", "after"},
    "replace_program": {"path", "decode", "play"},
    "import_playlist": {"path", "decode", "after"},
    "replace_playlist": {"path", "decode", "play"},
    "programs": {"offset", "queue_revision"},
    "sources": {"offset", "source_revision"},
    "next_program": {"queue_revision"}, "previous_program": {"queue_revision"},
    "select_program": {"program", "queue_revision"},
    "seek_program": {"program", "frame", "queue_revision"},
    "enqueue_program": {"source_program", "after_program", "queue_revision"},
    "move_program": {"program", "before_program", "queue_revision"},
    "remove_program": {"program", "queue_revision"},
    "replace_programs": {"source_programs", "queue_revision", "play"},
    "import_rtp": {"path", "rate", "payload_type", "after"},
    "cancel_import": {"import_seq"},
    "clear_queue": set(),
    "set_repeat": {"mode"},
}


class SessionError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(f"session: {code}")


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise SessionError("duplicate_field")
    return row


def _constant(_value):
    raise SessionError("invalid_json")


def _json(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                          parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise SessionError("invalid_json") from None


def _read_file(path, limit):
    """Read one bounded ordinary file, refusing symlinks and concurrent changes."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise SessionError("invalid_input_file")
        data = source.read(limit + 1)
        after = os.fstat(source.fileno())
        stamp = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if len(data) != before.st_size or stamp(before) != stamp(after):
            raise SessionError("input_changed")
        return data


@dataclass(frozen=True)
class Track:
    path: Path = field(repr=False)
    start_frame: int
    frames: int
    source_sha256: str = ""
    pcm_sha256: str = ""
    rtp: dict | None = field(default=None, repr=False)


def read_queue(path):
    """Reuse the playlist excerpt format; each entry is a separate finite run."""
    try:
        selected = read_session_playlist(path)
    except SessionPlaylistError as error:
        raise SessionError(error.code) from None
    return tuple(Track(track.path, track.start_frame, track.frames) for track in selected.tracks)


def _selection(members, profiles, room_catalog, group_id):
    if room_catalog is not None or group_id is not None:
        if room_catalog is None or group_id is None or members is not None or profiles is not None:
            raise SessionError("conflicting_group_selection")
        selected = read_group(room_catalog, group_id)
        return {room.id: room.profile for room in selected.rooms}
    count = members if members is not None else (len(profiles) if profiles is not None else 2)
    if type(count) is not int or not 1 <= count <= 8:
        raise SessionError("invalid_group_selection")
    selected = tuple(profiles) if profiles is not None else ("prepared",) * count
    if (len(selected) != count
            or any(profile not in {"prepared", "play1", "play5"} for profile in selected)):
        raise SessionError("invalid_group_selection")
    return dict(enumerate(selected, 1))


def prepare(directory, tracks, *, members=None, profiles=None, room_catalog=None,
            group_id=None, mix_path=None, checkpoint=None, decode=False, decoder_binary=None, program=None,
            program_playlist=None, empty=False):
    """Freeze every source and selected room/mix setting before any renderer starts."""
    if type(empty) is not bool or empty and (
            tracks or program is not None or program_playlist is not None or decode):
        raise SessionError("invalid_empty_selection")
    if ((program is not None and (tracks or program_playlist is not None))
            or program_playlist is not None and tracks):
        raise SessionError("conflicting_program_selection")
    if (not empty and program is None and program_playlist is None
            and not 1 <= len(tracks) <= MAX_TRACKS):
        raise SessionError("invalid_queue")
    if type(decode) is not bool or decoder_binary is not None and not decode and not empty:
        raise SessionError("explicit_decode_required")
    by_member = _selection(members, profiles, room_catalog, group_id)
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    prepared_metadata = None
    program_groups = None
    playlist_sha256 = None
    source_bytes = canonical_bytes = 0
    if program_playlist is not None:
        # Keep initial batch custody separate from the runtime worker's exclusive
        # imports directory. Both admissions still consume the same lifetime
        # source and canonical pools, including after checkpoint restoration.
        initial = directory / "program-playlist"
        initial.mkdir(mode=0o700)
        try:
            importer = LocalSourceImporter(initial, decoder_binary=decoder_binary)
            prepared = importer.prepare(
                {"command": "import_playlist", "seq": 1,
                 "path": str(Path(program_playlist).absolute()), "decode": decode},
                by_member, checkpoint=checkpoint, max_tracks=MAX_TRACKS,
                required_playlist_schema=PROGRAM_SCHEMA)
        except SourceImportError as error:
            failure = SessionError(error.code)
            failure.cleanup_failed = error.cleanup_failed
            raise failure from None
        source_bytes, canonical_bytes = importer.source_bytes, importer.canonical_bytes
        admitted = [Track(track.path, track.start_frame, track.frames,
                          track.source_sha256, track.pcm_sha256) for track in prepared.tracks]
        program_groups, prepared_metadata = [], []
        for count in prepared.program_segments:
            start, position = len(prepared_metadata), 0
            program_groups.append(list(range(start, start + count)))
            for index in program_groups[-1]:
                track = admitted[index]
                prepared_metadata.append({
                    "index": index, "input": "whole_program", "source_program": start + 1,
                    "start_frame": 0, "source_start_frame": position, "frames": track.frames,
                    "wav_sha256": track.source_sha256, "pcm_sha256": track.pcm_sha256,
                })
                position += track.frames
        playlist_sha256 = prepared.manifest_sha256
    elif decode or program is not None:
        try:
            if program is not None:
                prepared, prepared_metadata = prepare_program(
                    directory, program, by_member, checkpoint=checkpoint,
                    decoder=(decoder_binary or "ffmpeg") if decode else None)
            else:
                prepared, prepared_metadata = prepare_tracks(
                    directory, tracks, by_member, decode=True,
                    decoder_binary=decoder_binary, checkpoint=checkpoint)
                source_bytes = sum((directory / "decoded-sources" / f"track-{index:03}.container").stat().st_size
                                   for index in range(len(prepared)))
            canonical_bytes = sum(track.path.stat().st_size for track in prepared)
        except SessionSourceError as error:
            failure = SessionError(error.code)
            failure.cleanup_failed = getattr(error, "cleanup_failed", False)
            raise failure from None
        admitted = [Track(track.path, 0, track.frames, track.wav_sha256, track.pcm_sha256)
                    for track in prepared]
    else:
        admitted = []
        for index, track in enumerate(tracks):
            if checkpoint:
                checkpoint()
            # A separate immutable snapshot is retained for every queue entry, even
            # when the input paths repeat. No later path lookup can change the program.
            data = _read_file(track.path, group.MAX_SOURCE_BYTES)
            source_bytes += len(data)
            if source_bytes > MAX_SNAPSHOT_BYTES:
                raise SessionError("snapshot_byte_limit")
            path = directory / f"source-{index:03}.wav"
            with path.open("xb") as target:
                target.write(data)
            path.chmod(0o400)
            clip = read_wave(path, start_frame=track.start_frame, frame_count=track.frames)
            group.validate_session(clip.frames, time.time_ns() + 2_000_000_000, by_member)
            admitted.append(Track(path, track.start_frame, clip.frames,
                                  hashlib.sha256(data).hexdigest(), clip.sha256))
    options = {"members": members, "profiles": profiles, "group_id": group_id, "_snapshots": []}
    if program is not None:
        options["_programs"] = [list(range(len(admitted)))]
    elif program_groups is not None:
        options["_programs"] = program_groups
    # Runtime admission shares the startup snapshot ceilings. Count only owned
    # files while stopped; no original path is consulted by an active owner.
    options["_import_options"] = {
        "source_bytes": source_bytes, "canonical_bytes": canonical_bytes,
        "decoder_binary": decoder_binary,
    }
    for name, source in (("room_catalog", room_catalog), ("mix_path", mix_path)):
        if source is not None:
            frozen = directory / ("rooms.json" if name == "room_catalog" else "mix.json")
            data = _read_file(source, MAX_MANIFEST_BYTES)
            with frozen.open("xb") as target:
                target.write(data)
            frozen.chmod(0o400)
            options[name] = frozen
            options["_snapshots"].append((frozen, hashlib.sha256(data).hexdigest(), MAX_MANIFEST_BYTES))
    # Re-admit the frozen catalog, so a change between the original read and
    # snapshot cannot alter a later group without first being checked.
    frozen_members = _selection(members, profiles, options.get("room_catalog"), group_id)
    if frozen_members != by_member:
        raise SessionError("group_selection_changed")
    # Static room controls can be prepared before any source exists. The
    # validation horizon below admits their shape, never a playback position.
    horizons = tuple(track.frames for track in admitted) or (MAX_FRAMES,)
    plan = parse_plan({"schema": MIX_SCHEMA}, members=tuple(by_member), frames=horizons[0])
    if mix_path is not None:
        for horizon in horizons:
            plan = read_plan(options["mix_path"], members=tuple(by_member), frames=horizon)
            if plan.metadata()["events"]:
                raise SessionError("scheduled_mix_requires_single_run")
    options["_live_mix"] = {"members": tuple(by_member), "plan": plan.metadata()}
    if room_catalog is not None:
        groups = SessionGroups(options["room_catalog"], tuple(track.frames for track in admitted))
        groups.commit(groups.prepare(group_id))
        options["_groups"] = groups
    metadata = {"schema": SCHEMA, "tracks": prepared_metadata if prepared_metadata is not None else [
        {"index": index, "start_frame": track.start_frame, "frames": track.frames,
         "source_sha256": track.source_sha256, "pcm_sha256": track.pcm_sha256}
        for index, track in enumerate(admitted)],
        "members": [{"id": member, "profile": profile} for member, profile in by_member.items()]}
    if playlist_sha256 is not None:
        metadata["playlist_sha256"] = playlist_sha256
    with (directory / "session.json").open("x", encoding="utf-8") as target:
        json.dump(metadata, target, sort_keys=True)
        target.write("\n")
    return tuple(admitted), options


class Commands:
    """One nonblocking bounded record per checkpoint; EOF is an orderly stop."""
    def __init__(self, fd):
        self.fd = fd
        self.blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
        self.buffer = bytearray()
        self.eof = self.discarding = False

    def close(self):
        os.set_blocking(self.fd, self.blocking)

    def read(self):
        if b"\n" not in self.buffer and not self.eof:
            try:
                data = os.read(self.fd, MAX_COMMAND_BYTES + 1)
            except BlockingIOError:
                return None
            self.eof = not data
            self.buffer.extend(data)
        line, separator, tail = self.buffer.partition(b"\n")
        if separator:
            self.buffer = tail
            if self.discarding:
                self.discarding = False
                return None
            if len(line) > MAX_COMMAND_BYTES:
                raise SessionError("oversized_command")
            command = _json(line)
            if not isinstance(command, dict):
                raise SessionError("invalid_command")
            return command
        if self.discarding:
            self.buffer.clear()
        elif len(self.buffer) > MAX_COMMAND_BYTES:
            self.buffer.clear()
            self.discarding = True
            raise SessionError("oversized_command")
        elif self.eof and self.buffer:
            self.buffer.clear()
            raise SessionError("incomplete_command")
        if self.eof and not self.buffer:
            return EOF
        return None

    def wait(self):
        if b"\n" not in self.buffer and not self.eof:
            select.select([self.fd], [], [], 0.05)


class Events:
    """Bound diagnostics without ever waiting for an event consumer during audio."""
    def __init__(self, fd):
        self.fd = fd
        self.blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
        self.queue = deque()
        self.bytes = 0

    def emit(self, record):
        data = (json.dumps({"schema": SCHEMA, **record}, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(data) > 4096 or len(self.queue) >= 128 or self.bytes + len(data) > 64 * 1024:
            raise SessionError("event_consumer_stalled")
        self.queue.append(data)
        self.bytes += len(data)
        self.service()

    def service(self):
        for _ in range(8):
            if not self.queue:
                return
            try:
                written = os.write(self.fd, self.queue[0])
            except BlockingIOError:
                return
            except OSError:
                raise SessionError("event_consumer_unavailable") from None
            if not written:
                raise SessionError("event_consumer_unavailable")
            data = self.queue.popleft()
            self.bytes -= written
            if written != len(data):
                self.queue.appendleft(data[written:])
                return

    def close(self):
        try:
            deadline = time.monotonic() + 1.0
            while self.queue and time.monotonic() < deadline:
                self.service()
                if self.queue:
                    select.select([], [self.fd], [], 0.05)
            if self.queue:
                raise SessionError("event_consumer_stalled")
        finally:
            os.set_blocking(self.fd, self.blocking)


class _AttemptControl:
    def __init__(self, owner):
        self.owner, self.suspended = owner, False
        self.controller_failed = False

    def observe(self, callback):
        """Keep controller failures distinct from recoverable source failures."""
        def observed(*args, **kwargs):
            try:
                return callback(*args, **kwargs)
            except Exception:
                self.controller_failed = True
                raise
        return observed

    def check(self):
        if self.suspended:
            return
        try:
            self.owner.signals.check()
            self.owner.events.service()
            self.owner.poll(active=True)
        except Exception:
            self.controller_failed = True
            raise
        if self.owner.transition is not None:
            raise PlaybackCancelled(signal.SIGTERM)

    def suspend(self):
        self.suspended = True


class Session:
    """Sequential owner: old STOP proof always precedes any replacement play."""
    def __init__(self, binary, directory, tracks, options, commands, events, signals,
                 *, play=None, source_importer=None, clock=time.monotonic):
        self.binary, self.directory = Path(binary), Path(directory)
        self.tracks, self.options = tuple(tracks), dict(options)
        try:
            self.recovery = RecoveryBudget(self.options.pop("_recover_attempts", 0), clock=clock)
        except RecoveryError as error:
            raise SessionError(error.code) from None
        self.queue = PlaybackQueue(len(self.tracks))
        self.programs = ProgramCatalog(tuple(track.frames for track in self.tracks),
                                       self.options.pop("_programs", None))
        self.groups = self.options.pop("_groups", None)
        self.snapshots = tuple(self.options.pop("_snapshots", ()))
        live_mix = self.options.pop("_live_mix", None)
        self.mixer = None if live_mix is None else SessionMix(**live_mix)
        import_options = self.options.pop("_import_options", None)
        self.importer = source_importer
        if self.importer is None and import_options is not None:
            self.importer = LocalSourceImporter(self.directory, **import_options)
        self.commands, self.events, self.signals = commands, events, signals
        self._poll_had_command = False
        self.play = group.play if play is None else play
        self.frame, self.state = (0 if self.queue.entries else None), "paused"
        self.repeat = "off"
        self.sequence = self.command_count = self.attempt = 0
        self.transition = self.start_command = None
        self.pending_queue = None
        self.pending_group = None
        self.pending_import = None
        self.pending_import_cancel = None
        self.pending_replacement = None
        self.start_details = {}
        self.want_play = self.done = False
        self.exit_code = 0
        self.output_stop_confirmed = False
        self.failure_count = 0
        self.last_failure = None
        self.attempt_start = 0
        self.credit_frames = 0
        self.results = {}
        restored = self.options.pop("_restored_state", None)
        self.previous_exit_code = None
        if restored is not None:
            self.queue = PlaybackQueue.restore_state(restored["queue"], track_count=len(self.tracks))
            groups = restored.get("programs", [[index] for index in range(len(self.tracks))])
            self.programs = ProgramCatalog.restore_state(
                groups, frames=tuple(track.frames for track in self.tracks))
            self.mixer = None if restored["mix"] is None else SessionMix.restore_state(restored["mix"])
            self.frame = restored["frame"]
            self.repeat = restored.get("repeat", "off")
            if type(self.repeat) is not str or self.repeat not in {"off", "program", "queue"}:
                raise SessionError("invalid_repeat_mode")
            history = restored["history"]
            self.failure_count, self.last_failure = history["failure_count"], history["last_failure"]
            self.previous_exit_code = history["exit_code"]

    def emit(self, event, **details):
        self.events.emit({"event": event, "repeat": self.repeat, **details})

    @property
    def track(self):
        return self.queue.current_track

    def queue_ranges(self):
        start = 0
        for entry in self.queue.entries:
            end = start + self.tracks[entry.track].frames
            yield entry.entry, start, end
            start = end

    def locate_queue_frame(self, command):
        if "queue_revision" in command and (
                type(command["queue_revision"]) is not int or command["queue_revision"] != self.queue.revision):
            raise QueueError("queue_revision_mismatch")
        if not self.queue.entries:
            raise QueueError("queue_empty")
        frame = command["frame"]
        if type(frame) is not int or frame < 0:
            raise QueueError("invalid_seek_frame")
        # Interior boundaries select the following entry. Only the end of the
        # final entry is a valid one-past-the-last-sample seek position.
        for entry, start, end in self.queue_ranges():
            if frame < end:
                return entry, frame - start
        if frame == end:
            return entry, end - start
        raise QueueError("invalid_seek_frame")

    def check_queue_revision(self, revision):
        if type(revision) is not int or revision != self.queue.revision:
            raise QueueError("queue_revision_mismatch")

    def program_page(self, offset=0, queue_revision=None):
        """Read a bounded logical queue page without taking playback authority.

        Subsequent pages name the first page's revision. A concurrent queue
        edit or natural advance then fails explicitly instead of combining
        programs from different queue states. No media file is opened here.
        """
        if type(offset) is not int or not 0 <= offset < MAX_ENTRIES or offset % 4:
            raise QueueError("invalid_program_offset")
        if offset and queue_revision is None:
            raise QueueError("program_revision_required")
        if queue_revision is not None:
            self.check_queue_revision(queue_revision)
        view = self.programs.metadata(self.queue)
        rows = view["programs"]
        return {"queue_revision": view["queue_revision"], "current_program": view["current_program"],
                "offset": offset, "next_offset": offset + 4 if offset + 4 < len(rows) else None,
                "programs": rows[offset:offset + 4]}

    def source_page(self, offset=0, source_revision=None):
        """Read retained source programs independently of queue occurrences.

        Only successful source publication changes this revision. Reads do no
        media I/O and remain valid across selection, removal and queue clearing.
        A later page must bind to the first page's exact source inventory.
        """
        if type(offset) is not int or not 0 <= offset < MAX_TRACKS or offset % 4:
            raise QueueError("invalid_source_offset")
        if offset and source_revision is None:
            raise QueueError("source_revision_required")
        revision = len(self.tracks)
        if (source_revision is not None
                and (type(source_revision) is not int or source_revision != revision)):
            raise QueueError("source_revision_mismatch")
        rows = self.programs.sources()["source_programs"]
        return {"source_revision": revision, "offset": offset,
                "next_offset": offset + 4 if offset + 4 < len(rows) else None,
                "source_programs": rows[offset:offset + 4]}

    def program_edit(self, command):
        """Resolve a whole-program control to the existing STOP-fenced queue path."""
        if "queue_revision" in command:
            self.check_queue_revision(command["queue_revision"])
        kind = command["command"]
        if kind in {"next_program", "previous_program"}:
            entry = self.programs.neighbor(self.queue, kind.removesuffix("_program"))
            offset = 0
        elif kind == "select_program":
            entry = self.programs.select(self.queue, command.get("program"))
            offset = 0
        else:
            entry, offset = self.programs.locate(self.queue, command.get("program"), command["frame"])
        return {"command": "select", "entry": entry}, {**command, "_entry_frame": offset}

    def program_batch_edit(self, command):
        """Resolve public program identities to one bounded queue transaction."""
        if "queue_revision" in command:
            self.check_queue_revision(command["queue_revision"])
        kind = command["command"]
        if kind == "replace_programs":
            sources = command.get("source_programs")
            if (type(sources) is not list or not 1 <= len(sources) <= MAX_TRACKS
                    or type(command.get("play", False)) is not bool):
                raise ProgramError("invalid_program_selection")
            tracks = []
            for source in sources:
                tracks.extend(self.programs.source_tracks(source))
                if len(tracks) > MAX_ENTRIES:
                    raise QueueError("queue_full")
            return {"command": "replace", "tracks": tuple(tracks)}
        if kind == "enqueue_program":
            edit = {"command": "enqueue",
                    "tracks": self.programs.source_tracks(command.get("source_program"))}
            if "after_program" in command:
                target = self.programs.occurrence(self.queue, command["after_program"])
                edit["after"] = target["entries"][-1]
            return edit
        selected = self.programs.occurrence(self.queue, command.get("program"))
        edit = {"command": kind.removesuffix("_program"), "entries": tuple(selected["entries"])}
        if kind == "move_program" and "before_program" in command:
            edit["before"] = self.programs.select(self.queue, command["before_program"])
        if kind == "remove_program" and self.queue.current_id in selected["entries"]:
            rows = self.programs.metadata(self.queue)["programs"]
            index = next(index for index, row in enumerate(rows) if row["program"] == selected["program"])
            if index + 1 < len(rows):
                edit["target"] = rows[index + 1]["entries"][0]
            elif index:
                edit["target"] = rows[index - 1]["entries"][0]
        return edit

    def commit_queue_edit(self, command, plan):
        if command["command"] in PROGRAM_EDIT_COMMANDS:
            self.queue.commit_batch(plan)
        else:
            self.queue.commit(plan)

    def queue_edit_details(self, command, plan):
        details = plan.details
        kind = command["command"]
        if kind == "replace_programs":
            heads, offset = [], 0
            for source in command["source_programs"]:
                heads.append(plan.imported_entries[offset])
                offset += len(self.programs.source_tracks(source))
            details.pop("affected_entries")
            details.pop("imported_entries")
            details.update(effect="programs_replaced", stop_confirmed=True,
                           source_programs=list(command["source_programs"]),
                           enqueued_programs=heads, enqueued_entries=list(plan.imported_entries))
        elif kind == "enqueue_program":
            details.update(effect="program_enqueued", source_program=command["source_program"],
                           enqueued_program=details["imported_entries"][0])
        elif kind in {"move_program", "remove_program"}:
            details.update(effect="program_moved" if kind == "move_program" else "program_removed",
                           affected_program=command["program"])
        elif kind == "clear_queue":
            details.update(effect="queue_cleared", stop_confirmed=True)
        return details

    def position(self):
        frame = None if self.state in {"playing", "failed"} else self.frame
        program = self.programs.current(self.queue)
        if program is None:
            return {"state": self.state, "repeat": self.repeat, "track": None,
                    "group_id": self.options.get("group_id"),
                    "entry": None, "queue_index": None, "queue_revision": self.queue.revision,
                    "frame": None, "queue_frame": None, "queue_frames": 0,
                    "program": None, "program_frames": 0, "program_frame": None,
                    "resume_available": False}
        before = 0
        for entry, track in zip(program["entries"], program["tracks"]):
            if entry == self.queue.current_id:
                break
            before += self.tracks[track].frames
        queue_frame = None
        for entry, start, end in self.queue_ranges():
            if entry == self.queue.current_id and frame is not None:
                queue_frame = start + frame
        return {"state": self.state, "repeat": self.repeat, "track": self.track,
                "group_id": self.options.get("group_id"),
                "entry": self.queue.current_id, "queue_index": self.queue.current_index,
                "queue_revision": self.queue.revision,
                "frame": frame, "queue_frame": queue_frame, "queue_frames": end,
                "program": program["program"], "program_frames": program["frames"],
                "program_frame": None if frame is None else before + frame,
                "resume_available": self.state in {"paused", "ended"} and self.frame is not None}

    def snapshot(self):
        """Inspect the owner at a control checkpoint without consuming a command.

        Transport adapters call this on the session's own thread. The result
        contains no source paths, authority secrets or mutable internal state.
        Playing positions remain unknown until receiver evidence qualifies one.
        """
        settings = {} if self.mixer is None else {"mix": self.mixer.metadata()}
        if self.groups is not None:
            settings["group"] = self.groups.metadata()
        return {**self.position(), "transport": self.transport(),
                "attempt": self.attempt, "sequence": self.sequence,
                "sources": len(self.tracks), "queue": self.queue.metadata(),
                "source_import": self.import_status(),
                "failure_count": self.failure_count,
                "last_failure": None if self.last_failure is None else dict(self.last_failure),
                "recovery": self.recovery.metadata(),
                "done": self.done, "exit_code": self.exit_code,
                "previous_exit_code": self.previous_exit_code, **settings}

    def transport(self):
        """Expose the slowest receiver's credit separately from position."""
        if self.state != "playing":
            return None
        return {"attempt_start_frame": self.attempt_start,
                "attempt_frames": self.tracks[self.track].frames - self.attempt_start,
                "credit_frames": self.credit_frames}

    def observe_credit(self, attempt, frames):
        if (self.state != "playing" or attempt != self.attempt or type(frames) is not int
                or not self.credit_frames < frames <= self.tracks[self.track].frames - self.attempt_start):
            raise SessionError("invalid_transport_credit")
        self.credit_frames = frames

    def import_status(self):
        if self.pending_import is None:
            return None
        saved = self.results.get(self.pending_import["seq"])
        pending = saved is not None and not saved["terminal"]
        if pending and self.pending_import_cancel is not None:
            return {"seq": self.pending_import["seq"], "state": "cancelling",
                    "cancel_seq": self.pending_import_cancel["seq"]}
        if pending and self.pending_replacement is not None:
            return {"seq": self.pending_import["seq"], "state": "switching"}
        return {"seq": self.pending_import["seq"], "state": "preparing" if pending else "discarding"}

    def _response(self, record, *, remember=True):
        sequence = record.get("seq")
        if remember and type(sequence) is int and sequence in self.results:
            saved = self.results.pop(sequence)
            saved["response"] = dict(record)
            saved["terminal"] = record["event"] in {"completed", "rejected"}
            # Completion refreshes an old pinned request, so the next status
            # query cannot immediately evict its newly available result.
            self.results[sequence] = saved
        self.events.emit(record)

    def complete(self, command, **details):
        if command is not None and command.get("seq") is not None:
            self._response({"event": "completed", "seq": command["seq"],
                            "command": command["command"], **self.position(), **details})

    def reject(self, command, reason, *, remember=True, **details):
        sequence = command.get("seq") if isinstance(command, dict) else None
        self._response({"event": "rejected", "seq": sequence if type(sequence) is int else None,
                        "reason": reason, **details}, remember=remember)

    def _remember(self, command):
        # Fingerprints retain no unbounded caller objects. Pending operations
        # cannot be evicted by status traffic before their terminal result.
        fingerprint = hashlib.sha256(json.dumps(
            command, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        sequence = command["seq"]
        previous = self.results.get(sequence)
        if previous is not None:
            if previous["fingerprint"] != fingerprint:
                self.reject(command, "sequence_conflict", remember=False)
            else:
                self._response({**previous["response"], "replayed": True}, remember=False)
            return False
        if sequence <= self.sequence:
            self.reject(command, "stale_sequence", remember=False)
            return False
        self.sequence = sequence
        self.results[sequence] = {"fingerprint": fingerprint, "command": command["command"],
                                  "response": None, "terminal": False}
        while len(self.results) > MAX_RESULTS:
            expired = next((seq for seq, row in self.results.items() if row["terminal"]), None)
            if expired is None:
                raise SessionError("pending_result_limit")
            del self.results[expired]
        return True

    def _result(self, sequence):
        saved = self.results.get(sequence)
        if saved is None or saved["response"] is None:
            return None
        # Never recursively embed earlier result queries. The projection stays
        # bounded regardless of the number of times a client reconciles.
        fields = {"seq", "event", "state", "repeat", "changed", "track", "frame", "resume_available",
                  "queue_frame", "queue_frames", "target_frame", "target_queue_frame",
                  "reason", "outcome", "stop_confirmed", "attempt",
                  "effect", "applied_frame", "ramp_frames", "entry", "queue_index",
                  "queue_revision", "affected_entry", "target_entry", "target_track", "queue_changed",
                  "group_id", "imported_track", "imported_frames", "track_count",
                  "imported_tracks", "imported_entries", "imported_sources", "import_seq", "cancel_seq"}
        fields.update({"program", "program_frame", "program_frames", "target_program_frame",
                       "imported_program", "source_program", "affected_program", "enqueued_program",
                       "affected_entries", "imported_programs", "source_programs", "playlist_sha256",
                       "enqueued_programs", "enqueued_entries"})
        result = {"command": saved["command"],
                  **{key: value for key, value in saved["response"].items() if key in fields}}
        if "rtp" in saved["response"]:
            # Reconnecting clients need the same source/clock evidence as the
            # original completion. Validate this bounded exception to the
            # scalar projection and detach it from the retained receipt.
            result["rtp"] = validate_rtp_metadata(saved["response"]["rtp"])
        return result

    def _reject_pending(self, reason, *, stop_confirmed, except_seq=None):
        for sequence, saved in tuple(self.results.items()):
            if (sequence != except_seq and not saved["terminal"]
                    and saved["response"] is not None):
                self.reject({"seq": sequence}, reason, stop_confirmed=stop_confirmed)

    def poll(self, *, active=False):
        self._poll_had_command = False
        if self.service_import() or self.pending_replacement is not None:
            # A prepared replacement owns this checkpoint through old STOP.
            # Do not read another command that could overwrite its transition
            # or its newly scheduled START before the attempt observes it.
            return
        try:
            command = self.commands.read()
        except SessionError as error:
            self._poll_had_command = True
            self.command_count = min(MAX_COMMAND_COUNT, self.command_count + 1)
            self.reject(None, error.code)
            return
        if command is None:
            return
        self._poll_had_command = True
        if command is EOF:
            command = {"command": "eof"}
            if active:
                self.transition = command
            else:
                self.finish(command, stop_confirmed=True)
            return
        self.command_count = min(MAX_COMMAND_COUNT, self.command_count + 1)
        if (not isinstance(command, dict)
                or type(command.get("seq")) is not int or not 1 <= command["seq"] <= MAX_SEQUENCE
                or not isinstance(command.get("command"), str)
                or command["command"] not in COMMAND_FIELDS
                or set(command) - {"seq", "command"} - COMMAND_FIELDS[command["command"]]
                or (("frame" in command) != (command["command"] in {"seek", "seek_queue", "seek_program"}))
                or (("result_seq" in command) != (command["command"] == "result"))):
            self.reject(command, "invalid_command", remember=False)
            return
        # Capture a requested result before this request enters the bounded
        # cache: otherwise asking for its oldest entry would itself evict it.
        requested = (self._result(command["result_seq"])
                     if command["command"] == "result"
                     and type(command["result_seq"]) is int else None)
        if not self._remember(command):
            return
        kind = command["command"]
        if kind == "result" and (type(command["result_seq"]) is not int
                                 or not 1 <= command["result_seq"] <= MAX_SEQUENCE):
            self.reject(command, "invalid_result_sequence")
            return
        if kind == "result" and requested is None:
            self.reject(command, "result_unavailable")
            return
        if kind in {"import", "import_rtp"} | BATCH_IMPORTS:
            self.import_source(command, active=active)
            return
        if kind == "cancel_import":
            self.cancel_import(command)
            return
        if kind == "set_repeat" and (type(command.get("mode")) is not str
                                     or command["mode"] not in {"off", "program", "queue"}):
            self.reject(command, "invalid_repeat_mode", repeat=self.repeat)
            return
        if (not self.queue.entries
                and kind in {"play", "resume", "seek", "seek_queue", "next", "previous"} | PROGRAM_COMMANDS):
            self.reject(command, "queue_empty")
            return
        mix_record = None
        if kind == "mix":
            if self.mixer is None:
                self.reject(command, "mix_not_prepared")
                return
            try:
                mix_record = self.mixer.normalize(command)
            except SessionMixError as error:
                self.reject(command, error.code)
                return
        group_selection = None
        if kind == "group":
            if self.groups is None:
                self.reject(command, "group_catalog_required")
                return
            try:
                if "rooms" in command and type(command["rooms"]) is not list:
                    raise SessionGroupError("invalid_group_rooms")
                group_selection = self.groups.prepare(command.get("group_id"), command.get("rooms"))
            except SessionGroupError as error:
                self.reject(command, error.code)
                return
        if kind == "seek" and (type(command["frame"]) is not int
                               or not 0 <= command["frame"] <= self.tracks[self.track].frames):
            self.reject(command, "invalid_seek_frame")
            return
        if kind in {"play", "resume"} and (active or self.frame is None):
            self.reject(command, "already_playing" if active else "resume_position_unknown")
            return
        queue_plan = None
        program_page = None
        if kind == "programs":
            try:
                if "queue_revision" in command:
                    self.check_queue_revision(command["queue_revision"])
                program_page = self.program_page(command.get("offset", 0), command.get("queue_revision"))
            except QueueError as error:
                self.reject(command, error.code)
                return
        source_page = None
        if kind == "sources":
            try:
                source_page = self.source_page(command.get("offset", 0), command.get("source_revision"))
            except QueueError as error:
                self.reject(command, error.code)
                return
        if (kind in QUEUE_COMMANDS or kind in PROGRAM_COMMANDS or kind in PROGRAM_EDIT_COMMANDS
                or kind in {"next", "previous", "seek_queue"}):
            try:
                edit = command
                if kind in PROGRAM_EDIT_COMMANDS:
                    edit = self.program_batch_edit(command)
                elif kind in PROGRAM_COMMANDS:
                    edit, command = self.program_edit(command)
                elif kind == "seek_queue":
                    entry, offset = self.locate_queue_frame(command)
                    edit = {"command": "select", "entry": entry}
                    command = {**command, "_entry_frame": offset}
                elif kind in {"next", "previous"}:
                    edit = {"command": "select", "entry": self.queue.neighbor(kind)}
                queue_plan = (self.queue.prepare_batch(edit) if kind in PROGRAM_EDIT_COMMANDS
                              else self.queue.prepare(edit))
            except (QueueError, ProgramError) as error:
                self.reject(command, error.code)
                return
        if (active and self.start_command is not None
                and kind not in {"status", "queue", "programs", "sources", "result", "stop", "pause", "halt", "mix", "clear_queue",
                                 "set_repeat"}
                and (queue_plan is None or queue_plan.changes_current or kind == "seek_queue"
                     or kind in PROGRAM_COMMANDS)
                and (group_selection is None
                     or not self.groups.is_current(group_selection))):
            self.reject(command, "start_pending")
            return
        self._response({"event": "accepted", "seq": command["seq"], "command": kind})
        if (kind in {"play", "resume", "pause", "halt", "seek", "seek_queue", "select", "next", "previous",
                     "clear_queue"} | PROGRAM_COMMANDS
                or queue_plan is not None and queue_plan.changed
                or group_selection is not None and not self.groups.is_current(group_selection)):
            self.supersede_replacement()
            self.cancel_recovery("playback_command", command)
        elif kind == "stop":
            self.cancel_recovery("playback_command", command)
        if kind == "status":
            settings = {} if self.mixer is None else {"mix": self.mixer.metadata()}
            if self.groups is not None:
                settings["group"] = self.groups.metadata()
            self.complete(command, attempt=self.attempt, failure_count=self.failure_count,
                          last_failure=self.last_failure, source_import=self.import_status(),
                          transport=self.transport(),
                          recovery=self.recovery.metadata(), **settings)
        elif kind == "set_repeat":
            changed = self.repeat != command["mode"]
            self.repeat = command["mode"]
            self.complete(command, effect="repeat_changed", changed=changed)
        elif kind == "queue":
            self.complete(command, queue=self.queue.metadata(), sources=len(self.tracks))
        elif kind == "programs":
            self.complete(command, programs=program_page)
        elif kind == "sources":
            self.complete(command, sources=source_page)
        elif kind == "result":
            self.complete(command, result=requested)
        elif kind == "mix":
            if active:
                try:
                    self.mixer.queue(command["seq"], mix_record)
                except SessionMixError as error:
                    self.reject(command, error.code)
            else:
                self.mixer.update(mix_record)
                self.complete(command, effect="stored_for_next_start")
        elif group_selection is not None:
            if self.groups.is_current(group_selection):
                self.complete(command, effect="group_unchanged")
            else:
                self.pending_group = group_selection
                if active:
                    self.transition = command
                else:
                    self.apply(command, was_playing=False)
        elif queue_plan is not None:
            if not queue_plan.changes_current and kind != "seek_queue" and kind not in PROGRAM_COMMANDS:
                self.commit_queue_edit(command, queue_plan)
                self.complete(command, **self.queue_edit_details(command, queue_plan))
            else:
                # A current-entry replacement is only published after every
                # old receiver has independently acknowledged its stop.
                self.pending_queue = queue_plan
                if active:
                    self.transition = command
                else:
                    self.apply(command, was_playing=False)
        elif active:
            self.transition = command
        else:
            self.apply(command, was_playing=False)

    def source_profiles(self):
        """Read the admitted current geometry without reopening configuration."""
        if self.groups is not None:
            return self.groups.current.profiles
        return _selection(self.options.get("members"), self.options.get("profiles"), None, None)

    def source_plans(self, command, *, frames=None):
        """Validate both publications before any source or queue state changes."""
        queue_command = {key: command[key] for key in ("command", "seq", "after") if key in command}
        if command["command"] == "import_rtp":
            # The capture's complete duration becomes known in the worker.
            # Admit a slot now, then recheck the observed horizon at publication.
            queue_command["command"] = "import"
        if command["command"] in BATCH_IMPORTS:
            # Before preparation, admit one slot and the insertion target. The
            # worker receives the remaining capacity; all actual horizons and
            # the possibly changed owner state are checked again at publication.
            horizons = (1,) if frames is None else frames
            queue_plan = self.queue.prepare_imports(queue_command, len(horizons))
            if queue_plan.details["imported_tracks"][0] != len(self.tracks):
                raise SessionError("source_inventory_mismatch")
            if self.groups is not None:
                group_plan = self.groups.prepare_sources(horizons)
            else:
                group_plan = None
                try:
                    for count in horizons:
                        group.validate_session(count, 2_000_000_000, self.source_profiles())
                except ValueError:
                    raise SourceImportError("receiver_frame_limit") from None
            return queue_plan, group_plan
        queue_plan = self.queue.prepare_import(queue_command)
        if queue_plan.details["imported_track"] != len(self.tracks):
            raise SessionError("source_inventory_mismatch")
        horizon = ((1 if frames is None else frames) if command["command"] == "import_rtp"
                   else command["frames"])
        group_plan = None
        if self.groups is not None:
            group_plan = self.groups.prepare_source(horizon)
        else:
            try:
                group.validate_session(horizon, 2_000_000_000, self.source_profiles())
            except ValueError:
                raise SourceImportError("receiver_frame_limit") from None
        return queue_plan, group_plan

    def publish_source(self, command, prepared):
        if command["command"] in BATCH_IMPORTS:
            return self.publish_batch(command, prepared)
        is_rtp = command["command"] == "import_rtp"
        expected_start = 0 if is_rtp or command["decode"] else command["start_frame"]
        if (type(prepared) is not PreparedImport or not isinstance(prepared.path, Path)
                or not prepared.path.is_absolute() or type(prepared.frames) is not int
                or not 1 <= prepared.frames <= MAX_FRAMES
                or not is_rtp and prepared.frames != command["frames"]
                or type(prepared.start_frame) is not int or prepared.start_frame != expected_start
                or any(type(digest) is not str or len(digest) != 64
                       or any(character not in "0123456789abcdef" for character in digest)
                       for digest in (prepared.source_sha256, prepared.pcm_sha256))):
            raise SourceImportError("invalid_prepared_import")
        rtp = None
        if is_rtp:
            try:
                rtp = validate_rtp_metadata(prepared.rtp)
                if (rtp["clock_rate_hz"] != command["rate"]
                        or rtp["payload_type"] != command["payload_type"]
                        or rtp["canonical_frames"] != prepared.frames
                        or rtp["canonical_pcm_sha256"] != prepared.pcm_sha256):
                    raise ValueError("RTP source binding")
                relative = prepared.path.relative_to(self.directory)
                if ".." in relative.parts:
                    raise ValueError("source path outside owner")
            except (ValueError, TypeError):
                raise SourceImportError("invalid_prepared_import") from None
        elif prepared.rtp is not None:
            raise SourceImportError("invalid_prepared_import")
        # Reconstruct plans against the state at publication. This is also the
        # transaction boundary for a background preparer: an insertion target
        # removed in the meantime or a changed group must be checked again.
        queue_plan, group_plan = self.source_plans(command, frames=prepared.frames)
        tracks = (*self.tracks, Track(prepared.path, prepared.start_frame, prepared.frames,
                                      prepared.source_sha256, prepared.pcm_sha256, rtp))
        programs = self.programs.append((prepared.frames,), whole_program=False)
        # These are pure owner-thread commits, with no callback or I/O between
        # validation and publication. The current entry/cursor/mix are retained.
        was_empty = not self.queue.entries
        if group_plan is not None:
            self.groups.commit_source(group_plan)
        self.queue.commit_import(queue_plan)
        self.tracks = tracks
        self.programs = programs
        if was_empty:
            self.frame, self.state, self.want_play = 0, "paused", False
        self.complete(command, effect="source_imported", imported_frames=prepared.frames,
                      **({"rtp": validate_rtp_metadata(rtp)} if is_rtp else {}),
                      **queue_plan.details)

    def publish_batch(self, command, prepared):
        """Install every prepared entry in one owner-thread transaction."""
        queue_plan, group_plan, tracks, programs = self.batch_publication(command, prepared)
        details = self.batch_details(command, prepared, queue_plan)
        # Preparation/validation cannot expose a prefix. These commits perform
        # no callbacks or file I/O, so observers see one complete append with
        # the existing playback entry, cursor and room intent unchanged.
        was_empty = not self.queue.entries
        if group_plan is not None:
            self.groups.commit_sources(group_plan)
        self.queue.commit_imports(queue_plan)
        self.tracks, self.programs = tracks, programs
        if was_empty:
            self.frame, self.state, self.want_play = 0, "paused", False
        self.complete(command, **details)

    def batch_publication(self, command, prepared):
        """Validate a complete candidate without changing the usable program."""
        is_playlist = command["command"] in PLAYLIST_IMPORTS
        expected = PreparedPlaylist if is_playlist else PreparedProgram
        if (type(prepared) is not expected or type(prepared.tracks) is not tuple
                or not 1 <= len(prepared.tracks) <= MAX_TRACKS):
            raise SourceImportError("invalid_prepared_import")
        if is_playlist and (type(prepared.manifest_sha256) is not str or len(prepared.manifest_sha256) != 64
                            or any(character not in "0123456789abcdef" for character in prepared.manifest_sha256)):
            raise SourceImportError("invalid_prepared_import")
        program_segments = self.playlist_program_segments(prepared) if is_playlist else (len(prepared.tracks),)
        segmented = not is_playlist or prepared.program_segments is not None
        tails, offset = set(), 0
        for count in program_segments:
            offset += count
            tails.add(offset - 1)
        paths = set()
        for index, source in enumerate(prepared.tracks):
            if (type(source) is not PreparedImport or not isinstance(source.path, Path)
                    or not source.path.is_absolute() or source.path in paths
                    or type(source.start_frame) is not int or source.start_frame != 0
                    or source.rtp is not None
                    or type(source.frames) is not int
                    or not 1 <= source.frames <= (SEGMENT_FRAMES if segmented else MAX_FRAMES)
                    or segmented and index not in tails and source.frames != SEGMENT_FRAMES
                    or any(type(digest) is not str or len(digest) != 64
                           or any(character not in "0123456789abcdef" for character in digest)
                           for digest in (source.source_sha256, source.pcm_sha256))):
                raise SourceImportError("invalid_prepared_import")
            try:
                relative = source.path.relative_to(self.directory)
            except ValueError:
                raise SourceImportError("invalid_prepared_import") from None
            if ".." in relative.parts:
                raise SourceImportError("invalid_prepared_import")
            paths.add(source.path)
        horizons = tuple(source.frames for source in prepared.tracks)
        queue_plan, group_plan = self.source_plans(command, frames=horizons)
        tracks = (*self.tracks, *(Track(source.path, source.start_frame, source.frames,
                                       source.source_sha256, source.pcm_sha256)
                                  for source in prepared.tracks))
        programs, offset = self.programs, 0
        for count in program_segments:
            programs = programs.append(horizons[offset:offset + count], whole_program=True)
            offset += count
        return queue_plan, group_plan, tracks, programs

    @staticmethod
    def playlist_program_segments(prepared):
        """Preserve complete file boundaries without inferring them from duration."""
        groups = prepared.program_segments
        if groups is None:
            return (1,) * len(prepared.tracks)
        if (type(groups) is not tuple or not 1 <= len(groups) <= len(prepared.tracks)
                or any(type(count) is not int or not 1 <= count <= MAX_TRACKS for count in groups)
                or sum(groups) != len(prepared.tracks)):
            raise SourceImportError("invalid_prepared_import")
        return groups

    def batch_details(self, command, prepared, queue_plan):
        is_playlist = command["command"] in PLAYLIST_IMPORTS
        replacing = command["command"] in REPLACEMENTS
        heads, offset = [], 0
        if is_playlist:
            for count in self.playlist_program_segments(prepared):
                heads.append(offset)
                offset += count
        identity = ({"imported_programs": [queue_plan.imported_entries[index] for index in heads],
                     "source_programs": [queue_plan.imported_tracks[index] + 1 for index in heads],
                     "playlist_sha256": prepared.manifest_sha256} if is_playlist else
                    {"imported_program": queue_plan.imported_entries[0],
                     "source_program": queue_plan.imported_tracks[0] + 1})
        return {"effect": ("playlist" if is_playlist else "program") + ("_replaced" if replacing else "_imported"),
                "imported_sources": len(prepared.tracks),
                "imported_frames": sum(source.frames for source in prepared.tracks),
                **({"stop_confirmed": True} if replacing else {}), **identity, **queue_plan.details}

    def stage_replacement(self, command, prepared):
        """Keep the old queue until every old receiver has confirmed STOP."""
        publication = self.batch_publication(command, prepared)
        self.pending_import = command
        self.pending_replacement = (*publication, self.batch_details(command, prepared, publication[0]))
        if self.state in {"starting", "playing"} or self.want_play and self.start_command is not None:
            self.transition = command
        else:
            self.apply_replacement(command)
        return True

    def apply_replacement(self, command):
        if (self.pending_import is None or self.pending_import["seq"] != command["seq"]
                or self.pending_replacement is None):
            raise SessionError("missing_replacement_transition")
        queue_plan, group_plan, tracks, programs, details = self.pending_replacement
        # This pure owner-thread publication is reached only while quiescent
        # or after STOP evidence. Retained source identities and charges remain.
        if group_plan is not None:
            self.groups.commit_sources(group_plan)
        self.queue.commit_imports(queue_plan)
        self.tracks, self.programs = tracks, programs
        self.pending_import = self.pending_import_cancel = self.pending_replacement = None
        self.frame, self.state, self.want_play = 0, "paused", False
        if command["play"]:
            self.want_play, self.start_command = True, command
            # Harmless queue edits can run before START is observed. As with
            # other handoffs, report the revision at that actual observation.
            self.start_details = {key: value for key, value in details.items() if key != "queue_revision"}
        else:
            self.complete(command, **details)

    def import_source(self, command, *, active):
        try:
            normalized = validate_import(command)
            if self.importer is None:
                raise SourceImportError("source_import_unavailable")
            asynchronous = getattr(self.importer, "asynchronous", False) is True
            if self.pending_import is not None:
                raise SourceImportError("source_import_busy")
            if active and not asynchronous:
                raise SourceImportError("source_import_requires_pause")
            self.source_plans(normalized)
            limits = ({"max_tracks": min(MAX_TRACKS - len(self.tracks),
                                         MAX_ENTRIES if normalized["command"] in REPLACEMENTS
                                         else MAX_ENTRIES - len(self.queue.entries))}
                      if normalized["command"] in BATCH_IMPORTS else {})
            if asynchronous:
                self.importer.submit(normalized, self.source_profiles(), **limits)
                self.pending_import = normalized
                self._response({"event": "accepted", "seq": command["seq"], "command": command["command"]})
                if normalized["command"] in REPLACEMENTS:
                    self.cancel_recovery("playback_command", normalized)
            else:
                self._response({"event": "accepted", "seq": command["seq"], "command": command["command"]})
                if normalized["command"] in REPLACEMENTS:
                    self.cancel_recovery("playback_command", normalized)
                def checkpoint():
                    self.signals.check()
                    self.events.service()
                prepared = self.importer.prepare(normalized, self.source_profiles(), checkpoint=checkpoint,
                                                 **limits)
                if normalized["command"] in REPLACEMENTS:
                    self.stage_replacement(normalized, prepared)
                else:
                    self.publish_source(normalized, prepared)
        except (SourceImportError, QueueError, SessionGroupError) as error:
            if getattr(error, "cleanup_failed", False):
                self.importer = None
                self.exit_code = 1
                self.reject(command, "source_import_cleanup_failed")
                return
            self.reject(command, error.code)

    def supersede_replacement(self):
        """A later accepted playback choice fences an unpublished replacement.

        Cancellation saves work when available; the terminal receipt is the
        publication fence even if a result is already buffered or cancellation
        is backpressured. Keep the slot until the worker proves job retirement.
        """
        command = self.pending_import
        if (command is None or command["command"] not in REPLACEMENTS
                or self.pending_import_cancel is not None or self.pending_replacement is not None):
            return
        saved = self.results.get(command["seq"])
        if saved is None or saved["terminal"]:
            return
        reason = "source_replacement_superseded"
        cancel = getattr(self.importer, "cancel", None)
        if callable(cancel):
            try:
                if type(cancel(command["seq"])) is not bool:
                    raise SourceImportError("invalid_import_result")
            except SourceImportError as error:
                if getattr(error, "cleanup_failed", False) or error.code == "invalid_import_result":
                    reason = ("source_import_cleanup_failed" if getattr(error, "cleanup_failed", False)
                              else error.code)
                    self.importer = self.pending_import = None
                    self.exit_code = 1
        self.reject(command, reason)

    def cancel_import(self, command):
        """Fence one unpublished source without stopping the current audio.

        Admission is separate from completion: retain the preparation slot and
        both command receipts until the worker proves terminal job cleanup.
        A successful preparation racing an admitted cancel is discarded too.
        """
        target = command.get("import_seq")
        if type(target) is not int or not 1 <= target <= MAX_SEQUENCE:
            self.reject(command, "invalid_import_sequence")
            return
        pending = self.pending_import
        if pending is None or pending["seq"] != target:
            self.reject(command, "source_import_not_pending")
            return
        saved = self.results.get(target)
        if saved is None or saved["terminal"]:
            self.reject(command, "source_import_not_pending")
            return
        if self.pending_import_cancel is not None:
            self.reject(command, "source_import_cancel_pending")
            return
        cancel = getattr(self.importer, "cancel", None)
        if getattr(self.importer, "asynchronous", False) is not True or not callable(cancel):
            self.reject(command, "source_import_cancel_unavailable")
            return
        try:
            requested = cancel(target)
            if requested is False:
                self.reject(command, "source_import_already_finished")
                return
            if requested is not True:
                raise SourceImportError("invalid_import_result")
        except SourceImportError as error:
            reason = ("source_import_cleanup_failed" if getattr(error, "cleanup_failed", False)
                      else error.code)
            if getattr(error, "cleanup_failed", False) or error.code == "invalid_import_result":
                self.importer = None
                self.pending_import = None
                self.exit_code = 1
                self.reject(pending, reason)
            self.reject(command, reason)
            return
        self.pending_import_cancel = dict(command)
        self._response({"event": "accepted", "seq": command["seq"], "command": "cancel_import",
                        "import_seq": target})

    def _settle_import_cancel(self, command, *, reason=None):
        if command is None or self.done:
            return
        saved = self.results.get(command["seq"])
        if saved is None or saved["terminal"]:
            return
        if reason is None:
            self.complete(command, effect="source_import_cancelled", import_seq=command["import_seq"])
        else:
            self.reject(command, reason, import_seq=command["import_seq"])

    def service_import(self):
        """Consume at most one bounded worker result at an owner checkpoint.

        The preparer performs all source I/O and decoding. Publication is pure
        memory work, deferred around saved STOP-fenced handoff plans so an
        otherwise harmless append cannot invalidate their admitted revisions.
        A terminally rejected command can never publish a late worker result.
        """
        command = self.pending_import
        if self.pending_replacement is not None:
            saved = None if command is None else self.results.get(command["seq"])
            if self.done or saved is None or saved["terminal"]:
                # This worker result was already consumed. Recovery can reject
                # its handoff; never wait for a second, nonexistent job result.
                self.pending_import = self.pending_import_cancel = self.pending_replacement = None
            return
        if (command is None or self.importer is None or self.transition is not None
                or self.pending_queue is not None or self.pending_group is not None):
            return
        cancellation = self.pending_import_cancel
        try:
            result = self.importer.poll()
            if result is None:
                return
            error, prepared = getattr(result, "error", None), getattr(result, "prepared", None)
            if (type(getattr(result, "seq", None)) is not int or result.seq != command["seq"]
                    or (error is None) == (prepared is None)
                    or error is not None and not isinstance(error, SourceImportError)):
                raise SourceImportError("invalid_import_result")
            if error is not None:
                raise error
            self.pending_import = None
            self.pending_import_cancel = None
            saved = self.results.get(command["seq"])
            if self.done or saved is None or saved["terminal"]:
                return
            if cancellation is not None:
                expected = (PreparedPlaylist if command["command"] in PLAYLIST_IMPORTS else
                            PreparedProgram if command["command"] in BATCH_IMPORTS else PreparedImport)
                if type(prepared) is not expected:
                    raise SourceImportError("invalid_import_result")
                self.reject(command, "source_import_cancelled", cancel_seq=cancellation["seq"])
                self._settle_import_cancel(cancellation)
                return
            if command["command"] in REPLACEMENTS:
                return self.stage_replacement(command, prepared)
            self.publish_source(command, prepared)
        except (SourceImportError, QueueError, SessionGroupError) as error:
            self.pending_import = None
            self.pending_import_cancel = None
            self.pending_replacement = None
            if (getattr(error, "cleanup_failed", False)
                    or error.code in {"invalid_import_result", "invalid_prepared_import"}):
                self.importer = None
                self.exit_code = 1
            saved = self.results.get(command["seq"])
            reason = ("source_import_cleanup_failed" if getattr(error, "cleanup_failed", False)
                      else error.code)
            if not self.done and saved is not None and not saved["terminal"]:
                self.reject(command, reason,
                            **({"cancel_seq": cancellation["seq"]} if cancellation is not None else {}))
            self._settle_import_cancel(cancellation,
                                       reason=None if reason == "source_import_cancelled" else reason)

    def mix_applied(self, observation):
        sequence, frame, ramp = self.mixer.applied(observation)
        self.complete({"seq": sequence, "command": "mix"}, effect="source_mix",
                      attempt=self.attempt, applied_frame=self.attempt_start + frame,
                      ramp_frames=ramp)

    def mix_rejected(self, observation):
        sequence, reason = self.mixer.rejected(observation)
        self.reject({"seq": sequence}, reason)

    def reject_unapplied_mix(self, *, stop_confirmed):
        if self.mixer is not None:
            for sequence in self.mixer.unfinished():
                self.reject({"seq": sequence}, "mix_not_applied", stop_confirmed=stop_confirmed)

    def apply(self, command, *, was_playing):
        kind = command["command"]
        details = {}
        if kind in {"stop", "eof"}:
            self.finish(command, stop_confirmed=True)
            return
        if kind in REPLACEMENTS:
            self.apply_replacement(command)
            return
        if kind == "halt":
            # Cancellation reaches here only after every old receiver has
            # acknowledged STOP. Rewind the complete current occurrence;
            # unlike a pause, this explicit position needs no cursor evidence.
            program = self.programs.current(self.queue)
            if program is not None:
                self.queue.commit(self.queue.prepare({"command": "select", "entry": program["entries"][0]}))
            self.frame = 0 if program is not None else None
            self.state, self.want_play = "paused", False
            self.complete(command, effect="playback_halted", stop_confirmed=True)
            return
        if kind == "seek":
            self.frame = command["frame"]
        elif kind == "group":
            selection, self.pending_group = self.pending_group, None
            if selection is None:
                raise SessionError("missing_group_transition")
            self.groups.commit(selection)
            if self.mixer is not None:
                self.mixer.select_members(selection.member_ids)
            self.options["group_id"] = selection.group_id
            details = {"effect": "group_selected", "stop_confirmed": True}
            if self.frame is None and self.queue.entries:
                # A stop acknowledgment alone cannot identify the common
                # continuation frame. Keep command access for an explicit seek.
                self.state, self.want_play = "paused", False
                self.complete(command, outcome="position_unknown", **details)
                return
        elif (kind in QUEUE_COMMANDS or kind in PROGRAM_COMMANDS or kind in PROGRAM_EDIT_COMMANDS
              or kind in {"next", "previous", "seek_queue"}):
            plan, self.pending_queue = self.pending_queue, None
            if plan is None:
                raise SessionError("missing_queue_transition")
            self.commit_queue_edit(command, plan)
            # Position reports the current revision when START is observed;
            # harmless edits may be admitted while that observation is pending.
            details = {key: value for key, value in self.queue_edit_details(command, plan).items()
                       if key != "queue_revision"}
            self.frame = (command["_entry_frame"] if kind == "seek_queue" or kind in PROGRAM_COMMANDS
                          else 0 if self.queue.entries else None)
            if kind == "seek_queue":
                details.update(target_frame=self.frame, target_queue_frame=command["frame"])
            elif kind == "seek_program":
                details.update(target_frame=self.frame, target_program_frame=command["frame"])
            elif kind == "replace_programs":
                # Existing sources need no producer. The ordinary pending-queue
                # fence keeps append publication out until old STOP is proven.
                # Playback is explicit, independently of the previous state.
                self.state, self.want_play = "paused", False
                if command.get("play", False):
                    self.want_play, self.start_command = True, command
                    self.start_details = details
                else:
                    self.complete(command, **details)
                return
        if not self.queue.entries:
            # A final removal/clear is committed only after the current STOP
            # fence. Retain the owner and its sources, without a successor.
            self.frame, self.state, self.want_play = None, "paused", False
            self.complete(command, **{**details, "stop_confirmed": True})
        elif kind == "pause":
            self.state, self.want_play = "paused", False
            self.complete(command, stop_confirmed=True)
        elif kind in {"play", "resume"} or was_playing:
            if self.frame == self.tracks[self.track].frames:
                self.state, self.want_play = "ended", False
                self.complete(command, **details)
            else:
                self.want_play, self.start_command = True, command
                self.start_details = details
        else:
            self.state = "paused"
            self.complete(command, **details)

    def save_stopped(self, importer):
        """Publish settled intent after receiver STOP and verified producer retirement."""
        if not self.done or self.state != "stopped" or not self.output_stop_confirmed:
            raise SessionError("checkpoint_stop_unconfirmed")
        storage = importer.storage_state()
        profiles = self.source_profiles()
        selection = {"members": len(profiles), "profiles": list(profiles.values()),
                     "group_id": None, "catalog": None}
        if self.groups is not None:
            selection = {"members": None, "profiles": None, "group_id": self.groups.current.group_id,
                         "catalog": {"path": str(self.groups.path.relative_to(self.directory)),
                                     "sha256": self.groups.catalog_sha256}}
            if self.groups.room_override is not None:
                selection["room_ids"] = list(self.groups.room_override)
        state = {"schema": session_checkpoint.SCHEMA, "frame": self.frame, "repeat": self.repeat,
                 "tracks": [{"path": str(track.path.relative_to(self.directory)),
                             "start_frame": track.start_frame, "frames": track.frames,
                             "source_sha256": track.source_sha256, "pcm_sha256": track.pcm_sha256,
                             **({"rtp": track.rtp} if track.rtp is not None else {})}
                            for track in self.tracks],
                 "queue": self.queue.export_state(),
                 "programs": self.programs.export_state(),
                 "mix": None if self.mixer is None else self.mixer.export_state(),
                 "selection": selection, "storage": storage,
                 "history": {"failure_count": self.failure_count, "last_failure": self.last_failure,
                             "exit_code": self.exit_code}}
        try:
            return session_checkpoint.save_checkpoint(self.directory, state)
        except session_checkpoint.CheckpointError as error:
            raise SessionError(error.code) from None

    def finish(self, command, *, stop_confirmed):
        self.cancel_recovery("session_stopped", command)
        self.output_stop_confirmed = stop_confirmed is True
        self.state, self.done, self.want_play = "stopped", True, False
        self._reject_pending("session_stopped", stop_confirmed=stop_confirmed,
                             except_seq=command.get("seq"))
        self.complete(command, stop_confirmed=stop_confirmed)
        self.emit("stopped", stop_confirmed=stop_confirmed, reason=command["command"])

    def started(self, detail):
        if (self.track is None or not isinstance(detail, dict) or detail.get("event") != "started"
                or detail.get("frames") != self.tracks[self.track].frames - self.attempt_start
                or self.groups is not None
                and detail.get("members") != self.groups.metadata()["members"]):
            raise SessionError("invalid_start_observation")
        self.state = "playing"
        self.emit("started", seq=None if self.start_command is None else self.start_command["seq"],
                  attempt=self.attempt, track=self.track, source_frame=self.attempt_start,
                  group_id=self.options.get("group_id"),
                  entry=self.queue.current_id, queue_revision=self.queue.revision,
                  **{key: detail[key] for key in ("stream_id", "epoch", "frames", "anchor_ns", "members")})
        self.complete(self.start_command, **self.start_details)
        self.start_command = None
        self.start_details = {}

    def stopped_attempt(self, error):
        report = getattr(error, "report", None)
        if not isinstance(report, dict) or report.get("stop_confirmed") is not True:
            self.state, self.done, self.exit_code = "failed", True, 1
            self._reject_pending("stop_unconfirmed", stop_confirmed=False)
            self.emit("failed", reason="stop_unconfirmed", stop_confirmed=False)
            return
        position = report.get("resume_position", {})
        cursor = position.get("source_frame")
        remaining = self.tracks[self.track].frames - self.attempt_start
        exact = (position.get("status") == "exact" and type(cursor) is int and 0 <= cursor <= remaining)
        self.frame = self.attempt_start + cursor if exact else None
        self.state = "paused"
        if self.start_command is not None:
            self.complete(self.start_command, **{**self.start_details,
                          "outcome": "interrupted", "stop_confirmed": True})
            self.start_command = None
            self.start_details = {}
        command = self.transition
        self.transition = None
        if command is None:
            self.exit_code = 128 + error.signum
            self.finish({"command": signal.Signals(error.signum).name}, stop_confirmed=True)
        else:
            self.state = "paused"
            try:
                self.apply(command, was_playing=command["command"] not in {"pause", "halt", "stop", "eof"})
            except (OSError, ValueError) as failure:
                # Configuration revalidation happens after the old output has
                # stopped. Preserve that observation if the replacement fails.
                failure.failure_report = report
                raise

    def recover_attempt(self, error, control):
        """Retain commands after an ordinary, independently stopped attempt.

        This method is called only for the exception captured directly from
        group.play, after the mix context has closed. It cannot turn source
        snapshot failures, controller callbacks or context cleanup into a
        recoverable transport error merely because an exception has a report.
        """
        if (control.controller_failed
                or isinstance(error, (SessionError, SessionGroupError, SessionMixError, QueueError))):
            return False
        report = getattr(error, "failure_report", None)
        remaining = self.tracks[self.track].frames - self.attempt_start
        if (not isinstance(report, dict)
                or report.get("schema") != "ffw.host-group-failure-stop.v1"
                or report.get("stop_confirmed") is not True
                or report.get("cleanup_failed", False) is not False
                or getattr(error, "cleanup_failed", False) is not False
                or type(report.get("frames")) is not int or report["frames"] != remaining):
            return False
        position = report.get("resume_position")
        cursor = position.get("source_frame") if isinstance(position, dict) else None
        exact = (isinstance(position, dict) and position.get("status") == "exact"
                 and type(cursor) is int and 0 <= cursor <= remaining)
        retry = (self.state == "playing" and self.start_command is None
                 and self.transition is None and self.pending_queue is None
                 and self.pending_group is None and self.pending_replacement is None
                 # An accepted mute or attenuation may still be in flight.
                 # Rejecting it below cannot authorize replay at the old gain.
                 and (self.mixer is None or not self.mixer.pending)
                 and (self.pending_import is None or self.pending_import["command"] not in REPLACEMENTS)
                 and report.get("phase") == "playback"
                 and report.get("failure_kind") in {"transport_failed", "process_failed"}
                 and exact and cursor < remaining and self.attempt < MAX_ATTEMPTS)
        self.frame = self.attempt_start + cursor if exact else None
        self.state, self.want_play = "paused", False
        # A later successful attempt does not erase a failed program. An actual
        # SIGINT/SIGTERM still supplies its normal signal exit in run().
        self.exit_code = 1
        self.failure_count = min(MAX_ATTEMPTS, self.failure_count + 1)
        kinds = {"decoder_failed", "transport_failed", "io_failed", "process_failed", "validation_failed"}
        phases = {"preparing", "provisioning", "playback", "finishing", "exporting"}
        kind, phase = report.get("failure_kind"), report.get("phase")
        self.last_failure = {
            "attempt": self.attempt,
            "failure_kind": kind if isinstance(kind, str) and kind in kinds else "playback_failed",
            "phase": phase if isinstance(phase, str) and phase in phases else "unknown",
        }
        self.reject_unapplied_mix(stop_confirmed=True)
        self._reject_pending("playback_failed", stop_confirmed=True)
        self.transition = self.start_command = self.pending_queue = self.pending_group = None
        self.start_details = {}
        self.emit("playback_failed", reason="playback_failed", recoverable=True,
                  stop_confirmed=True, failure_count=self.failure_count,
                  **self.last_failure, **self.position())
        if retry and self.recovery.schedule(self.recovery_selection()):
            pending = self.recovery.pending
            self.emit("recovery_scheduled", retry=pending.retry, delay_ms=pending.delay_ms,
                      recovery=self.recovery.metadata(), **self.position())
        return True

    def recovery_selection(self):
        """Bind a retry to the settled source, cursor and group it recovered."""
        members = None if self.groups is None else self.groups.current.member_ids
        return (self.queue.current_id, self.track, self.frame, self.options.get("group_id"), members)

    def cancel_recovery(self, reason, command=None):
        pending = self.recovery.cancel()
        if pending is not None:
            self.emit("recovery_cancelled", retry=pending.retry, reason=reason,
                      seq=None if command is None else command.get("seq"),
                      recovery=self.recovery.metadata(), **self.position())

    def service_recovery(self):
        pending = self.recovery.pending
        if pending is None:
            return
        if (self.done or self.state != "paused" or self.want_play
                or self.recovery_selection() != pending.selection):
            self.cancel_recovery("selection_changed")
            return
        selected = self.recovery.take()
        if selected is not None:
            self.want_play = True
            # This announces dispatch, not START or a completed user command.
            # The ordinary started callback remains the transport observation.
            self.emit("recovery_retry", retry=selected.retry,
                      recovery=self.recovery.metadata(), **self.position())

    def attempt_play(self):
        if not self.queue.entries:
            raise SessionError("queue_empty")
        self.attempt += 1
        if self.attempt > MAX_ATTEMPTS:
            raise SessionError("attempt_limit")
        track = self.tracks[self.track]
        if type(self.frame) is not int or not 0 <= self.frame < track.frames:
            raise SessionError("resume_position_unknown")
        # Modes protect against accidental writes; content identity remains the
        # authority if an owner replaces a file or changes its permissions.
        snapshots = self.snapshots
        if track.source_sha256:
            snapshots += ((track.path, track.source_sha256, group.MAX_SOURCE_BYTES),)
        for path, digest, limit in snapshots:
            self.signals.check()
            try:
                observed = hashlib.sha256(_read_file(path, limit)).hexdigest()
            except (OSError, ValueError):
                raise SessionError("snapshot_unavailable") from None
            if observed != digest:
                raise SessionError("snapshot_changed")
        self.attempt_start = self.frame
        self.credit_frames = 0
        self.state, self.want_play = "starting", False
        control = _AttemptControl(self)
        attempt = self.attempt
        options = dict(self.options)
        if self.groups is not None:
            options["expected_catalog_sha256"] = self.groups.catalog_sha256
            if self.groups.room_override is not None:
                options["room_ids"] = self.groups.room_override
        members = options.pop("members", None)
        context = (nullcontext({}) if self.mixer is None else
                   self.mixer.attempt(self.directory, self.attempt, track.frames - self.frame))
        failure_from_play = None
        try:
            with context as mix_options:
                if self.mixer is not None:
                    options.update(mix_options, on_mix_applied=control.observe(self.mix_applied),
                                   on_mix_rejected=control.observe(self.mix_rejected))
                try:
                    self.play(self.binary, track.path, members, self.directory / f"attempt-{self.attempt:04}",
                              wav_start_frame=track.start_frame + self.frame, wav_frames=track.frames - self.frame,
                              cancellation=control, on_started=control.observe(self.started),
                              on_progress=control.observe(lambda frames: self.observe_credit(attempt, frames)),
                              expected_source_sha256=track.source_sha256 or None, **options)
                except (OSError, ValueError, subprocess.SubprocessError) as error:
                    # Preserve the exact origin and let context cleanup finish
                    # before deciding whether command handling can continue.
                    failure_from_play = error
        except PlaybackCancelled as error:
            report = getattr(error, "report", None)
            self.reject_unapplied_mix(stop_confirmed=isinstance(report, dict)
                                     and report.get("stop_confirmed") is True)
            self.stopped_attempt(error)
            return
        if failure_from_play is not None:
            if self.recover_attempt(failure_from_play, control):
                return
            raise failure_from_play
        self.reject_unapplied_mix(stop_confirmed=True)
        if self.state != "playing" or self.start_command is not None:
            raise SessionError("missing_start_observation")
        self.frame = track.frames
        self.state = "ended"
        self.emit("track_completed", attempt=self.attempt, track=self.track, frame=self.frame,
                  entry=self.queue.current_id, queue_revision=self.queue.revision)
        following = None
        program = self.programs.current(self.queue)
        if self.repeat == "program" and self.queue.current_id == program["entries"][-1]:
            following = program["entries"][0]
        elif self.queue.current_index + 1 < len(self.queue.entries):
            following = self.queue.neighbor("next")
        elif self.repeat == "queue":
            following = self.queue.entries[0].entry
        if following is not None:
            self.queue.commit(self.queue.prepare({"command": "select", "entry": following}))
            self.frame, self.want_play = 0, True
        else:
            self.emit("queue_ended", **self.position())

    def run(self):
        self.emit("ready", tracks=len(self.tracks), recovery=self.recovery.metadata(), **self.position())
        try:
            while not self.done:
                self.signals.check()
                self.events.service()
                self.service_import()
                if self.want_play:
                    self.attempt_play()
                else:
                    self.poll()
                    # Drain admitted FIFO commands before an automatic START.
                    # A status ahead of pause must not let a due retry overtake
                    # the pause. Each pass still handles at most one command.
                    if not self._poll_had_command:
                        self.service_recovery()
                    if not self.want_play and not self.done:
                        self.commands.wait()
        except PlaybackCancelled as error:
            self.exit_code = 128 + error.signum
            self.finish({"command": signal.Signals(error.signum).name}, stop_confirmed=True)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            self.state, self.done, self.exit_code = "failed", True, 1
            report = getattr(error, "failure_report", None)
            confirmed = isinstance(report, dict) and report.get("stop_confirmed") is True
            reason = (error.code if isinstance(error, (SessionError, SessionGroupError,
                                                       SessionMixError, QueueError, RecoveryError)) else "playback_failed")
            self.cancel_recovery("session_failed")
            self._reject_pending(reason, stop_confirmed=confirmed)
            self.emit("failed", reason=reason, stop_confirmed=confirmed)
        return self.exit_code


def argument_parser(*, description=__doc__):
    """Share source admission arguments between stdin and attachable sessions."""
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--binary", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="local PCM WAV, or an explicitly decoded file")
    source.add_argument("--program", type=Path, help="queue a whole local program in bounded segments (PCM WAV or --decode)")
    source.add_argument("--program-playlist", type=Path,
                        help="ffw.program-playlist.v1 queue of whole local files (PCM WAV or --decode)")
    source.add_argument("--playlist", type=Path, help="ffw.playlist.v1 queue of finite local excerpts")
    source.add_argument("--album", type=Path,
                        help="continuous ffw.program-playlist.v1 playback with interactive controls (up to two hours)")
    source.add_argument("--restore-session", type=Path,
                        help="start paused from the verified checkpoint in a previous run directory")
    source.add_argument("--restore-album", type=Path,
                        help="start paused from a verified continuous-album checkpoint in a previous run directory")
    source.add_argument("--empty", action="store_true", help="start without media and import or enqueue it later")
    parser.add_argument("--compact-restore", action="store_true",
                        help="with --restore-session, keep queued original programs and start fresh source accounting")
    parser.add_argument("--decode", action="store_true",
                        help="prepare all local WAV/FLAC/MP3/Ogg/AAC/M4A excerpts with FFmpeg before receivers start")
    parser.add_argument("--decoder-binary", type=Path,
                        help="explicit FFmpeg executable for decoded startup or future empty/restored-owner imports")
    parser.add_argument("--start-frame", type=int, default=0)
    parser.add_argument("--frames", type=int, help="finite source excerpt length (default whole remaining WAV)")
    parser.add_argument("--checkpoint-on-stop", action="store_true",
                        help="publish resumable state in the output directory after orderly shutdown")
    parser.add_argument("--recover-attempts", type=int, default=0, choices=range(4),
                        help="automatically retry up to 3 confirmed, exactly positioned transport failures per owner (default: 0)")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--members", type=int)
    parser.add_argument("--profiles")
    parser.add_argument("--room-catalog", type=Path)
    parser.add_argument("--group")
    parser.add_argument("--mix", type=Path, help="static group and room gains/mutes/routing; no scheduled events")
    return parser


def prepare_arguments(args, *, checkpoint=None):
    """Admit and freeze the same source inventory for every session transport."""
    if checkpoint is not None:
        checkpoint()
    try:
        recover_attempts = recovery_limit(getattr(args, "recover_attempts", 0))
    except RecoveryError as error:
        raise SessionError(error.code) from None
    compact = getattr(args, "compact_restore", False)
    if type(compact) is not bool:
        raise SessionError("invalid_compact_restore")
    if compact and getattr(args, "restore_session", None) is None:
        raise SessionError("compact_restore_requires_checkpoint")
    if not args.binary.is_file() or not os.access(args.binary, os.X_OK):
        raise SessionError("binary_unavailable")
    if getattr(args, "restore_session", None) is not None:
        if (args.frames is not None or args.start_frame != 0 or args.decode or args.members is not None
                or args.profiles is not None or args.room_catalog is not None or args.group is not None
                or args.mix is not None):
            raise SessionError("checkpoint_has_own_configuration")
        directory = args.output_dir.absolute()
        try:
            state = session_checkpoint.restore_checkpoint(
                args.restore_session, directory, checkpoint=checkpoint,
                **({"compact": True} if compact else {}))
        except session_checkpoint.CheckpointError as error:
            raise SessionError(error.code) from None
        tracks = tuple(Track(directory / row["path"], row["start_frame"], row["frames"],
                             row["source_sha256"], row["pcm_sha256"], row.get("rtp"))
                       for row in state["tracks"])
        selected = state["selection"]
        options = {"members": selected["members"], "profiles": selected["profiles"],
                   "group_id": selected["group_id"], "_restored_state": state,
                   "_import_options": {**state["storage"], "decoder_binary": args.decoder_binary}}
        if recover_attempts:
            options["_recover_attempts"] = recover_attempts
        if selected["catalog"] is not None:
            catalog = selected["catalog"]
            path = directory / catalog["path"]
            groups = SessionGroups(path, tuple(track.frames for track in tracks))
            if groups.catalog_sha256 != catalog["sha256"]:
                raise SessionError("group_catalog_changed")
            groups.commit(groups.prepare(selected["group_id"], selected.get("room_ids")))
            options.update(room_catalog=path, _groups=groups,
                           _snapshots=[(path, catalog["sha256"], MAX_MANIFEST_BYTES)])
        return tracks, options
    empty = getattr(args, "empty", False)
    if args.decoder_binary is not None and not args.decode and not empty:
        raise SessionError("explicit_decode_required")
    program = getattr(args, "program", None)
    program_playlist = getattr(args, "program_playlist", None)
    if empty:
        if args.start_frame != 0 or args.frames is not None or args.decode:
            raise SessionError("empty_has_no_media_range")
        tracks = ()
    elif program is not None or program_playlist is not None:
        if args.start_frame != 0 or args.frames is not None:
            raise SessionError("program_has_own_ranges")
        tracks = ()
    elif args.playlist is not None:
        if args.frames is not None or args.start_frame != 0:
            raise SessionError("queue_has_own_ranges")
        tracks = read_queue(args.playlist)
    elif args.decode:
        if args.frames is None:
            raise SessionError("decoded_frame_horizon_required")
        tracks = (Track(args.input, args.start_frame, args.frames),)
    else:
        clip = read_wave(args.input, start_frame=args.start_frame, frame_count=args.frames)
        tracks = (Track(args.input, args.start_frame, clip.frames),)
    profiles = tuple(args.profiles.split(",")) if args.profiles is not None else None
    tracks, options = prepare(args.output_dir, tracks, members=args.members, profiles=profiles,
                              room_catalog=args.room_catalog, group_id=args.group, mix_path=args.mix,
                              checkpoint=checkpoint, decode=args.decode, decoder_binary=args.decoder_binary,
                              program=program, program_playlist=program_playlist, empty=empty)
    if recover_attempts:
        options["_recover_attempts"] = recover_attempts
    return tracks, options


def main(argv=None):
    args = argument_parser().parse_args(argv)
    if args.album is not None or args.restore_album is not None:
        import album_session
        return album_session.main(args)
    commands = events = importer = owner = None
    result = 1
    cleanup_succeeded = False
    try:
        with Cancellation() as signals:
            try:
                try:
                    tracks, options = prepare_arguments(args, checkpoint=signals.check)
                    importer = SourceImportWorker(args.output_dir.absolute(), checkpoint=signals.check,
                                                  **options.pop("_import_options"))
                    # Keep cleanup ownership if event initialization fails.
                    commands = Commands(sys.stdin.fileno())
                    events = Events(sys.stdout.fileno())
                    owner = Session(args.binary.resolve(), args.output_dir.absolute(), tracks, options,
                                    commands, events, signals, source_importer=importer)
                    result = owner.run()
                finally:
                    # Receiver cleanup precedes this bounded producer shutdown.
                    # Repeated signals must not interrupt owned child retirement.
                    signals.suspend()
                    if importer is not None:
                        importer.close()
                cleanup_succeeded = True
            finally:
                # stdin/stdout may share an open-file description (a terminal or a
                # duplicated socket). Drain events before restoring command flags.
                try:
                    if events is not None:
                        try:
                            events.close()
                        except (OSError, ValueError):
                            print("session failed: event_consumer_unavailable", file=sys.stderr)
                            cleanup_succeeded, result = False, 1
                finally:
                    if commands is not None:
                        try:
                            commands.close()
                        except (OSError, ValueError):
                            print("session failed: command_consumer_unavailable", file=sys.stderr)
                            cleanup_succeeded, result = False, 1
            # Publication is a final outcome, after every owned producer and
            # controller has retired. Keep first-signal handling suspended until
            # the checkpoint is durable, including for a signalled orderly stop.
            if args.checkpoint_on_stop and cleanup_succeeded and owner.state == "stopped":
                owner.save_stopped(importer)
    except PlaybackCancelled as error:
        result = 128 + error.signum
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        result = 1
        code = error.code if isinstance(error, (SessionError, SourceImportError)) else "input_or_playback_failed"
        print(f"session failed: {code}", file=sys.stderr)
    return result


if __name__ == "__main__":
    sys.exit(main())
