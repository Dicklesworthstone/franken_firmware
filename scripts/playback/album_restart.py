"""Replay an interrupted album from its first unfinished receiver window."""
import hashlib
import json
import os
import stat

from live_mix import MAX_SEQUENCE
from mix import decode_json, parse_program_plan
from program_control import ProgramControl


_SCHEMA = "ffw.album-restart.v1"
_LIMIT = 192 * 1024


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _hash(value):
    return hashlib.sha256(_encode(value)).hexdigest()


def read_restart(path):
    """Read a local replay request. Its checksum detects accidental edits."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as reader:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _LIMIT:
            raise ValueError("invalid album restart file")
        data = reader.read(_LIMIT + 1)
        after = os.fstat(reader.fileno())
        if len(data) != info.st_size or info.st_ctime_ns != after.st_ctime_ns:
            raise ValueError("album restart changed while reading")
    record = decode_json(data)
    if (type(record) is not dict or record.get("schema") != _SCHEMA
            or record.get("stop_confirmed") is not True
            or type(record.get("next_window")) is not int
            or type(record.get("selection")) is not dict
            or set(record["selection"]) != {"start_song", "end_song", "song_offset_frames"}
            or set(record) - {"last_sequence"} != {"schema", "selection", "source_group_sha256",
                                                    "next_window", "mix", "stop_confirmed", "sha256"}):
        raise ValueError("invalid album restart record")
    checksum = record.pop("sha256")
    try:
        if checksum != _hash(record):
            raise ValueError("album restart checksum mismatch")
    except RecursionError:
        raise ValueError("invalid album restart record") from None
    if "last_sequence" in record:
        last = record["last_sequence"]
        if type(last) is not int or not 0 <= last <= MAX_SEQUENCE or last and record["mix"] is None:
            raise ValueError("invalid album command sequence")
    return record


def _confirmed(report, members):
    if (type(report) is not dict or report.get("stop_confirmed") is not True
            or report.get("cleanup_failed") or report.get("member_errors") != {}):
        return False
    groups = []
    for name in ("started_members", "stopped_members", "completed_members"):
        ids = report.get(name)
        if (type(ids) is not list or any(type(i) is not int or i not in members for i in ids)
                or len(set(ids)) != len(ids)):
            return False
        groups.append(set(ids))
    started, stopped, completed = groups
    return stopped.isdisjoint(completed) and started == stopped | completed


def _suffix(playlist, origin):
    if not origin:
        return playlist
    songs = playlist["programs"]
    first = playlist.get("first_song", 1)
    index = next(i for i, song in enumerate(songs)
                 if song["start_frame"] + song["frames"] > origin)
    skip = origin - songs[index]["start_frame"]
    offset = skip + (playlist.get("first_song_offset_frames", 0) if index == 0 else 0)
    remaining = [{"start_frame": 0, "frames": songs[index]["frames"] - skip}]
    remaining.extend({**s, "start_frame": s["start_frame"] - origin} for s in songs[index + 1:])
    return {**playlist, "first_song": first + index, "first_song_offset_frames": offset,
            "last_song": first + len(songs) - 1, "programs": remaining}


class AlbumAttempt:
    """Each worker owns one slot. Only inspect the prefix after both have joined."""

    def __init__(self, tracks, playlist, members, room_group, decode, selection, restart):
        self.members = tuple(sorted(members))
        self.selection = selection
        self.identity = _hash({
            "playlist": playlist, "decode": decode, "members": self.members,
            "catalog": None if room_group is None else [room_group.digest, room_group.selection.id],
            "windows": [(t.frames, t.wav_sha256, t.pcm_sha256) for t in tracks],
        })
        self.skip = 0
        self.mix = None
        self.last_sequence = 0
        if restart is not None:
            self.skip = restart["next_window"]
            if (restart["source_group_sha256"] != self.identity
                    or not 0 <= self.skip < len(tracks)):
                raise ValueError("album or group differs from interrupted playback")
            if restart["mix"] is not None:
                self.mix = parse_program_plan(restart["mix"], members=self.members,
                                              frames=sum(t.frames for t in tracks))
                # Early v1 files preserve the mix but cannot prove which
                # commands created it. Allow replay without further inputs.
                self.last_sequence = restart.get("last_sequence")
        self.origin = sum(t.frames for t in tracks[:self.skip])
        self.tracks = tracks[self.skip:]
        self.playlist = _suffix(playlist, self.origin)
        self._states = [None] * len(self.tracks)

    def begin(self, index):
        self._states[index] = "unconfirmed"

    def complete(self, index):
        self._states[index] = "complete"

    def failed(self, index, error):
        report = (getattr(error, "failure_report", None) or getattr(error, "report", None)
                  or getattr(error, "window_retirement", None))
        if (self._states[index] == "unconfirmed" and not getattr(error, "cleanup_failed", False)
                and _confirmed(report, self.members)):
            self._states[index] = "stopped" if report["started_members"] else None

    def save(self, directory, mix):
        if "unconfirmed" in self._states or not any(self._states):
            return
        # A successor can finish before its predecessor. Skipping either a
        # hole or a partially played window would lose samples in some rooms.
        index = next((i for i, state in enumerate(self._states) if state != "complete"), None)
        if index is None:
            return
        record = {"schema": _SCHEMA, "selection": self.selection, "stop_confirmed": True,
                  "next_window": self.skip + index, "source_group_sha256": self.identity,
                  "mix": None if mix is None else mix.metadata()}
        # A run without a new control pipe must carry the prior sequence too.
        last = mix.last_sequence if isinstance(mix, ProgramControl) else self.last_sequence
        if last is not None:
            record["last_sequence"] = last
        data = _encode({**record, "sha256": _hash(record)}) + b"\n"
        if len(data) > _LIMIT:
            return
        fd = os.open(directory / "restart.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as writer:
            writer.write(data)
            writer.flush()
            os.fsync(writer.fileno())
