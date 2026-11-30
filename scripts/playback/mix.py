"""Bounded, sample-timed host controls for canonical stereo PCM.

Gain percentages are linear amplitude, not a calibrated acoustic volume scale.
Each room has one composed master/room gain envelope. A transition uses the
previous gain at ``at_frame`` and reaches its target at ``at_frame+ramp_frames``.
Routing is fixed for a program; these controls do not replace board protection.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from itertools import islice
import json
import os
from pathlib import Path
import stat
import struct

from pcm import BLOCK_FRAMES, FRAME_BYTES, MAX_FRAMES, RATE


SCHEMA = "ffw.playback-mix.v1"
MAX_PLAN_BYTES = 64 * 1024
MAX_EVENTS = 128
UNITY = 1 << 16
ROLES = {"stereo", "left", "right", "mono"}


class MixError(ValueError):
    """Stable diagnostics that never echo manifest contents or source paths."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"mix: {code}")


def _rounded(value, divisor):
    """Nearest integer, with both signs' exact ties rounded away from zero."""
    magnitude = (abs(value) + divisor // 2) // divisor
    return -magnitude if value < 0 else magnitude


@dataclass(frozen=True)
class _Ramp:
    at: int
    initial: int
    target: int
    duration: int

    def gain(self, frame):
        elapsed = frame - self.at
        if elapsed <= 0:
            return self.initial
        if elapsed >= self.duration:
            return self.target
        return self.initial + _rounded((self.target - self.initial) * elapsed, self.duration)


@dataclass(frozen=True)
class _Room:
    role: str
    ramps: tuple[_Ramp, ...]
    starts: tuple[int, ...]


@dataclass(frozen=True)
class MixPlan:
    frames: int
    members: tuple[int, ...]
    _rooms: tuple[_Room, ...] = field(repr=False)
    _manifest: str = field(repr=False)

    def metadata(self):
        """Return a fresh normalized manifest without paths or private identities."""
        return json.loads(self._manifest)

    def render(self, member, start_frame, pcm):
        """Transform up to one packet without maintaining a mutable audio cursor."""
        if type(member) is not int or member not in self.members:
            raise MixError("unknown_member")
        if (type(start_frame) is not int or not 0 <= start_frame <= self.frames
                or not isinstance(pcm, bytes) or len(pcm) % FRAME_BYTES
                or len(pcm) > BLOCK_FRAMES * FRAME_BYTES
                or start_frame + len(pcm) // FRAME_BYTES > self.frames):
            raise MixError("invalid_pcm_range")
        if not pcm:
            return pcm
        room = self._rooms[self.members.index(member)]
        index = bisect_right(room.starts, start_frame) - 1
        ramp = room.ramps[index]
        end = start_frame + len(pcm) // FRAME_BYTES
        if (room.role == "stereo" and ramp.target == UNITY
                and (ramp.initial == UNITY or start_frame >= ramp.at + ramp.duration)
                and (index + 1 == len(room.starts) or room.starts[index + 1] >= end)):
            return pcm
        output = bytearray(len(pcm))
        for offset, (left, right) in enumerate(struct.iter_unpack("<hh", pcm)):
            frame = start_frame + offset
            while index + 1 < len(room.starts) and room.starts[index + 1] <= frame:
                index += 1
                ramp = room.ramps[index]
            gain = ramp.gain(frame)
            if room.role == "left":
                right = left
            elif room.role == "right":
                left = right
            elif room.role == "mono":
                left = right = _rounded(left + right, 2)
            struct.pack_into("<hh", output, offset * FRAME_BYTES,
                             _rounded(left * gain, UNITY), _rounded(right * gain, UNITY))
        return bytes(output)


def _admission(members, frames):
    try:
        peers = tuple(islice(members, 9))
    except TypeError as error:
        raise MixError("invalid_members") from error
    if (not 1 <= len(peers) <= 8
            or any(type(peer) is not int or not 1 <= peer <= 0xffffff for peer in peers)
            or len(set(peers)) != len(peers)):
        raise MixError("invalid_members")
    if type(frames) is not int or not 1 <= frames <= MAX_FRAMES:
        raise MixError("invalid_frame_horizon")
    return tuple(sorted(peers))


def _object(value, allowed, code):
    if not isinstance(value, dict) or len(value) > len(allowed) or not set(value) <= allowed:
        raise MixError(code)


def _settings(value, *, role=False, update=False):
    allowed = {"gain_percent", "muted", "role"} if role else {"gain_percent", "muted"}
    _object(value, allowed, "invalid_settings")
    if update and not value:
        raise MixError("empty_update")
    if "gain_percent" in value and (type(value["gain_percent"]) is not int
                                     or not 0 <= value["gain_percent"] <= 100):
        raise MixError("invalid_gain")
    if "muted" in value and type(value["muted"]) is not bool:
        raise MixError("invalid_mute")
    if "role" in value and (type(value["role"]) is not str or value["role"] not in ROLES):
        raise MixError("invalid_role")
    return dict(value)


def _member_settings(value, members, *, update=False):
    if not isinstance(value, dict) or len(value) > len(members) or (update and not value):
        raise MixError("invalid_member_settings")
    allowed = {str(member) for member in members}
    if any(type(key) is not str or key not in allowed for key in value):
        raise MixError("unknown_member")
    return {key: _settings(value[key], role=not update, update=update) for key in sorted(value)}


def _target(master, room):
    if master["muted"] or room["muted"]:
        return 0
    return _rounded(master["gain_percent"] * room["gain_percent"] * UNITY, 10_000)


def parse_plan(value, *, members, frames):
    """Admit and compile an immutable plan for one exact group and frame horizon."""
    peers = _admission(members, frames)
    _object(value, {"schema", "master", "members", "events"}, "invalid_schema")
    if value.get("schema") != SCHEMA:
        raise MixError("invalid_schema")
    master = {"gain_percent": 100, "muted": False, **_settings(value.get("master", {}))}
    initial = _member_settings(value.get("members", {}), peers)
    settings = {str(peer): {"gain_percent": 100, "muted": False, "role": "stereo",
                            **initial.get(str(peer), {})} for peer in peers}
    events = value.get("events", [])
    if not isinstance(events, list) or len(events) > MAX_EVENTS:
        raise MixError("invalid_events")
    normalized = {"schema": SCHEMA, "master": dict(master),
                  "members": {key: dict(row) for key, row in settings.items()}, "events": []}
    ramps = {str(peer): [_Ramp(0, _target(master, settings[str(peer)]),
                              _target(master, settings[str(peer)]), 0)] for peer in peers}
    previous = -1
    for event in events:
        _object(event, {"at_frame", "ramp_frames", "master", "members"}, "invalid_event")
        at, duration = event.get("at_frame"), event.get("ramp_frames")
        if (type(at) is not int or type(duration) is not int or not previous < at < frames
                or not 1 <= duration <= RATE or at + duration >= frames):
            raise MixError("invalid_event_range")
        if "master" not in event and "members" not in event:
            raise MixError("empty_update")
        record = {"at_frame": at, "ramp_frames": duration}
        if "master" in event:
            record["master"] = _settings(event["master"], update=True)
            master.update(record["master"])
        if "members" in event:
            record["members"] = _member_settings(event["members"], peers, update=True)
            for peer, update in record["members"].items():
                settings[peer].update(update)
        for peer, room in settings.items():
            target = _target(master, room)
            last = ramps[peer][-1]
            # A gain change while muted still updates intent, but cannot restart
            # an ongoing mute or change another room's unrelated ramp.
            if target != last.target:
                ramps[peer].append(_Ramp(at, last.gain(at), target, duration))
        normalized["events"].append(record)
        previous = at
    rooms = tuple(_Room(settings[str(peer)]["role"], tuple(ramps[str(peer)]),
                        tuple(ramp.at for ramp in ramps[str(peer)])) for peer in peers)
    return MixPlan(frames, peers, rooms, json.dumps(normalized, sort_keys=True, separators=(",", ":")))


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise MixError("duplicate_field")
    return fields


def _no_number(_value):
    raise MixError("invalid_json_number")


def read_plan(path, *, members, frames):
    """Snapshot a small ordinary JSON file before any receiver is admitted."""
    peers = _admission(members, frames)
    try:
        path = Path(path).absolute()
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_PLAN_BYTES:
                raise MixError("invalid_plan_file")
            before = _stamp(info)
            data = source.read(MAX_PLAN_BYTES + 1)
            if (len(data) != info.st_size or _stamp(os.fstat(source.fileno())) != before
                    or _stamp(os.stat(path, follow_symlinks=False)) != before):
                raise MixError("plan_changed")
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields,
                           parse_float=_no_number, parse_constant=_no_number)
    except MixError:
        raise
    except OSError as error:
        raise MixError("unreadable_plan") from error
    except (UnicodeError, ValueError, RecursionError) as error:
        raise MixError("invalid_json") from error
    return parse_plan(value, members=peers, frames=frames)
