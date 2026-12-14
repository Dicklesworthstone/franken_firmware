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

from decoder import MAX_ALBUM_FRAMES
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


def _fixed_block(pcm, role, gain):
    """Render a constant Q16 envelope with one unpack and one pack per packet."""
    if gain == 0:
        return bytes(len(pcm))
    if role == "stereo" and gain == UNITY:
        return pcm
    layout = f"<{len(pcm) // 2}h"
    samples = struct.unpack(layout, pcm)
    if role == "mono":
        # Round the downmix before applying gain, exactly as on a ramp.
        channel = [_rounded(left + right, 2) for left, right in zip(samples[::2], samples[1::2])]
    elif role == "stereo":
        channel = samples
    else:
        channel = samples[::2] if role == "left" else samples[1::2]
    if gain != UNITY:
        # Signed right shift rounds down. Bias negative products one unit
        # less so a tie rounds away from zero on both sides.
        half = UNITY // 2
        channel = [(value * gain + half - (value < 0)) >> 16 for value in channel]
    if role == "stereo":
        return struct.pack(layout, *channel)
    # A routed channel needs only one multiplication for each stereo frame.
    output = [0] * len(samples)
    output[::2] = output[1::2] = channel
    return struct.pack(layout, *output)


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
class MixRenderer:
    frames: int
    members: tuple[int, ...]
    _rooms: tuple[_Room, ...] = field(repr=False)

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
        if ((ramp.initial == ramp.target or start_frame >= ramp.at + ramp.duration)
                and (index + 1 == len(room.starts) or room.starts[index + 1] >= end)):
            return _fixed_block(pcm, room.role, ramp.target)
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


@dataclass(frozen=True)
class MixPlan(MixRenderer):
    _manifest: str = field(repr=False)

    def metadata(self):
        """Return a fresh normalized manifest without paths or private identities."""
        return json.loads(self._manifest)


def program_window(plan, start, frames):
    """Keep original Q16 ramp endpoints across a finite receiver boundary.

    A ramp spanning the boundary gets a negative start in this window. This
    avoids a second rounding step and preserves interrupted ramps exactly.
    """
    if (type(plan) is not MixPlan or type(start) is not int or start < 0
            or type(frames) is not int or not 1 <= frames <= MAX_FRAMES
            or start + frames > plan.frames):
        raise MixError("invalid_program_window")
    rooms = []
    for room in plan._rooms:
        first = bisect_right(room.starts, start) - 1
        last = bisect_right(room.starts, start + frames - 1)
        ramps = tuple(_Ramp(r.at - start, r.initial, r.target, r.duration)
                      for r in room.ramps[first:last])
        rooms.append(_Room(room.role, ramps, tuple(r.at for r in ramps)))
    manifest = {"schema": "ffw.program-mix-window.v1", "start_frame": start,
                "frames": frames, "plan": plan.metadata()}
    return MixPlan(frames, plan.members, tuple(rooms),
                   json.dumps(manifest, sort_keys=True, separators=(",", ":")))


def _admission(members, frames, limit=MAX_FRAMES):
    try:
        peers = tuple(islice(members, 9))
    except TypeError as error:
        raise MixError("invalid_members") from error
    if (not 1 <= len(peers) <= 8
            or any(type(peer) is not int or not 1 <= peer <= 0xffffff for peer in peers)
            or len(set(peers)) != len(peers)):
        raise MixError("invalid_members")
    if type(frames) is not int or not 1 <= frames <= limit:
        raise MixError("invalid_frame_horizon")
    return tuple(sorted(peers))


def _object(value, allowed, code):
    if not isinstance(value, dict) or len(value) > len(allowed) or not set(value) <= allowed:
        raise MixError(code)


def _settings(value, *, role=False, update=False):
    allowed = {"gain_percent", "muted", "role"} if role else {"gain_percent", "muted"}
    if update:
        allowed.add("gain_delta_percent")
    _object(value, allowed, "invalid_settings")
    if update and not value:
        raise MixError("empty_update")
    if "gain_percent" in value and (type(value["gain_percent"]) is not int
                                     or not 0 <= value["gain_percent"] <= 100):
        raise MixError("invalid_gain")
    if "gain_delta_percent" in value and ("gain_percent" in value
                                         or type(value["gain_delta_percent"]) is not int
                                         or not -100 <= value["gain_delta_percent"] <= 100):
        raise MixError("invalid_gain_delta")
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


def _active_rooms(value, peers):
    if (not isinstance(value, list) or len(value) > len(peers)
            or any(type(peer) is not int or peer not in peers for peer in value)
            or len(set(value)) != len(value)):
        raise MixError("invalid_active_rooms")
    return sorted(value)


def apply_settings(settings, patch):
    """Apply a normalized update to the retained target, even in standby."""
    if "gain_delta_percent" in patch:
        target = settings["gain_percent"] + patch["gain_delta_percent"]
        settings["gain_percent"] = max(0, min(100, target))
    elif "gain_percent" in patch:
        settings["gain_percent"] = patch["gain_percent"]
    if "muted" in patch:
        settings["muted"] = patch["muted"]


def normalize_event(event, peers, frames, previous):
    """Validate the complete group update before mutating any gain or ramp."""
    _object(event, {"at_frame", "ramp_frames", "master", "members", "active_rooms"}, "invalid_event")
    at, duration = event.get("at_frame"), event.get("ramp_frames")
    if (type(at) is not int or type(duration) is not int or not previous < at < frames
            or not 1 <= duration <= RATE or at + duration >= frames):
        raise MixError("invalid_event_range")
    if not event.keys() & {"master", "members", "active_rooms"}:
        raise MixError("empty_update")
    record = {"at_frame": at, "ramp_frames": duration}
    if "master" in event:
        record["master"] = _settings(event["master"], update=True)
    if "members" in event:
        record["members"] = _member_settings(event["members"], peers, update=True)
    if "active_rooms" in event:
        record["active_rooms"] = _active_rooms(event["active_rooms"], peers)
    return record


class MixEnvelopes:
    """Compile admitted events in timeline order, once each."""
    def __init__(self, master, settings, active_rooms=None):
        self.master = dict(master)
        self.settings = {peer: dict(room) for peer, room in settings.items()}
        self.active = set(settings) if active_rooms is None else set(map(str, active_rooms))
        self.ramps = {}
        for peer in settings:
            initial = self._target(peer)
            self.ramps[peer] = [_Ramp(0, initial, initial, 0)]

    def _target(self, peer):
        # Standby overrides output without changing a room's own mute or trim.
        room = self.settings[peer]
        if peer not in self.active or self.master["muted"] or room["muted"]:
            return 0
        return _rounded(self.master["gain_percent"] * room["gain_percent"] * UNITY, 10_000)

    def apply(self, record):
        if "active_rooms" in record:
            self.active = set(map(str, record["active_rooms"]))
        apply_settings(self.master, record.get("master", {}))
        for peer, update in record.get("members", {}).items():
            apply_settings(self.settings[peer], update)
        at = record["at_frame"]
        for peer in self.settings:
            target = self._target(peer)
            last = self.ramps[peer][-1]
            # Keep an ongoing mute or unaffected room's ramp intact.
            if target != last.target:
                self.ramps[peer].append(_Ramp(at, last.gain(at), target, record["ramp_frames"]))

    def rooms(self, peers):
        return tuple(_Room(self.settings[str(peer)]["role"], tuple(self.ramps[str(peer)]),
                           tuple(ramp.at for ramp in self.ramps[str(peer)])) for peer in peers)


def parse_plan(value, *, members, frames):
    """Admit and compile an immutable plan for one exact group and frame horizon."""
    return _compile(value, _admission(members, frames), frames)


def parse_program_plan(value, *, members, frames):
    """Compile one master timeline before cutting finite receiver windows."""
    return _compile(value, _admission(members, frames, MAX_ALBUM_FRAMES), frames)


def _compile(value, peers, frames):
    _object(value, {"schema", "master", "members", "active_rooms", "events"}, "invalid_schema")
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
    if "active_rooms" in value:
        normalized["active_rooms"] = _active_rooms(value["active_rooms"], peers)
    envelopes = MixEnvelopes(master, settings, normalized.get("active_rooms"))
    previous = -1
    for event in events:
        record = normalize_event(event, peers, frames, previous)
        envelopes.apply(record)
        normalized["events"].append(record)
        previous = record["at_frame"]
    rooms = envelopes.rooms(peers)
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


def decode_json(data):
    """Decode a bounded control or manifest with deterministic field types."""
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields,
                          parse_float=_no_number, parse_constant=_no_number)
    except MixError:
        raise
    except (UnicodeError, ValueError, RecursionError) as error:
        raise MixError("invalid_json") from error


def read_plan(path, *, members, frames):
    """Snapshot a small ordinary JSON file before any receiver is admitted."""
    return _read_plan(path, _admission(members, frames), frames)


def read_program_plan(path, *, members, frames):
    """Admit a continuous schedule, including the full album horizon."""
    return _read_plan(path, _admission(members, frames, MAX_ALBUM_FRAMES), frames)


def _read_plan(path, peers, frames):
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
    except OSError as error:
        raise MixError("unreadable_plan") from error
    return _compile(decode_json(data), peers, frames)
