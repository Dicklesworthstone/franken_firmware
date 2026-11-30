#!/usr/bin/env python3
"""Measure relative output inactivity in an offline, simultaneous multichannel recording."""

from __future__ import annotations

import argparse
from array import array
from dataclasses import asdict, dataclass
import hashlib
import json
import os
import stat
import struct
import sys
import wave


@dataclass(frozen=True)
class Profile:
    sample_rate: int
    expected_frames: int
    window_frames: int
    delay_frames: int
    reference_channel: int
    output_channels: tuple[int, ...]
    reference_quiet_rms: int
    reference_active_rms: int
    output_quiet_rms: int
    interval_limit: int = 32

    def validate(self) -> None:
        channels = (self.reference_channel, *self.output_channels)
        if not (1 <= self.sample_rate <= 192000 and 1 <= self.expected_frames < 1 << 48
                and 2 <= self.window_frames <= 16384 and 0 <= self.delay_frames <= self.window_frames
                and 0 <= self.reference_quiet_rms < self.reference_active_rms <= 32768
                and 0 <= self.output_quiet_rms < 32768
                and 0 <= self.interval_limit <= 256 and self.output_channels
                and len(set(channels)) == len(channels) and all(1 <= i <= 16 for i in channels)):
            raise ValueError("invalid measurement profile")


def _ac_energy(samples) -> int:
    # n² times variance, without fractional arithmetic or sensitivity to DC.
    return len(samples) * sum(value * value for value in samples) - sum(samples) ** 2


def _reference_state(left, current, right, channels, profile):
    """Classify only if every permitted sample alignment supports that classification."""
    n = len(current) // channels
    d = profile.delay_frames
    channel = profile.reference_channel - 1
    if n < 2:
        return "reference_indeterminate"
    if len(left) // channels < d or len(right) // channels < d:
        return "alignment_unobserved"
    context = left[channel::channels][-d:] if d else array("h")
    context.extend(current[channel::channels])
    context.extend(right[channel::channels][:d])
    initial = context[:n]
    level = sum(initial)
    squares = sum(value * value for value in initial)
    lowest = highest = n * squares - level * level
    for start in range(2 * d):
        incoming, outgoing = context[start + n], context[start]
        level += incoming - outgoing
        squares += incoming * incoming - outgoing * outgoing
        power = n * squares - level * level
        lowest, highest = min(lowest, power), max(highest, power)
    if lowest >= (n * profile.reference_active_rms) ** 2:
        return "active"
    if highest <= (n * profile.reference_quiet_rms) ** 2:
        return "quiet"
    return "reference_indeterminate"


_STATES = (
    "active_output_present", "relative_inactivity", "shared_quiet", "output_during_reference_quiet",
    "reference_indeterminate", "alignment_unobserved",
)


def _channel_result(channel):
    return {
        "channel": channel,
        "frames": dict.fromkeys(_STATES, 0),
        "windows": dict.fromkeys(_STATES, 0),
        "reference_active_frames": 0,
        "inactivity_intervals": 0,
        "longest_inactivity_frames": 0,
        "intervals": [],
    }


def _record(result, state, start, length, ongoing, limit):
    result["frames"][state] += length
    result["windows"][state] += 1
    if state in ("active_output_present", "relative_inactivity"):
        result["reference_active_frames"] += length
    if state != "relative_inactivity":
        return None
    if ongoing is None:
        ongoing = start
        result["inactivity_intervals"] += 1
        if len(result["intervals"]) < limit:
            result["intervals"].append({"first_frame": start, "end_frame_exclusive": start + length})
    if result["intervals"] and result["intervals"][-1]["first_frame"] == ongoing:
        result["intervals"][-1]["end_frame_exclusive"] = start + length
    result["longest_inactivity_frames"] = max(result["longest_inactivity_frames"], start + length - ongoing)
    return ongoing


def _measure_wave(reader, profile, result):
    channels = reader.getnchannels()
    if (not 2 <= channels <= 16 or max(profile.reference_channel, *profile.output_channels) > channels
            or reader.getsampwidth() != 2 or reader.getframerate() != profile.sample_rate
            or reader.getcomptype() != "NONE"):
        result["reason"] = "capture_format_mismatch"
        return
    declared = reader.getnframes()
    result["declared_capture_frames"] = declared
    todo = min(profile.expected_frames, declared)
    digest = hashlib.sha256()
    alignment_error = False

    def next_block():
        nonlocal todo, alignment_error
        if todo <= 0:
            return array("h")
        count = min(profile.window_frames, todo)
        raw = reader.readframes(count)
        whole = len(raw) // (2 * channels)
        if len(raw) % (2 * channels):
            alignment_error = True
        todo = todo - count if whole == count else 0
        raw = raw[:whole * channels * 2]
        block = array("h")
        block.frombytes(raw)
        # wave returns PCM in native order. Hash the little-endian file representation.
        if sys.byteorder == "big":
            block.byteswap()
            digest.update(block)
            block.byteswap()
        else:
            digest.update(raw)
        return block

    left, current = array("h"), next_block()
    ongoing = [None] * len(profile.output_channels)
    while current:
        right = next_block()
        state = _reference_state(left, current, right, channels, profile)
        length = len(current) // channels
        start = result["measured_frames"]
        for index, out in enumerate(result["outputs"]):
            category = state
            if state in ("active", "quiet"):
                quiet = _ac_energy(current[out["channel"] - 1::channels]) <= (length * profile.output_quiet_rms) ** 2
                if state == "active":
                    category = "relative_inactivity" if quiet else "active_output_present"
                else:
                    category = "shared_quiet" if quiet else "output_during_reference_quiet"
            ongoing[index] = _record(out, category, start, length, ongoing[index], profile.interval_limit)
        result["measured_frames"] += length
        left, current = current, right

    # Probe through the same WAV data chunk for a partial trailing frame
    # discarded by getnframes()'s floor division.
    if result["measured_frames"] == declared and reader.readframes(1):
        alignment_error = True
    result["measured_pcm_sha256"] = digest.hexdigest()
    if alignment_error:
        result["reason"] = "partial_pcm_frame"
    elif result["measured_frames"] < profile.expected_frames:
        result["reason"] = "short_capture"
    elif declared > profile.expected_frames:
        result["reason"] = "long_capture"
    else:
        result.update(status="complete", reason=None)


def measure(path, profile: Profile):
    profile.validate()
    result = {
        "schema": "ffw.q03.output-dropout.v1", "profile": asdict(profile),
        "status": "incomplete", "reason": "capture_unavailable", "measured_frames": 0,
        "declared_capture_frames": None, "measured_pcm_sha256": None,
        "outputs": [_channel_result(i) for i in profile.output_channels],
    }
    try:
        named = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(named.st_mode):
            raise OSError("capture must be an ordinary file")
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            before = os.fstat(handle.fileno())
            if not stat.S_ISREG(before.st_mode) or (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
                raise OSError("capture changed before opening")
            with wave.open(handle, "rb") as reader:
                _measure_wave(reader, profile, result)
            after = os.fstat(handle.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns,
            ):
                result.update(status="incomplete", reason="capture_changed")
    except (wave.Error, EOFError, RuntimeError, struct.error):
        result.update(status="incomplete", reason="malformed_wave")
    except OSError:
        result.update(status="incomplete", reason="capture_unavailable")
    result["missing_frames"] = profile.expected_frames - result["measured_frames"]
    for out in result["outputs"]:
        if not out["reference_active_frames"]:
            out["observation"] = "no_active_reference_windows"
        elif out["inactivity_intervals"]:
            out["observation"] = "relative_inactivity_observed"
        else:
            out["observation"] = "no_relative_inactivity_in_evaluable_windows"
    if result["status"] == "complete" and not result["outputs"][0]["reference_active_frames"]:
        result.update(status="inconclusive", reason="no_active_reference_windows")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("capture", help="16-bit interleaved PCM WAV from one capture clock")
    for name in ("sample-rate", "expected-frames", "window-frames", "delay-frames",
                 "reference-channel", "reference-quiet-rms", "reference-active-rms", "output-quiet-rms"):
        parser.add_argument("--" + name, type=int, required=True)
    parser.add_argument("--output-channel", type=int, action="append", required=True)
    parser.add_argument("--interval-limit", type=int, default=32)
    values = vars(parser.parse_args(argv))
    path = values.pop("capture")
    values["output_channels"] = tuple(values.pop("output_channel"))
    try:
        result = measure(path, Profile(**values))
    except ValueError:
        parser.error("invalid measurement profile")
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    if result["status"] != "complete":
        return 2
    return int(any(out["inactivity_intervals"] for out in result["outputs"]))


if __name__ == "__main__":
    raise SystemExit(main())
