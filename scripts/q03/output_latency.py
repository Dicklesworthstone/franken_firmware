#!/usr/bin/env python3
"""Measure coded-marker latency from a recorded source tap to recorded outputs."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import hashlib
import json
import os
import struct
import sys
import wave

import numpy as np

from output_skew import CHIP_FRAMES, FIRST, LENGTH, PROFILE, RATE, SEARCH, capture_identity, locate, marker


@dataclass(frozen=True)
class Output:
    channel: int
    bias_frames: int
    uncertainty_frames: int


def output_arg(value):
    try:
        return Output(*(int(part) for part in value.split(":")))
    except (ValueError, TypeError) as error:
        raise argparse.ArgumentTypeError("expected CHANNEL:BIAS_FRAMES:UNCERTAINTY_FRAMES") from error


def read_window(reader, start, length):
    if start < 0 or start + length > reader.getnframes():
        return None
    reader.setpos(start)
    data = reader.readframes(length)
    channels = reader.getnchannels()
    if len(data) != length * channels * 2:
        return None
    # Python wave returns PCM in host byte order.
    return np.frombuffer(data, dtype=np.int16).reshape(-1, channels)


def find_onset(reader, channel, first, last, template):
    # Search a guard region as well. Otherwise an onset just outside the
    # declared interval can masquerade as a lower-scoring boundary peak.
    guard = CHIP_FRAMES
    start = first - guard
    pcm = read_window(reader, start, last - first + 2 * guard + LENGTH)
    if pcm is None:
        return None, "incomplete_window"
    at, reason = locate(pcm[:, channel - 1], template)
    if reason:
        return None, reason
    onset = start + at
    if not first <= onset <= last:
        return None, "outside_search_window"
    return onset, None


def summarize(output, delays, errors, markers, limits):
    ordered = sorted(delays)
    # Include one frame for the relative quantization of two onsets.
    uncertainty = output.uncertainty_frames + 1
    result = {**asdict(output), "accounted_uncertainty_frames": uncertainty,
              "expected": markers, "measured": len(delays), "errors": dict(errors),
              "median_frames": None, "p99_frames": None, "max_frames": None,
              "max_raw_frames": None, "worst_marker": None, "status": "incomplete"}
    if ordered:
        rank = lambda percent: ordered[(percent * len(ordered) - 1) // 100][0]
        maximum = ordered[-1][0]
        result.update(median_frames=rank(50), p99_frames=rank(99), max_frames=maximum,
                      max_raw_frames=maximum + output.bias_frames,
                      worst_marker=next(index for delay, index in delays if delay == maximum))
    if len(ordered) == markers:
        statistics = (result["p99_frames"], result["max_frames"])
        if any(value - uncertainty > limit for value, limit in zip(statistics, limits)):
            result["status"] = "outside_limits"
        elif all(value + uncertainty <= limit for value, limit in zip(statistics, limits)):
            result["status"] = "within_limits"
        else:
            result["status"] = "threshold_uncertain"
    return result


def analyze(path, *, markers, reference, outputs, first_frame, search_frames, p99_limit, max_limit):
    channels = [reference, *(output.channel for output in outputs)]
    if not (1 <= markers <= 3600 and 1 <= len(outputs) <= 7
            and SEARCH + CHIP_FRAMES <= first_frame <= (1 << 32) - 1
            and all(1 <= channel <= 8 for channel in channels)
            and len(set(channels)) == len(channels)
            and 0 <= p99_limit <= max_limit < search_frames <= RATE * 2
            and all(abs(o.bias_frames) <= RATE and 0 <= o.uncertainty_frames <= RATE // 10
                    for o in outputs)):
        raise ValueError("invalid measurement profile")
    observations = [[] for _ in outputs]
    errors = [Counter() for _ in outputs]
    first_error = None
    reference_errors = Counter()
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags), "rb") as raw:
        identity = capture_identity(raw)
        digest = hashlib.file_digest(raw, "sha256").hexdigest()
        raw.seek(0)
        with wave.open(raw, "rb") as src:
            if not (max(channels) <= src.getnchannels() <= 8 and src.getsampwidth() == 2
                    and src.getframerate() == RATE and src.getcomptype() == "NONE"):
                raise ValueError("expected declared simultaneous channels in 48 kHz PCM16 WAV")
            frames = src.getnframes()
            for index in range(markers):
                scheduled = first_frame + index * RATE
                template = marker(index).astype(np.float64)
                source, reason = find_onset(src, reference, scheduled - SEARCH,
                                            scheduled + SEARCH, template)
                if reason:
                    reference_errors[reason] += 1
                    for misses in errors:
                        misses["unmeasured_reference"] += 1
                    if first_error is None:
                        first_error = {"marker": index, "channel": reference, "reason": reason}
                    continue
                for output, observed, misses in zip(outputs, observations, errors):
                    zero = source + output.bias_frames
                    margin = output.uncertainty_frames + 1
                    arrival, reason = find_onset(src, output.channel, zero - margin,
                                                 zero + search_frames + margin, template)
                    if reason:
                        misses[reason] += 1
                        if first_error is None:
                            first_error = {"marker": index, "channel": output.channel, "reason": reason}
                    else:
                        observed.append((arrival - zero, index))
        if capture_identity(raw) != identity:
            raise ValueError("capture changed during measurement")
    rows = [summarize(output, delays, misses, markers, (p99_limit, max_limit))
            for output, delays, misses in zip(outputs, observations, errors)]
    return {"schema": "ffw.q03.source-output-latency.v1", "stimulus_profile": PROFILE,
            "capture_sha256": digest, "capture_frames": frames, "sample_rate_hz": RATE,
            "first_frame": first_frame, "marker_interval_frames": RATE, "expected_markers": markers,
            "reference_channel": reference, "reference_search_radius_frames": SEARCH,
            "reference_errors": dict(reference_errors), "search_frames": search_frames,
            "limits_frames": {"p99": p99_limit, "maximum": max_limit},
            "first_detection_failure": first_error, "outputs": rows,
            "within_window_limits": all(row["status"] == "within_limits" for row in rows)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("capture")
    parser.add_argument("--output", type=output_arg, action="append", required=True, dest="outputs",
                        metavar="CHANNEL:BIAS_FRAMES:UNCERTAINTY_FRAMES")
    parser.add_argument("--first-frame", type=int, default=FIRST)
    for name in ("markers", "reference", "search-frames", "p99-limit", "max-limit"):
        parser.add_argument("--" + name, type=int, required=True)
    args = vars(parser.parse_args(argv))
    path = args.pop("capture")
    try:
        result = analyze(path, **args)
    except (OSError, ValueError, EOFError, struct.error, wave.Error) as error:
        print(f"cannot measure latency ({type(error).__name__})", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["within_window_limits"] else 1


if __name__ == "__main__":
    sys.exit(main())
