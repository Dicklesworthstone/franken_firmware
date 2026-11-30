#!/usr/bin/env python3
"""Generate timed audio markers and measure inter-channel skew in one offline WAV."""
import argparse
import hashlib
import itertools
import json
import math
import sys
import wave
from collections import Counter

import numpy as np


RATE = 48000
FIRST = RATE // 2
SEARCH = RATE // 5
CHIPS = 128
CHIP_FRAMES = 4
LENGTH = CHIPS * CHIP_FRAMES
PROFILE = "q03-pcm48-coded-marker-v1"


def count_arg(value):
    value = int(value)
    if not 1 <= value <= 3600:
        raise argparse.ArgumentTypeError("expected 1 to 3600 markers")
    return value


def marker(index):
    # Each second has a different balanced code, so stale/repeated audio
    # cannot be matched just because it arrives in the next timing window.
    seed = f"{PROFILE}/{index}".encode("ascii")
    order = hashlib.shake_256(seed).digest(CHIPS * 2)
    ranks = np.argsort(np.frombuffer(order, dtype="<u2"), kind="stable")
    chips = np.full(CHIPS, -2048, dtype="<i2")
    chips[ranks[:CHIPS // 2]] = 2048
    return np.repeat(chips, CHIP_FRAMES)


def stimulus(path, count):
    block = np.zeros((RATE, 2), dtype="<i2")
    with open(path, "xb") as raw, wave.open(raw, "wb") as out:
        out.setparams((2, 2, RATE, 0, "NONE", ""))
        for index in range(count):
            block[FIRST:FIRST + LENGTH] = marker(index)[:, None]
            out.writeframesraw(block.tobytes())


def locate(samples, template):
    """Return unique integer-frame onset, allowing polarity reversal and DC bias."""
    x = samples.astype(np.float64)
    width = len(template)
    # Rolling variance and a zero-mean template give gain-independent scores.
    sums = np.cumsum(np.r_[0., x])
    squares = np.cumsum(np.r_[0., x * x])
    power = np.maximum(0., squares[width:] - squares[:-width]
                       - (sums[width:] - sums[:-width]) ** 2 / width)
    scores = np.abs(np.correlate(x, template, "valid"))
    scores /= np.sqrt(np.maximum(power, 1.) * np.dot(template, template))
    scores[power < width * 8 ** 2] = 0
    at = int(np.argmax(scores))
    best = scores[at]
    if best < 0.75:
        return None, "missing"
    if np.any((samples[at:at + width] == -32768) | (samples[at:at + width] == 32767)):
        return None, "clipped"
    scores[max(0, at - CHIP_FRAMES):at + CHIP_FRAMES + 1] = 0
    if np.max(scores) >= best * 0.85:
        return None, "ambiguous"
    return at, None


def analyze(path, count, first_frame):
    if first_frame < SEARCH:
        raise ValueError("first marker must allow the full leading search window")
    with open(path, "rb") as raw:
        digest = hashlib.file_digest(raw, "sha256").hexdigest()
        raw.seek(0)
        with wave.open(raw, "rb") as src:
            channels = src.getnchannels()
            if (not 2 <= channels <= 8 or src.getframerate() != RATE or
                    src.getsampwidth() != 2 or src.getcomptype() != "NONE"):
                raise ValueError("expected 2 to 8 simultaneous channels of 48 kHz signed PCM16")
            frames = src.getnframes()
            pairs = {pair: [] for pair in itertools.combinations(range(channels), 2)}
            errors = Counter()
            first_failure = None
            window = 2 * SEARCH + LENGTH
            for index in range(count):
                left = first_frame + index * RATE - SEARCH
                offsets = [None] * channels
                if left + window <= frames:
                    src.setpos(left)
                    data = src.readframes(window)
                else:
                    data = b""
                if len(data) != window * channels * 2:
                    errors["incomplete_window"] += 1
                    if first_failure is None:
                        first_failure = {"marker": index, "reason": "incomplete_window"}
                    continue
                pcm = np.frombuffer(data, dtype="<i2").reshape(-1, channels)
                template = marker(index).astype(np.float64)
                for channel in range(channels):
                    offsets[channel], reason = locate(pcm[:, channel], template)
                    if reason:
                        errors[reason] += 1
                        if first_failure is None:
                            first_failure = {"marker": index, "channel": channel + 1, "reason": reason}
                for (a, b), observations in pairs.items():
                    if offsets[a] is not None and offsets[b] is not None:
                        observations.append((offsets[b] - offsets[a], index))
    results = []
    for (a, b), observations in pairs.items():
        magnitudes = sorted(abs(delta) for delta, _ in observations)
        p99 = magnitudes[math.ceil(0.99 * len(magnitudes)) - 1] if magnitudes else None
        worst = max(observations, key=lambda item: abs(item[0]), default=(None, None))
        results.append({"channels": [a + 1, b + 1], "measured": len(observations),
                        "p99_abs_frames": p99, "max_abs_frames": magnitudes[-1] if magnitudes else None,
                        "worst_signed_frames": worst[0], "worst_marker": worst[1]})
    within = all(row["measured"] == count and row["p99_abs_frames"] <= 96 and
                 row["max_abs_frames"] <= 240 for row in results)
    return {"profile": PROFILE, "capture_sha256": digest, "capture_frames": frames,
            "sample_rate_hz": RATE, "first_frame": first_frame, "expected_markers": count,
            "marker_interval_frames": RATE, "search_radius_frames": SEARCH,
            "limits_frames": {"p99_abs": 96, "max_abs": 240},
            "detection_errors": dict(errors), "first_detection_failure": first_failure,
            "pairs": results, "within_window_limits": within}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    gen = subs.add_parser("generate", help="write a new stereo PCM marker WAV")
    read = subs.add_parser("analyze", help="measure an existing common-clock multichannel WAV")
    for sub in (gen, read):
        sub.add_argument("wav")
        sub.add_argument("--markers", type=count_arg, required=True)
    read.add_argument("--first-frame", type=int, default=FIRST,
                      help="expected first marker position on the capture clock (default 24000)")
    args = parser.parse_args()
    try:
        if args.command == "generate":
            stimulus(args.wav, args.markers)
            return 0
        report = analyze(args.wav, args.markers, args.first_frame)
        print(json.dumps(report, sort_keys=True))
        return 0 if report["within_window_limits"] else 1
    except (OSError, wave.Error, ValueError, EOFError) as error:
        print(f"cannot {args.command} WAV ({type(error).__name__}): {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
