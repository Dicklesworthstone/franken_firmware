#!/usr/bin/env python3
"""Generate timed audio markers and measure inter-channel skew in one offline WAV."""
import argparse
import hashlib
import itertools
import json
import os
import stat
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
PROGRAM_PROFILE = "q03-pcm48-common-program-v1"
PROGRAM_SEARCH = 2048
PROGRAM_LENGTH = 4096
PROGRAM_PART = PROGRAM_LENGTH // 4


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
    if width <= LENGTH:
        scores = np.abs(np.correlate(x, template, "valid"))
    else:
        # One long program window per pair per second; bound work with an FFT.
        size = 1 << (len(x) + width - 2).bit_length()
        product = np.fft.rfft(x, size) * np.fft.rfft(template[::-1], size)
        scores = np.abs(np.fft.irfft(product, size)[width - 1:len(x)])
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


def observe_markers(pcm, index):
    offsets = []
    errors = []
    template = marker(index).astype(np.float64)
    for channel, samples in enumerate(pcm.T, start=1):
        offset, reason = locate(samples, template)
        offsets.append(offset)
        if reason:
            errors.append({"channel": channel, "reason": reason})
    delays = {(a, b): offsets[b] - offsets[a] for a, b in itertools.combinations(range(len(offsets)), 2)
              if offsets[a] is not None and offsets[b] is not None}
    return delays, errors


def corroborate_delay(reference, candidate, delay):
    """Demand timing evidence in distinct parts of the reference excerpt."""
    supported = 0
    for start in range(0, PROGRAM_LENGTH, PROGRAM_PART):
        template = reference[start:start + PROGRAM_PART].astype(np.float64)
        template -= template.mean()
        if np.dot(template, template) < PROGRAM_PART * 8 ** 2:
            continue
        samples = candidate[start:start + 2 * PROGRAM_SEARCH + PROGRAM_PART]
        at, reason = locate(samples, template)
        if reason is None:
            if abs((at - PROGRAM_SEARCH) - delay) > 1:
                return "inconsistent_program_delay"
            supported += 1
    return None if supported >= 2 else "insufficient_program_support"


def observe_program(pcm):
    delays, errors = {}, []
    for a in range(pcm.shape[1] - 1):
        reference = pcm[PROGRAM_SEARCH:PROGRAM_SEARCH + PROGRAM_LENGTH, a]
        template = reference.astype(np.float64)
        template -= template.mean()
        reference_error = None
        if np.any((reference == -32768) | (reference == 32767)):
            reference_error = "clipped_reference"
        elif np.dot(template, template) < len(template) * 8 ** 2:
            reference_error = "quiet_reference"
        for b in range(a + 1, pcm.shape[1]):
            reason = reference_error
            if reason is None:
                at, reason = locate(pcm[:, b], template)
                if reason is None:
                    delay = at - PROGRAM_SEARCH
                    reason = corroborate_delay(reference, pcm[:, b], delay)
                    if reason is None:
                        delays[a, b] = delay
            if reason:
                errors.append({"channels": [a + 1, b + 1], "reason": reason})
    return delays, errors


def capture_identity(raw):
    info = os.fstat(raw.fileno())
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("capture must be a regular file")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def analyze(path, count, first_frame, program=False):
    radius = PROGRAM_SEARCH if program else SEARCH
    length = PROGRAM_LENGTH if program else LENGTH
    unit = "window" if program else "marker"
    if first_frame < radius:
        raise ValueError("first frame must allow the full leading search window")
    with open(path, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NONBLOCK)) as raw:
        before = capture_identity(raw)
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
            window = 2 * radius + length
            for index in range(count):
                left = first_frame + index * RATE - radius
                if left + window <= frames:
                    src.setpos(left)
                    data = src.readframes(window)
                else:
                    data = b""
                if len(data) != window * channels * 2:
                    errors["incomplete_window"] += 1
                    if first_failure is None:
                        first_failure = {unit: index, "reason": "incomplete_window"}
                    continue
                pcm = np.frombuffer(data, dtype="<i2").reshape(-1, channels)
                delays, problems = observe_program(pcm) if program else observe_markers(pcm, index)
                for problem in problems:
                    errors[problem["reason"]] += 1
                    if first_failure is None:
                        first_failure = {unit: index, **problem}
                for pair, delay in delays.items():
                    pairs[pair].append((delay, index))
        if capture_identity(raw) != before:
            raise ValueError("capture changed during hashing or measurement")
    results = []
    for (a, b), observations in pairs.items():
        magnitudes = sorted(abs(delta) for delta, _ in observations)
        p99 = magnitudes[(99 * len(magnitudes) - 1) // 100] if magnitudes else None
        worst = max(observations, key=lambda item: abs(item[0]), default=(None, None))
        results.append({"channels": [a + 1, b + 1], "measured": len(observations),
                        "p99_abs_frames": p99, "max_abs_frames": magnitudes[-1] if magnitudes else None,
                        "worst_signed_frames": worst[0], f"worst_{unit}": worst[1]})
    within = all(row["measured"] == count and row["p99_abs_frames"] <= 96 and
                 row["max_abs_frames"] <= 240 for row in results)
    return {"profile": PROGRAM_PROFILE if program else PROFILE, "capture_sha256": digest, "capture_frames": frames,
            "sample_rate_hz": RATE, "first_frame": first_frame, f"expected_{unit}s": count,
            f"{unit}_interval_frames": RATE, "search_radius_frames": radius, "template_frames": length,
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
    music = subs.add_parser("analyze-program", help="compare common program audio in an existing capture")
    music.add_argument("wav")
    music.add_argument("--windows", required=True, type=count_arg)
    for sub in (music, read):
        sub.add_argument("--first-frame", type=int, default=FIRST,
                         help="expected first reference position on the capture clock (default 24000)")
    args = parser.parse_args()
    try:
        if args.command == "generate":
            stimulus(args.wav, args.markers)
            return 0
        program = args.command == "analyze-program"
        count = args.windows if program else args.markers
        report = analyze(args.wav, count, args.first_frame, program=program)
        print(json.dumps(report, sort_keys=True))
        return 0 if report["within_window_limits"] else 1
    except (OSError, wave.Error, ValueError, EOFError) as error:
        print(f"cannot {args.command} WAV ({type(error).__name__}): {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
