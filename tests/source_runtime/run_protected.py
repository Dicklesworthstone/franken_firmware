#!/usr/bin/env python3
"""Exercise real localhost processes through N01, N04, D03, D02 and a retained HAL model.

Consumes a prebuilt harness speaker. Synthetic board calibrations and same-host
clock mapping do not qualify a physical device, native provider or target budget.
The low-level scalar oracle is independent of the Rust protection implementation.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from run_loopback import (
    Children, OracleError, delay_end_permission, loopback_address, read_bounded,
    strict_json, track_spec,
)

BOUNDARY = "host-process/synthetic-board/retained-HAL-model"
MAX_FRAMES = 1_000_000
MAX_CAPTURE_BYTES = 24 * 1024 * 1024
BLOCK = 256
# Declared before process execution. Original codec references allow max4/RMS1.5
# LSB before the independent filter chain; these bounds include that input error.
MAX_ABS_LSB = 32
MAX_RMS_LSB = 4.0
FIXTURE_STREAM = 504403158265495553
FIXTURE_KEY = bytes.fromhex("07" * 32)
INCOMPLETE_CASES = {
    "short-block": {"board": "play5", "frames": 512,
                    "blocks": ((0, 128), (256, 256)), "drop_sequence": None,
                    "real_frames": 384, "concealed_frames": 0, "timeline_silence_frames": 128},
    "missing-middle": {"board": "play1", "frames": 768,
                       "blocks": ((0, 256), (256, 256), (512, 256)), "drop_sequence": 1,
                       "real_frames": 512, "concealed_frames": 256, "timeline_silence_frames": 0},
}


def f32(value):
    return struct.unpack("<f", struct.pack("<f", value))[0]


def section(highpass, frequency):
    k = math.tan(math.pi * frequency / 48000.0)
    norm = 1.0 / (1.0 + math.sqrt(2.0) * k + k * k)
    b0 = norm if highpass else k * k * norm
    b1 = -2.0 * norm if highpass else 2.0 * b0
    return tuple(map(f32, (b0, b1, b0, 2.0 * (k * k - 1.0) * norm,
                           (1.0 - math.sqrt(2.0) * k + k * k) * norm)))


def routes(board):
    if board == "play1":
        return [("mid", section(False, 2000)), ("mid", section(True, 2200))]
    if board == "play5":
        return [("left", section(True, 2200)), ("right", section(True, 2200)),
                ("left", None), ("right", None), ("mid", section(False, 300))]
    raise OracleError("unknown synthetic board")


def scalar_protection(reference_le: bytes, frames: int, board: str) -> bytes:
    """D03 identity-rate startup and D02 scalar evaluation of every driver.

    Only committed low-level fixtures are admitted: limiter/thermal/ceiling
    branches must remain inactive. Their independent nonlinear tests live in
    D02; silently omitting an active nonlinear branch here would be incorrect.
    """
    if type(frames) is not int or not 0 < frames <= MAX_FRAMES or len(reference_le) != frames * 4:
        raise OracleError("invalid scalar source length")
    source = list(struct.iter_unpack("<hh", reference_le))
    if max(abs(sample) for pair in source for sample in pair) >= 12000:
        raise OracleError("reference outside the admitted low-level oracle domain")
    channels = routes(board)
    state = [[0.0, 0.0, 0.0, 0.0] for _ in channels]
    dc_r = f32(math.exp(-2.0 * math.pi * 5.0 / 48000.0))
    ramp_step, gain = f32(1.0 / 480.0), 0.0
    total = (frames + BLOCK - 1) // BLOCK * BLOCK
    output = bytearray()
    for index in range(total):
        left, right = source[index] if index < frames else (0, 0)
        fade = f32(min(index, 64) / 64.0)
        left = f32(f32(left / 32768.0) * fade)
        right = f32(f32(right / 32768.0) * fade)
        mid = f32(0.5 * f32(left + right))
        gain = 1.0 if abs(f32(1.0 - gain)) <= ramp_step else f32(gain + ramp_step)
        for channel, (route, coefficients) in enumerate(channels):
            x = {"left": left, "right": right, "mid": mid}[route]
            x1, y1, z1, z2 = state[channel]
            dc = f32(f32(x - x1) + f32(dc_r * y1))
            filtered = dc
            if coefficients is not None:
                b0, b1, b2, a1, a2 = coefficients
                y = b0 * dc + z1
                z1 = b1 * dc - a1 * y + z2
                z2 = b2 * dc - a2 * y
                filtered = f32(y)
            state[channel] = [x, dc, z1, z2]
            value = f32(filtered * gain)
            # Squared level <0.25 keeps the leaky thermal estimate below its
            # soft0.30 threshold. Limiter0.8 and ceiling0.95 also stay inactive.
            if not math.isfinite(value) or abs(value) >= 0.5:
                raise OracleError("protected reference entered an unmodeled nonlinear branch")
            output.extend(struct.pack(">h", round(value * 32768.0)))
    return bytes(output)


def read_capture(path: Path, frames: int, board: str, anchor: int) -> tuple[bytes, bytes]:
    """Require every retained driver sample on the complete admitted timeline."""
    channels = len(routes(board))
    total = (frames + BLOCK - 1) // BLOCK * BLOCK
    data = read_bounded(path, MAX_CAPTURE_BYTES)
    records = data.splitlines()
    if not records or len(records) > 2 * ((frames + BLOCK - 1) // BLOCK):
        raise OracleError("missing or excessive protected capture records")
    pcm, position = bytearray(), 0
    for line in records:
        if not line or len(line) > 16 * 1024:
            raise OracleError("invalid protected capture line bound")
        item = strict_json(line)
        if type(item) is not dict or set(item) != {
                "start_frame", "presentation_ns", "frames", "channels", "pcm_be16_hex"}:
            raise OracleError("invalid protected capture schema")
        if any(type(item[field]) is not int for field in
               ("start_frame", "presentation_ns", "frames", "channels")):
            raise OracleError("capture geometry must use integer values")
        count = item["frames"]
        if (item["start_frame"] != position or not 1 <= count <= BLOCK
                or position + count > total or item["channels"] != channels
                or item["presentation_ns"] != anchor + position * 1_000_000_000 // 48000):
            raise OracleError("protected capture timeline or driver geometry differs")
        raw = item["pcm_be16_hex"]
        if type(raw) is not str or len(raw) != count * channels * 4:
            raise OracleError("protected capture sample encoding differs")
        try:
            block = bytes.fromhex(raw)
        except ValueError as error:
            raise OracleError("protected capture contains invalid hexadecimal data") from error
        if len(block) != count * channels * 2:
            raise OracleError("protected capture byte count differs")
        pcm.extend(block)
        position += count
    if position != total or len(pcm) != total * channels * 2:
        raise OracleError("protected capture omitted or added output samples")
    return data, bytes(pcm)


def compare_capture(path: Path, track: dict, board: str, anchor: int) -> dict:
    frames = track["expected_frames"]
    channels = len(routes(board))
    total = (frames + BLOCK - 1) // BLOCK * BLOCK
    data, pcm = read_capture(path, frames, board, anchor)
    expected = scalar_protection(track["_reference_bytes"], frames, board)
    errors = [abs(actual[0] - reference[0]) for actual, reference in zip(
        struct.iter_unpack(">h", pcm), struct.iter_unpack(">h", expected), strict=True)]
    peak, rms = max(errors), math.sqrt(sum(error * error for error in errors) / len(errors))
    if peak > MAX_ABS_LSB or rms > MAX_RMS_LSB:
        raise OracleError(f"protected PCM differs: peak {peak} LSB, RMS {rms:.6f} LSB")
    return {"source_frames": frames, "submitted_frames": total, "hardware_channels": channels,
            "samples": len(errors), "peak_lsb": peak, "rms_lsb": rms,
            "capture_sha256": hashlib.sha256(data).hexdigest()}


def require_stopped(event: dict, frames: int, board: str) -> tuple[dict, dict]:
    summary = event.get("render")
    if event.get("boundary") != BOUNDARY or type(summary) is not dict:
        raise OracleError("missing protected ownership summary")
    if summary.get("state") != "stopped" or summary.get("stop_acknowledged") is not True:
        raise OracleError("protected output has no acknowledged stop")
    for field in ("in_flight", "pending_buffers", "use_after_free", "modified_while_owned"):
        if type(summary.get(field)) is not int or summary[field] != 0:
            raise OracleError("protected output retains or violated buffer custody")
    if (summary.get("board") != board or summary.get("expected_frames") != frames
            or summary.get("hardware_channels") != len(routes(board))
            or summary.get("output_block_frames") != BLOCK):
        raise OracleError("protected summary does not match admitted configuration")
    ingress = summary.get("ingress", {})
    if type(ingress) is not dict:
        raise OracleError("invalid protected ingress summary")
    return summary, ingress


def require_settled(event: dict, frames: int, board: str, *, wrong_key=False):
    summary, ingress = require_stopped(event, frames, board)
    if wrong_key:
        if (type(ingress.get("refused")) is not int or ingress["refused"] <= 0
                or ingress.get("by_code") != {} or summary.get("submitted_frames") != 0
                or summary.get("real_frames") != 0 or summary.get("natural_complete") is not False):
            raise OracleError("wrong-key case lacks observed rejection with zero output")
        return
    total = (frames + BLOCK - 1) // BLOCK * BLOCK
    if (summary.get("natural_complete") is not True
            or summary.get("submitted_frames") != total
            or summary.get("real_frames") != frames
            or summary.get("concealed_frames") != 0
            or summary.get("timeline_silence_frames") != 0
            or type(summary.get("final_padding_frames")) is not int
            or not 0 <= summary["final_padding_frames"] <= 2):
        raise OracleError("protected output concealed, omitted or added source audio")
    if (ingress.get("by_code") != {"admitted": (frames + BLOCK - 1) // BLOCK}
            or any(ingress.get(field) != 0 for field in ("refused", "backpressure", "credit_refused"))):
        raise OracleError("positive protected input was rejected")
    require_render_accounting(summary, total)


def require_render_accounting(summary: dict, total: int):
    counters = summary.get("render", {})
    if type(counters) is not dict:
        raise OracleError("invalid protected render counters")
    if any(type(counters.get(field)) is not int or counters[field] != total
           for field in ("frames_generated", "frames_submitted")):
        raise OracleError("render frame accounting differs")
    for field in ("ingress_loss_blocks", "decode_delay_blocks", "cpu_miss_blocks",
                  "capacity_rejected_blocks", "short_write_blocks", "reserve_breaches",
                  "driver_underruns", "underruns_explained", "frames_dropped_late",
                  "frames_dropped_capacity", "frames_discarded_short",
                  "silence_frames_ingress", "silence_frames_decode", "events_lost_critical"):
        if type(counters.get(field)) is not int or counters[field] != 0:
            raise OracleError(f"protected renderer reported {field}")


def require_incomplete_source(event: dict, case: dict):
    """Reject only after authenticated source loss reached and settled in HAL.

    Admission failure, wrong-key refusal, cancellation and timeout are not this
    regression: the finite timeline must have completed with the exact known
    real-audio deficit, and the receiver must still refuse a successful END.
    """
    summary, ingress = require_stopped(event, case["frames"], case["board"])
    if event.get("event") != "summary" or event.get("finish_permitted") is not True:
        raise OracleError("incomplete source was not refused after END permission")
    expected = {"expected_frames": case["frames"],
                "hardware_channels": len(routes(case["board"])), "output_block_frames": BLOCK,
                "submitted_frames": case["frames"], "final_padding_frames": 2,
                **{field: case[field] for field in
                   ("real_frames", "concealed_frames", "timeline_silence_frames")}}
    if (summary.get("natural_complete") is not True
            or any(type(summary.get(field)) is not int or summary[field] != value
                   for field, value in expected.items())):
        raise OracleError("incomplete source lacks the exact naturally rendered frame deficit")
    admitted = ingress.get("by_code")
    if (type(admitted) is not dict or admitted != {"admitted": 2}
            or type(admitted.get("admitted")) is not int
            or any(type(ingress.get(field)) is not int or ingress[field] != 0
                   for field in ("refused", "backpressure", "credit_refused"))):
        raise OracleError("incomplete source failed before both authenticated packets were admitted")
    require_render_accounting(summary, case["frames"])


def n01_reference():
    """Load the existing independent contract implementation without sys.path edits."""
    path = Path(__file__).resolve().parents[1] / "n01" / "reference_frames.py"
    spec = importlib.util.spec_from_file_location("source_protected_n01_reference", path)
    if spec is None or spec.loader is None:
        raise OracleError("independent N01 fixture encoder is unavailable")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_pcm(start: int, frames: int, byte_order=">") -> bytes:
    # Public, deterministic low-level stereo fixture, separate from any codec.
    samples = ((((start + index) % 101) - 50) * 80 for index in range(frames))
    return b"".join(struct.pack(byte_order + "hh", left, left // 2) for left in samples)


def incomplete_datagrams(case: dict, anchor: int) -> list[bytes]:
    reference = n01_reference()
    packets = []
    for sequence, (start, frames) in enumerate(case["blocks"]):
        presentation = anchor + start * 1_000_000_000 // 48000
        packet = reference.encode(reference.default_fields(
            stream_id=FIXTURE_STREAM, epoch=1, seq=sequence, start_frame=start,
            presentation_time_ns=presentation, consume_by_ns=presentation - 5_333_333,
            fec_group_id=0, payload=fixture_pcm(start, frames)), key=FIXTURE_KEY)
        # Encode the lost middle packet too, then drop it. The last datagram
        # retains sequence 2, exercising a genuine authenticated sequence gap.
        if sequence != case["drop_sequence"]:
            packets.append(packet)
    return packets


def receiver_endpoints(children: Children, receiver: dict) -> tuple[str, str]:
    ready = children.event(receiver, "ready")
    if ready.get("boundary") != BOUNDARY:
        raise OracleError("receiver did not select the explicit synthetic boundary")
    media, control = (loopback_address(ready.get(field)) for field in ("media", "control"))
    if media == control:
        raise OracleError("receiver endpoints alias")
    return media, control


def start_receiver(children: Children, receiver: dict, sender_control: str,
                   anchor: int, frames: int, board: str):
    children.command(receiver, f"START {sender_control} {anchor} {frames}\n")
    started = children.event(receiver, "started")
    if (started.get("anchor_ns") != anchor or started.get("expected_frames") != frames
            or started.get("hardware_channels") != len(routes(board))
            or started.get("boundary") != BOUNDARY
            or type(started.get("host_ns")) is not int or not 0 < started["host_ns"] < anchor
            or type(started.get("uncertainty_ns")) is not int
            or not 0 < started["uncertainty_ns"] <= 2_000_000):
        raise OracleError("receiver did not admit finite source and bounded host mapping")


def provision(children, binary, directory, track, board, wrong_key):
    source = directory / "input.container"
    with source.open("xb") as stream:
        stream.write(track["_source_bytes"])
    source.chmod(0o444)
    capture = directory / "protected.jsonl"
    common = ["--timeout-ms", "2000" if wrong_key else "10000",
              "--stream-id", "504403158265495553", "--epoch", "1"]
    receiver = children.spawn("receiver", [str(binary), "--source-loopback-render",
                              "--output", str(capture), "--board", board, *common])
    children.command(receiver, f"KEY {('08' if wrong_key else '07') * 32}\n")
    media, control = receiver_endpoints(children, receiver)
    sender = children.spawn("sender", [str(binary), "--source-loopback-send",
                            "--input", str(source), "--codec",
                            "mp3" if track["codec"] == "mp3" else "ogg-vorbis",
                            "--media", media, "--control", control, *common])
    children.command(sender, f"KEY {'07' * 32}\n")
    sender_control = loopback_address(children.event(sender, "ready").get("control"))
    if sender_control in (media, control):
        raise OracleError("sender endpoint aliases receiver")
    anchor = time.time_ns() + (200_000_000 if wrong_key else 2_000_000_000)
    start_receiver(children, receiver, sender_control, anchor, track["expected_frames"], board)
    children.command(sender, f"GO {anchor}\n")
    return sender, receiver, anchor, capture


def run_case(binary, directory, track_id, board, wrong_key=False):
    track = track_spec(track_id)
    directory.mkdir()
    result = {"case": f"{board}-{track_id}-{'wrong-key' if wrong_key else 'protected'}",
              "status": "failed", "boundary": BOUNDARY, "input_sha256": track["sha256"],
              "reference_sha256": track["reference"]["sha256"],
              "manifest_sha256": track["_manifest_sha256"]}
    children = None
    try:
        with Children(directory, 20) as children:
            sender, receiver, anchor, capture = provision(
                children, binary, directory, track, board, wrong_key)
            if wrong_key:
                children.completed(sender, expected=2)
                children.completed(receiver, expected=2)
                summaries = [row for row in receiver["events"] if row["event"] == "summary"]
                if len(summaries) != 1:
                    raise OracleError("wrong-key receiver has no unique summary")
                require_settled(summaries[0], track["expected_frames"], board, wrong_key=True)
                if read_bounded(capture, MAX_CAPTURE_BYTES):
                    raise OracleError("wrong-key receiver exposed driver output")
                result["rejected"] = summaries[0]["render"]["ingress"]["refused"]
            else:
                sent = children.event(sender, "done")
                children.completed(sender)
                if sent.get("published_frames") != track["expected_frames"] or sent.get("anchor_ns") != anchor:
                    raise OracleError("sender did not account for the complete admitted track")
                delay_end_permission(children, [receiver])
                children.command(receiver, f"END {track['expected_frames']}\n")
                final = children.event(receiver, "done")
                children.completed(receiver)
                require_settled(final, track["expected_frames"], board)
                result.update(compare_capture(capture, track, board, anchor), delayed_end_ms=750)
                result["render"] = final["render"]
            if hashlib.sha256(read_bounded(directory / "input.container")).hexdigest() != track["sha256"]:
                raise OracleError("immutable input changed")
        result["status"] = "passed"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        result["failure_diagnostics"] = children.failure_diagnostics() if children else {
            "artifact_dir": str(directory.resolve()), "children": []}
    (directory / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def run_incomplete_case(binary: Path, directory: Path, name: str) -> dict:
    case = INCOMPLETE_CASES[name]
    directory.mkdir()
    result = {"case": f"{case['board']}-{name}-incomplete", "status": "failed",
              "boundary": BOUNDARY, "fixture": "independent N01 authenticated PCM",
              "expected_frames": case["frames"], "expected_real_frames": case["real_frames"],
              "expected_concealed_frames": case["concealed_frames"],
              "expected_timeline_silence_frames": case["timeline_silence_frames"]}
    children = None
    try:
        with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
              Children(directory, 20) as children):
            # The parent owns this localhost-only feedback endpoint for the
            # whole receiver lifetime. Only two bounded media datagrams are sent.
            sender.bind(("127.0.0.1", 0))
            sender.settimeout(1.0)
            sender_control = f"127.0.0.1:{sender.getsockname()[1]}"
            capture = directory / "protected.jsonl"
            receiver = children.spawn("receiver", [str(binary), "--source-loopback-render",
                                      "--output", str(capture), "--board", case["board"],
                                      "--timeout-ms", "10000", "--stream-id", str(FIXTURE_STREAM),
                                      "--epoch", "1"])
            children.command(receiver, f"KEY {FIXTURE_KEY.hex()}\n")
            media, control = receiver_endpoints(children, receiver)
            if sender_control in (media, control):
                raise OracleError("fixture sender endpoint aliases receiver")
            anchor = time.time_ns() + 1_000_000_000
            start_receiver(children, receiver, sender_control, anchor, case["frames"], case["board"])
            packets = incomplete_datagrams(case, anchor)
            if len(packets) != 2:
                raise OracleError("incomplete source fixture must deliver exactly two packets")
            host, port = media.rsplit(":", 1)
            for index, packet in enumerate(packets):
                path = directory / f"packet-{index}.n01"
                with path.open("xb") as output:
                    output.write(packet)
                path.chmod(0o444)
                if sender.sendto(packet, (host, int(port))) != len(packet):
                    raise OracleError("incomplete source datagram was not fully sent")
            result["datagram_sha256"] = [hashlib.sha256(packet).hexdigest() for packet in packets]
            children.command(receiver, f"END {case['frames']}\n")
            children.completed(receiver, expected=2)
            summaries = [row for row in receiver["events"] if row["event"] == "summary"]
            if len(summaries) != 1:
                raise OracleError("incomplete source has no unique refusal summary")
            require_incomplete_source(summaries[0], case)
            if (b"finite protected rendering is incomplete: IncompleteSource(" not in receiver["stderr"]
                    or b"the admitted source contains missing, concealed or substituted frames"
                    not in receiver["stderr"]):
                raise OracleError("receiver did not report the source-completeness refusal")
            data, pcm = read_capture(capture, case["frames"], case["board"], anchor)
            complete = scalar_protection(fixture_pcm(0, case["frames"], "<"),
                                         case["frames"], case["board"])
            if not any(pcm) or pcm == complete:
                raise OracleError("incomplete source lacks distinct retained protected audio")
            result.update(render=summaries[0]["render"], receiver_exit=2,
                          submitted_frames=case["frames"], samples=len(pcm) // 2,
                          hardware_channels=len(routes(case["board"])),
                          capture_sha256=hashlib.sha256(data).hexdigest())
        result["status"] = "passed"
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        result["failure_diagnostics"] = children.failure_diagnostics() if children else {
            "artifact_dir": str(directory.resolve()), "children": []}
    (directory / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path, help="prebuilt harness speaker")
    parser.add_argument("--output-dir", required=True, type=Path, help="new retained artifact directory")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error("--binary must name an executable regular file")
    args.output_dir.mkdir(parents=True, exist_ok=False)
    binary_bytes = read_bounded(binary, 256 * 1024 * 1024)
    digest = hashlib.sha256(binary_bytes).hexdigest()
    owned = args.output_dir / "speaker.binary"
    with owned.open("xb") as stream:
        stream.write(binary_bytes)
    owned.chmod(0o555)
    results = [run_case(owned.resolve(), args.output_dir / name, track, board, wrong)
               for name, track, board, wrong in (
                   ("play1-vorbis", "vorbis_48000", "play1", False),
                   ("play5-mp3-long", "mp3_48000_long", "play5", False),
                   ("wrong-key", "vorbis_48000", "play5", True))]
    results.extend(run_incomplete_case(owned.resolve(), args.output_dir / name, name)
                   for name in INCOMPLETE_CASES)
    report = {"schema": "ffw.source-protected.v1", "planned": 5, "binary_sha256": digest,
              "passed": sum(row["status"] == "passed" for row in results),
              "failed": sum(row["status"] != "passed" for row in results), "results": results,
              "not_qualified": ["physical audio", "legacy guest runtime", "native providers",
                                "distributed clock", "acoustic calibration", "target budgets"]}
    if hashlib.sha256(read_bounded(owned, 256 * 1024 * 1024)).hexdigest() != digest:
        report["failed"] += 1
        report["error"] = "owned executable changed"
    (args.output_dir / "result.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print("FFW_SOURCE_PROTECTED: " + json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["passed"] == report["planned"] and report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
