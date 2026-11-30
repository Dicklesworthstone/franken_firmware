"""Admit finite retained-HAL completions and export interleaved driver PCM on the host."""
import binascii
import hashlib
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests/source_runtime"))
from run_loopback import strict_json
from run_protected import BLOCK, BOUNDARY, MAX_CAPTURE_BYTES, MAX_FRAMES, require_settled, require_stopped

BOARD_CHANNELS = {"play1": 2, "play5": 5}
RATE = 48000
MAX_LINE = 16 * 1024
FIELDS = {"start_frame", "presentation_ns", "frames", "channels", "pcm_be16_hex"}


def _geometry(board, frames):
    if board not in BOARD_CHANNELS or type(frames) is not int or not 1 <= frames <= MAX_FRAMES:
        raise ValueError("invalid retained-HAL profile or finite horizon")
    return BOARD_CHANNELS[board], ((frames + BLOCK - 1) // BLOCK) * BLOCK


def validate_done(event, *, peer, board, frames):
    """Accept only the natural HAL stop after END and complete per-packet admission."""
    channels, total = _geometry(board, frames)
    if (not isinstance(event, dict) or event.get("event") != "done" or
            type(event.get("peer_id")) is not int or event["peer_id"] != peer or
            event.get("finish_permitted") is not True):
        raise ValueError("protected receiver did not acknowledge the group END")
    summary = event.get("render")
    expected = {"expected_frames": frames, "hardware_channels": channels,
                "output_block_frames": BLOCK, "submitted_frames": total,
                "real_frames": frames, "concealed_frames": 0, "timeline_silence_frames": 0}
    if (not isinstance(summary, dict) or summary.get("first_timing_fault") is not None or
            any(type(summary.get(k)) is not int or summary[k] != v for k, v in expected.items())):
        raise ValueError("protected receiver reported incomplete audio or a timing fault")
    ingress = summary.get("ingress")
    if (not isinstance(ingress, dict) or not isinstance(ingress.get("by_code"), dict) or
            type(ingress["by_code"].get("admitted")) is not int or
            any(type(ingress.get(k)) is not int for k in ("refused", "backpressure", "credit_refused"))):
        raise ValueError("invalid protected receiver credit/admission accounting")
    # Shares the harness's independent custody, renderer and ingress contract:
    # the entire finite stream must reach natural EOF and the HAL must release
    # every submitted buffer. Controller permission alone cannot settle it.
    require_settled(event, frames, board)


def validate_stop(event, *, peer, board, frames):
    """A cancellation is complete only after the renderer has returned its buffers."""
    if (event.get("event") != "stopped" or type(event.get("peer_id")) is not int
            or event["peer_id"] != peer or event.get("finish_permitted") is not False):
        raise ValueError("protected receiver did not confirm cancellation")
    require_stopped(event, frames, board)


def _decode(line, start, channels, anchor_ns, remaining):
    if not line.endswith(b"\n") or len(line) > MAX_LINE:
        raise ValueError("missing or oversized protected capture record")
    try:
        row = strict_json(line.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid protected capture JSON") from exc
    if type(row) is not dict or set(row) != FIELDS:
        raise ValueError("invalid protected capture schema")
    expected = {"start_frame": start, "presentation_ns": anchor_ns + start * 10**9 // RATE,
                "channels": channels}
    if any(type(row[k]) is not int or row[k] != v for k, v in expected.items()):
        raise ValueError("protected capture channel layout or timeline differs")
    n = row["frames"]
    if type(n) is not int or not 1 <= n <= min(BLOCK, remaining):
        raise ValueError("invalid number of protected frames")
    raw = row["pcm_be16_hex"]
    if type(raw) is not str or len(raw) != n * channels * 4:
        raise ValueError("protected PCM byte count differs from captured geometry")
    try:
        big = binascii.unhexlify(raw)
    except ValueError as exc:
        raise ValueError("invalid protected PCM encoding") from exc
    little = bytearray(len(big))
    little[::2], little[1::2] = big[1::2], big[::2]
    return n, little


def export_capture(capture_path, wav_path, *, frames, anchor_ns, board):
    """Exclusively publish every captured driver frame, including the final padded block."""
    channels, total = _geometry(board, frames)
    if type(anchor_ns) is not int or not 0 <= anchor_ns <= (1 << 62) - ((total - 1) * 10**9 // RATE):
        raise ValueError("protected presentation timeline exceeds bound")
    path = Path(wav_path)
    stride = channels * 2
    size = total * stride
    position = submissions = 0
    pcm_hash, file_hash = hashlib.sha256(), hashlib.sha256()
    with os.fdopen(os.open(capture_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as capture:
        before = os.fstat(capture.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_CAPTURE_BYTES:
            raise ValueError("protected capture must be a bounded ordinary file")
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".driver-pcm-") as staged:
            staged.write(struct.pack("<4sI4s4sIHHIIHH4sI", b"RIFF", size + 36, b"WAVE", b"fmt ", 16,
                                     1, channels, RATE, RATE * stride, stride, 16, b"data", size))
            while position < total:
                if submissions >= 2 * (total // BLOCK):
                    raise ValueError("too many protected HAL submissions")
                line = capture.readline(MAX_LINE + 1)
                n, little = _decode(line, position, channels, anchor_ns, total - position)
                file_hash.update(line)
                pcm_hash.update(little)
                staged.write(little)
                position += n
                submissions += 1
            if capture.read(1):
                raise ValueError("protected output exceeds the admitted render horizon")
            after = os.fstat(capture.fileno())
            if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise ValueError("protected capture changed during export")
            staged.flush()
            os.fsync(staged.fileno())
            os.link(staged.name, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return {"frames": total, "source_frames": frames, "padding_frames": total - frames,
            "channels": channels, "board": board, "submissions": submissions,
            "pcm_sha256": pcm_hash.hexdigest(), "capture_sha256": file_hash.hexdigest()}
