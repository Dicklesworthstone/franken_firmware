"""Stream a finite franken-speaker receiver capture into a 48 kHz stereo PCM WAV."""
import argparse
import binascii
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import tempfile


RATE = 48_000
BLOCK_FRAMES = 256
FRAME_BYTES = 4
MAX_FRAMES = 1_000_000
MAX_CAPTURE_BYTES = 4 * 1024 * 1024
MAX_LINE_BYTES = 4096
EXPORT_BATCH_BLOCKS = 16
FIELDS = {"start_frame", "presentation_ns", "frames", "pcm_be16_hex"}


def _time_at(start, anchor):
    return anchor + start * 1_000_000_000 // RATE


def validate_horizon(frames: int, anchor_ns: int) -> int:
    """Return the byte count of the Rust writer's compact JSONL, or reject early."""
    if type(frames) is not int or not 1 <= frames <= MAX_FRAMES:
        raise ValueError("finite frame count outside receiver limit")
    if (type(anchor_ns) is not int or anchor_ns < 0
            or _time_at(frames - 1, anchor_ns) > 1 << 62):
        raise ValueError("presentation timeline outside stream limits")
    size = frames * FRAME_BYTES * 2
    for start in range(0, frames, BLOCK_FRAMES):
        count = min(BLOCK_FRAMES, frames - start)
        stamp = _time_at(start, anchor_ns)
        size += len(f'{{"start_frame":{start},"presentation_ns":{stamp},'
                    f'"frames":{count},"pcm_be16_hex":""}}\n')
    if size > MAX_CAPTURE_BYTES:
        raise ValueError("finite track exceeds receiver JSONL capture limit")
    return size


def _unique_fields(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate capture field")
    return record


def _block(line, start, count, stamp):
    if len(line) > MAX_LINE_BYTES or not line.endswith(b"\n"):
        raise ValueError("missing, incomplete, or oversized capture line")
    try:
        record = json.loads(line.decode("utf-8"), object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError) as error:
        raise ValueError("invalid capture JSON") from error
    if not isinstance(record, dict) or set(record) != FIELDS:
        raise ValueError("unexpected capture schema")
    expected = {"start_frame": start, "frames": count, "presentation_ns": stamp}
    for key, value in expected.items():
        if type(record[key]) is not int or record[key] != value:
            raise ValueError(f"unexpected {key} at source frame {start}")
    value = record["pcm_be16_hex"]
    if not isinstance(value, str) or len(value) != count * FRAME_BYTES * 2:
        raise ValueError("capture sample count differs from declared block")
    try:
        big = binascii.unhexlify(value)
    except ValueError as error:
        raise ValueError("invalid capture sample encoding") from error
    # The receiver exports BE16. RIFF always carries LE16, even on a big-endian host.
    little = bytearray(len(big))
    little[0::2] = big[1::2]
    little[1::2] = big[0::2]
    return little


def _file_stamp(info):
    return info.st_size, info.st_mtime_ns, info.st_ctime_ns


def export_capture(capture_path, wav_path, *, frames: int, anchor_ns: int, checkpoint=None) -> dict:
    """Validate every record and publish an exclusive, complete WAV in an owned directory.

    pcm_sha256 covers the interleaved little-endian PCM data; capture_sha256
    covers the JSONL bytes. An existing destination, including a symlink, is
    never replaced. A directory sync failure after publication leaves a complete
    WAV and raises OSError.

    A continuous coordinator can share CPU with the next active sender.
    Call its checkpoint between batches, before publishing any output.
    """
    validate_horizon(frames, anchor_ns)
    if checkpoint is not None and not callable(checkpoint):
        raise ValueError("invalid capture checkpoint")
    destination = Path(wav_path)
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    capture_hash = hashlib.sha256()
    pcm_hash = hashlib.sha256()
    blocks = 0
    with os.fdopen(os.open(capture_path, flags), "rb") as capture:
        before = os.fstat(capture.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_CAPTURE_BYTES:
            raise ValueError("capture must be a bounded regular file")
        with tempfile.NamedTemporaryFile(dir=destination.parent, prefix=".pcm-") as staged:
            data_bytes = frames * FRAME_BYTES
            staged.write(struct.pack("<4sI4s4sIHHIIHH4sI", b"RIFF", 36 + data_bytes, b"WAVE",
                                     b"fmt ", 16, 1, 2, RATE, RATE * FRAME_BYTES, FRAME_BYTES, 16,
                                     b"data", data_bytes))
            for start in range(0, frames, BLOCK_FRAMES):
                if checkpoint is not None and blocks and blocks % EXPORT_BATCH_BLOCKS == 0:
                    checkpoint()
                count = min(BLOCK_FRAMES, frames - start)
                line = capture.readline(MAX_LINE_BYTES + 1)
                little = _block(line, start, count, _time_at(start, anchor_ns))
                capture_hash.update(line)
                pcm_hash.update(little)
                staged.write(little)
                blocks += 1
            if capture.read(1):
                raise ValueError("capture continues after admitted frame horizon")
            if _file_stamp(before) != _file_stamp(os.fstat(capture.fileno())):
                raise ValueError("receiver capture changed during export")
            staged.flush()
            os.fsync(staged.fileno())
            os.link(staged.name, destination)
    directory = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    return {"frames": frames, "blocks": blocks, "pcm_sha256": pcm_hash.hexdigest(),
            "capture_sha256": capture_hash.hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", help="JSONL output of --source-loopback-receive")
    parser.add_argument("wav", help="new WAV output path")
    parser.add_argument("--frames", required=True, type=int, help="frame count admitted by START")
    parser.add_argument("--anchor-ns", required=True, type=int, help="presentation anchor passed to START")
    args = parser.parse_args(argv)
    try:
        result = export_capture(args.capture, args.wav, frames=args.frames, anchor_ns=args.anchor_ns)
    except (ValueError, OSError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
