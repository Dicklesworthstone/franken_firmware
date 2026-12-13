"""Join verified finite receiver captures on one host program timeline.

Each segment has already completed group.play. Recheck the admitted sample
identity and the timeline independently for every receiver before exposing
any whole-program WAV. This checks software captures, not acoustic output.
"""
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
import stat
import struct

from mix import decode_json
from pcm import BLOCK_FRAMES, FRAME_BYTES, RATE, validate_horizon
from session_sources import MAX_CANONICAL_BYTES, MAX_TRACKS


_CHUNK = 64 * 1024
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


def _header(frames):
    size = frames * FRAME_BYTES
    return struct.pack("<4sI4s4sIHHIIHH4sI", b"RIFF", 36 + size, b"WAVE",
                       b"fmt ", 16, 1, 2, RATE, RATE * FRAME_BYTES, FRAME_BYTES, 16,
                       b"data", size)


@contextmanager
def _artifact(folder, name, limit):
    with os.fdopen(os.open(name, _READ, dir_fd=folder), "rb") as reader:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("invalid program artifact")
        yield reader
        after = os.fstat(reader.fileno())
        if (reader.tell() != info.st_size or info.st_size != after.st_size
                or info.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("program artifact changed during assembly")


def _matches(row, **expected):
    # JSON booleans must never stand in for frame counts or positions.
    return isinstance(row, dict) and all(
        key in row and type(row[key]) is type(value) and row[key] == value
        for key, value in expected.items())


def _verify_segment(folder, track, members, anchor):
    with _artifact(folder, "session.json", _CHUNK) as reader:
        result = decode_json(reader.read(_CHUNK + 1))
    count = track.frames
    blocks = (count + BLOCK_FRAMES - 1) // BLOCK_FRAMES
    if (not _matches(result, schema="ffw.host-group.v1", codec="pcm-s16le",
                     frames=count, anchor_ns=anchor, source_frames=count,
                     source_start_frame=0, source_pcm_sha256=track.pcm_sha256)
            or "mix" in result or not isinstance(result.get("members"), dict)
            or set(result["members"]) != {f"member-{member}" for member in members}
            or not isinstance(result.get("transport"), dict)
            or set(result["transport"]) != {str(member) for member in members}):
        raise ValueError("program segment does not match the admitted timeline")
    for member in members:
        name = f"member-{member}"
        credit = result["transport"][str(member)]
        if (not _matches(result["members"][name], file=f"{name}.wav", profile="prepared",
                         frames=count, blocks=blocks, pcm_sha256=track.pcm_sha256)
                or not _matches(credit, sent_packets=blocks, sent_frames=count,
                                consumed_next=blocks, failure=None)
                or type(credit.get("accepted_reports")) is not int or credit["accepted_reports"] < 1):
            raise ValueError("incomplete prepared program member")


def _append(folder, name, track, writer, digest, check):
    header = _header(track.frames)
    remaining = track.frames * FRAME_BYTES
    samples = hashlib.sha256()
    with _artifact(folder, name, len(header) + remaining) as reader:
        if reader.read(len(header)) != header:
            raise ValueError("unexpected program member WAV format")
        wav = hashlib.sha256(header)
        while remaining:
            check()
            chunk = reader.read(min(remaining, _CHUNK))
            if not chunk:
                raise ValueError("truncated program member WAV")
            remaining -= len(chunk)
            samples.update(chunk)
            wav.update(chunk)
            digest.update(chunk)
            writer.write(chunk)
    admitted_wav = getattr(track, "source_sha256", None) or getattr(track, "wav_sha256", None)
    if samples.hexdigest() != track.pcm_sha256 or wav.hexdigest() != admitted_wav:
        raise ValueError("program samples differ from the admitted source")


def assemble(directory, tracks, members, first_anchor_ns, *, checkpoint=None):
    """Publish once in the coordinator's private run directory, after all checks.

    Keep partial files under preparing/ for diagnosis on cancellation or error.
    The segment anchors derive from cumulative frames to avoid rounding drift.
    """
    if (type(tracks) is not tuple or not 1 <= len(tracks) <= MAX_TRACKS
            or type(members) is not tuple or not 1 <= len(members) <= 8
            or any(type(member) is not int or not 1 <= member <= 0xffffff for member in members)
            or len(set(members)) != len(members)
            or type(first_anchor_ns) is not int or first_anchor_ns <= 0
            or checkpoint is not None and not callable(checkpoint)):
        raise ValueError("invalid program output selection")
    check = checkpoint if checkpoint is not None else lambda: None
    check()
    total, segments = 0, []
    for index, track in enumerate(tracks):
        anchor = first_anchor_ns + total * 10**9 // RATE
        validate_horizon(track.frames, anchor)
        if type(track.start_frame) is not int or track.start_frame != 0:
            raise ValueError("expected complete program segments")
        segments.append({"index": index, "start_frame": total, "frames": track.frames,
                         "anchor_ns": anchor, "pcm_sha256": track.pcm_sha256})
        total += track.frames
    header = _header(total)
    if len(header) + total * FRAME_BYTES > MAX_CANONICAL_BYTES:
        raise ValueError("program exceeds canonical byte limit")

    destination, staged = directory / "audio", directory / "preparing"
    if os.path.lexists(destination):
        raise FileExistsError("program audio already exists")
    staged.mkdir(mode=0o700)
    outputs = {}
    with ExitStack() as owned:
        writers = {}
        for member in members:
            name = f"member-{member}"
            writer = owned.enter_context((staged / f"{name}.wav").open("xb"))
            writer.write(header)
            writers[name] = writer, hashlib.sha256()

        for segment, track in zip(segments, tracks):
            check()
            with ExitStack() as opened:
                root = os.open(directory / f'segment-{segment["index"]:04}', _READ | os.O_DIRECTORY)
                opened.callback(os.close, root)
                folder = os.open("audio", _READ | os.O_DIRECTORY, dir_fd=root)
                opened.callback(os.close, folder)
                _verify_segment(folder, track, members, segment["anchor_ns"])
                for name, (writer, digest) in writers.items():
                    _append(folder, f"{name}.wav", track, writer, digest, check)
        for name, (writer, digest) in writers.items():
            check()
            writer.flush()
            os.fsync(writer.fileno())
            outputs[name] = {"file": f"{name}.wav", "profile": "prepared",
                             "frames": total, "pcm_sha256": digest.hexdigest()}

    hashes = {row["pcm_sha256"] for row in outputs.values()}
    if len(hashes) != 1:
        raise ValueError("program members disagree")
    result = {"schema": "ffw.host-program.v1", "codec": "pcm-s16le", "frames": total,
              "anchor_ns": first_anchor_ns, "source_pcm_sha256": hashes.pop(),
              "segments": segments, "members": outputs}
    with (staged / "session.json").open("x", encoding="utf-8") as output:
        json.dump(result, output, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    check()
    if os.path.lexists(destination):
        raise FileExistsError("program audio already exists")
    staged.rename(destination)
    return result
