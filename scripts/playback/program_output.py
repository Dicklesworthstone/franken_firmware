"""Join verified finite receiver captures on one host program timeline.

Each segment has already completed group.play. Recheck the admitted sample
identity and the timeline independently for every receiver before exposing
any whole-program WAV. This checks software captures, not acoustic output.
"""
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

from album import MAX_ALBUM_FRAMES, MAX_ALBUM_SEGMENTS
from mix import SCHEMA as MIX_SCHEMA, decode_json
from pcm import BLOCK_FRAMES, FRAME_BYTES, RATE, validate_horizon
from program_control import window_metadata
from rooms import Group, select_group
from session_groups import _read_catalog
from session_sources import MAX_CANONICAL_BYTES, MAX_TRACKS


_CHUNK = 64 * 1024
# A normalized whole-program mix and its segment receipt can together
# exceed the input manifest's 64 KiB limit.
_MIX_RECEIPT_LIMIT = 128 * 1024
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


@dataclass(frozen=True)
class ProgramGroup:
    """One exact catalog and selection for all overlapping receiver groups."""

    path: Path
    digest: str
    selection: Group
    room_ids: tuple[int, ...] | None = None

    @classmethod
    def read(cls, path, group_id, *, room_ids=None):
        path = Path(path).absolute()
        data = _read_catalog(path)
        selected = select_group(decode_json(data), group_id, room_ids=room_ids)
        if any(room.profile != "prepared" for room in selected.rooms):
            raise ValueError("continuous playback requires prepared rooms")
        override = None if room_ids is None else tuple(room.id for room in selected.rooms)
        return cls(path, hashlib.sha256(data).hexdigest(), selected, room_ids=override)

    @property
    def member_ids(self):
        return tuple(room.id for room in self.selection.rooms)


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


def _mix_inputs(mix, expected, members, count):
    if (not _matches(mix, schema=MIX_SCHEMA)
            or type(mix.get("members")) is not dict
            or set(mix["members"]) != {str(member) for member in members}
            or type(expected) is not tuple or len(expected) != count):
        raise ValueError("incomplete program mix")
    for row in expected:
        if (type(row) is not dict or set(row) != set(members)
                or any(type(member) is not int for member in row)
                or any(type(value) is not str or len(value) != 64
                       or any(c not in "0123456789abcdef" for c in value)
                       for value in row.values())):
            raise ValueError("invalid program mix hashes")
    # Retain the in-memory sender's expectations independently of the disk
    # receipts. Neither a callback nor a rewritten receipt may redefine them.
    return json.loads(json.dumps(mix)), tuple(dict(row) for row in expected)


def _verify_segment(folder, track, members, segment, mix, expected, room_group, live, duplicates,
                    origin_frame):
    limit = _CHUNK if mix is None else _MIX_RECEIPT_LIMIT
    with _artifact(folder, "session.json", limit) as reader:
        result = decode_json(reader.read(limit + 1))
    count = track.frames
    blocks = (count + BLOCK_FRAMES - 1) // BLOCK_FRAMES
    if (not _matches(result, schema="ffw.host-group.v1", codec="pcm-s16le",
                     frames=count, anchor_ns=segment["anchor_ns"], source_frames=count,
                     source_start_frame=0, source_pcm_sha256=track.pcm_sha256)
            or ("mix" in result) != (mix is not None) or not isinstance(result.get("members"), dict)
            or set(result["members"]) != {f"member-{member}" for member in members}
            or not isinstance(result.get("transport"), dict)
            or set(result["transport"]) != {str(member) for member in members}):
        raise ValueError("program segment does not match the admitted timeline")
    if (("group" in result) != (room_group is not None)
            or room_group is not None and result["group"] != room_group.selection.metadata()):
        raise ValueError("program segment group differs from admission")
    if mix is not None:
        start = segment["start_frame"] + origin_frame
        window = {"schema": "ffw.program-mix-window.v1", "start_frame": start,
                  "frames": count, "plan": mix}
        if live:
            window = window_metadata(mix, start, count)
        # Canonical JSON distinguishes false/0 and true/1 throughout the plan.
        if (result.get("authentication") != "per-member"
                or json.dumps(result["mix"], sort_keys=True) != json.dumps(window, sort_keys=True)):
            raise ValueError("program mix window changed")
    for index, member in enumerate(members):
        name = f"member-{member}"
        credit = result["transport"][str(member)]
        output = result["members"][name]
        target = track.pcm_sha256 if expected is None else expected[member]
        if (not _matches(output, file=f"{name}.wav", profile="prepared",
                         frames=count, blocks=blocks, pcm_sha256=target)
                or not _matches(credit, sent_packets=blocks, sent_frames=count,
                                consumed_next=blocks, failure=None)
                or type(credit.get("accepted_reports")) is not int or credit["accepted_reports"] < 1):
            raise ValueError("incomplete prepared program member")
        if duplicates is not None:
            sent = duplicates[index]
            if (type(sent) is not int or not 0 <= sent <= blocks
                    or not _matches(credit, sent_copies=blocks + sent, duplicate_packets=sent,
                                    expired_duplicates=blocks - sent)):
                raise ValueError("program copy counts differ from sender")
        if expected is not None and (
                not _matches(credit, mixed_frames=count, expected_pcm_sha256=target)
                or not _matches(output, expected_pcm_sha256=target)):
            raise ValueError("program mix differs from sealed PCM")


def _append(folder, name, track, writer, digest, check, *, expected=None):
    header = _header(track.frames)
    remaining = track.frames * FRAME_BYTES
    samples = hashlib.sha256()
    with _artifact(folder, name, len(header) + remaining) as reader:
        if reader.read(len(header)) != header:
            raise ValueError("unexpected program member WAV format")
        wav = hashlib.sha256(header) if expected is None else None
        while remaining:
            check()
            chunk = reader.read(min(remaining, _CHUNK))
            if not chunk:
                raise ValueError("truncated program member WAV")
            remaining -= len(chunk)
            samples.update(chunk)
            if wav is not None:
                wav.update(chunk)
            digest.update(chunk)
            if writer is not None:
                writer.write(chunk)
    if expected is not None:
        if samples.hexdigest() != expected:
            raise ValueError("program member samples differ from sealed PCM")
        return
    admitted_wav = getattr(track, "source_sha256", None) or getattr(track, "wav_sha256", None)
    if samples.hexdigest() != track.pcm_sha256 or wav.hexdigest() != admitted_wav:
        raise ValueError("program samples differ from the admitted source")


def assemble(directory, tracks, members, first_anchor_ns, *, checkpoint=None, mix=None, expected=None,
             playlist=None, room_group=None, mix_control=None, duplicates=None, album=False,
             origin_frame=0):
    """Publish once in the coordinator's private run directory, after all checks.

    Keep partial files under preparing/ for diagnosis on cancellation or error.
    The segment anchors derive from cumulative frames to avoid rounding drift.
    For a mix, pass its normalized plan and one member-to-digest mapping per
    segment from the actual sender, never from the exported capture files.
    """
    limit = MAX_ALBUM_SEGMENTS if album else MAX_TRACKS
    if (type(album) is not bool or album and playlist is None
            or type(origin_frame) is not int or origin_frame < 0 or origin_frame and not album
            or type(tracks) is not tuple or not 1 <= len(tracks) <= limit
            or type(members) is not tuple or not 1 <= len(members) <= 8
            or any(type(member) is not int or not 1 <= member <= 0xffffff for member in members)
            or len(set(members)) != len(members)
            or room_group is not None and room_group.member_ids != members
            or mix_control is not None and mix is None
            or type(first_anchor_ns) is not int or first_anchor_ns <= 0
            or checkpoint is not None and not callable(checkpoint)):
        raise ValueError("invalid program output selection")
    if mix is not None or expected is not None:
        mix, expected = _mix_inputs(mix, expected, members, len(tracks))
    if duplicates is not None and (
            type(duplicates) is not tuple or len(duplicates) != len(tracks)
            or any(type(row) is not tuple or len(row) != len(members) for row in duplicates)):
        raise ValueError("incomplete program copy counts")
    source = hashlib.sha256() if mix is not None else None
    check = checkpoint if checkpoint is not None else lambda: None
    check()
    total, segments = 0, []
    for index, track in enumerate(tracks):
        if album:
            check()
        anchor = first_anchor_ns + total * 10**9 // RATE
        validate_horizon(track.frames, anchor)
        if type(track.start_frame) is not int or track.start_frame != 0:
            raise ValueError("expected complete program segments")
        segments.append({"index": index, "start_frame": total, "frames": track.frames,
                         "anchor_ns": anchor, "pcm_sha256": track.pcm_sha256})
        total += track.frames
    header = _header(total)
    byte_limit = len(header) + MAX_ALBUM_FRAMES * FRAME_BYTES if album else MAX_CANONICAL_BYTES
    if len(header) + (origin_frame + total) * FRAME_BYTES > byte_limit:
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
            writers[member] = writer, hashlib.sha256()

        for segment, track in zip(segments, tracks):
            check()
            with ExitStack() as opened:
                root = os.open(directory / f'segment-{segment["index"]:04}', _READ | os.O_DIRECTORY)
                opened.callback(os.close, root)
                folder = os.open("audio", _READ | os.O_DIRECTORY, dir_fd=root)
                opened.callback(os.close, folder)
                targets = None if expected is None else expected[segment["index"]]
                copies = None if duplicates is None else duplicates[segment["index"]]
                _verify_segment(folder, track, members, segment, mix, targets, room_group,
                                mix_control is not None, copies, origin_frame)
                if source is not None:
                    # No room need carry unity stereo. Hash the original pinned
                    # canonical WAVs and verify each against its admission.
                    _append(None, track.path, track, None, source, check)
                for member, (writer, digest) in writers.items():
                    _append(folder, f"member-{member}.wav", track, writer, digest, check,
                            expected=None if targets is None else targets[member])
        for member, (writer, digest) in writers.items():
            name = f"member-{member}"
            check()
            writer.flush()
            os.fsync(writer.fileno())
            outputs[name] = {"file": f"{name}.wav", "profile": "prepared",
                             "frames": total, "pcm_sha256": digest.hexdigest()}

    hashes = {row["pcm_sha256"] for row in outputs.values()}
    if mix is None and len(hashes) != 1:
        raise ValueError("program members disagree")
    result = {"schema": "ffw.host-program.v1", "codec": "pcm-s16le", "frames": total,
              "anchor_ns": first_anchor_ns,
              "source_pcm_sha256": hashes.pop() if source is None else source.hexdigest(),
              "segments": segments, "members": outputs}
    if mix is not None:
        result.update(mix=mix, authentication="per-member")
    if mix_control is not None:
        result["mix_control"] = mix_control
    if duplicates is not None:
        result["pcm_copies"] = 2
        blocks = sum((track.frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES for track in tracks)
        for index, member in enumerate(members):
            sent = sum(row[index] for row in duplicates)
            outputs[f"member-{member}"].update(duplicate_packets=sent, expired_duplicates=blocks - sent)
    if playlist is not None:
        result["playlist"] = playlist
    if origin_frame:
        result["restart_frame"] = origin_frame
    if room_group is not None:
        result.update(group=room_group.selection.metadata(), catalog_sha256=room_group.digest)
    with (staged / "session.json").open("x", encoding="utf-8") as output:
        json.dump(result, output, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    check()
    # The last receiver was provisioned before its predecessor finished.
    # A catalog edit during that last window must also prevent publication.
    if room_group is not None:
        if ProgramGroup.read(room_group.path, room_group.selection.id,
                             room_ids=room_group.room_ids) != room_group:
            raise ValueError("program catalog changed during playback")
        check()
    if os.path.lexists(destination):
        raise FileExistsError("program audio already exists")
    staged.rename(destination)
    return result
