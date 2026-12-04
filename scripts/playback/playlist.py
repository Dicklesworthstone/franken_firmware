"""Prepare exact local excerpts as one bounded, sample-contiguous PCM program.

Every input is snapshotted before any decoder starts. Every decoder must finish
successfully before the caller may admit receivers. This optional host decoder
path provides finite track transitions, not a provider or a native source.

The completed PCM is at most 4,000,000 bytes. Finalizing the immutable WaveClip
temporarily retains both that bytearray and its bytes copy (8,000,000 bytes),
plus bounded read buffers and the separately supervised decoder's memory.
"""
from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import select
import stat
import time

from decoder import DecodedSource, DecoderError
from pcm import FRAME_BYTES, MAX_FRAMES
from wave_source import WaveClip


SCHEMA = "ffw.playlist.v1"
MAX_TRACKS = 32
MAX_MANIFEST_BYTES = 64 * 1024
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
MAX_PATH_BYTES = 4096
MAX_PREPARE_SECONDS = 60.0
READ_BYTES = 64 * 1024


class PlaylistError(ValueError):
    """Stable, pathname-free preparation diagnostics."""

    def __init__(self, code, *, track=None, returncode=None):
        self.code = code
        self.track = track
        self.returncode = returncode
        detail = f" (track {track})" if track is not None else ""
        if returncode is not None:
            detail += f" (exit {returncode})"
        super().__init__(f"playlist: {code}{detail}")


@dataclass(frozen=True)
class TrackSpec:
    path: Path = field(repr=False)
    start_frame: int
    frames: int


@dataclass(frozen=True)
class PlaylistSpec:
    tracks: tuple[TrackSpec, ...]
    manifest_sha256: str

    @property
    def frames(self):
        return sum(track.frames for track in self.tracks)


@dataclass(frozen=True)
class PreparedPlaylist:
    clip: WaveClip = field(repr=False)
    _manifest_sha256: str
    _tracks: tuple[dict, ...] = field(repr=False)

    def metadata(self):
        """Return independent, path-free facts for the caller's session record."""
        return {"schema": SCHEMA, "manifest_sha256": self._manifest_sha256,
                "tracks": deepcopy(list(self._tracks)), "frames": self.clip.frames,
                "pcm_sha256": self.clip.sha256}


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _unchanged(reader, path, before):
    return (_stamp(os.fstat(reader.fileno())) == before
            and _stamp(os.stat(path, follow_symlinks=False)) == before)


def _unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise PlaylistError("duplicate_manifest_field")
    return fields


def _no_constant(_value):
    raise PlaylistError("invalid_manifest_json")


def _valid_range(start, frames):
    return (type(start) is int and type(frames) is int
            and 1 <= frames <= MAX_FRAMES
            and 0 <= start <= (1 << 63) - 1 - frames)


def read_manifest(path: Path) -> PlaylistSpec:
    """Read a bounded ordinary manifest without opening or decoding its sources."""
    try:
        path = Path(path).absolute()
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags), "rb", buffering=0) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_MANIFEST_BYTES:
                raise PlaylistError("invalid_manifest_file")
            before = _stamp(info)
            data = source.read(MAX_MANIFEST_BYTES + 1)
            if len(data) != info.st_size or not _unchanged(source, path, before):
                raise PlaylistError("manifest_changed")
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_fields,
                           parse_constant=_no_constant)
        if (not isinstance(value, dict) or set(value) != {"schema", "tracks"}
                or value["schema"] != SCHEMA or not isinstance(value["tracks"], list)
                or not 1 <= len(value["tracks"]) <= MAX_TRACKS):
            raise PlaylistError("invalid_manifest_schema")
        tracks, total = [], 0
        for index, item in enumerate(value["tracks"]):
            if (not isinstance(item, dict) or set(item) - {"path", "start_frame", "frames"}
                    or not {"path", "frames"} <= set(item)):
                raise PlaylistError("invalid_track_schema", track=index)
            text, start, frames = item["path"], item.get("start_frame", 0), item["frames"]
            if (not isinstance(text, str) or not text or "\x00" in text or "://" in text
                    or len(text.encode("utf-8")) > MAX_PATH_BYTES):
                raise PlaylistError("invalid_track_path", track=index)
            if not _valid_range(start, frames):
                raise PlaylistError("invalid_track_range", track=index)
            total += frames
            if total > MAX_FRAMES:
                raise PlaylistError("playlist_frame_limit")
            track_path = Path(text)
            if not track_path.is_absolute():
                track_path = path.parent / track_path
            tracks.append(TrackSpec(track_path, start, frames))
        return PlaylistSpec(tuple(tracks), hashlib.sha256(data).hexdigest())
    except PlaylistError:
        raise
    except (UnicodeError, ValueError, TypeError, RecursionError):
        raise PlaylistError("invalid_manifest_json") from None
    except OSError:
        raise PlaylistError("manifest_unavailable") from None


@dataclass(frozen=True)
class _Budget:
    deadline: float
    checkpoint: object = None


def _remaining(deadline, index=None):
    if deadline.checkpoint is not None:
        deadline.checkpoint()
    remaining = deadline.deadline - time.monotonic()
    if remaining <= 0:
        raise PlaylistError("preparation_timeout", track=index)
    return remaining


def _validate_spec(spec):
    if (not isinstance(spec, PlaylistSpec) or not isinstance(spec.tracks, tuple)
            or not 1 <= len(spec.tracks) <= MAX_TRACKS
            or not isinstance(spec.manifest_sha256, str) or len(spec.manifest_sha256) != 64
            or any(character not in "0123456789abcdef" for character in spec.manifest_sha256)):
        raise PlaylistError("invalid_playlist_spec")
    total = 0
    for index, track in enumerate(spec.tracks):
        if (not isinstance(track, TrackSpec) or not isinstance(track.path, Path)
                or not track.path.is_absolute() or not _valid_range(track.start_frame, track.frames)):
            raise PlaylistError("invalid_playlist_spec", track=index)
        total += track.frames
    if total > MAX_FRAMES:
        raise PlaylistError("playlist_frame_limit")


def _open_sources(spec, stack, deadline):
    readers, total = [], 0
    for index, track in enumerate(spec.tracks):
        _remaining(deadline, index)
        try:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            reader = stack.enter_context(os.fdopen(os.open(track.path, flags), "rb", buffering=0))
            info = os.fstat(reader.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_SOURCE_BYTES:
                raise PlaylistError("invalid_source_file", track=index)
            total += info.st_size
            if total > MAX_SNAPSHOT_BYTES:
                raise PlaylistError("snapshot_byte_limit")
            readers.append((reader, _stamp(info), info.st_size))
        except OSError:
            raise PlaylistError("source_unavailable", track=index) from None
    return readers


def _snapshot_sources(spec, readers, directory, stack, deadline):
    directory.mkdir(mode=0o700)
    snapshots = []
    for index, (track, (reader, before, size)) in enumerate(zip(spec.tracks, readers)):
        _remaining(deadline, index)
        target = directory / f"track-{index:03}.container"
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        writer = stack.enter_context(os.fdopen(os.open(target, flags, 0o600), "w+b", buffering=0))
        digest, left = hashlib.sha256(), size
        while left:
            _remaining(deadline, index)
            chunk = reader.read(min(left, READ_BYTES))
            if not chunk:
                raise PlaylistError("source_changed", track=index)
            # A regular file can short-write. Keep the snapshot exact rather
            # than silently hashing bytes that never reached the owned file.
            view = memoryview(chunk)
            while view:
                _remaining(deadline, index)
                written = writer.write(view)
                if not written:
                    raise PlaylistError("snapshot_write_failed", track=index)
                view = view[written:]
            digest.update(chunk)
            left -= len(chunk)
        if not _unchanged(reader, track.path, before):
            raise PlaylistError("source_changed", track=index)
        os.fchmod(writer.fileno(), 0o400)
        snapshots.append((target, writer, _stamp(os.fstat(writer.fileno())), digest.hexdigest()))
    # Earlier inputs stayed pinned while later files were copied. A change
    # anywhere during admission refuses the whole prepared program.
    for index, (track, (reader, before, _size)) in enumerate(zip(spec.tracks, readers)):
        _remaining(deadline, index)
        if not _unchanged(reader, track.path, before):
            raise PlaylistError("source_changed", track=index)
    return snapshots


def _verify_snapshot(snapshot, deadline, index):
    path, reader, before, expected = snapshot
    if not _unchanged(reader, path, before):
        raise PlaylistError("snapshot_changed", track=index)
    reader.seek(0)
    digest, left = hashlib.sha256(), before[3]
    while left:
        _remaining(deadline, index)
        chunk = reader.read(min(left, READ_BYTES))
        if not chunk:
            raise PlaylistError("snapshot_changed", track=index)
        digest.update(chunk)
        left -= len(chunk)
    if digest.hexdigest() != expected or not _unchanged(reader, path, before):
        raise PlaylistError("snapshot_changed", track=index)


def _decode(track, path, destination, executable, deadline, index):
    digest = hashlib.sha256()
    try:
        with DecodedSource(path, frames=track.frames, start_frame=track.start_frame,
                           executable=executable, checkpoint=deadline.checkpoint) as source:
            position = 0
            while position < len(destination):
                _remaining(deadline, index)
                source.service()
                block = source.pipe.read1(min(READ_BYTES, len(destination) - position))
                if block == b"":
                    raise PlaylistError("output_short", track=index)
                if block:
                    destination[position:position + len(block)] = block
                    position += len(block)
                    digest.update(block)
                else:
                    try:
                        select.select([source.pipe.fileno()], [], [], min(0.01, _remaining(deadline, index)))
                    except InterruptedError:
                        continue
            result = source.finish(timeout=min(2.0, _remaining(deadline, index)))
            _remaining(deadline, index)
            return digest.hexdigest(), result
    except DecoderError as error:
        failure = PlaylistError(error.code, track=index, returncode=error.returncode)
        # Decoder shutdown can fail while preserving an earlier decode fault.
        # A later source owner must not reuse its preparer after losing that
        # cleanup evidence merely because the original failure was translated.
        failure.cleanup_failed = (getattr(error, "cleanup_failed", False)
                                  or error.code in {"cleanup_failed", "process_ownership_lost"})
        raise failure from None


def prepare(spec: PlaylistSpec, directory: Path, *, executable="ffmpeg", timeout=60.0,
            checkpoint=None) -> PreparedPlaylist:
    """Prepare all clips before playback, retaining snapshots in the owned run directory.

    ``directory`` must be the caller's private, existing run directory. This
    function exclusively creates its ``playlist-sources`` child and never
    replaces existing entries. Failed runs retain bounded private snapshots;
    they produce no completed playlist or receiver/session side effects.
    """
    _validate_spec(spec)
    if (type(timeout) not in (int, float) or not math.isfinite(timeout)
            or not 0 < timeout <= MAX_PREPARE_SECONDS):
        raise PlaylistError("invalid_preparation_timeout")
    if checkpoint is not None and not callable(checkpoint):
        raise PlaylistError("invalid_checkpoint")
    deadline = _Budget(time.monotonic() + timeout, checkpoint)
    try:
        directory = Path(directory)
        if not stat.S_ISDIR(os.stat(directory, follow_symlinks=False).st_mode):
            raise PlaylistError("invalid_output_directory")
        with ExitStack() as originals, ExitStack() as owned:
            readers = _open_sources(spec, originals, deadline)
            snapshots = _snapshot_sources(spec, readers, directory / "playlist-sources", owned, deadline)
            originals.close()
            assembled = bytearray(spec.frames * FRAME_BYTES)
            rows, start = [], 0
            for index, (track, snapshot) in enumerate(zip(spec.tracks, snapshots)):
                _remaining(deadline, index)
                _verify_snapshot(snapshot, deadline, index)
                end = start + track.frames
                with memoryview(assembled)[start * FRAME_BYTES:end * FRAME_BYTES] as destination:
                    pcm_hash, decoder = _decode(track, snapshot[0], destination, executable, deadline, index)
                # The source digest must identify the exact owned bytes that
                # the decoder consumed, including changes before its own open.
                _verify_snapshot(snapshot, deadline, index)
                rows.append({"index": index, "source_sha256": snapshot[3], "pcm_sha256": pcm_hash,
                             "source_start_frame": track.start_frame, "frames": track.frames,
                             "start_frame": start, "end_frame": end, "decoder": decoder})
                start = end
            _remaining(deadline)
            clip = WaveClip(bytes(assembled), 0, spec.frames)
            _remaining(deadline)
            return PreparedPlaylist(clip, spec.manifest_sha256, tuple(rows))
    except PlaylistError:
        raise
    except (OSError, ValueError, TypeError):
        raise PlaylistError("preparation_io_failed") from None
