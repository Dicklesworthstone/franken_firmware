"""Prepare explicitly decoded local excerpts for the interactive session owner.

Every original is pinned before the first decoder starts. Queue entries have
independent receiver limits; total original snapshots and canonical WAVs each
have a 64 MiB ceiling. One shared deadline covers snapshots, decoding and output.
No provider, receiver, or physical audio is started here.
"""
from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import stat
import struct
import time

from decoder import DecoderError, _demuxer
import group
import playlist
from pcm import FRAME_BYTES, MAX_FRAMES, RATE


MAX_TRACKS = 32
MAX_CANONICAL_BYTES = 64 * 1024 * 1024
MAX_PREPARE_SECONDS = 60.0
WAVE_HEADER_BYTES = 44
WRITE_BYTES = 64 * 1024


class SessionSourceError(ValueError):
    """Stable preparation failures without source pathnames or decoder stderr."""

    def __init__(self, code, *, track=None):
        self.code, self.track = code, track
        suffix = "" if track is None else f" (track {track})"
        super().__init__(f"session source: {code}{suffix}")


@dataclass(frozen=True)
class PreparedTrack:
    path: Path = field(repr=False)
    frames: int
    wav_sha256: str
    pcm_sha256: str

    @property
    def start_frame(self):
        return 0


@dataclass(frozen=True)
class _Sources:
    # The playlist snapshot helpers need only the validated source selections.
    # There is deliberately no playlist-level frame limit: each session queue
    # entry is a separate finite receiver run, never a concatenated playlist.
    tracks: tuple[playlist.TrackSpec, ...]


def _selection(tracks, by_member):
    if not isinstance(tracks, (tuple, list)) or not 1 <= len(tracks) <= MAX_TRACKS:
        raise SessionSourceError("invalid_queue")
    if (not isinstance(by_member, dict) or not 1 <= len(by_member) <= 8
            or any(type(member) is not int or not 1 <= member <= 0xffffff
                   for member in by_member)
            or any(not isinstance(profile, str)
                   or profile not in {"prepared", *group.protected.BOARD_CHANNELS}
                   for profile in by_member.values())):
        raise SessionSourceError("invalid_group_selection")
    selected, canonical_bytes = [], 0
    for index, track in enumerate(tracks):
        path = getattr(track, "path", None)
        start, frames = getattr(track, "start_frame", None), getattr(track, "frames", None)
        if (not isinstance(path, Path) or type(start) is not int or type(frames) is not int
                or not 1 <= frames <= MAX_FRAMES
                or not 0 <= start <= (1 << 63) - 1 - frames):
            raise SessionSourceError("invalid_track", track=index)
        try:
            group.validate_session(frames, time.time_ns() + 2_000_000_000, by_member)
        except ValueError:
            raise SessionSourceError("receiver_frame_limit", track=index) from None
        canonical_bytes += WAVE_HEADER_BYTES + frames * FRAME_BYTES
        if canonical_bytes > MAX_CANONICAL_BYTES:
            raise SessionSourceError("canonical_byte_limit", track=index)
        selected.append(playlist.TrackSpec(path.absolute(), start, frames))
    return _Sources(tuple(selected))


def _write_wave(path, pcm, deadline, index):
    size = len(pcm)
    header = struct.pack("<4sI4s4sIHHIIHH4sI", b"RIFF", 36 + size, b"WAVE",
                         b"fmt ", 16, 1, 2, RATE, RATE * FRAME_BYTES, FRAME_BYTES, 16,
                         b"data", size)
    digest = hashlib.sha256()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb", buffering=0) as writer:
        for data in (header, pcm):
            view = memoryview(data)
            while view:
                playlist._remaining(deadline, index)
                written = writer.write(view[:WRITE_BYTES])
                if not written:
                    raise SessionSourceError("canonical_write_failed", track=index)
                digest.update(view[:written])
                view = view[written:]
        os.fchmod(writer.fileno(), 0o400)
        os.fsync(writer.fileno())
    playlist._remaining(deadline, index)
    return digest.hexdigest()


def prepare_tracks(directory, tracks, by_member, *, decoder_binary=None,
                   decode=False, checkpoint=None):
    """Return (prepared_tracks, path_free_metadata_rows) for explicit decoding.

    directory is the existing private session directory. The caller retains the
    ordinary lossless-WAV path when decode is false; this helper requires an
    explicit decode=True selection. Source ranges always refer to the converted
    48 kHz stereo PCM16 timeline. Returned paths contain only the selected range,
    so every runtime track starts at frame zero.

    Adapt each result to the session's Track using wav_sha256 as its runtime
    snapshot digest. Metadata separately preserves the original source digest
    and source_start_frame, avoiding confusion between encoded and PCM bytes.

    All originals are opened and copied through playlist's existing bounded
    snapshot implementation before any FFmpeg process starts. Decoder EOF,
    surplus/short output, exit, stderr and child cleanup use its existing _decode
    implementation. Its one-million-frame aggregate playlist limit does not
    apply across queue entries; the per-entry receiver limit still does.
    """
    if decode is not True:
        raise SessionSourceError("explicit_decode_required")
    if checkpoint is not None and not callable(checkpoint):
        raise SessionSourceError("invalid_checkpoint")
    selected = _selection(tracks, by_member)
    deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)
    try:
        directory = Path(directory).absolute()
        info = os.stat(directory, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
            raise SessionSourceError("private_session_directory_required")
        # Preflight all output names; O_EXCL below still protects races.
        for index in range(len(selected.tracks)):
            playlist._remaining(deadline, index)
            if os.path.lexists(directory / f"source-{index:03}.wav"):
                raise SessionSourceError("canonical_exists", track=index)
        with ExitStack() as originals, ExitStack() as owned:
            readers = playlist._open_sources(selected, originals, deadline)
            snapshots = playlist._snapshot_sources(
                selected, readers, directory / "decoded-sources", owned, deadline)
            originals.close()
            # A later unsupported container must not launch even an earlier
            # decoder. Full format/stream validity remains the decoder's job.
            for index, snapshot in enumerate(snapshots):
                playlist._remaining(deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                snapshot[1].seek(0)
                try:
                    _demuxer(snapshot[1].read(128))
                except DecoderError as error:
                    raise SessionSourceError(error.code, track=index) from None

            admitted, rows = [], []
            for index, (track, snapshot) in enumerate(zip(selected.tracks, snapshots)):
                playlist._remaining(deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                # Only one bounded PCM excerpt is resident at a time. Subsequent
                # playback reads its canonical file, never an original path.
                pcm = bytearray(track.frames * FRAME_BYTES)
                with memoryview(pcm) as destination:
                    pcm_hash, decoder = playlist._decode(
                        track, snapshot[0], destination,
                        "ffmpeg" if decoder_binary is None else decoder_binary, deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                target = directory / f"source-{index:03}.wav"
                wav_hash = _write_wave(target, pcm, deadline, index)
                del pcm
                admitted.append(PreparedTrack(target, track.frames, wav_hash, pcm_hash))
                rows.append({"index": index, "start_frame": 0,
                             "source_start_frame": track.start_frame, "frames": track.frames,
                             "source_sha256": snapshot[3], "pcm_sha256": pcm_hash,
                             "wav_sha256": wav_hash, "input": "managed-decoder",
                             "decoder": decoder})
            playlist._remaining(deadline)
            folder = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
            playlist._remaining(deadline)
            return tuple(admitted), rows
    except SessionSourceError:
        raise
    except playlist.PlaylistError as error:
        raise SessionSourceError(error.code, track=error.track) from None
    except (OSError, ValueError, TypeError):
        raise SessionSourceError("preparation_io_failed") from None
