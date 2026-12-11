"""Admit another bounded local excerpt into a running host session.

The importer owns immutable files only. It does not publish a source index,
change a queue, create receivers, or decide whether output may start. Calls are
synchronous and belong on a quiescent owner or its dedicated preparation worker.
All retained attempts, including failed and cancelled attempts, consume the
same source/canonical byte budgets as the startup inventory.
"""
from __future__ import annotations

from contextlib import ExitStack
from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import select
import stat
import time

from decoder import DecodedSource, DecoderError, MAX_READ_BYTES, _demuxer
import group
import playlist
import rtp_source
import session_sources
import session_program
import session_playlist
from pcm import FRAME_BYTES, MAX_FRAMES
from wave_source import read_wave, _wave_data


MAX_PATH_BYTES = 1024
MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_CANONICAL_BYTES = 64 * 1024 * 1024
MAX_ATTEMPTS = 1024
MAX_SEQUENCE = (1 << 53) - 1
MAX_ENTRY_ID = (1 << 53) - 1
MAX_PREPARE_SECONDS = 60.0


class SourceImportError(ValueError):
    """Stable source-admission failures without pathnames or decoder output."""

    def __init__(self, code):
        self.code = code
        self.cleanup_failed = code == "source_import_cleanup_failed"
        super().__init__(f"session source import: {code}")


@dataclass(frozen=True, slots=True)
class PreparedImport:
    path: Path = field(repr=False)
    start_frame: int
    frames: int
    source_sha256: str
    pcm_sha256: str
    rtp: dict | None = None

    def metadata(self):
        """Describe the frozen playback file and excerpt without its pathname."""
        return {"start_frame": self.start_frame, "frames": self.frames,
                "source_sha256": self.source_sha256, "pcm_sha256": self.pcm_sha256,
                **({"rtp": deepcopy(self.rtp)} if self.rtp is not None else {})}


@dataclass(frozen=True, slots=True)
class PreparedProgram:
    tracks: tuple[PreparedImport, ...]


@dataclass(frozen=True, slots=True)
class PreparedPlaylist:
    tracks: tuple[PreparedImport, ...]
    manifest_sha256: str
    program_segments: tuple[int, ...] | None = None


def validate_import(command):
    """Return a detached, normalized command without opening any filesystem path.

    The owner retains command identity and sequence reconciliation. In
    particular, this function never turns a local path into a public receipt.
    Ranges refer to canonical 48 kHz stereo frames when decode is selected.
    """
    if (type(command) is not dict or type(command.get("command")) is not str
            or command["command"] not in {"import", "import_program", "replace_program", "import_rtp",
                                          "import_playlist", "replace_playlist"}):
        raise SourceImportError("invalid_import_command")
    replacing = command["command"] in {"replace_program", "replace_playlist"}
    batch = command["command"] in {"import_program", "replace_program", "import_playlist", "replace_playlist"}
    rtp = command["command"] == "import_rtp"
    required = {"command", "seq", "path"} | ({"rate", "payload_type"} if rtp else set() if batch else {"frames"})
    optional = ({"decode", "play"} if replacing else {"after"} if rtp
                else {"decode", "after"} | (set() if batch else {"start_frame"}))
    if (not required <= command.keys() or command.keys() - required - optional
            or type(command["seq"]) is not int or not 1 <= command["seq"] <= MAX_SEQUENCE):
        raise SourceImportError("invalid_import_command")
    text = command["path"]
    try:
        if (type(text) is not str or not text or "\x00" in text or "://" in text
                or len(text.encode("utf-8")) > MAX_PATH_BYTES or not Path(text).is_absolute()):
            raise SourceImportError("invalid_import_path")
    except UnicodeError:
        raise SourceImportError("invalid_import_path") from None
    if not batch and not rtp:
        frames, start = command["frames"], command.get("start_frame", 0)
        if (type(frames) is not int or not 1 <= frames <= MAX_FRAMES
                or type(start) is not int or not 0 <= start <= (1 << 63) - 1 - frames):
            raise SourceImportError("invalid_import_range")
    decode = command.get("decode", False)
    if type(decode) is not bool:
        raise SourceImportError("invalid_import_decode")
    play = command.get("play", False)
    if replacing and type(play) is not bool:
        raise SourceImportError("invalid_import_play")
    if ("after" in command and (type(command["after"]) is not int
                                or not 1 <= command["after"] <= MAX_ENTRY_ID)):
        raise SourceImportError("invalid_import_entry")
    if rtp:
        rate, payload_type = command["rate"], command["payload_type"]
        if (type(rate) is not int or rate not in {44_100, 48_000}
                or type(payload_type) is not int
                or not (96 <= payload_type <= 127 or rate == 44_100 and payload_type == 10)):
            raise SourceImportError("invalid_rtp_profile")
        return dict(command)
    return {**command, "decode": decode, **({"play": play} if replacing else {}),
            **({} if batch else {"start_frame": start})}


class LocalSourceImporter:
    """Single-owner preparation with lifetime reservations for retained files.

    ``directory`` is the existing private session directory. Construction
    creates its exclusive ``imports`` subdirectory and performs no source or
    decoder work. Startup snapshots must be included in ``source_bytes`` and
    startup canonical WAVs in ``canonical_bytes``. No reservation is refunded:
    incomplete diagnostics and failed publication can never grow disk usage
    through repeated attempts beyond the two 64 MiB limits.
    """

    def __init__(self, directory, *, source_bytes=0, canonical_bytes=0, decoder_binary=None):
        if (type(source_bytes) is not int or not 0 <= source_bytes <= MAX_SOURCE_BYTES
                or type(canonical_bytes) is not int
                or not 0 <= canonical_bytes <= MAX_CANONICAL_BYTES):
            raise SourceImportError("invalid_import_budget")
        if decoder_binary is not None and (
                not isinstance(decoder_binary, (str, Path)) or not str(decoder_binary)
                or "\x00" in str(decoder_binary)):
            raise SourceImportError("invalid_decoder_binary")
        try:
            directory = Path(directory).absolute()
            info = os.stat(directory, follow_symlinks=False)
            if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
                raise SourceImportError("private_session_directory_required")
            self._directory = directory / "imports"
            self._directory.mkdir(mode=0o700)
        except SourceImportError:
            raise
        except FileExistsError:
            raise SourceImportError("import_directory_exists") from None
        except (OSError, ValueError, TypeError):
            raise SourceImportError("import_directory_unavailable") from None
        self.source_bytes = source_bytes
        self.canonical_bytes = canonical_bytes
        self.attempts = 0
        self._decoder_binary = "ffmpeg" if decoder_binary is None else decoder_binary
        self._preparing = False
        self._cleanup_failed = False

    def _reserve(self, source_bytes, canonical_bytes):
        if self.attempts >= MAX_ATTEMPTS:
            raise SourceImportError("import_attempt_limit")
        if self.source_bytes + source_bytes > MAX_SOURCE_BYTES:
            raise SourceImportError("snapshot_byte_limit")
        if self.canonical_bytes + canonical_bytes > MAX_CANONICAL_BYTES:
            raise SourceImportError("canonical_byte_limit")
        # Charge before the first snapshot/output write. Even cancellation or
        # a directory/write failure below leaves this reservation consumed.
        self.source_bytes += source_bytes
        self.canonical_bytes += canonical_bytes
        self.attempts += 1
        return self._directory / f"attempt-{self.attempts:04}"

    def _prepare_program(self, command, profiles, max_tracks, checkpoint):
        # Program preparation keeps only its canonical segments. Unlike excerpt
        # imports, it retains no encoded/source snapshot to charge separately.
        selected = session_sources._selection(
            (playlist.TrackSpec(Path(command["path"]), 0, 1),), profiles)
        budget = MAX_CANONICAL_BYTES - self.canonical_bytes
        if budget < session_sources.WAVE_HEADER_BYTES + FRAME_BYTES:
            raise SourceImportError("canonical_byte_limit")
        if checkpoint is not None:
            checkpoint()
        directory = self._reserve(0, 0)
        directory.mkdir(mode=0o700)

        def reserve_segment(frames):
            cost = session_sources.WAVE_HEADER_BYTES + frames * FRAME_BYTES
            if self.canonical_bytes + cost > MAX_CANONICAL_BYTES:
                raise SourceImportError("canonical_byte_limit")
            self.canonical_bytes += cost

        tracks, _ = session_program.prepare_program(
            directory, selected.tracks[0].path, profiles, checkpoint=checkpoint,
            decoder=self._decoder_binary if command["decode"] else None,
            max_tracks=max_tracks, max_canonical_bytes=budget, before_write=reserve_segment)
        prepared = PreparedProgram(tuple(
            PreparedImport(track.path, 0, track.frames, track.wav_sha256, track.pcm_sha256)
            for track in tracks))
        for folder in (directory, self._directory):
            if checkpoint is not None:
                checkpoint()
            descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        if checkpoint is not None:
            checkpoint()
        return prepared

    def _prepare_playlist(self, command, profiles, max_tracks, checkpoint, *, required_schema=None):
        """Prepare every manifest entry under one deadline and reservation.

        All original descriptors are pinned before any snapshot is retained,
        and all snapshots exist before any decoder starts. Failed later entries
        retain their complete reservation and never return an admitted prefix.
        """
        deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)

        def check():
            playlist._remaining(deadline)

        manifest = session_playlist.read_manifest(command["path"], checkpoint=check, allow_programs=True)
        schema = (session_playlist.PROGRAM_SCHEMA
                  if type(manifest) is session_playlist.ProgramPlaylistSpec else playlist.SCHEMA)
        if required_schema is not None and schema != required_schema:
            raise SourceImportError("invalid_queue")
        if len(manifest.tracks) > max_tracks:
            raise SourceImportError("playlist_track_limit")
        if type(manifest) is session_playlist.ProgramPlaylistSpec:
            return self._prepare_program_playlist(command, profiles, max_tracks, manifest, deadline)
        selected = session_sources._selection(manifest.tracks, profiles)
        canonical_bytes = sum(session_sources.WAVE_HEADER_BYTES + track.frames * FRAME_BYTES
                              for track in selected.tracks)
        with ExitStack() as originals, ExitStack() as owned:
            readers = playlist._open_sources(selected, originals, deadline)
            check()
            directory = self._reserve(sum(reader[2] for reader in readers), canonical_bytes)
            directory.mkdir(mode=0o700)
            snapshots = playlist._snapshot_sources(
                selected, readers, directory / "sources", owned, deadline)
            originals.close()
            # Reject an unsupported late container before an earlier entry
            # launches a decoder. Exact stream/range validity remains its job.
            if command["decode"]:
                for index, snapshot in enumerate(snapshots):
                    playlist._remaining(deadline, index)
                    playlist._verify_snapshot(snapshot, deadline, index)
                    snapshot[1].seek(0)
                    _demuxer(snapshot[1].read(128))
            admitted = []
            for index, (track, snapshot) in enumerate(zip(selected.tracks, snapshots)):
                playlist._remaining(deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                if command["decode"]:
                    pcm = bytearray(track.frames * FRAME_BYTES)
                    with memoryview(pcm) as destination:
                        pcm_hash, _decoder = playlist._decode(
                            track, snapshot[0], destination, self._decoder_binary, deadline, index)
                else:
                    try:
                        clip = read_wave(snapshot[0], start_frame=track.start_frame,
                                         frame_count=track.frames, expected_sha256=snapshot[3])
                    except ValueError:
                        raise SourceImportError("invalid_wave_source") from None
                    pcm, pcm_hash = clip.pcm, clip.sha256
                    del clip
                playlist._remaining(deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                path = directory / f"source-{index:03}.wav"
                digest = session_sources._write_wave(path, pcm, deadline, index)
                del pcm
                admitted.append(PreparedImport(path, 0, track.frames, digest, pcm_hash))
                os.fsync(snapshot[1].fileno())
                playlist._remaining(deadline, index)
            for folder in (directory / "sources", directory, self._directory):
                check()
                descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            check()
            return PreparedPlaylist(tuple(admitted), manifest.manifest_sha256)

    @staticmethod
    def _open_program_sources(manifest, stack, deadline, *, decode):
        """Pin every whole input, retaining the existing raw/decoded size caps."""
        readers, total = [], 0
        limit = playlist.MAX_SOURCE_BYTES if decode else MAX_SOURCE_BYTES
        for index, track in enumerate(manifest.tracks):
            playlist._remaining(deadline, index)
            try:
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                reader = stack.enter_context(os.fdopen(os.open(track.path, flags), "rb", buffering=0))
                info = os.fstat(reader.fileno())
                if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
                    raise SourceImportError("invalid_source_file")
                total += info.st_size
                if total > MAX_SOURCE_BYTES:
                    raise SourceImportError("snapshot_byte_limit")
                readers.append((reader, playlist._stamp(info), info.st_size))
            except OSError:
                raise SourceImportError("source_unavailable") from None
        return readers

    def _prepare_program_playlist(self, command, profiles, max_tracks, manifest, deadline):
        """Decode each complete original once and publish only its final batch."""
        if (not isinstance(profiles, dict) or not 1 <= len(profiles) <= 8
                or any(type(member) is not int or not 1 <= member <= 0xffffff for member in profiles)
                or any(not isinstance(profile, str) or profile not in {"prepared", *group.protected.BOARD_CHANNELS}
                       for profile in profiles.values())):
            raise SourceImportError("invalid_group_selection")
        if MAX_CANONICAL_BYTES - self.canonical_bytes < len(manifest.tracks) * (44 + FRAME_BYTES):
            raise SourceImportError("canonical_byte_limit")

        def check():
            playlist._remaining(deadline)

        def reserve_segment(frames):
            cost = session_sources.WAVE_HEADER_BYTES + frames * FRAME_BYTES
            if self.canonical_bytes + cost > MAX_CANONICAL_BYTES:
                raise SourceImportError("canonical_byte_limit")
            self.canonical_bytes += cost

        with ExitStack() as originals, ExitStack() as owned:
            readers = self._open_program_sources(manifest, originals, deadline, decode=command["decode"])
            check()
            directory = self._reserve(sum(reader[2] for reader in readers), 0)
            directory.mkdir(mode=0o700)
            snapshots = playlist._snapshot_sources(
                manifest, readers, directory / "sources", owned, deadline)
            originals.close()
            raw_segments = raw_bytes = 0
            for index, snapshot in enumerate(snapshots):
                playlist._remaining(deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                snapshot[1].seek(0)
                if command["decode"]:
                    _demuxer(snapshot[1].read(128))
                else:
                    try:
                        _offset, frames = _wave_data(snapshot[1], snapshot[2][3])
                    except ValueError:
                        raise SourceImportError("invalid_wave_source") from None
                    count = (frames + session_program.SEGMENT_FRAMES - 1) // session_program.SEGMENT_FRAMES
                    if not count:
                        raise SourceImportError("program_segment_limit")
                    raw_segments += count
                    raw_bytes += frames * FRAME_BYTES + count * session_sources.WAVE_HEADER_BYTES
            if not command["decode"]:
                if raw_segments > max_tracks:
                    raise SourceImportError("program_segment_limit")
                if self.canonical_bytes + raw_bytes > MAX_CANONICAL_BYTES:
                    raise SourceImportError("canonical_byte_limit")
            admitted, counts = [], []
            for index, snapshot in enumerate(snapshots):
                playlist._remaining(deadline, index)
                playlist._verify_snapshot(snapshot, deadline, index)
                remaining = max_tracks - len(admitted)
                if not remaining:
                    raise SourceImportError("program_segment_limit")
                tracks, _rows = session_program.prepare_program(
                    directory, snapshot[0], profiles, deadline=deadline,
                    decoder=self._decoder_binary if command["decode"] else None,
                    max_tracks=remaining, max_canonical_bytes=MAX_CANONICAL_BYTES - self.canonical_bytes,
                    before_write=reserve_segment, output_offset=len(admitted))
                playlist._verify_snapshot(snapshot, deadline, index)
                counts.append(len(tracks))
                admitted.extend(PreparedImport(track.path, 0, track.frames, track.wav_sha256, track.pcm_sha256)
                                for track in tracks)
                os.fsync(snapshot[1].fileno())
                playlist._remaining(deadline, index)
            for folder in (directory / "sources", directory, self._directory):
                check()
                descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            check()
            return PreparedPlaylist(tuple(admitted), manifest.manifest_sha256, tuple(counts))

    def _prepare_rtp(self, command, profiles, checkpoint):
        """Admit one complete offline RTP timeline through the ordinary owner.

        The bounded capture is read into memory before any files are retained.
        Only a canonical WAV and, for conversion, its exact padded native input
        are retained. Reserve both before writing so failure or cancellation
        cannot escape the importer's lifetime storage limits.
        """
        session_sources._selection((playlist.TrackSpec(Path(command["path"]), 0, 1),), profiles)
        deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)

        def check():
            playlist._remaining(deadline)

        try:
            clip, clock = rtp_source.read_l16(
                Path(command["path"]), rate=command["rate"], payload_type=command["payload_type"],
                checkpoint=check)
        except playlist.PlaylistError:
            raise
        except (OSError, ValueError):
            raise SourceImportError("invalid_rtp_source") from None
        frames = (clip.frames * 48_000 + command["rate"] - 1) // command["rate"]
        selected = session_sources._selection((playlist.TrackSpec(Path(command["path"]), 0, frames),), profiles)
        convert = command["rate"] == 44_100
        native_bytes = (session_sources.WAVE_HEADER_BYTES
                        + (clip.frames + rtp_source.CONVERSION_PADDING_FRAMES) * FRAME_BYTES if convert else 0)
        canonical_bytes = session_sources.WAVE_HEADER_BYTES + frames * FRAME_BYTES
        check()
        directory = self._reserve(native_bytes, canonical_bytes)
        directory.mkdir(mode=0o700)
        metadata = {"schema": rtp_source.METADATA_SCHEMA, **clock,
                    "native_pcm_sha256": clip.sha256, "canonical_rate_hz": 48_000,
                    "canonical_frames": frames}
        if convert:
            native = directory / "rtp-native.wav"
            native_digest = rtp_source.stage_rate_conversion(
                native, clip, command["rate"], checkpoint=check)
            # Verify the exact admitted native input again when opening the
            # owned decoder. No path reopen or edited staging file may replace
            # the RTP samples that passed the complete sequence/clock checks.
            pcm = bytearray(frames * FRAME_BYTES)
            with DecodedSource(native, frames=selected.tracks[0].frames,
                               executable=self._decoder_binary, checkpoint=check,
                               expected_sha256=native_digest) as source:
                position = 0
                while position < len(pcm):
                    check()
                    source.service()
                    block = source.pipe.read(min(MAX_READ_BYTES, len(pcm) - position))
                    if block == b"":
                        raise SourceImportError("output_short")
                    if block:
                        pcm[position:position + len(block)] = block
                        position += len(block)
                    else:
                        try:
                            select.select([source.pipe.fileno()], [], [], min(0.01, playlist._remaining(deadline)))
                        except InterruptedError:
                            continue
                decoder = source.finish(timeout=min(2.0, playlist._remaining(deadline)))
            metadata["conversion"] = {"input_sha256": native_digest,
                                      "padding_frames": rtp_source.CONVERSION_PADDING_FRAMES,
                                      "decoder": decoder}
        else:
            pcm = clip.pcm
        metadata["canonical_pcm_sha256"] = pcm_hash = hashlib.sha256(pcm).hexdigest()
        metadata = rtp_source.validate_rtp_metadata(metadata)
        path = directory / "source.wav"
        digest = session_sources._write_wave(path, pcm, deadline, 0)
        for folder in (directory, self._directory):
            check()
            descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        check()
        return PreparedImport(path, 0, frames, digest, pcm_hash, metadata)

    def prepare(self, command, profiles, *, checkpoint=None, max_tracks=None,
                required_playlist_schema=None):
        """Freeze and validate one excerpt, returning no partially prepared source.

        The caller publishes source/queue state only after this returns and
        after revalidating its current selection. Source descriptors are pinned
        before reservation; the same descriptors supply the snapshot, so a
        pathname replacement cannot bypass the lifetime byte budget.

        Startup callers may require one playlist schema. Check that requirement
        against the exact parsed manifest used for preparation, before opening
        any media, rather than inspecting and reopening its pathname.
        """
        normalized = validate_import(command)
        program = normalized["command"] in {"import_program", "replace_program"}
        playlist_batch = normalized["command"] in {"import_playlist", "replace_playlist"}
        if required_playlist_schema is not None and (
                not playlist_batch or type(required_playlist_schema) is not str
                or required_playlist_schema not in {playlist.SCHEMA, session_playlist.PROGRAM_SCHEMA}):
            raise SourceImportError("invalid_playlist_schema")
        if program or playlist_batch:
            max_tracks = session_sources.MAX_TRACKS if max_tracks is None else max_tracks
            if type(max_tracks) is not int or not 1 <= max_tracks <= session_sources.MAX_TRACKS:
                raise SourceImportError("invalid_program_limits")
        elif max_tracks is not None:
            raise SourceImportError("invalid_program_limits")
        if checkpoint is not None and not callable(checkpoint):
            raise SourceImportError("invalid_checkpoint")
        if self._cleanup_failed:
            raise SourceImportError("source_import_cleanup_failed")
        if self._preparing:
            raise SourceImportError("source_import_busy")
        self._preparing = True
        try:
            if program:
                return self._prepare_program(normalized, profiles, max_tracks, checkpoint)
            if playlist_batch:
                return self._prepare_playlist(normalized, profiles, max_tracks, checkpoint,
                                              required_schema=required_playlist_schema)
            if normalized["command"] == "import_rtp":
                return self._prepare_rtp(normalized, profiles, checkpoint)
            track = playlist.TrackSpec(Path(normalized["path"]), normalized["start_frame"],
                                       normalized["frames"])
            selected = session_sources._selection((track,), profiles)
            deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)
            canonical_bytes = (session_sources.WAVE_HEADER_BYTES + track.frames * FRAME_BYTES
                               if normalized["decode"] else 0)
            with ExitStack() as originals, ExitStack() as owned:
                readers = playlist._open_sources(selected, originals, deadline)
                playlist._remaining(deadline, 0)
                directory = self._reserve(readers[0][2], canonical_bytes)
                directory.mkdir(mode=0o700)
                snapshot, = playlist._snapshot_sources(
                    selected, readers, directory / "sources", owned, deadline)
                originals.close()
                playlist._verify_snapshot(snapshot, deadline, 0)
                if normalized["decode"]:
                    # DecodedSource owns format admission, exact EOF/exit,
                    # stderr bounds and descendant cleanup. Do not duplicate
                    # its decoder protocol or weaken completion to byte count.
                    pcm = bytearray(track.frames * FRAME_BYTES)
                    with memoryview(pcm) as destination:
                        pcm_hash, _decoder = playlist._decode(
                            track, snapshot[0], destination, self._decoder_binary, deadline, 0)
                    playlist._verify_snapshot(snapshot, deadline, 0)
                    path = directory / "source.wav"
                    digest = session_sources._write_wave(path, pcm, deadline, 0)
                    prepared = PreparedImport(path, 0, track.frames, digest, pcm_hash)
                else:
                    try:
                        clip = read_wave(snapshot[0], start_frame=track.start_frame,
                                         frame_count=track.frames, expected_sha256=snapshot[3])
                    except ValueError:
                        raise SourceImportError("invalid_wave_source") from None
                    playlist._remaining(deadline, 0)
                    playlist._verify_snapshot(snapshot, deadline, 0)
                    prepared = PreparedImport(snapshot[0], track.start_frame, track.frames,
                                              snapshot[3], clip.sha256)
                os.fsync(snapshot[1].fileno())
                playlist._remaining(deadline, 0)
                # Publish only after the files and their directory entries are
                # flushed. This is source preparation, not a durable session
                # checkpoint or proof of receiver authority after a restart.
                for folder in (directory / "sources", directory, self._directory):
                    descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                    playlist._remaining(deadline, 0)
                return prepared
        except SourceImportError as error:
            self._cleanup_failed |= bool(getattr(error, "cleanup_failed", False))
            raise
        except (playlist.PlaylistError, session_playlist.SessionPlaylistError,
                session_sources.SessionSourceError, DecoderError) as error:
            failure = SourceImportError(error.code)
            failure.cleanup_failed = (getattr(error, "cleanup_failed", False)
                                      or error.code in {"cleanup_failed", "process_ownership_lost"})
            self._cleanup_failed |= failure.cleanup_failed
            raise failure from None
        except (OSError, ValueError, TypeError) as error:
            failure = SourceImportError("preparation_io_failed")
            failure.cleanup_failed = bool(getattr(error, "cleanup_failed", False))
            self._cleanup_failed |= failure.cleanup_failed
            raise failure from None
        except BaseException as error:
            # Cancellation keeps its type so the owner can finish stopping.
            # It can also carry evidence that decoder retirement failed.
            self._cleanup_failed |= bool(getattr(error, "cleanup_failed", False))
            raise
        finally:
            self._preparing = False
