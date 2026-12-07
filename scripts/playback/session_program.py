"""Admit whole local music programs as consecutive finite receiver runs."""
from contextlib import ExitStack, closing
import hashlib
import math
import os
import select
import stat
import time

from decoder import DecodedSource, DecoderError, MAX_READ_BYTES
import group
from pcm import FRAME_BYTES, RATE
import playlist
from session_sources import (MAX_CANONICAL_BYTES, MAX_PREPARE_SECONDS, MAX_TRACKS,
                             WAVE_HEADER_BYTES, PreparedTrack, SessionSourceError, _write_wave)
from wave_source import _wave_data


# Ten seconds fits the prepared receiver's 4 MiB capture even with 19-digit
# presentation timestamps. Protected receivers can use the same segments.
SEGMENT_FRAMES = RATE * 10


def _limits(max_tracks, max_canonical_bytes):
    tracks = MAX_TRACKS if max_tracks is None else max_tracks
    budget = MAX_CANONICAL_BYTES if max_canonical_bytes is None else max_canonical_bytes
    if (type(tracks) is not int or not 1 <= tracks <= MAX_TRACKS
            or type(budget) is not int or not 0 <= budget <= MAX_CANONICAL_BYTES):
        raise SessionSourceError("invalid_program_limits")
    if budget < WAVE_HEADER_BYTES + FRAME_BYTES:
        raise SessionSourceError("canonical_byte_limit")
    return tracks, budget


def _frame_limit(max_tracks, budget):
    full_cost = WAVE_HEADER_BYTES + SEGMENT_FRAMES * FRAME_BYTES
    whole = min(max_tracks, budget // full_cost)
    frames = whole * SEGMENT_FRAMES
    if whole < max_tracks:
        frames += max(0, (budget - whole * full_cost - WAVE_HEADER_BYTES) // FRAME_BYTES)
    return frames


def _wave_segments(path, deadline, *, max_tracks=None, max_canonical_bytes=None):
    max_tracks, max_canonical_bytes = _limits(max_tracks, max_canonical_bytes)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as reader:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_CANONICAL_BYTES:
            raise SessionSourceError("invalid_program_file")
        offset, total = _wave_data(reader, before.st_size)
        count = (total + SEGMENT_FRAMES - 1) // SEGMENT_FRAMES
        if not 1 <= count <= max_tracks:
            raise SessionSourceError("program_segment_limit")
        if total * FRAME_BYTES + count * WAVE_HEADER_BYTES > max_canonical_bytes:
            raise SessionSourceError("canonical_byte_limit")
        reader.seek(offset)
        for start in range(0, total, SEGMENT_FRAMES):
            playlist._remaining(deadline)
            size = min(SEGMENT_FRAMES, total - start) * FRAME_BYTES
            pcm = reader.read(size)
            if len(pcm) != size:
                raise SessionSourceError("program_source_changed")
            yield pcm
        if playlist._stamp(before) != playlist._stamp(os.fstat(reader.fileno())):
            raise SessionSourceError("program_source_changed")


def _decoded_segments(source, deadline):
    size = SEGMENT_FRAMES * FRAME_BYTES
    pcm = bytearray()
    while True:
        remaining = playlist._remaining(deadline)
        source.service()
        chunk = source.pipe.read(min(MAX_READ_BYTES, size - len(pcm)))
        if chunk is None:
            select.select([source.pipe.fileno()], [], [], min(remaining, 0.01))
            continue
        if not chunk:
            break
        pcm.extend(chunk)
        if len(pcm) == size:
            yield pcm
            pcm = bytearray()
    source.finish(timeout=min(2.0, playlist._remaining(deadline)))
    if pcm:
        yield pcm


def prepare_program(directory, path, by_member, *, checkpoint=None, decoder=None,
                    max_tracks=None, max_canonical_bytes=None, before_write=None,
                    output_offset=0, deadline=None):
    """Copy one pinned program within explicit inventory and retained-byte limits.

    A worker may charge each segment with before_write(frames) immediately before
    its first output write. Failed or cancelled attempts retain that reservation.
    The callback never receives a source path or starts a receiver.
    A multi-file caller may supply one shared deadline and the next owned output
    ordinal, preserving the same bounded preparation across original programs.
    """
    max_tracks, max_canonical_bytes = _limits(max_tracks, max_canonical_bytes)
    if (type(output_offset) is not int or not 0 <= output_offset < MAX_TRACKS
            or output_offset + max_tracks > MAX_TRACKS):
        raise SessionSourceError("invalid_program_limits")
    if before_write is not None and not callable(before_write):
        raise SessionSourceError("invalid_program_reservation")
    if deadline is None:
        if checkpoint is not None and not callable(checkpoint):
            raise SessionSourceError("invalid_checkpoint")
        deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)
    else:
        if (checkpoint is not None or type(deadline) is not playlist._Budget
                or type(deadline.deadline) not in (int, float) or not math.isfinite(deadline.deadline)
                or deadline.deadline > time.monotonic() + MAX_PREPARE_SECONDS
                or deadline.checkpoint is not None and not callable(deadline.checkpoint)):
            raise SessionSourceError("invalid_program_deadline")
        checkpoint = deadline.checkpoint
    tracks, rows = [], []
    start = used_bytes = 0
    try:
        playlist._remaining(deadline)
        with ExitStack() as owned:
            if decoder is None:
                chunks = owned.enter_context(closing(_wave_segments(
                    path, deadline, max_tracks=max_tracks, max_canonical_bytes=max_canonical_bytes)))
            else:
                limit = _frame_limit(max_tracks, max_canonical_bytes)
                source = owned.enter_context(DecodedSource(
                    path, frames=None, program_limit=limit, executable=decoder, checkpoint=checkpoint))
                chunks = _decoded_segments(source, deadline)
            for index, pcm in enumerate(chunks):
                frames = len(pcm) // FRAME_BYTES
                if index >= max_tracks:
                    raise SessionSourceError("program_segment_limit")
                used_bytes += WAVE_HEADER_BYTES + len(pcm)
                if used_bytes > max_canonical_bytes:
                    raise SessionSourceError("canonical_byte_limit")
                group.validate_session(frames, 1 << 61, by_member)
                output_index = output_offset + index
                destination = directory / f"source-{output_index:03}.wav"
                if before_write is not None:
                    before_write(frames)
                wav_hash = _write_wave(destination, pcm, deadline, output_index)
                pcm_hash = hashlib.sha256(pcm).hexdigest()
                tracks.append(PreparedTrack(destination, frames, wav_hash, pcm_hash))
                rows.append({"index": output_index, "input": "whole-program", "start_frame": 0,
                             "source_start_frame": start, "frames": frames,
                             "wav_sha256": wav_hash, "pcm_sha256": pcm_hash})
                start += frames
    except (playlist.PlaylistError, DecoderError) as error:
        failure = SessionSourceError(error.code)
        failure.cleanup_failed = (getattr(error, "cleanup_failed", False)
                                  or error.code in {"cleanup_failed", "process_ownership_lost"})
        raise failure from None
    return tuple(tracks), rows
