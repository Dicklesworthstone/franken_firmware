"""Admit whole local music programs as consecutive finite receiver runs."""
from contextlib import ExitStack, closing
import hashlib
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


def _wave_segments(path, deadline):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as reader:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_CANONICAL_BYTES:
            raise SessionSourceError("invalid_program_file")
        offset, total = _wave_data(reader, before.st_size)
        count = (total + SEGMENT_FRAMES - 1) // SEGMENT_FRAMES
        if not 1 <= count <= MAX_TRACKS:
            raise SessionSourceError("program_segment_limit")
        if total * FRAME_BYTES + count * WAVE_HEADER_BYTES > MAX_CANONICAL_BYTES:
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


def prepare_program(directory, path, by_member, *, checkpoint=None, decoder=None):
    """Copy a pinned program once, retaining only canonical, individually bounded WAVs."""
    deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)
    tracks, rows = [], []
    start = 0
    try:
        with ExitStack() as owned:
            if decoder is None:
                chunks = owned.enter_context(closing(_wave_segments(path, deadline)))
            else:
                limit = min(SEGMENT_FRAMES * MAX_TRACKS,
                            (MAX_CANONICAL_BYTES - MAX_TRACKS * WAVE_HEADER_BYTES) // FRAME_BYTES)
                source = owned.enter_context(DecodedSource(
                    path, frames=None, program_limit=limit, executable=decoder, checkpoint=checkpoint))
                chunks = _decoded_segments(source, deadline)
            for index, pcm in enumerate(chunks):
                frames = len(pcm) // FRAME_BYTES
                group.validate_session(frames, 1 << 61, by_member)
                destination = directory / f"source-{index:03}.wav"
                wav_hash = _write_wave(destination, pcm, deadline, index)
                pcm_hash = hashlib.sha256(pcm).hexdigest()
                tracks.append(PreparedTrack(destination, frames, wav_hash, pcm_hash))
                rows.append({"index": index, "input": "whole-program", "start_frame": 0,
                             "source_start_frame": start, "frames": frames,
                             "wav_sha256": wav_hash, "pcm_sha256": pcm_hash})
                start += frames
    except (playlist.PlaylistError, DecoderError) as error:
        failure = SessionSourceError(error.code)
        failure.cleanup_failed = (getattr(error, "cleanup_failed", False)
                                  or error.code in {"cleanup_failed", "process_ownership_lost"})
        raise failure from None
    return tuple(tracks), rows
