"""Admit whole local music programs as consecutive finite receiver runs."""
import hashlib
import os
import stat
import time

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


def prepare_program(directory, path, by_member, *, checkpoint=None):
    """Copy a pinned program once, retaining only canonical, individually bounded WAVs."""
    deadline = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)
    tracks, rows = [], []
    start = 0
    try:
        for index, pcm in enumerate(_wave_segments(path, deadline)):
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
    except playlist.PlaylistError as error:
        raise SessionSourceError(error.code) from None
    return tuple(tracks), rows
