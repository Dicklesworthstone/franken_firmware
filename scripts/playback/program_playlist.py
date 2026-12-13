"""Prepare one continuous PCM timeline from an admitted whole-file playlist."""
import hashlib
from pathlib import Path
import time

import playlist
from pcm import FRAME_BYTES
from session_imports import LocalSourceImporter
from session_playlist import PROGRAM_SCHEMA
from session_program import SEGMENT_FRAMES
from session_sources import MAX_PREPARE_SECONDS, MAX_TRACKS, PreparedTrack, _write_wave
from wave_source import read_wave


def prepare_playlist(directory, path, profiles, decoder, checkpoint):
    """Pin all originals, decode each once, then pack across song boundaries.

    A string of short songs cannot have independent pre-roll processes. Pack
    their samples into the same finite windows as a single long song, keeping
    the original frame ranges separately for navigation and verification.
    """
    budget = playlist._Budget(time.monotonic() + MAX_PREPARE_SECONDS, checkpoint)
    importer = LocalSourceImporter(directory, decoder_binary=decoder)
    prepared = importer.prepare(
        {"command": "import_playlist", "seq": 1, "path": str(Path(path).absolute()),
         "decode": decoder is not None}, profiles, max_tracks=MAX_TRACKS,
        required_playlist_schema=PROGRAM_SCHEMA, checkpoint=lambda: playlist._remaining(budget))

    programs = []
    segments = []
    cursor = index = 0
    size = SEGMENT_FRAMES * FRAME_BYTES
    pending = bytearray()

    def flush():
        number = len(segments)
        if number >= MAX_TRACKS:
            raise ValueError("program segment limit")
        outfile = directory / f"source-{number:03}.wav"
        digest = _write_wave(outfile, pending, budget, number)
        segments.append(PreparedTrack(outfile, len(pending) // FRAME_BYTES, digest,
                                      hashlib.sha256(pending).hexdigest()))
        pending.clear()

    for count in prepared.program_segments:
        start = cursor
        for track in prepared.tracks[index:index + count]:
            playlist._remaining(budget)
            clip = read_wave(track.path, expected_sha256=track.source_sha256)
            if track.start_frame or clip.frames != track.frames or clip.sha256 != track.pcm_sha256:
                raise ValueError("playlist source differs from admission")
            cursor += track.frames
            if not pending and len(clip.pcm) == size:
                # An aligned full window can use its pinned file directly.
                segments.append(PreparedTrack(track.path, track.frames, track.source_sha256,
                                              track.pcm_sha256))
                continue
            split = min(len(clip.pcm), size - len(pending))
            pending.extend(clip.pcm[:split])
            if len(pending) == size:
                flush()
            pending.extend(clip.pcm[split:])
        index += count
        programs.append({"start_frame": start, "frames": cursor - start})
    if pending:
        flush()
    playlist._remaining(budget)
    return tuple(segments), {"manifest_sha256": prepared.manifest_sha256, "programs": programs}
