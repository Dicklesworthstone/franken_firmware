"""Admit a long local album into bounded, sample-contiguous speaker windows.

The whole-file manifest and decoder are shared with interactive playback.
Only this explicit importer gets the larger album budget. No controller
inventory or per-song receiver run is built along the way.
"""
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
from shutil import disk_usage
import stat
import time

from decoder import (DecodedSource, MAX_ALBUM_FRAMES, MAX_ALBUM_SECONDS,
                     MAX_ALBUM_SOURCE_BYTES, _demuxer)
from pcm import FRAME_BYTES, validate_horizon
import playlist
from session_playlist import MAX_ALBUM_SONGS as MAX_SONGS, ProgramPlaylistSpec, read_manifest
from session_program import SEGMENT_FRAMES, _decoded_segments
from session_sources import PreparedTrack, _write_wave
from wave_source import _wave_data


MAX_ALBUM_SEGMENTS = MAX_ALBUM_FRAMES // SEGMENT_FRAMES


def admit_capture(directory, windows, mapping, members):
    """Check exact coverage and space for the retained recordings before START."""
    total = sum(track.frames for track in windows)
    if (not 1 <= len(windows) <= MAX_ALBUM_SEGMENTS or not 1 <= total <= MAX_ALBUM_FRAMES
            or any(w.frames != SEGMENT_FRAMES for w in windows[1:-1])
            or not 1 <= windows[0].frames <= SEGMENT_FRAMES
            or not 1 <= windows[-1].frames <= SEGMENT_FRAMES
            or type(mapping) is not dict or type(mapping.get("programs")) is not list
            or not 1 <= len(mapping["programs"]) <= MAX_SONGS):
        raise playlist.PlaylistError("invalid_album_geometry")
    cursor = 0
    for song in mapping["programs"]:
        if (type(song) is not dict or type(song.get("start_frame")) is not int
                or song["start_frame"] != cursor or type(song.get("frames")) is not int
                or song["frames"] < 1):
            raise playlist.PlaylistError("invalid_album_interval")
        cursor += song["frames"]
    if cursor != total:
        raise playlist.PlaylistError("invalid_album_interval")
    # The canonical source snapshots already occupy disk. Each room still
    # needs a JSONL capture, individual window WAVs and a final assembled WAV.
    sizes = {n: validate_horizon(n, 1 << 61) for n in {w.frames for w in windows}}
    per_room = (sum(sizes[w.frames] for w in windows) + 2 * total * FRAME_BYTES
                + 44 * (len(windows) + 1))
    if disk_usage(directory).free < members * per_room:
        raise playlist.PlaylistError("album_capture_space")


def _pin(manifest, directory, owned, budget, decode, skip):
    """Preflight every original before copying data or starting a decoder."""
    readers, ranges = [], []
    total = frames = 0
    with ExitStack() as originals:
        for index, song in enumerate(manifest.tracks):
            playlist._remaining(budget, index)
            try:
                fd = os.open(song.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
                reader = originals.enter_context(os.fdopen(fd, "rb", buffering=0))
                info = os.fstat(reader.fileno())
            except OSError:
                raise playlist.PlaylistError("source_unavailable", track=index) from None
            if not stat.S_ISREG(info.st_mode) or not info.st_size:
                raise playlist.PlaylistError("invalid_source_file", track=index)
            total += info.st_size
            if total > MAX_ALBUM_SOURCE_BYTES:
                raise playlist.PlaylistError("snapshot_byte_limit", track=index)
            readers.append((reader, playlist._stamp(info), info.st_size))
            if decode:
                _demuxer(reader.read(128))
            else:
                offset, count = _wave_data(reader, info.st_size)
                if index == 0:
                    if skip >= count:
                        raise playlist.PlaylistError("album_offset_outside_song", track=index)
                    offset += skip * FRAME_BYTES
                    count -= skip
                frames += count
                if not count or frames > MAX_ALBUM_FRAMES:
                    raise playlist.PlaylistError("album_frame_limit", track=index)
                ranges.append((offset, count))
            reader.seek(0)
        snapshots = playlist._snapshot_sources(manifest, readers, directory / "album-sources",
                                               owned, budget)
    return snapshots, ranges


def _raw_chunks(reader, offset, frames, budget):
    reader.seek(offset)
    remaining = frames * FRAME_BYTES
    while remaining:
        playlist._remaining(budget)
        size = min(remaining, playlist.READ_BYTES)
        data = reader.read(size)
        if len(data) != size:
            raise playlist.PlaylistError("snapshot_changed")
        yield data
        remaining -= size


def prepare_album(directory, path, profiles, decoder, checkpoint, *,
                  start_song=None, end_song=None, song_offset_frames=None):
    """Return pinned receiver windows and a path-free song map after clean EOF.

    Original snapshots cost at most 2 GiB. Canonical audio costs four bytes
    per frame plus 44 per window. Retain at most a decoder window and a
    partial destination window between reads, independent of album length.
    """
    budget = playlist._Budget(time.monotonic() + MAX_ALBUM_SECONDS, checkpoint)
    if (not isinstance(profiles, dict) or not 1 <= len(profiles) <= 8
            or any(type(peer) is not int or not 1 <= peer <= 0xffffff
                   or profile != "prepared" for peer, profile in profiles.items())):
        raise playlist.PlaylistError("invalid_group_selection")
    directory = Path(directory).absolute()
    mode = os.stat(directory, follow_symlinks=False).st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise playlist.PlaylistError("private_album_directory_required")

    def check():
        playlist._remaining(budget)

    manifest = read_manifest(path, checkpoint=check, allow_programs=True, max_programs=MAX_SONGS)
    if not isinstance(manifest, ProgramPlaylistSpec):
        raise playlist.PlaylistError("invalid_album_schema")
    selection = {}
    if any(value is not None for value in (start_song, end_song, song_offset_frames)):
        first = 1 if start_song is None else start_song
        last = len(manifest.tracks) if end_song is None else end_song
        offset = 0 if song_offset_frames is None else song_offset_frames
        if (type(first) is not int or type(last) is not int or type(offset) is not int
                or not 1 <= first <= last <= len(manifest.tracks) or not 0 <= offset < MAX_ALBUM_FRAMES):
            raise playlist.PlaylistError("invalid_album_selection")
        selection = {"first_song": first, "first_song_offset_frames": offset, "last_song": last}
        manifest = ProgramPlaylistSpec(manifest.tracks[first - 1:last], manifest.manifest_sha256)
    skip = selection.get("first_song_offset_frames", 0)
    validate_horizon(SEGMENT_FRAMES, 1 << 61)
    windows, programs = [], []
    pending = bytearray()
    size = SEGMENT_FRAMES * FRAME_BYTES
    cursor = 0

    def flush():
        number = len(windows)
        if number >= MAX_ALBUM_SEGMENTS:
            raise playlist.PlaylistError("album_frame_limit")
        target = directory / f"source-{number:03}.wav"
        digest = _write_wave(target, pending, budget, number)
        windows.append(PreparedTrack(target, len(pending) // FRAME_BYTES, digest,
                                     hashlib.sha256(pending).hexdigest()))
        pending.clear()

    def pack(chunks, discard=0):
        nonlocal cursor
        for chunk in chunks:
            check()
            dropped = min(discard, len(chunk) // FRAME_BYTES)
            discard -= dropped
            cursor += len(chunk) // FRAME_BYTES - dropped
            if len(chunk) % FRAME_BYTES or cursor > MAX_ALBUM_FRAMES:
                raise playlist.PlaylistError("album_frame_limit")
            view = memoryview(chunk)[dropped * FRAME_BYTES:]
            while view:
                count = min(size - len(pending), len(view))
                pending.extend(view[:count])
                view = view[count:]
                if len(pending) == size:
                    flush()

    with ExitStack() as owned:
        snapshots, ranges = _pin(manifest, directory, owned, budget, decoder is not None, skip)
        for index, snapshot in enumerate(snapshots):
            check()
            start = cursor
            if cursor == MAX_ALBUM_FRAMES:
                raise playlist.PlaylistError("album_frame_limit", track=index)
            if decoder is None:
                pack(_raw_chunks(snapshot[1], *ranges[index], budget))
            else:
                with DecodedSource(snapshot[0], frames=None, program_limit=MAX_ALBUM_FRAMES - cursor,
                                   expected_sha256=snapshot[3], executable=decoder,
                                   checkpoint=check, album_song=True) as source:
                    # Skip converted samples, not encoded packets or input-rate
                    # frames. This also verifies the decoder through clean EOF.
                    pack(_decoded_segments(source, budget), skip if index == 0 else 0)
            if cursor == start:
                raise playlist.PlaylistError("album_offset_outside_song", track=index)
            playlist._verify_snapshot(snapshot, budget, index)
            programs.append({"start_frame": start, "frames": cursor - start})
        if pending:
            flush()
    check()
    return tuple(windows), {"manifest_sha256": manifest.manifest_sha256, "programs": programs, **selection}
