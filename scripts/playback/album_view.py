"""Exact, bounded selections of an already prepared continuous album.

Full windows retain their pinned paths and digests. Only the two possible
partial edges are written again, so seeking a two-hour album never copies its
whole PCM timeline. Song numbers and offsets continue to name the original
manifest while each selected playlist starts at frame zero.
"""
from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import stat
import time

import album
import playlist as playlist_io
from session_sources import PreparedTrack, _write_wave
from wave_source import read_wave


def _digest(value):
    return (isinstance(value, str) and len(value) == 64
            and all(character in "0123456789abcdef" for character in value))


@dataclass(frozen=True)
class _SongMap:
    manifest_sha256: str
    programs: tuple[tuple[int, int], ...]
    first_song: int
    first_offset: int
    explicit_selection: bool

    @property
    def last_song(self):
        return self.first_song + len(self.programs) - 1

    def snapshot(self):
        result = {"manifest_sha256": self.manifest_sha256,
                  "programs": [{"start_frame": start, "frames": count}
                               for start, count in self.programs]}
        if self.explicit_selection:
            result.update(first_song=self.first_song, last_song=self.last_song,
                          first_song_offset_frames=self.first_offset)
        return result

    def selected(self, start, end):
        intervals = [(index, max(start, position), min(end, position + count))
                     for index, (position, count) in enumerate(self.programs)
                     if position < end and position + count > start]
        first = intervals[0][0]
        offset = start - self.programs[first][0]
        if first == 0:
            offset += self.first_offset
        return _SongMap(self.manifest_sha256,
                        tuple((begin - start, finish - begin)
                              for _, begin, finish in intervals),
                        self.first_song + first, offset, True)


def _geometry(tracks, mapping):
    if (not isinstance(tracks, (tuple, list))
            or not 1 <= len(tracks) <= album.MAX_ALBUM_SEGMENTS):
        raise playlist_io.PlaylistError("invalid_album_geometry")
    tracks = tuple(tracks)
    for index, track in enumerate(tracks):
        if (not isinstance(track, PreparedTrack) or not isinstance(track.path, Path)
                or not track.path.is_absolute() or type(track.frames) is not int
                or not 1 <= track.frames <= album.SEGMENT_FRAMES
                or (0 < index < len(tracks) - 1 and track.frames != album.SEGMENT_FRAMES)
                or not _digest(track.wav_sha256) or not _digest(track.pcm_sha256)):
            raise playlist_io.PlaylistError("invalid_album_geometry", track=index)
    total = sum(track.frames for track in tracks)
    keys = {"manifest_sha256", "programs", "first_song", "last_song",
            "first_song_offset_frames"}
    if (not 1 <= total <= album.MAX_ALBUM_FRAMES or type(mapping) is not dict
            or set(mapping) - keys or not _digest(mapping.get("manifest_sha256"))
            or type(mapping.get("programs")) is not list
            or not 1 <= len(mapping["programs"]) <= album.MAX_SONGS):
        raise playlist_io.PlaylistError("invalid_album_geometry")
    intervals, cursor = [], 0
    for song in mapping["programs"]:
        if (type(song) is not dict or set(song) != {"start_frame", "frames"}
                or type(song["start_frame"]) is not int or song["start_frame"] != cursor
                or type(song["frames"]) is not int or song["frames"] < 1):
            raise playlist_io.PlaylistError("invalid_album_interval")
        intervals.append((cursor, song["frames"]))
        cursor += song["frames"]
    first = mapping.get("first_song", 1)
    last = mapping.get("last_song", first + len(intervals) - 1) if type(first) is int else None
    offset = mapping.get("first_song_offset_frames", 0)
    if (cursor != total or type(first) is not int or type(last) is not int
            or not 1 <= first <= last <= album.MAX_SONGS
            or last != first + len(intervals) - 1 or type(offset) is not int
            or not 0 <= offset <= album.MAX_ALBUM_FRAMES - intervals[0][1]):
        raise playlist_io.PlaylistError("invalid_album_interval")
    songs = _SongMap(mapping["manifest_sha256"], tuple(intervals), first, offset,
                     bool(set(mapping) & {"first_song", "last_song", "first_song_offset_frames"}))
    return tracks, songs, total


def _budget(checkpoint):
    if checkpoint is not None and not callable(checkpoint):
        raise playlist_io.PlaylistError("invalid_album_checkpoint")
    return playlist_io._Budget(time.monotonic() + album.MAX_ALBUM_SECONDS, checkpoint)


def _read(track, budget, index, *, start=0, count=None):
    playlist_io._remaining(budget, index)
    count = track.frames if count is None else count
    try:
        clip = read_wave(track.path, start_frame=start, frame_count=count,
                         expected_sha256=track.wav_sha256)
        if (clip.source_frames != track.frames or clip.frames != count
                or (start == 0 and count == track.frames and clip.sha256 != track.pcm_sha256)):
            raise ValueError("inconsistent prepared window")
    except (OSError, ValueError):
        raise playlist_io.PlaylistError("album_source_changed", track=index) from None
    playlist_io._remaining(budget, index)
    return clip


@dataclass(frozen=True, init=False)
class AlbumView:
    """Immutable selected windows and a defensive, relative playlist snapshot."""

    tracks: tuple[PreparedTrack, ...]
    origin_frame: int
    end_frame: int
    _songs: _SongMap = field(repr=False)

    def __init__(self, tracks, playlist, origin_frame, end_frame):
        tracks, songs, frames = _geometry(tracks, playlist)
        if (type(origin_frame) is not int or type(end_frame) is not int
                or not 0 <= origin_frame < end_frame <= album.MAX_ALBUM_FRAMES
                or end_frame - origin_frame != frames):
            raise playlist_io.PlaylistError("invalid_album_position")
        object.__setattr__(self, "tracks", tracks)
        object.__setattr__(self, "origin_frame", origin_frame)
        object.__setattr__(self, "end_frame", end_frame)
        object.__setattr__(self, "_songs", songs)

    @property
    def frames(self):
        return self.end_frame - self.origin_frame

    @property
    def playlist(self):
        return self._songs.snapshot()


@dataclass(frozen=True, init=False)
class PreparedAlbum:
    """Retain one admitted album for exact song navigation and repeated seeks.

    Frame positions use this prepared album's timeline. Song numbers and song
    offsets use its original manifest, including an already selected first-song
    offset. The final frame is a valid position for navigation, but selections
    must contain at least one frame.
    """

    tracks: tuple[PreparedTrack, ...]
    frames: int
    _songs: _SongMap = field(repr=False)

    def __init__(self, tracks, playlist):
        tracks, songs, frames = _geometry(tracks, playlist)
        object.__setattr__(self, "tracks", tracks)
        object.__setattr__(self, "frames", frames)
        object.__setattr__(self, "_songs", songs)

    @property
    def song_count(self):
        return len(self._songs.programs)

    @property
    def playlist(self):
        return self._songs.snapshot()

    def song_at(self, frame):
        """Return (one-based original song number, original song frame offset)."""
        if type(frame) is not int or not 0 <= frame <= self.frames:
            raise playlist_io.PlaylistError("invalid_album_position")
        starts = tuple(start for start, _ in self._songs.programs)
        index = min(bisect_right(starts, frame) - 1, self.song_count - 1)
        offset = frame - starts[index]
        if index == 0:
            offset += self._songs.first_offset
        return self._songs.first_song + index, offset

    def locate_song(self, song, offset=0):
        """Resolve an original song and offset; the visible endpoint is allowed."""
        if (type(song) is not int or type(offset) is not int
                or not self._songs.first_song <= song <= self._songs.last_song):
            raise playlist_io.PlaylistError("invalid_album_song")
        index = song - self._songs.first_song
        start, count = self._songs.programs[index]
        minimum = self._songs.first_offset if index == 0 else 0
        if not minimum <= offset <= minimum + count:
            raise playlist_io.PlaylistError("invalid_album_position")
        return start + offset - minimum

    def _verify(self, budget):
        for index, track in enumerate(self.tracks):
            _read(track, budget, index)

    def verify(self, checkpoint=None):
        """Recheck every pinned WAV and PCM digest with one-window memory use."""
        self._verify(_budget(checkpoint))

    def select(self, directory, start_frame=0, end_frame=None, checkpoint=None):
        """Verify originals, then reuse full windows and write only partial edges.

        The caller supplies an existing private attempt directory and owns its
        lifetime. Exclusive creation prevents a retry from overwriting evidence
        from an earlier selection. Checkpoints run between input windows and
        during the bounded edge writes, before any receiver can start.
        """
        end_frame = self.frames if end_frame is None else end_frame
        if (type(start_frame) is not int or type(end_frame) is not int
                or not 0 <= start_frame < end_frame <= self.frames):
            raise playlist_io.PlaylistError("invalid_album_position")
        directory = Path(directory).absolute()
        try:
            mode = directory.stat(follow_symlinks=False).st_mode
        except OSError:
            raise playlist_io.PlaylistError("private_album_directory_required") from None
        if not stat.S_ISDIR(mode) or mode & 0o077:
            raise playlist_io.PlaylistError("private_album_directory_required")
        budget = _budget(checkpoint)
        self._verify(budget)
        selected, cursor = [], 0
        for index, track in enumerate(self.tracks):
            following = cursor + track.frames
            start = max(start_frame, cursor)
            end = min(end_frame, following)
            if start < end:
                playlist_io._remaining(budget, index)
                if start == cursor and end == following:
                    selected.append(track)
                else:
                    clip = _read(track, budget, index, start=start - cursor, count=end - start)
                    path = directory / f"selection-{index:03}.wav"
                    try:
                        digest = _write_wave(path, clip.pcm, budget, index)
                    except OSError:
                        raise playlist_io.PlaylistError("album_selection_unavailable", track=index) from None
                    selected.append(PreparedTrack(path, clip.frames, digest,
                                                  hashlib.sha256(clip.pcm).hexdigest()))
            cursor = following
        playlist_io._remaining(budget)
        songs = self._songs.selected(start_frame, end_frame)
        return AlbumView(tuple(selected), songs.snapshot(), start_frame, end_frame)
