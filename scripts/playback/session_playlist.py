"""Read bounded excerpt or explicitly selected whole-program playlists.

The manifest format is shared with the single-program playlist preparer, but
the session keeps each excerpt as its own receiver attempt. Only each entry's
frame count is bounded here; the aggregate need not fit one receiver run.
Whole-program manifests carry paths only. Their lengths and segment partitions
are discovered by the runtime preparer, never invented by this parser.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import stat

import playlist
from pcm import MAX_FRAMES


PROGRAM_SCHEMA = "ffw.program-playlist.v1"
MAX_ALBUM_SONGS = 128


@dataclass(frozen=True, slots=True)
class ProgramPath:
    path: Path = field(repr=False)


@dataclass(frozen=True, slots=True)
class ProgramPlaylistSpec:
    tracks: tuple[ProgramPath, ...]
    manifest_sha256: str


class SessionPlaylistError(ValueError):
    """Stable, pathname-free session playlist diagnostics."""

    def __init__(self, code):
        self.code = code
        super().__init__(f"session playlist: {code}")


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("duplicate field")
    return value


def _constant(_value):
    raise ValueError("nonfinite number")


def read_manifest(path, *, checkpoint=None, allow_programs=False,
                  max_programs=playlist.MAX_TRACKS) -> playlist.PlaylistSpec | ProgramPlaylistSpec:
    """Read stable manifest bytes without opening any referenced media file.

    Ordinary I/O errors retain their type for the startup caller. Runtime
    admission translates them through its existing preparation error boundary.
    The optional checkpoint belongs to the caller's complete job deadline.
    Startup remains excerpt-only unless a caller explicitly admits programs.
    """
    if (type(allow_programs) is not bool or type(max_programs) is not int
            or not 1 <= max_programs <= MAX_ALBUM_SONGS):
        raise SessionPlaylistError("invalid_playlist_mode")
    if checkpoint is not None and not callable(checkpoint):
        raise SessionPlaylistError("invalid_checkpoint")

    def check():
        if checkpoint is not None:
            checkpoint()

    check()
    path = Path(path).absolute()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb", buffering=0) as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode)
                or not 0 < before.st_size <= playlist.MAX_MANIFEST_BYTES):
            raise SessionPlaylistError("invalid_input_file")
        data = source.read(playlist.MAX_MANIFEST_BYTES + 1)
        check()
        if (len(data) != before.st_size
                or not playlist._unchanged(source, path, playlist._stamp(before))):
            raise SessionPlaylistError("input_changed")
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                           parse_constant=_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise SessionPlaylistError("invalid_json") from None
    if (type(value) is not dict or set(value) != {"schema", "tracks"}
            or type(value["schema"]) is not str
            or value["schema"] not in ({playlist.SCHEMA, PROGRAM_SCHEMA} if allow_programs else {playlist.SCHEMA})
            or type(value["tracks"]) is not list
            or not 1 <= len(value["tracks"]) <= (
                max_programs if value["schema"] == PROGRAM_SCHEMA else playlist.MAX_TRACKS)):
        raise SessionPlaylistError("invalid_queue")
    programs = value["schema"] == PROGRAM_SCHEMA
    tracks = []
    for item in value["tracks"]:
        if (type(item) is not dict
                or programs and set(item) != {"path"}
                or not programs and (not {"path", "frames"} <= item.keys()
                                     or item.keys() - {"path", "start_frame", "frames"})):
            raise SessionPlaylistError("invalid_track")
        text = item["path"]
        try:
            if (type(text) is not str or not text or "\x00" in text or "://" in text
                    or len(text.encode("utf-8")) > playlist.MAX_PATH_BYTES):
                raise SessionPlaylistError("invalid_track")
        except UnicodeError:
            raise SessionPlaylistError("invalid_track") from None
        source = Path(text)
        if not source.is_absolute():
            source = path.parent / source
        if programs:
            tracks.append(ProgramPath(source))
        else:
            frames, start = item["frames"], item.get("start_frame", 0)
            if (type(frames) is not int or not 1 <= frames <= MAX_FRAMES
                    or type(start) is not int or not 0 <= start <= (1 << 63) - 1 - frames):
                raise SessionPlaylistError("invalid_track")
            tracks.append(playlist.TrackSpec(source, start, frames))
    check()
    kind = ProgramPlaylistSpec if programs else playlist.PlaylistSpec
    return kind(tuple(tracks), hashlib.sha256(data).hexdigest())
