"""Bounded transport and capture observations across overlapping windows.

FFWR credit is a receiver high-water mark and may skip missing packets.
Only a completed group capture advances verification. Neither establishes
an audible position, and only the owner can confirm final publication.
"""
from bisect import bisect_right
from contextlib import contextmanager
import fcntl
from itertools import accumulate
import json
import os
import stat
from threading import Lock
import time

from album import MAX_ALBUM_FRAMES, MAX_ALBUM_SEGMENTS, MAX_SONGS


INTERVAL_NS = 250_000_000
SCHEMA = "ffw.program-progress.v1"


@contextmanager
def progress_pipe(fd, mix_control_fd=None):
    """Borrow a FIFO for nonblocking, atomic writes without owning its lifetime."""
    if fd is None:
        yield None
        return
    if any(type(n) is not int or not 0 <= n <= 0x7fffffff
           for n in (fd, mix_control_fd) if n is not None):
        raise ValueError("invalid progress or control descriptor")
    try:
        info = os.fstat(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        if (not stat.S_ISFIFO(info.st_mode) or flags & os.O_ACCMODE == os.O_RDONLY
                or mix_control_fd is not None and os.path.samestat(info, os.fstat(mix_control_fd))):
            raise ValueError("expected independent writable progress pipe")
        blocking = os.get_blocking(fd)
        os.set_blocking(fd, False)
    except OSError as error:
        raise ValueError("invalid progress pipe") from error
    try:
        yield fd
    finally:
        os.set_blocking(fd, blocking)


def _songs(playlist, total):
    if playlist is None:
        return (0,), 1, 0
    songs = playlist.get("programs")
    first = playlist.get("first_song", 1)
    offset = playlist.get("first_song_offset_frames", 0)
    if (type(songs) is not list or not 1 <= len(songs) <= MAX_SONGS
            or type(first) is not int or not 1 <= first <= MAX_SONGS - len(songs) + 1
            or type(offset) is not int or not 0 <= offset < MAX_ALBUM_FRAMES):
        raise ValueError("invalid program progress selection")
    starts = []
    cursor = 0
    for song in songs:
        if (type(song) is not dict or type(song.get("start_frame")) is not int
                or song["start_frame"] != cursor or type(song.get("frames")) is not int
                or song["frames"] < 1):
            raise ValueError("invalid program progress intervals")
        starts.append(cursor)
        cursor += song["frames"]
    if cursor != total:
        raise ValueError("program progress intervals do not cover the source")
    return tuple(starts), first, offset


class ProgramProgress:
    """Serialize two producers using separate monotonic credit and capture cursors."""

    def __init__(self, stream, tracks, playlist):
        if not 1 <= len(tracks) <= MAX_ALBUM_SEGMENTS:
            raise ValueError("invalid program progress windows")
        self._frames = tuple(track.frames for track in tracks)
        if (any(type(n) is not int or n <= 0 for n in self._frames)
                or sum(self._frames) > MAX_ALBUM_FRAMES):
            raise ValueError("invalid program progress frames")
        self._base = tuple(accumulate(self._frames, initial=0))
        self._starts, self._first, self._offset = _songs(playlist, self._base[-1])
        self._credits = [0] * len(tracks)
        self._completed = [False] * len(tracks)
        self._credit_head = self._verified_head = 0
        self._stream = stream
        self._lock = Lock()
        self._seq = self._dropped = self._next = 0
        self._finished = False
        self._emit("progress")

    def credit(self, index, frames):
        """Record the segment-relative minimum across all original members."""
        with self._lock:
            if (self._finished or type(index) is not int or not 0 <= index < len(self._frames)
                    or type(frames) is not int or not self._credits[index] < frames <= self._frames[index]):
                return
            self._credits[index] = frames
            if index != self._credit_head:
                return
            while (self._credit_head < len(self._frames)
                   and self._credits[self._credit_head] == self._frames[self._credit_head]):
                self._credit_head += 1
            self._emit("progress")

    def complete(self, index):
        """A successor cannot verify the prefix until every predecessor finishes."""
        with self._lock:
            if self._finished or type(index) is not int or not 0 <= index < len(self._frames):
                return
            self._completed[index] = True
            if index != self._verified_head:
                return
            while self._verified_head < len(self._completed) and self._completed[self._verified_head]:
                self._verified_head += 1
            self._emit("progress")

    def finish(self, success):
        """Called once the owner has either published the whole program or aborted."""
        with self._lock:
            if not self._finished:
                self._finished = True
                published = success is True and self._verified_head == len(self._frames)
                self._emit("complete" if published else "interrupted")

    def _emit(self, event):
        if self._stream is None:
            return
        now = time.monotonic_ns()
        if event == "progress" and now < self._next:
            return
        self._next = now + INTERVAL_NS
        credit = self._base[self._credit_head]
        if self._credit_head < len(self._credits):
            credit += self._credits[self._credit_head]
        song = bisect_right(self._starts, credit) - 1
        offset = self._offset if song == 0 else 0
        self._seq += 1
        row = {"schema": SCHEMA, "event": event, "seq": self._seq, "dropped_events": self._dropped,
               "basis": "transport_credit", "transport_credit_frames": credit,
               "verified_frames": self._base[self._verified_head], "total_frames": self._base[-1],
               "song": self._first + song, "frame_in_song": credit - self._starts[song] + offset}
        # All fields are bounded scalars. A record fits even the minimum
        # POSIX PIPE_BUF (512 bytes). Never enqueue or retry a blocked write.
        data = (json.dumps(row, separators=(",", ":")) + "\n").encode("ascii")
        try:
            if os.write(self._stream, data) != len(data):
                self._stream = None
        except (BlockingIOError, InterruptedError):
            self._dropped += 1
        except OSError:
            self._stream = None
