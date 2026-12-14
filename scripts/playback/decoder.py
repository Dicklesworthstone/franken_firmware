"""Supervise a local FFmpeg excerpt producer for the host PCM transport.

The source is a pinned ordinary file, passed as stdin to an explicitly selected
demuxer. Input uses the inherited descriptor and output uses a pipe. This host decoder is
separate from native firmware codecs and provider sessions.
"""
from __future__ import annotations

import hashlib
import math
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import time


RATE = 48_000
CHANNELS = 2
FRAME_BYTES = CHANNELS * 2
MAX_FRAMES = 1_000_000
MAX_PROGRAM_FRAMES = 64 * 1024 * 1024 // FRAME_BYTES
MAX_SOURCE_BYTES = 32 * 1024 * 1024
MAX_STDERR_BYTES = 64 * 1024
MAX_READ_BYTES = 64 * 1024
MAX_RUNTIME_SECONDS = 60.0
# Only the opt-in, pinned whole-song importer can use the album envelope.
MAX_ALBUM_FRAMES = 2 * 60 * 60 * RATE
MAX_ALBUM_SOURCE_BYTES = 2 * 1024**3
MAX_ALBUM_SECONDS = 600.0
_STDERR_READS_PER_SERVICE = 4
_STDERR_CHUNK_BYTES = 4096


class DecoderError(ValueError):
    """A bounded, pathname-free decoder failure suitable for caller diagnostics."""

    def __init__(self, code: str, *, returncode: int | None = None):
        self.code = code
        self.returncode = returncode
        detail = f" (exit {returncode})" if returncode is not None else ""
        super().__init__(f"external decoder: {code}{detail}")


def _demuxer(header: bytes) -> str:
    if header[:4] == b"RIFF" and header[8:12] == b"WAVE":
        return "wav"
    if header[:4] == b"fLaC":
        return "flac"
    if header[:4] == b"OggS":
        return "ogg"
    # A complete, bounded ftyp header with an audio or MP4 family brand.
    # Filename extensions are never used to choose a parser.
    box_size = int.from_bytes(header[:4], "big")
    if (header[4:8] == b"ftyp" and 16 <= box_size <= len(header) and box_size % 4 == 0
            and any(header[offset:offset + 4] in {b"M4A ", b"M4B ", b"isom", b"iso2",
                                                  b"mp41", b"mp42"}
                    for offset in (8, *range(16, box_size, 4)))):
        return "mov"
    if (len(header) >= 7 and header[0] == 0xff and header[1] & 0xf6 == 0xf0
            and ((header[2] >> 2) & 0x0f) < 13):
        # ADTS frames include a seven-byte header, with two more bytes for CRC.
        length = (header[3] & 3) << 11 | header[4] << 3 | header[5] >> 5
        if length > (7 if header[1] & 1 else 9):
            return "aac"
    if header[:3] == b"ID3":
        return "mp3"
    if (len(header) >= 4 and header[0] == 0xff and header[1] & 0xe0 == 0xe0
            and header[1] & 0x18 != 0x08 and header[1] & 0x06 == 0x02
            and header[2] & 0xf0 != 0xf0 and header[2] & 0x0c != 0x0c):
        return "mp3"
    raise DecoderError("unsupported_local_format")


def _stamp(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class _CountedOutput:
    """Binary FIFO facade; consumers must use its bounded read/read1 methods."""

    def __init__(self, owner, stream):
        self._owner = owner
        self._stream = stream
        self.bytes_read = 0
        self.eof = False

    def fileno(self):
        return self._stream.fileno()

    @property
    def closed(self):
        return self._stream.closed

    def read(self, size: int = -1):
        self._owner._check_open()
        if type(size) is not int or not 0 <= size <= MAX_READ_BYTES:
            raise DecoderError("bounded_output_read_required")
        if size == 0:
            return b""
        remaining = self._owner.output_limit_bytes - self.bytes_read
        # Even a consumer requesting beyond the horizon reads at most one
        # surplus byte. No unbounded read-all or allocation is exposed.
        data = self._stream.read(min(size, remaining + 1))
        if data:
            if len(data) > remaining:
                self._owner._fail("program_frame_limit" if self._owner.frames is None else "output_surplus")
            self.bytes_read += len(data)
        elif data == b"":
            self.eof = True
        return data

    read1 = read


class DecodedSource:
    """An owned decoder process with exact canonical-frame completion.

    Read ``pipe`` through ``read`` or ``read1``, call ``service`` while publishing,
    then call ``finish`` before acknowledging successful playback. The pipe is
    nonblocking. Neither all expected bytes nor a zero exit alone establishes
    completion: both pipes must reach EOF and the declared byte count must match.
    For a whole program, pass frames=None and a positive program_limit. Drain
    to EOF within that ceiling; finish reports the observed number of complete
    canonical frames. Empty, partial-frame and excess output fail admission.
    ``finish`` does not consume an unread audio tail to manufacture that match.
    """

    def __init__(self, source: Path, *, frames: int | None, start_frame: int = 0,
                 executable: Path | str = "ffmpeg", checkpoint=None, program_limit=None,
                 expected_sha256: str | None = None, album_song=False):
        if type(album_song) is not bool or album_song and (
                frames is not None or not callable(checkpoint)
                or type(expected_sha256) is not str or len(expected_sha256) != 64
                or any(c not in "0123456789abcdef" for c in expected_sha256)):
            raise DecoderError("invalid_album_song")
        frame_limit = MAX_ALBUM_FRAMES if album_song else MAX_PROGRAM_FRAMES
        source_limit = MAX_ALBUM_SOURCE_BYTES if album_song else MAX_SOURCE_BYTES
        self._runtime_limit = MAX_ALBUM_SECONDS if album_song else MAX_RUNTIME_SECONDS
        if frames is None:
            if (type(program_limit) is not int or not 1 <= program_limit <= frame_limit
                    or type(start_frame) is not int or start_frame != 0):
                raise DecoderError("invalid_frame_range")
            self.output_limit_bytes = program_limit * FRAME_BYTES
        elif (program_limit is not None or type(frames) is not int or not 1 <= frames <= MAX_FRAMES
                or type(start_frame) is not int or start_frame < 0
                or start_frame > (1 << 63) - 1 - frames):
            raise DecoderError("invalid_frame_range")
        else:
            self.output_limit_bytes = frames * FRAME_BYTES
        if checkpoint is not None and not callable(checkpoint):
            raise DecoderError("invalid_checkpoint")
        if not hasattr(os, "waitid") or not hasattr(os, "WNOWAIT"):
            raise DecoderError("safe_process_supervision_unavailable")
        self.frames = frames
        self.start_frame = start_frame
        self._checkpoint = checkpoint
        self._process = None
        self._source = None
        self._closed = False
        self._finished = False
        self._fault = None
        self._returncode = None
        self._ownership_lost = False
        self._stderr_bytes = 0
        self._stderr_eof = False
        self._started = time.monotonic()
        try:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
            # No read-ahead buffer: the descriptor inherited as stdin must be
            # at byte zero, not at a buffered reader's underlying file offset.
            self._source = os.fdopen(os.open(source, flags), "rb", buffering=0)
            info = os.fstat(self._source.fileno())
            if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= source_limit:
                self._fail("invalid_local_source")
            self._source_stamp = _stamp(info)
            if expected_sha256 is not None:
                digest = hashlib.sha256()
                remaining = info.st_size
                while remaining:
                    chunk = self._source.read(min(remaining, MAX_READ_BYTES))
                    if not chunk:
                        self._fail("admitted_source_mismatch")
                    digest.update(chunk)
                    remaining -= len(chunk)
                    if checkpoint is not None:
                        checkpoint()
                if (digest.hexdigest() != expected_sha256
                        or self._source_stamp != _stamp(os.fstat(self._source.fileno()))):
                    self._fail("admitted_source_mismatch")
                self._source.seek(0)
            self.demuxer = _demuxer(self._source.read(128))
            self._source.seek(0)
            # Conversion precedes trimming: start/count always refer to the
            # canonical 48 kHz output timeline, including mono/rate conversion.
            filters = f"aresample={RATE},aformat=sample_fmts=s16:channel_layouts=stereo"
            if frames is not None:
                filters += f",atrim=start_sample={start_frame}:end_sample={start_frame + frames}"
            filters += ",asetpts=N/SR/TB"
            input_args = ["-protocol_whitelist", "pipe", "-f", self.demuxer, "-i", "pipe:0"]
            if self.demuxer == "mov":
                # A trailing moov box requires backward seeks into the pinned
                # ordinary file. fd: uses stdin here, without reopening its path.
                input_args = ["-protocol_whitelist", "fd", "-f", "mov", "-enable_drefs", "0",
                              "-use_absolute_path", "0", "-codec_whitelist", "aac,alac",
                              "-fd", "0", "-i", "fd:"]
            command = [os.fspath(executable), "-hide_banner", "-nostdin", "-loglevel", "error",
                       "-nostats", "-xerror", "-threads", "1", "-filter_threads", "1",
                       *input_args,
                       "-map", "0:a:0", "-vn", "-sn", "-dn", "-af", filters,
                       "-ac", str(CHANNELS), "-ar", str(RATE), "-c:a", "pcm_s16le",
                       "-threads", "1", "-f", "s16le", "pipe:1"]
            self._process = subprocess.Popen(command, stdin=self._source, stdout=subprocess.PIPE,
                                             stderr=subprocess.PIPE, bufsize=0, close_fds=True,
                                             start_new_session=True)
            os.set_blocking(self._process.stdout.fileno(), False)
            os.set_blocking(self._process.stderr.fileno(), False)
            self.pipe = _CountedOutput(self, self._process.stdout)
            if self._checkpoint is not None:
                self._checkpoint()
        except BaseException as error:
            # Initialization owns a child as soon as Popen returns, before the
            # context manager can run __exit__. Preserve cancellation and the
            # original decoder fault even if retiring that child also fails.
            failure = error
            if isinstance(error, (OSError, ValueError, TypeError)) and not isinstance(error, DecoderError):
                # Local paths and setup diagnostics never become public text.
                failure = DecoderError("source_or_decoder_unavailable")
                failure.cleanup_failed = bool(getattr(error, "cleanup_failed", False))
            try:
                self.close()
            except BaseException:
                failure.cleanup_failed = True
            if failure is error:
                raise
            raise failure from None

    def __enter__(self):
        self._check_open()
        return self

    def _fail(self, code, *, returncode=None):
        if self._fault is None:
            self._fault = DecoderError(code, returncode=returncode)
        raise self._fault

    def _check_open(self):
        if self._fault is not None:
            raise self._fault
        if self._closed:
            raise DecoderError("decoder_closed")

    def _observe_exit(self):
        if self._returncode is not None:
            return
        try:
            status = os.waitid(os.P_PID, self._process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except InterruptedError:
            return
        except ChildProcessError:
            self._ownership_lost = True
            self._fail("process_ownership_lost")
        if status is not None:
            self._returncode = (status.si_status if status.si_code == os.CLD_EXITED
                                else -status.si_status)

    def service(self):
        """Drain bounded stderr work and observe status without reaping the leader."""
        if self._checkpoint is not None:
            self._checkpoint()
        self._check_open()
        if time.monotonic() - self._started >= self._runtime_limit:
            self._fail("runtime_timeout")
        if not self._stderr_eof:
            for _ in range(_STDERR_READS_PER_SERVICE):
                try:
                    data = os.read(self._process.stderr.fileno(), _STDERR_CHUNK_BYTES)
                except BlockingIOError:
                    break
                except InterruptedError:
                    continue
                if not data:
                    self._stderr_eof = True
                    break
                self._stderr_bytes += len(data)
                if self._stderr_bytes > MAX_STDERR_BYTES:
                    self._fail("stderr_limit")
        self._observe_exit()
        if self._returncode not in (None, 0):
            self._fail("decoder_exit", returncode=self._returncode)

    def finish(self, timeout=2.0):
        """Require the consumed horizon, clean EOF and successful exit before END."""
        self._check_open()
        if (type(timeout) not in (int, float) or not math.isfinite(timeout)
                or not 0 < timeout <= MAX_RUNTIME_SECONDS):
            raise DecoderError("invalid_finish_timeout")
        if self._finished:
            return self.metadata()
        self.service()
        if self.frames is None:
            if not self.pipe.eof:
                self._fail("program_output_not_drained")
            if not self.pipe.bytes_read or self.pipe.bytes_read % FRAME_BYTES:
                self._fail("invalid_program_output")
        elif self.pipe.bytes_read != self.frames * FRAME_BYTES:
            self._fail("output_short")
        deadline = min(self._started + self._runtime_limit, time.monotonic() + timeout)
        while True:
            self.service()
            if not self.pipe.eof:
                try:
                    surplus = os.read(self.pipe.fileno(), 1)
                except BlockingIOError:
                    surplus = None
                except InterruptedError:
                    surplus = None
                if surplus:
                    self._fail("output_surplus")
                if surplus == b"":
                    self.pipe.eof = True
            if self.pipe.eof and self._stderr_eof and self._returncode == 0:
                if _stamp(os.fstat(self._source.fileno())) != self._source_stamp:
                    self._fail("source_changed")
                if self.frames is None:
                    self.frames = self.pipe.bytes_read // FRAME_BYTES
                self._finished = True
                return self.metadata()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._fail("completion_timeout")
            readers = []
            if not self.pipe.eof:
                readers.append(self.pipe.fileno())
            if not self._stderr_eof:
                readers.append(self._process.stderr.fileno())
            try:
                select.select(readers, [], [], min(remaining, 0.01))
            except InterruptedError:
                continue

    def metadata(self):
        """Return only scalar source/format facts, never command text or stderr."""
        return {"placement": "host_external", "decoder": "ffmpeg", "demuxer": self.demuxer,
                "codec": "pcm-s16le", "rate_hz": RATE, "channels": CHANNELS,
                "start_frame": self.start_frame, "frames": self.frames,
                "bytes_read": self.pipe.bytes_read, "stderr_bytes": self._stderr_bytes,
                "returncode": self._returncode, "complete": self._finished}

    def close(self):
        """Retire only the owned group, before releasing its unreaped leader PID."""
        if self._closed:
            return
        self._closed = True
        process = self._process
        try:
            if process is not None:
                # waitid(WNOWAIT) above keeps this group leader's PID reserved.
                # Never poll/wait/reap it before signalling its own descendants.
                # Check again even after observing an earlier terminal status:
                # an unrelated child reaper or SIGCHLD policy may have released
                # the PID since then. Lost ownership must never signal its number.
                if not self._ownership_lost:
                    try:
                        os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    except ChildProcessError:
                        self._ownership_lost = True
                if self._ownership_lost:
                    self._fail("process_ownership_lost")
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2.0)
        finally:
            if process is not None:
                process.stdout.close()
                process.stderr.close()
            if self._source is not None:
                self._source.close()

    def __exit__(self, exc_type, exc_value, _traceback):
        try:
            self.close()
        except (OSError, subprocess.TimeoutExpired, DecoderError):
            if exc_type is None:
                raise DecoderError("cleanup_failed") from None
            # Preserve the original failure/cancellation, but let its owner
            # report that terminating the producer was not fully confirmed.
            exc_value.cleanup_failed = True
        return False
