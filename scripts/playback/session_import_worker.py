"""One prestarted, bounded source-preparation process for an active session.

Only construction and close may wait. submit/poll perform bounded nonblocking
pipe work and memory validation; they never read media, launch a decoder, hash a
file, or sync storage on the playback owner's checkpoints. The worker retains
one LocalSourceImporter for its complete lifetime, including failed attempts.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import select
import signal
import struct
import subprocess
import sys
import time

from session_imports import (LocalSourceImporter, PreparedImport, PreparedProgram, PreparedPlaylist, SourceImportError,
                             MAX_ATTEMPTS, MAX_SOURCE_BYTES, MAX_CANONICAL_BYTES, MAX_SEQUENCE,
                             validate_import)
from cancellation import Cancellation, PlaybackCancelled
import playlist
import rtp_source
import session_sources
from session_program import SEGMENT_FRAMES
from pcm import MAX_FRAMES


MAX_RECORD_BYTES = 4096
PROGRAM_SEGMENT = struct.Struct(">I32s32s")
START_TIMEOUT = 5.0
JOB_TIMEOUT = 65.0
CLOSE_TIMEOUT = 5.0
_ERROR = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")


@dataclass(frozen=True, slots=True)
class ImportResult:
    seq: int
    prepared: PreparedImport | PreparedProgram | PreparedPlaylist | None = None
    error: SourceImportError | None = None


def _encode(record):
    try:
        data = json.dumps(record, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    except (ValueError, TypeError, UnicodeError):
        raise SourceImportError("source_import_protocol_failed") from None
    if len(data) + 1 > MAX_RECORD_BYTES:
        raise SourceImportError("source_import_record_limit")
    return data + b"\n"


def _unique(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("duplicate field")
    return record


def _decode(data):
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                           parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise SourceImportError("source_import_protocol_failed") from None
    if type(value) is not dict:
        raise SourceImportError("source_import_protocol_failed")
    return value


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


class SourceImportWorker:
    """Owned preparation child; a fault disables admission without retrying it.

    ``poll`` delivers each request's result once. An ordinary source/decoder
    rejection leaves the worker reusable. A transport, timeout, identity or
    cleanup fault disables future submit calls. ``close`` requires the child's
    clean shutdown acknowledgment, diagnostic EOF, and successful process exit;
    terminating a process alone is never reported as confirmed decoder cleanup.
    """

    asynchronous = True

    def __init__(self, directory, *, source_bytes=0, canonical_bytes=0,
                 decoder_binary=None, checkpoint=None):
        if checkpoint is not None and not callable(checkpoint):
            raise SourceImportError("invalid_checkpoint")
        if (not _integer(source_bytes, 0, MAX_SOURCE_BYTES)
                or not _integer(canonical_bytes, 0, MAX_CANONICAL_BYTES)):
            raise SourceImportError("invalid_import_budget")
        if decoder_binary is not None and (
                not isinstance(decoder_binary, (str, Path)) or not str(decoder_binary)
                or "\x00" in str(decoder_binary)):
            raise SourceImportError("invalid_decoder_binary")
        self._directory = Path(directory).absolute()
        self._source_bytes, self._canonical_bytes, self._attempts = source_bytes, canonical_bytes, 0
        self._pending = self._retired = self._result = self._fault = None
        self._cancel_requested = None
        self._buffer = bytearray()
        self._ready = self._stopped = self._eof = self._closed = False
        self._terminal_received = self._storage_confirmed = False
        self._stop_requested = self._cleanup_uncertain = self._ownership_lost = False
        self._process = None
        config = {"directory": str(self._directory), "source_bytes": source_bytes,
                  "canonical_bytes": canonical_bytes,
                  "decoder_binary": None if decoder_binary is None else str(decoder_binary)}
        argument = base64.b64encode(_encode(config)).decode("ascii")
        try:
            if checkpoint is not None:
                checkpoint()
            self._process = subprocess.Popen(
                [sys.executable, "-u", str(Path(__file__).absolute()), "--worker", argument],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                bufsize=0, close_fds=True, start_new_session=True)
            os.set_blocking(self._process.stdin.fileno(), False)
            os.set_blocking(self._process.stdout.fileno(), False)
            self._pipe_limit = min(MAX_RECORD_BYTES, os.fpathconf(self._process.stdin.fileno(), "PC_PIPE_BUF"))
            deadline = time.monotonic() + START_TIMEOUT
            while not self._ready:
                if checkpoint is not None:
                    checkpoint()
                self._pump()
                if self._fault is not None:
                    raise self._fault
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SourceImportError("source_import_start_timeout")
                if not self._ready:
                    select.select([self._process.stdout], [], [], min(remaining, 0.02))
        except BaseException as error:
            if self._process is not None:
                try:
                    self.close()
                except SourceImportError:
                    error.cleanup_failed = True
            if isinstance(error, (OSError, ValueError, TypeError)) and not isinstance(error, SourceImportError):
                failure = SourceImportError("source_import_worker_unavailable")
                failure.cleanup_failed = bool(getattr(error, "cleanup_failed", False))
                raise failure from None
            raise

    @property
    def busy(self):
        return self._pending is not None

    def storage_state(self):
        """Expose final charged storage only after verified producer retirement.

        Retain reservations for failed or cancelled preparations. Recovered
        sessions must not reset these budgets merely because unused encoded
        snapshots remain in the previous run's directory.
        """
        if (not self._closed or not self._stopped or not self._storage_confirmed
                or self._cleanup_uncertain
                or self._ownership_lost):
            raise SourceImportError("source_import_cleanup_unconfirmed")
        return {"source_bytes": self._source_bytes, "canonical_bytes": self._canonical_bytes}

    def _fail(self, code, *, cleanup=False):
        if self._fault is None:
            self._fault = SourceImportError(code)
        self._cleanup_uncertain |= cleanup
        self._fault.cleanup_failed |= cleanup

    def _counters(self, record, command, max_tracks=None):
        attempt, source, canonical = (record.get("attempts"), record.get("source_bytes"),
                                      record.get("canonical_bytes"))
        if (not _integer(attempt, self._attempts, min(MAX_ATTEMPTS, self._attempts + 1))
                or not _integer(source, self._source_bytes, MAX_SOURCE_BYTES)
                or not _integer(canonical, self._canonical_bytes, MAX_CANONICAL_BYTES)):
            raise SourceImportError("source_import_protocol_failed")
        if attempt == self._attempts:
            valid = source == self._source_bytes and canonical == self._canonical_bytes
        elif command["command"] in {"import_program", "replace_program"}:
            # Every reservation is one complete segment's WAV allocation.
            # A partial final segment is charged only after decoder EOF/exit.
            cost = canonical - self._canonical_bytes
            full, tail = divmod(cost, 44 + SEGMENT_FRAMES * 4)
            segments = full + int(tail != 0)
            valid = (source == self._source_bytes and _integer(max_tracks, 1, session_sources.MAX_TRACKS)
                     and segments <= max_tracks and (tail == 0 or tail >= 48 and (tail - 44) % 4 == 0))
        elif command["command"] in {"import_playlist", "replace_playlist"}:
            # Excerpts precharge the complete output. Whole-file manifests
            # precharge every source and then charge each completed segment
            # before writing it: failure may precede the first canonical WAV.
            # One input may produce many segments, or a padded raw WAV may use
            # the entire 64 MiB source pool while producing only one segment.
            source_cost, cost = source - self._source_bytes, canonical - self._canonical_bytes
            valid = (_integer(max_tracks, 1, session_sources.MAX_TRACKS) and cost % 4 == 0
                     and 1 <= source_cost <= MAX_SOURCE_BYTES
                     and (cost == 0 or any(count * 48 <= cost <= count * (44 + MAX_FRAMES * 4)
                                           for count in range(1, max_tracks + 1))))
        elif command["command"] == "import_rtp":
            cost = canonical - self._canonical_bytes
            frames, tail = divmod(cost - 44, 4)
            valid = _integer(frames, 1, rtp_source.MAX_FRAMES) and tail == 0
            if command["rate"] == 48_000:
                valid &= source == self._source_bytes
            else:
                native, remainder = divmod(source - self._source_bytes - 44, 4)
                native -= rtp_source.CONVERSION_PADDING_FRAMES
                valid &= (remainder == 0 and _integer(native, 1, rtp_source.MAX_FRAMES)
                          and frames == (native * 48_000 + 44_099) // 44_100)
        else:
            expected_canonical = (44 + command["frames"] * 4 if command["decode"] else 0)
            valid = (1 <= source - self._source_bytes <= playlist.MAX_SOURCE_BYTES
                     and canonical - self._canonical_bytes == expected_canonical)
        if not valid:
            raise SourceImportError("source_import_protocol_failed")
        return attempt, source, canonical

    def _record(self, record):
        if self._terminal_received:
            raise SourceImportError("source_import_protocol_failed")
        kind = record.get("event")
        if kind == "ready":
            if (self._ready or self._pending is not None or set(record) != {
                    "event", "source_bytes", "canonical_bytes", "attempts"}
                    or record["source_bytes"] != self._source_bytes
                    or record["canonical_bytes"] != self._canonical_bytes
                    or type(record["attempts"]) is not int or record["attempts"] != 0
                    or type(record["source_bytes"]) is not int
                    or type(record["canonical_bytes"]) is not int):
                raise SourceImportError("source_import_protocol_failed")
            self._ready = True
        elif kind == "startup_failed":
            if (self._ready or set(record) != {"event", "error"}
                    or type(record["error"]) is not str or not _ERROR.fullmatch(record["error"])):
                raise SourceImportError("source_import_protocol_failed")
            self._fail(record["error"])
        elif kind == "stopped":
            if (set(record) != {"event", "clean", "attempts", "source_bytes", "canonical_bytes"}
                    or type(record["clean"]) is not bool):
                raise SourceImportError("source_import_protocol_failed")
            counters = tuple(record[key] for key in ("attempts", "source_bytes", "canonical_bytes"))
            if not self._ready:
                # Startup can fail before an importer exists. Its owned
                # process may still retire cleanly, but it has no final
                # storage inventory to export as recovery state.
                if (self._fault is None or self._pending is not None or self._retired is not None
                        or counters != (None, None, None)):
                    raise SourceImportError("source_import_protocol_failed")
            else:
                pending = self._pending or self._retired
                if pending is not None and self._result is None:
                    # Cancellation can interrupt a reserved preparation before
                    # its result record. Account for that one request using
                    # the same bounded increments as an ordinary result.
                    counters = self._counters(record, pending[0], pending[2] if len(pending) > 2 else None)
                elif (any(type(count) is not int for count in counters)
                      or counters != (self._attempts, self._source_bytes, self._canonical_bytes)):
                    # A result already updated these counters, even when its
                    # caller has not polled it yet. Never charge it twice.
                    raise SourceImportError("source_import_protocol_failed")
                self._attempts, self._source_bytes, self._canonical_bytes = counters
                self._storage_confirmed = record["clean"]
            self._terminal_received = True
            self._stopped = record["clean"]
            if not record["clean"]:
                self._fail("source_import_cleanup_failed", cleanup=True)
            elif not self._stop_requested:
                self._fail("source_import_worker_unavailable")
        elif kind == "result":
            pending = self._pending or self._retired
            if pending is None or self._result is not None or not self._ready:
                raise SourceImportError("source_import_protocol_failed")
            command = pending[0]
            max_tracks = pending[2] if len(pending) > 2 else None
            common = {"event", "seq", "attempts", "source_bytes", "canonical_bytes"}
            if type(record.get("seq")) is not int or record["seq"] != command["seq"]:
                raise SourceImportError("source_import_protocol_failed")
            attempt, source, canonical = self._counters(record, command, max_tracks)
            if command["command"] in {"import", "import_rtp"} and set(record) == common | {"prepared"}:
                value = record["prepared"]
                rtp = command["command"] == "import_rtp"
                expected = (f"attempt-{attempt:04}/source.wav" if rtp or command["decode"] else
                            f"attempt-{attempt:04}/sources/track-000.container")
                fields = {"path", "start_frame", "frames", "source_sha256", "pcm_sha256"}
                if rtp:
                    fields.add("rtp")
                if (attempt != self._attempts + 1 or type(value) is not dict
                        or set(value) != fields
                        or value["path"] != expected
                        or type(value["start_frame"]) is not int
                        or value["start_frame"] != (0 if rtp or command["decode"] else command["start_frame"])
                        or not _integer(value["frames"], 1, rtp_source.MAX_FRAMES)
                        or not rtp and value["frames"] != command["frames"]
                        or any(type(value[key]) is not str or not _HASH.fullmatch(value[key])
                               for key in ("source_sha256", "pcm_sha256"))):
                    raise SourceImportError("source_import_protocol_failed")
                metadata = None
                if rtp:
                    try:
                        metadata = rtp_source.validate_rtp_metadata(value["rtp"])
                    except ValueError:
                        raise SourceImportError("source_import_protocol_failed") from None
                    native_cost = (44 + (metadata["source_frames"] + rtp_source.CONVERSION_PADDING_FRAMES) * 4
                                   if command["rate"] == 44_100 else 0)
                    if (metadata["clock_rate_hz"] != command["rate"]
                            or metadata["payload_type"] != command["payload_type"]
                            or metadata["canonical_frames"] != value["frames"]
                            or metadata["canonical_pcm_sha256"] != value["pcm_sha256"]
                            or canonical - self._canonical_bytes != 44 + value["frames"] * 4
                            or source - self._source_bytes != native_cost):
                        raise SourceImportError("source_import_protocol_failed")
                prepared = PreparedImport(self._directory / "imports" / expected,
                                          value["start_frame"], value["frames"],
                                          value["source_sha256"], value["pcm_sha256"], metadata)
                self._result = ImportResult(command["seq"], prepared=prepared)
            elif (command["command"] in {"import_program", "replace_program", "import_playlist", "replace_playlist"}
                  and set(record) == common | {
                      "prepared_playlist" if command["command"].endswith("playlist") else "prepared_program"}):
                playlist_batch = command["command"] in {"import_playlist", "replace_playlist"}
                value = record["prepared_playlist" if playlist_batch else "prepared_program"]
                fields = {"tracks_b64"} | ({"manifest_sha256"} if playlist_batch else set())
                grouped = playlist_batch and type(value) is dict and "program_segments_b64" in value
                if grouped:
                    fields.add("program_segments_b64")
                if (attempt != self._attempts + 1 or type(value) is not dict
                        or set(value) != fields or type(value["tracks_b64"]) is not str
                        or playlist_batch and (type(value["manifest_sha256"]) is not str
                                               or not _HASH.fullmatch(value["manifest_sha256"]))
                        or len(value["tracks_b64"]) > 4 * ((max_tracks * PROGRAM_SEGMENT.size + 2) // 3)):
                    raise SourceImportError("source_import_protocol_failed")
                try:
                    data = base64.b64decode(value["tracks_b64"], validate=True)
                except (ValueError, TypeError):
                    raise SourceImportError("source_import_protocol_failed") from None
                if (not data or len(data) % PROGRAM_SEGMENT.size
                        or len(data) > max_tracks * PROGRAM_SEGMENT.size
                        or base64.b64encode(data).decode("ascii") != value["tracks_b64"]):
                    raise SourceImportError("source_import_protocol_failed")
                count = len(data) // PROGRAM_SEGMENT.size
                program_segments = None
                ends = {count - 1}
                if grouped:
                    encoded = value["program_segments_b64"]
                    if type(encoded) is not str or len(encoded) > 4 * ((max_tracks + 2) // 3):
                        raise SourceImportError("source_import_protocol_failed")
                    try:
                        groups = base64.b64decode(encoded, validate=True)
                    except (ValueError, TypeError):
                        raise SourceImportError("source_import_protocol_failed") from None
                    if (not 1 <= len(groups) <= max_tracks or any(not 1 <= size <= max_tracks for size in groups)
                            or sum(groups) != count or base64.b64encode(groups).decode("ascii") != encoded):
                        raise SourceImportError("source_import_protocol_failed")
                    program_segments = tuple(groups)
                    ends, offset = set(), 0
                    for size in program_segments:
                        offset += size
                        ends.add(offset - 1)
                tracks, charged = [], 0
                for index in range(count):
                    frames, wav_hash, pcm_hash = PROGRAM_SEGMENT.unpack_from(data, index * PROGRAM_SEGMENT.size)
                    whole = not playlist_batch or grouped
                    if (not 1 <= frames <= (SEGMENT_FRAMES if whole else MAX_FRAMES)
                            or whole and index not in ends and frames != SEGMENT_FRAMES):
                        raise SourceImportError("source_import_protocol_failed")
                    charged += 44 + frames * 4
                    path = self._directory / "imports" / f"attempt-{attempt:04}" / f"source-{index:03}.wav"
                    tracks.append(PreparedImport(path, 0, frames, wav_hash.hex(), pcm_hash.hex()))
                source_count = len(program_segments) if grouped else count
                source_limit = MAX_SOURCE_BYTES if grouped and not command["decode"] else playlist.MAX_SOURCE_BYTES
                if (canonical - self._canonical_bytes != charged
                        or playlist_batch and not source_count <= source - self._source_bytes <= source_count * source_limit):
                    raise SourceImportError("source_import_protocol_failed")
                prepared = (PreparedPlaylist(tuple(tracks), value["manifest_sha256"], program_segments) if playlist_batch
                            else PreparedProgram(tuple(tracks)))
                self._result = ImportResult(command["seq"], prepared=prepared)
            elif set(record) == common | {"error", "cleanup_failed"}:
                if (type(record["error"]) is not str or not _ERROR.fullmatch(record["error"])
                        or type(record["cleanup_failed"]) is not bool
                        or record["error"] == "source_import_cancelled"
                        and self._cancel_requested != command["seq"]
                        or record["error"] in {"cleanup_failed", "process_ownership_lost",
                                               "source_import_cleanup_failed"}
                        and not record["cleanup_failed"]):
                    raise SourceImportError("source_import_protocol_failed")
                error = SourceImportError(record["error"])
                error.cleanup_failed = record["cleanup_failed"]
                self._result = ImportResult(command["seq"], error=error)
                if error.cleanup_failed:
                    self._fail("source_import_cleanup_failed", cleanup=True)
            else:
                raise SourceImportError("source_import_protocol_failed")
            self._attempts, self._source_bytes, self._canonical_bytes = attempt, source, canonical
            if self._pending is None:
                # A job that crossed the parent's timeout may finish before
                # observing shutdown. Drain its receipt solely for cleanup;
                # its reported failure is terminal and cannot turn into play.
                self._retired = self._result = None
        else:
            raise SourceImportError("source_import_protocol_failed")

    def _pump(self):
        if self._process is None or self._eof:
            return
        try:
            for _ in range(4):
                try:
                    data = os.read(self._process.stdout.fileno(), MAX_RECORD_BYTES)
                except (BlockingIOError, InterruptedError):
                    break
                if not data:
                    self._eof = True
                    if self._buffer or not self._stopped:
                        self._fail("source_import_cleanup_failed", cleanup=True)
                    break
                self._buffer.extend(data)
                while b"\n" in self._buffer:
                    line, _, rest = self._buffer.partition(b"\n")
                    self._buffer = bytearray(rest)
                    if len(line) + 1 > MAX_RECORD_BYTES:
                        raise SourceImportError("source_import_record_limit")
                    self._record(_decode(line))
                if len(self._buffer) >= MAX_RECORD_BYTES:
                    raise SourceImportError("source_import_record_limit")
        except (SourceImportError, OSError, ValueError) as error:
            self._buffer.clear()
            code = error.code if isinstance(error, SourceImportError) else "source_import_protocol_failed"
            self._fail(code, cleanup=True)

    def submit(self, command, profiles, *, max_tracks=None):
        """Send one complete PIPE_BUF-bounded request without waiting or retrying."""
        normalized = validate_import(command)
        batch = normalized["command"] in {"import_program", "replace_program", "import_playlist", "replace_playlist"}
        unknown_horizon = batch or normalized["command"] == "import_rtp"
        if batch:
            max_tracks = session_sources.MAX_TRACKS if max_tracks is None else max_tracks
            if not _integer(max_tracks, 1, session_sources.MAX_TRACKS):
                raise SourceImportError("invalid_program_limits")
        elif max_tracks is not None:
            raise SourceImportError("invalid_program_limits")
        try:
            session_sources._selection((playlist.TrackSpec(Path(normalized["path"]),
                                                           0 if unknown_horizon else normalized["start_frame"],
                                                           1 if unknown_horizon else normalized["frames"]),), profiles)
        except session_sources.SessionSourceError as error:
            raise SourceImportError(error.code) from None
        if self.busy:
            raise SourceImportError("source_import_busy")
        self._pump()
        if self._fault is not None:
            raise self._fault
        if self._closed or self._stop_requested or not self._ready:
            raise SourceImportError("source_import_worker_unavailable")
        # Base64 avoids JSON control-character escaping expanding a valid
        # 1024-byte local pathname beyond the atomic pipe write limit.
        wire = {key: value for key, value in normalized.items() if key != "path"}
        wire["path_b64"] = base64.b64encode(normalized["path"].encode("utf-8")).decode("ascii")
        request = {"op": normalized["command"], "command": wire, "profiles": sorted(profiles.items())}
        if batch:
            request["max_tracks"] = max_tracks
        data = _encode(request)
        if len(data) > self._pipe_limit:
            raise SourceImportError("source_import_record_limit")
        try:
            written = os.write(self._process.stdin.fileno(), data)
        except (BlockingIOError, InterruptedError):
            raise SourceImportError("source_import_busy") from None
        except OSError:
            self._fail("source_import_cleanup_failed", cleanup=True)
            raise self._fault from None
        if written != len(data):
            self._fail("source_import_protocol_failed", cleanup=True)
            raise self._fault
        self._pending = normalized, time.monotonic(), max_tracks
        self._cancel_requested = None

    def cancel(self, seq):
        """Request cancellation without waiting, signalling or retiring the worker.

        True means the request was sent or is already pending. False means the
        matching job already has a terminal receipt buffered. A success racing
        an accepted request still remains a success: only the worker knows
        whether cancellation was observed before preparation completed. poll()
        settles the original job once, after cleanup and storage accounting.
        """
        if not _integer(seq, 1, MAX_SEQUENCE):
            raise SourceImportError("invalid_import_sequence")
        if self._pending is None or self._pending[0]["seq"] != seq:
            raise SourceImportError("source_import_not_pending")
        self._pump()
        if self._fault is not None:
            raise self._fault
        if self._closed or self._stop_requested:
            raise SourceImportError("source_import_worker_unavailable")
        if self._cancel_requested == seq:
            return True
        if self._result is not None:
            return False
        data = _encode({"op": "cancel_import", "seq": seq})
        if len(data) > self._pipe_limit:
            raise SourceImportError("source_import_record_limit")
        try:
            written = os.write(self._process.stdin.fileno(), data)
        except (BlockingIOError, InterruptedError):
            raise SourceImportError("source_import_busy") from None
        except OSError:
            self._fail("source_import_cleanup_failed", cleanup=True)
            raise self._fault from None
        if written != len(data):
            self._fail("source_import_protocol_failed", cleanup=True)
            raise self._fault
        self._cancel_requested = seq
        return True

    def poll(self):
        """Return one completion or failure; subsequent polls return None."""
        if self._closed:
            return None
        self._pump()
        if self._pending is None:
            return None
        if (self._fault is None and self._result is None
                and time.monotonic() - self._pending[1] > JOB_TIMEOUT):
            self._fail("source_import_timeout")
            self._request_stop()
        if self._fault is not None:
            result = ImportResult(self._pending[0]["seq"], error=self._fault)
        else:
            result = self._result
        if result is not None:
            if self._fault is not None and self._result is None:
                self._retired = self._pending
            self._pending = self._result = None
        return result

    def _status(self):
        try:
            return os.waitid(os.P_PID, self._process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except InterruptedError:
            return None
        except ChildProcessError:
            self._ownership_lost = True
            self._fail("source_import_cleanup_failed", cleanup=True)
            return None

    def _signal(self, signum):
        self._status()  # Keep the unreaped leader PID reserved before signalling.
        if not self._ownership_lost:
            try:
                os.kill(self._process.pid, signum)
            except ProcessLookupError:
                pass

    def _request_stop(self):
        if self._stop_requested:
            return
        self._stop_requested = True
        if not self._process.stdin.closed:
            self._process.stdin.close()
        # Pipe EOF is observed by every preparation/decoder checkpoint. Avoid
        # racing a second signal against the worker's restored signal handlers
        # between successful cleanup and its terminal acknowledgment.

    def close(self):
        """Cooperatively retire the preparer after audio output has stopped."""
        if self._closed:
            if self._cleanup_uncertain:
                raise SourceImportError("source_import_cleanup_failed")
            return
        self._request_stop()
        deadline = time.monotonic() + CLOSE_TIMEOUT
        status = None
        while time.monotonic() < deadline:
            self._pump()
            status = self._status()
            if self._ownership_lost or status is not None and self._eof:
                break
            select.select([] if self._eof else [self._process.stdout], [], [], 0.01)
        clean = (self._stopped and self._eof and not self._cleanup_uncertain
                 and not self._ownership_lost and status is not None
                 and status.si_code == os.CLD_EXITED and status.si_status == 0)
        if status is None and not self._ownership_lost:
            self._signal(signal.SIGKILL)
        if not self._ownership_lost:
            try:
                self._process.wait(timeout=2.0)
            except (subprocess.TimeoutExpired, ChildProcessError):
                clean = False
        self._process.stdout.close()
        self._closed = True
        if not clean:
            self._cleanup_uncertain = True
            raise SourceImportError("source_import_cleanup_failed")


class _WorkerStopped(BaseException):
    pass


class _ImportCancelled(BaseException):
    """Unwind owned decoder contexts without translating cancellation to I/O."""


def _cancel_sequence(record):
    if record.get("op") != "cancel_import":
        return None
    if set(record) != {"op", "seq"} or not _integer(record["seq"], 1, MAX_SEQUENCE):
        raise SourceImportError("source_import_protocol_failed")
    return record["seq"]


class _WorkerInput:
    def __init__(self, cancellation):
        self.cancellation = cancellation
        self.buffer = bytearray()
        os.set_blocking(0, False)

    def read(self):
        self.cancellation.check()
        if b"\n" not in self.buffer:
            try:
                data = os.read(0, MAX_RECORD_BYTES)
            except (BlockingIOError, InterruptedError):
                return None
            if not data:
                raise _WorkerStopped()
            self.buffer.extend(data)
        # A job and its cancellation can arrive in one pipe read. Keep bounded
        # trailing bytes for the next checkpoint instead of losing that frame.
        if len(self.buffer) > 2 * MAX_RECORD_BYTES:
            raise SourceImportError("source_import_record_limit")
        if b"\n" not in self.buffer:
            if len(self.buffer) >= MAX_RECORD_BYTES:
                raise SourceImportError("source_import_record_limit")
            return None
        line, _, rest = self.buffer.partition(b"\n")
        if len(line) + 1 > MAX_RECORD_BYTES:
            raise SourceImportError("source_import_record_limit")
        self.buffer = bytearray(rest)
        return _decode(line)

    def checkpoint(self, seq):
        record = self.read()
        if record is None:
            return
        cancelled = _cancel_sequence(record)
        if cancelled is None:
            raise SourceImportError("source_import_protocol_failed")
        if cancelled == seq:
            raise _ImportCancelled()
        # A late cancellation may follow a completed job into the next one's
        # checkpoints. Never carry it forward or cancel a different sequence.


def _emit(record):
    data = _encode(record)
    while data:
        written = os.write(1, data)
        if not written:
            raise OSError("worker output closed")
        data = data[written:]


def _worker_command(record):
    batch = record.get("op") in ("import_program", "replace_program", "import_playlist", "replace_playlist")
    fields = {"op", "command", "profiles"} | ({"max_tracks"} if batch else set())
    if (set(record) != fields or type(record["op"]) is not str
            or record["op"] not in {"import", "import_program", "replace_program", "import_rtp",
                                    "import_playlist", "replace_playlist"}
            or type(record["command"]) is not dict or type(record["profiles"]) is not list
            or not 1 <= len(record["profiles"]) <= 8
            or batch and not _integer(record["max_tracks"], 1, session_sources.MAX_TRACKS)):
        raise SourceImportError("source_import_protocol_failed")
    command = dict(record["command"])
    try:
        encoded = command.pop("path_b64")
        if "path" in command or type(encoded) is not str:
            raise ValueError()
        command["path"] = base64.b64decode(encoded, validate=True).decode("utf-8")
        profiles = dict(record["profiles"])
        if len(profiles) != len(record["profiles"]):
            raise ValueError()
    except (KeyError, ValueError, TypeError, UnicodeError):
        raise SourceImportError("source_import_protocol_failed") from None
    normalized = validate_import(command)
    if normalized["command"] != record["op"]:
        raise SourceImportError("source_import_protocol_failed")
    return normalized, profiles, record.get("max_tracks")


def _worker_main(config):
    clean = True
    importer = None
    try:
        with Cancellation() as cancellation:
            incoming = _WorkerInput(cancellation)
            try:
                importer = LocalSourceImporter(**config)
            except SourceImportError as error:
                _emit({"event": "startup_failed", "error": error.code})
                return 0
            _emit({"event": "ready", "source_bytes": importer.source_bytes,
                   "canonical_bytes": importer.canonical_bytes, "attempts": importer.attempts})
            while True:
                record = incoming.read()
                if record is None:
                    select.select([0], [], [], 0.02)
                    continue
                if _cancel_sequence(record) is not None:
                    # The result may have won the race while the parent was
                    # sending cancel. Its original terminal receipt is final.
                    continue
                command, profiles, max_tracks = _worker_command(record)
                outcome = {}
                try:
                    prepared = importer.prepare(command, profiles,
                                                checkpoint=lambda: incoming.checkpoint(command["seq"]),
                                                max_tracks=max_tracks)
                    if type(prepared) in {PreparedProgram, PreparedPlaylist}:
                        packed = b"".join(PROGRAM_SEGMENT.pack(
                            track.frames, bytes.fromhex(track.source_sha256), bytes.fromhex(track.pcm_sha256))
                            for track in prepared.tracks)
                        value = {"tracks_b64": base64.b64encode(packed).decode("ascii")}
                        if type(prepared) is PreparedPlaylist:
                            value["manifest_sha256"] = prepared.manifest_sha256
                            if prepared.program_segments is not None:
                                value["program_segments_b64"] = base64.b64encode(bytes(prepared.program_segments)).decode("ascii")
                        outcome["prepared_playlist" if type(prepared) is PreparedPlaylist else "prepared_program"] = value
                    else:
                        outcome["prepared"] = {"path": str(prepared.path.relative_to(importer._directory)),
                                               **prepared.metadata()}
                except SourceImportError as error:
                    clean = not error.cleanup_failed
                    outcome = {"error": error.code, "cleanup_failed": error.cleanup_failed}
                except _ImportCancelled as error:
                    clean = not getattr(error, "cleanup_failed", False)
                    outcome = {"error": "source_import_cancelled", "cleanup_failed": not clean}
                _emit({"event": "result", "seq": command["seq"], "attempts": importer.attempts,
                       "source_bytes": importer.source_bytes, "canonical_bytes": importer.canonical_bytes,
                       **outcome})
                if not clean:
                    break
    except (PlaybackCancelled, _WorkerStopped) as error:
        clean = not getattr(error, "cleanup_failed", False)
    except BaseException:
        clean = False
    finally:
        if importer is not None and importer._cleanup_failed:
            clean = False
        try:
            _emit({"event": "stopped", "clean": clean,
                   "attempts": None if importer is None else importer.attempts,
                   "source_bytes": None if importer is None else importer.source_bytes,
                   "canonical_bytes": None if importer is None else importer.canonical_bytes})
        except (OSError, SourceImportError):
            clean = False
    return 0 if clean else 1


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3 or sys.argv[1] != "--worker":
            raise ValueError()
        configuration = _decode(base64.b64decode(sys.argv[2], validate=True))
        if set(configuration) != {"directory", "source_bytes", "canonical_bytes", "decoder_binary"}:
            raise ValueError()
        raise SystemExit(_worker_main(configuration))
    except (ValueError, TypeError, SourceImportError):
        raise SystemExit(2) from None
