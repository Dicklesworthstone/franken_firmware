#!/usr/bin/env python3
"""Attach to one playback owner without taking ownership of its audio.

The Unix socket protocol distinguishes admission (``queued``) from an observed
Session result. A failed connection after a possible command write is an unknown
outcome, never permission to repeat a command with a new sequence. Reconnect with
the reported session incarnation and query ``result SEQ`` to reconcile it.

This module uses only the standard library and never starts or stops a daemon on
connect/disconnect. The synchronous client supports one caller at a time; all
network waits, retained events and JSON frames are bounded.
"""
from __future__ import annotations

import argparse
from collections import OrderedDict, deque
from contextlib import contextmanager
import hashlib
import json
import math
import os
import re
import select
import socket
import sys
import threading
import time


SCHEMA = "ffw.session-control.v1"
SESSION_SCHEMA = "ffw.playback-session.v1"
MAX_SAFE_INT = (1 << 53) - 1
MAX_REQUEST_BYTES = 4096
MAX_FRAME_BYTES = 16 * 1024
MAX_RECORD_BYTES = 4096
MAX_HISTORY_EVENTS = 128
MAX_PENDING_COMMANDS = 32
MAX_JSON_DEPTH = 16
# Album pages opt into the larger continuous-playback inventory explicitly.
# These wire limits do not change finite-session admission or source imports.
MAX_ALBUM_PROGRAMS = 128
MAX_ALBUM_FRAMES = 2 * 60 * 60 * 48_000
DEFAULT_TIMEOUT = 10.0
MAX_TIMEOUT = 60.0
_SESSION = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_REASON = re.compile(r"[a-z][a-z0-9_]{0,95}\Z")
_REPLIES = {"hello": "hello", "state": "state", "claim": "claimed",
            "heartbeat": "renewed", "release": "released", "command": "queued",
            "result": "result", "subscribe": "subscribed", "catalog": "catalog", "programs": "programs",
            "sources": "sources"}
_EVENTS = {"ready", "accepted", "completed", "rejected", "started",
           "track_completed", "queue_ended", "playback_failed", "failed", "stopped",
           "recovery_scheduled", "recovery_retry", "recovery_cancelled"}
_REPEAT_MODES = ("off", "program", "queue")


class ClientError(ValueError):
    """A bounded local/protocol diagnostic, containing no supplied paths/data."""

    def __init__(self, code, *, session=None, seq=None):
        self.code, self.session, self.seq = code, session, seq
        super().__init__(code)

    def record(self):
        result = {"schema": SCHEMA, "event": "error", "reason": self.code}
        if self.session is not None:
            result["session"] = self.session
        if self.seq is not None:
            result["seq"] = self.seq
        return result


class ProtocolError(ClientError):
    pass


class RemoteError(ClientError):
    def __init__(self, code, *, operation, session, seq=None):
        self.operation = operation
        super().__init__(code, session=session, seq=seq)


class OutcomeUnknown(ClientError):
    """The caller must reconcile this exact incarnation and sequence."""

    def record(self):
        return {**super().record(), "event": "outcome_unknown"}


def _integer(value, *, zero=False):
    return type(value) is int and (0 if zero else 1) <= value <= MAX_SAFE_INT


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


def _constant(_):
    raise ValueError("nonfinite number")


def _float(value):
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite number")
    return number


def _depth(value):
    pending = [(value, 1)]
    while pending:
        node, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("nested JSON")
        if isinstance(node, dict):
            if any(not isinstance(key, str) for key in node):
                raise ValueError("non-string key")
            pending.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, list):
            pending.extend((child, depth + 1) for child in node)


def _encode(value):
    _depth(value)
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def _decode(line):
    value = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs,
                       parse_constant=_constant, parse_float=_float)
    _depth(value)
    return value


class SessionClient:
    """A fenced, bounded controller for ``session_server.py``.

    ``state``/``status``, ``queue``, ``result`` and ``events`` are read-only and
    never claim a writer lease or consume playback command sequences. ``events``
    returns the retained prefix through its subscription acknowledgement. With
    ``wait_timeout`` it can wait for the first live event when that prefix is
    empty. ``command`` returns a terminal playback record by default, or a queued
    receipt with ``wait=False``.

    A client instance remembers its first incarnation across explicit reconnects.
    An externally supplied retry sequence requires ``expected_session``. An
    identical retry previously issued by this same instance is already fenced.
    No operation reconnects or retransmits a mutation automatically.
    """

    def __init__(self, socket_path, *, expected_session=None, timeout=DEFAULT_TIMEOUT):
        if (type(timeout) not in (int, float) or not 0 < timeout <= MAX_TIMEOUT
                or not math.isfinite(timeout)):
            raise ClientError("invalid_timeout")
        if (expected_session is not None and
                (not isinstance(expected_session, str) or not _SESSION.fullmatch(expected_session))):
            raise ClientError("invalid_session")
        try:
            self.socket_path = os.fspath(socket_path)
        except TypeError:
            raise ClientError("invalid_socket_path") from None
        if (not isinstance(self.socket_path, str) or not self.socket_path
                or "\0" in self.socket_path):
            raise ClientError("invalid_socket_path")
        self.timeout = float(timeout)
        self.session = expected_session
        self._explicit_session = expected_session is not None
        self.next_seq = None
        self.pending_commands = 0
        self.cursor, self.oldest_cursor = 0, 1
        self._lock = threading.Lock()
        self._socket = None
        self._next_id = 1
        self._incoming = bytearray()
        self._pending, self._replies = {}, {}
        self._subscription = None
        self._event_cursor = None
        self._history = deque(maxlen=MAX_HISTORY_EVENTS)
        self._issued = OrderedDict()
        self._lease = None
        self._lease_seconds = 0.0
        self._heartbeat = None
        self._heartbeat_at = self._heartbeat_deadline = 0.0
        self._active = None

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.close()

    @contextmanager
    def _operation(self):
        if not self._lock.acquire(blocking=False):
            raise ClientError("client_busy", session=self.session)
        try:
            yield time.monotonic() + self.timeout
        except ClientError as error:
            if not isinstance(error, RemoteError):
                self._disconnect()
            raise
        finally:
            self._lock.release()

    def connect(self):
        with self._operation() as deadline:
            self._connect(deadline)
        return self

    def _connect(self, deadline):
        if self._socket is not None:
            return
        try:
            endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._socket = endpoint
            endpoint.settimeout(max(0.001, deadline - time.monotonic()))
            endpoint.connect(self.socket_path)
            endpoint.setblocking(False)
        except (OSError, ValueError):
            self._disconnect()
            raise ClientError("connection_failed", session=self.session) from None
        try:
            self._roundtrip("hello", deadline)
        except ClientError:
            self._disconnect()
            raise

    def _disconnect(self):
        if self._socket is not None:
            self._socket.close()
        self._socket = None
        self._incoming.clear()
        self._pending.clear()
        self._replies.clear()
        self._subscription = self._event_cursor = None
        self._history.clear()
        self._lease = self._heartbeat = None

    def close(self):
        with self._operation():
            self._release()
            self._disconnect()

    def _write(self, data, deadline, *, mutation=False):
        offset = 0
        while offset < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ClientError("timeout", session=self.session)
            try:
                _, writable, _ = select.select([], [self._socket], [], remaining)
                if not writable:
                    raise ClientError("timeout", session=self.session)
                if mutation:
                    self._active["sent"] = True
                written = self._socket.send(data[offset:])
            except BlockingIOError:
                continue
            except OSError:
                raise ClientError("connection_lost", session=self.session) from None
            if not written:
                raise ClientError("connection_lost", session=self.session)
            offset += written

    def _request(self, operation, deadline, *, mutation=False, **fields):
        if self._next_id > MAX_SAFE_INT:
            raise ClientError("request_id_exhausted", session=self.session)
        request_id = self._next_id
        request = {"op": operation, "id": request_id, **fields}
        if operation != "hello":
            request["session"] = self.session
        try:
            data = _encode(request)
        except (TypeError, ValueError, RecursionError, UnicodeError):
            raise ClientError("invalid_request", session=self.session) from None
        if len(data) > MAX_REQUEST_BYTES:
            raise ClientError("request_too_large", session=self.session)
        self._next_id += 1
        self._pending[request_id] = (operation, fields)
        self._write(data, deadline, mutation=mutation)
        return request_id

    def _read(self, deadline):
        while True:
            newline = self._incoming.find(b"\n")
            if newline >= 0:
                line = bytes(self._incoming[:newline])
                del self._incoming[:newline + 1]
                try:
                    row = _decode(line)
                    if not isinstance(row, dict):
                        raise ValueError("non-object response")
                    return row
                except (UnicodeError, ValueError, RecursionError):
                    raise ProtocolError("invalid_response", session=self.session) from None
            if len(self._incoming) >= MAX_FRAME_BYTES:
                raise ProtocolError("response_too_large", session=self.session)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            try:
                readable, _, _ = select.select([self._socket], [], [], remaining)
                if not readable:
                    return None
                data = self._socket.recv(MAX_FRAME_BYTES - len(self._incoming))
            except BlockingIOError:
                continue
            except OSError:
                raise ClientError("connection_lost", session=self.session) from None
            if not data:
                raise ClientError("connection_lost", session=self.session)
            self._incoming.extend(data)

    def _metadata(self, row, *, oldest=True):
        cursor = row.get("cursor")
        next_seq = row.get("next_seq")
        pending = row.get("pending_commands")
        if (not _integer(cursor, zero=True) or cursor < self.cursor
                or "next_seq" not in row or (next_seq is not None and not _integer(next_seq))
                or not _integer(pending, zero=True) or pending > MAX_PENDING_COMMANDS):
            raise ProtocolError("invalid_response", session=self.session)
        if oldest:
            first = row.get("oldest_cursor")
            if not _integer(first) or first > cursor + 1:
                raise ProtocolError("invalid_response", session=self.session)
            self.oldest_cursor = first
        self.cursor, self.next_seq, self.pending_commands = cursor, next_seq, pending

    def _event(self, row):
        cursor, record = row.get("cursor"), row.get("record")
        if ("id" in row or self._event_cursor is None or not _integer(cursor)
                or cursor != self._event_cursor + 1 or not isinstance(record, dict)
                or record.get("schema") != SESSION_SCHEMA
                or not isinstance(record.get("event"), str)
                or record.get("event") not in _EVENTS):
            raise ProtocolError("invalid_session_event", session=self.session)
        event, seq = record["event"], record.get("seq")
        reason = record.get("reason")
        if ((seq is not None and not _integer(seq))
                or (event in {"accepted", "completed"} and not _integer(seq))
                or (event in {"accepted", "completed"} and not isinstance(record.get("command"), str))
                or (("reason" in record or event == "rejected")
                    and (not isinstance(reason, str)
                         or not (_REASON.fullmatch(reason)
                                 or (event == "stopped" and reason in {"SIGINT", "SIGTERM"}))))
                or ("replayed" in record and type(record["replayed"]) is not bool)
                or len(_encode(record)) > MAX_RECORD_BYTES):
            raise ProtocolError("invalid_session_event", session=self.session)
        self._event_cursor = cursor
        self.cursor = max(self.cursor, cursor)
        self._history.append(row)
        active = self._active
        if active is None or not active["sent"] or seq != active["seq"]:
            return
        # A pending original may finish while an explicit retry is in the FIFO.
        # Its old completion does not establish that the retried payload matched.
        if record.get("replayed"):
            active["replay_seen"] = True
        if event in {"completed", "rejected"}:
            if (not active["retry"] or active["replay_seen"]
                    or record.get("reason") in {"sequence_conflict", "stale_sequence", "invalid_command"}):
                active["terminal"] = {**record, "session": self.session, "cursor": cursor}

    def _dispatch(self, row):
        if not isinstance(row, dict) or row.get("schema") != SCHEMA:
            raise ProtocolError("invalid_response", session=self.session)
        incarnation = row.get("session")
        if not isinstance(incarnation, str) or not _SESSION.fullmatch(incarnation):
            raise ProtocolError("invalid_response", session=self.session)
        if self.session is not None and incarnation != self.session:
            raise ProtocolError("session_mismatch", session=self.session)
        if row.get("event") == "session_event":
            if self.session is None:
                raise ProtocolError("unexpected_response")
            self._event(row)
            return
        request_id = row.get("id")
        if not _integer(request_id):
            raise ProtocolError("invalid_response", session=self.session)
        pending = self._pending.get(request_id)
        if pending is None:
            # A live subscription can fail after its initial acknowledgement.
            if (request_id == self._subscription and row.get("event") == "error"
                    and row.get("reason") == "event_history_unavailable"):
                self._disconnect()
                raise RemoteError("event_history_unavailable", operation="subscribe", session=self.session)
            raise ProtocolError("unexpected_response", session=self.session)
        operation, fields = pending
        event = row.get("event")
        if event == "error":
            reason = row.get("reason")
            if not isinstance(reason, str) or not _REASON.fullmatch(reason):
                raise ProtocolError("invalid_response", session=self.session)
            error = RemoteError(reason, operation=operation, session=incarnation,
                                seq=fields.get("command", {}).get("seq", fields.get("seq")))
            del self._pending[request_id]
            if operation == "heartbeat":
                raise error
            self._replies[request_id] = error
            return
        if event != _REPLIES[operation]:
            raise ProtocolError("unexpected_response", session=self.session)
        if operation == "hello":
            self.session = incarnation
            self._metadata(row)
        elif operation == "state":
            if not isinstance(row.get("state"), dict):
                raise ProtocolError("invalid_response", session=self.session)
            self._metadata(row)
        elif operation in {"claim", "heartbeat", "release"}:
            lease = row.get("lease")
            if not _integer(lease) or (operation != "claim" and lease != fields["lease"]):
                raise ProtocolError("invalid_response", session=self.session)
            if operation != "release":
                duration = row.get("lease_seconds")
                if (type(duration) not in (int, float) or not 1 <= duration <= 60
                        or not math.isfinite(duration)):
                    raise ProtocolError("invalid_response", session=self.session)
                self._lease_seconds = float(duration)
                self._heartbeat_at = time.monotonic() + duration / 3
            if operation == "claim":
                self._metadata(row, oldest=False)
                self._lease = lease
            elif operation == "heartbeat":
                self._heartbeat = None
        elif operation == "command":
            if not _integer(row.get("seq")) or row["seq"] != fields["command"]["seq"]:
                raise ProtocolError("invalid_response", session=self.session)
        elif operation == "result":
            result = row.get("result")
            if (not isinstance(result, dict) or not isinstance(result.get("event"), str)
                    or result.get("event") not in
                    {"queued", "accepted", "completed", "rejected"}
                    or not _integer(result.get("seq")) or result["seq"] != fields["seq"]
                    or not isinstance(result.get("command"), str)):
                raise ProtocolError("invalid_response", session=self.session)
        elif operation == "subscribe":
            after, cursor, oldest = row.get("after"), row.get("cursor"), row.get("oldest_cursor")
            if (not _integer(after, zero=True) or after != fields["after"]
                    or not _integer(cursor, zero=True) or cursor < self.cursor
                    or not _integer(oldest) or oldest > after + 1 or after > cursor
                    or cursor - after > MAX_HISTORY_EVENTS):
                raise ProtocolError("invalid_response", session=self.session)
            self.cursor, self.oldest_cursor = cursor, oldest
            self._subscription, self._event_cursor = request_id, after
            self._history.clear()
        del self._pending[request_id]
        if operation != "heartbeat":
            self._replies[request_id] = row

    def _pump(self, deadline, *, wake_at=None):
        now = time.monotonic()
        if now >= deadline:
            raise ClientError("timeout", session=self.session)
        if self._heartbeat is not None and now >= self._heartbeat_deadline:
            raise ClientError("lease_renewal_timeout", session=self.session)
        if self._lease is not None and self._heartbeat is None and now >= self._heartbeat_at:
            self._heartbeat = self._request("heartbeat", deadline, lease=self._lease)
            self._heartbeat_deadline = time.monotonic() + self._lease_seconds / 2
        wake = deadline
        if wake_at is not None:
            wake = min(wake, wake_at)
        if self._lease is not None:
            wake = min(wake, self._heartbeat_deadline if self._heartbeat is not None else self._heartbeat_at)
        row = self._read(wake)
        if row is not None:
            self._dispatch(row)

    def _response(self, request_id, deadline):
        while request_id not in self._replies:
            self._pump(deadline)
        row = self._replies.pop(request_id)
        if isinstance(row, ClientError):
            raise row
        return row

    def _roundtrip(self, operation, deadline, **fields):
        return self._response(self._request(operation, deadline, **fields), deadline)

    def _release(self):
        lease, self._lease = self._lease, None
        if lease is None or self._socket is None:
            return
        try:
            self._roundtrip("release", time.monotonic() + min(self.timeout, 0.2), lease=lease)
        except ClientError:
            self._disconnect()

    def state(self):
        with self._operation() as deadline:
            self._connect(deadline)
            return self._roundtrip("state", deadline)["state"]

    status = state

    def catalog(self):
        """Read the complete frozen room catalog under one session and deadline."""
        with self._operation() as deadline:
            self._connect(deadline)
            catalog = {"schema": "ffw.room-catalog.v1", "rooms": [], "groups": []}
            for offset in range(0, 64, 4):
                page = self._roundtrip("catalog", deadline, offset=offset)
                if type(page.get("offset")) is not int or page["offset"] != offset:
                    raise ProtocolError("invalid_response", session=self.session)
                for key in ("rooms", "groups"):
                    rows = page.get(key)
                    if type(rows) is not list or len(rows) > 4 or any(type(r) is not dict for r in rows):
                        raise ProtocolError("invalid_response", session=self.session)
                    catalog[key].extend(rows)
                if "next_offset" in page and page["next_offset"] is None:
                    return catalog
                if type(page.get("next_offset")) is not int or page["next_offset"] != offset + 4:
                    raise ProtocolError("invalid_response", session=self.session)
            raise ProtocolError("invalid_response", session=self.session)

    def queue(self):
        with self._operation() as deadline:
            self._connect(deadline)
            state = self._roundtrip("state", deadline)["state"]
            if not isinstance(state.get("queue"), dict):
                raise ProtocolError("invalid_response", session=self.session)
            return state["queue"]

    def programs(self):
        """Read one revision of the logical program queue without a writer lease.

        Queue edits or selection changes between pages are reported as errors;
        pages from different revisions are never combined into one result.
        """
        with self._operation() as deadline:
            self._connect(deadline)
            revision = current = None
            mode, program_limit, frame_limit = None, 32, 32_000_000
            programs, entries = [], set()
            expected_start = 0
            for offset in range(0, MAX_ALBUM_PROGRAMS, 4):
                if offset >= program_limit:
                    raise ProtocolError("invalid_response", session=self.session)
                page = self._roundtrip("programs", deadline, offset=offset, queue_revision=revision)
                observed_mode = page.get("mode")
                if (("mode" in page and observed_mode != "album")
                        or offset and observed_mode != mode):
                    raise ProtocolError("invalid_response", session=self.session)
                if not offset:
                    mode = observed_mode
                    if mode == "album":
                        program_limit, frame_limit = MAX_ALBUM_PROGRAMS, MAX_ALBUM_FRAMES
                rows = page.get("programs")
                observed_revision, observed_current = page.get("queue_revision"), page.get("current_program")
                if (type(page.get("offset")) is not int or page["offset"] != offset
                        or not _integer(observed_revision, zero=True)
                        or revision is not None and observed_revision != revision
                        or type(rows) is not list or len(rows) > 4):
                    raise ProtocolError("invalid_response", session=self.session)
                if not rows:
                    if (mode == "album" or offset != 0
                            or "current_program" not in page or observed_current is not None
                            or "next_offset" not in page or page["next_offset"] is not None):
                        raise ProtocolError("invalid_response", session=self.session)
                    return {"queue_revision": observed_revision, "current_program": None, "programs": []}
                if (not _integer(observed_current)
                        or current is not None and observed_current != current):
                    raise ProtocolError("invalid_response", session=self.session)
                revision, current = observed_revision, observed_current
                for row in rows:
                    if (type(row) is not dict or set(row) != {
                            "program", "source_program", "entries", "tracks", "frames",
                            "queue_start_frame", "queue_end_frame"}
                            or not _integer(row["program"]) or type(row["source_program"]) is not int
                            or not 1 <= row["source_program"] <= program_limit
                            or type(row["entries"]) is not list or not 1 <= len(row["entries"]) <= program_limit
                            or any(not _integer(entry) or entry in entries for entry in row["entries"])
                            or len(set(row["entries"])) != len(row["entries"])
                            or row["entries"][0] != row["program"]
                            or type(row["tracks"]) is not list or len(row["tracks"]) != len(row["entries"])
                            or any(type(track) is not int or not 0 <= track < program_limit for track in row["tracks"])
                            or type(row["frames"]) is not int or not 1 <= row["frames"] <= frame_limit
                            or type(row["queue_start_frame"]) is not int
                            or row["queue_start_frame"] != expected_start
                            or type(row["queue_end_frame"]) is not int
                            or row["queue_end_frame"] != expected_start + row["frames"]):
                        raise ProtocolError("invalid_response", session=self.session)
                    if mode == "album" and (
                            row["program"] != len(programs) + 1
                            or row["source_program"] != row["program"]
                            or row["entries"] != [row["program"]]
                            or row["tracks"] != [row["program"] - 1]):
                        raise ProtocolError("invalid_response", session=self.session)
                    entries.update(row["entries"])
                    expected_start = row["queue_end_frame"]
                    if len(entries) > program_limit or expected_start > frame_limit:
                        raise ProtocolError("invalid_response", session=self.session)
                    programs.append(row)
                if "next_offset" in page and page["next_offset"] is None:
                    if current not in {row["program"] for row in programs}:
                        raise ProtocolError("invalid_response", session=self.session)
                    return {**({"mode": mode} if mode is not None else {}),
                            "queue_revision": revision, "current_program": current, "programs": programs}
                if (len(rows) != 4 or type(page.get("next_offset")) is not int
                        or page["next_offset"] != offset + 4):
                    raise ProtocolError("invalid_response", session=self.session)
            raise ProtocolError("invalid_response", session=self.session)

    def sources(self):
        """Read one complete retained source inventory without a writer lease.

        Source programs survive queue clearing and checkpoint restoration. Each
        source belongs to exactly one original program; validate that complete
        partition instead of guessing grouping from the source count or queue.
        A concurrent import fails the read rather than mixing inventory pages.
        """
        with self._operation() as deadline:
            self._connect(deadline)
            revision = None
            programs, expected_track = [], 0
            for offset in range(0, 32, 4):
                page = self._roundtrip("sources", deadline, offset=offset, source_revision=revision)
                rows, observed_revision = page.get("source_programs"), page.get("source_revision")
                if (type(page.get("offset")) is not int or page["offset"] != offset
                        or type(observed_revision) is not int or not 0 <= observed_revision <= 32
                        or revision is not None and observed_revision != revision
                        or type(rows) is not list or len(rows) > 4
                        or "next_offset" not in page):
                    raise ProtocolError("invalid_response", session=self.session)
                if not rows and (offset or observed_revision or page["next_offset"] is not None):
                    raise ProtocolError("invalid_response", session=self.session)
                revision = observed_revision
                for row in rows:
                    if (type(row) is not dict or set(row) != {
                            "source_program", "tracks", "segment_frames", "frames"}
                            or type(row["source_program"]) is not int
                            or row["source_program"] != expected_track + 1
                            or type(row["tracks"]) is not list or not 1 <= len(row["tracks"]) <= 32
                            or any(type(track) is not int for track in row["tracks"])
                            or row["tracks"] != list(range(expected_track, expected_track + len(row["tracks"])))
                            or expected_track + len(row["tracks"]) > revision
                            or type(row["segment_frames"]) is not list
                            or len(row["segment_frames"]) != len(row["tracks"])
                            or any(type(frames) is not int or not 1 <= frames <= 1_000_000
                                   for frames in row["segment_frames"])
                            or type(row["frames"]) is not int or row["frames"] != sum(row["segment_frames"])):
                        raise ProtocolError("invalid_response", session=self.session)
                    expected_track += len(row["tracks"])
                    programs.append(row)
                if page["next_offset"] is None:
                    if expected_track != revision:
                        raise ProtocolError("invalid_response", session=self.session)
                    return {"source_revision": revision, "source_programs": programs}
                if (len(rows) != 4 or expected_track >= revision
                        or type(page["next_offset"]) is not int or page["next_offset"] != offset + 4):
                    raise ProtocolError("invalid_response", session=self.session)
            raise ProtocolError("invalid_response", session=self.session)

    def _program_control(self, kind, *, program=None, frame=None, source_program=None,
                         after_program=None, before_program=None, queue_revision=None, seq=None, wait=True):
        if (queue_revision is not None and not _integer(queue_revision, zero=True)
                or kind in {"select_program", "seek_program", "move_program", "remove_program"}
                and not _integer(program)
                or kind == "seek_program" and not _integer(frame, zero=True)
                or kind == "enqueue_program" and (type(source_program) is not int
                                                  or not 1 <= source_program <= 32)
                or after_program is not None and not _integer(after_program)
                or before_program is not None and not _integer(before_program)):
            raise ClientError("invalid_program_command", session=self.session)
        payload = {"command": kind}
        if kind in {"select_program", "seek_program", "move_program", "remove_program"}:
            payload["program"] = program
        if kind == "seek_program":
            payload["frame"] = frame
        if kind == "enqueue_program":
            payload["source_program"] = source_program
            if after_program is not None:
                payload["after_program"] = after_program
        if kind == "move_program" and before_program is not None:
            payload["before_program"] = before_program
        if queue_revision is not None:
            payload["queue_revision"] = queue_revision
        return self.command(payload, seq=seq, wait=wait)

    def next_program(self, *, queue_revision=None, seq=None, wait=True):
        return self._program_control("next_program", queue_revision=queue_revision, seq=seq, wait=wait)

    def previous_program(self, *, queue_revision=None, seq=None, wait=True):
        return self._program_control("previous_program", queue_revision=queue_revision, seq=seq, wait=wait)

    def select_program(self, program, *, queue_revision=None, seq=None, wait=True):
        return self._program_control("select_program", program=program, queue_revision=queue_revision,
                                     seq=seq, wait=wait)

    def seek_program(self, program, frame, *, queue_revision=None, seq=None, wait=True):
        """Seek in 48 kHz frames across the selected occurrence's segments."""
        return self._program_control("seek_program", program=program, frame=frame,
                                     queue_revision=queue_revision, seq=seq, wait=wait)

    def enqueue_program(self, source_program, *, after_program=None, queue_revision=None, seq=None, wait=True):
        """Queue every admitted segment of an original program as a new occurrence."""
        return self._program_control("enqueue_program", source_program=source_program,
                                     after_program=after_program, queue_revision=queue_revision,
                                     seq=seq, wait=wait)

    def _check_program_selection(self, source_programs, *, play=False, queue_revision=None):
        if (type(source_programs) is not list or not 1 <= len(source_programs) <= 32
                or any(type(source) is not int or not 1 <= source <= 32 for source in source_programs)
                or type(play) is not bool
                or queue_revision is not None and not _integer(queue_revision, zero=True)):
            raise ClientError("invalid_program_selection", session=self.session)

    def replace_programs(self, source_programs, *, play=False, queue_revision=None, seq=None, wait=True):
        """Atomically select complete retained songs without importing media.

        Repeated IDs create repeated occurrences. Default completion selects the
        first song paused after old STOP; play=True waits for its actual START.
        """
        self._check_program_selection(source_programs, play=play, queue_revision=queue_revision)
        payload = {"command": "replace_programs", "source_programs": list(source_programs), "play": play}
        if queue_revision is not None:
            payload["queue_revision"] = queue_revision
        return self.command(payload, seq=seq, wait=wait)

    def move_program(self, program, *, before_program=None, queue_revision=None, seq=None, wait=True):
        """Move a contiguous program occurrence in one owner transaction."""
        return self._program_control("move_program", program=program, before_program=before_program,
                                     queue_revision=queue_revision, seq=seq, wait=wait)

    def remove_program(self, program, *, queue_revision=None, seq=None, wait=True):
        """Remove one program occurrence; source snapshots remain admitted."""
        return self._program_control("remove_program", program=program, queue_revision=queue_revision,
                                     seq=seq, wait=wait)

    def result(self, seq):
        if not _integer(seq):
            raise ClientError("invalid_sequence", session=self.session)
        with self._operation() as deadline:
            self._connect(deadline)
            return self._roundtrip("result", deadline, seq=seq)["result"]

    def events(self, after=0, *, wait_timeout=0):
        """Read a retained prefix, optionally waiting for its first live event.

        A nonempty retained prefix returns immediately. Otherwise the idle wait
        is capped by both ``wait_timeout`` (0..60 seconds) and this operation's
        overall deadline. Quiet expiry returns an empty batch at the unchanged
        cursor. Connection loss and protocol errors remain errors; no event or
        playback sequence is synthesized to wake the observer.
        """
        if not _integer(after, zero=True):
            raise ClientError("invalid_cursor", session=self.session)
        if (type(wait_timeout) not in (int, float) or not 0 <= wait_timeout <= MAX_TIMEOUT
                or not math.isfinite(wait_timeout)):
            raise ClientError("invalid_wait_timeout", session=self.session)
        with self._operation() as deadline:
            self._connect(deadline)
            reply = self._roundtrip("subscribe", deadline, after=after)
            target = reply["cursor"]
            while self._event_cursor < target:
                self._pump(deadline)
            if not self._history and wait_timeout:
                wait_deadline = min(deadline, time.monotonic() + wait_timeout)
                while not self._history and time.monotonic() < wait_deadline:
                    try:
                        self._pump(deadline, wake_at=wait_deadline)
                    except ClientError as error:
                        # The operation deadline can pass between the loop's
                        # clock read and _pump. Idle expiry still means no data.
                        if (type(error) is not ClientError or error.code != "timeout"
                                or time.monotonic() < wait_deadline):
                            raise
                        break
            return {"schema": SCHEMA, "event": "events", "session": self.session,
                    "after": after, "cursor": self._event_cursor, "oldest_cursor": reply["oldest_cursor"],
                    "events": list(self._history)}

    def import_source(self, path, *, frames, start_frame=0, decode=False, after=None,
                      seq=None, wait=True):
        """Freeze a new local excerpt and enqueue it in the existing owner.

        Completion means source/queue admission, not START. Paths refer to the
        owner's filesystem. Resolve relative paths lexically on this client;
        leave symlinks intact for the owner's ordinary-file admission checks.
        """
        try:
            path = os.fspath(path)
            if not isinstance(path, str) or not path or "\x00" in path or "://" in path:
                raise ValueError("invalid path")
            path = os.path.abspath(path)
            if (len(path.encode("utf-8")) > 1024 or type(frames) is not int
                    or not 1 <= frames <= 1_000_000 or type(start_frame) is not int
                    or not 0 <= start_frame <= (1 << 63) - 1 - frames
                    or type(decode) is not bool or after is not None and not _integer(after)):
                raise ValueError("invalid source range")
        except (OSError, TypeError, ValueError, UnicodeError):
            raise ClientError("invalid_source_import", session=self.session) from None
        payload = {"command": "import", "path": path, "frames": frames,
                   "start_frame": start_frame, "decode": decode}
        if after is not None:
            payload["after"] = after
        return self.command(payload, seq=seq, wait=wait)

    def import_program(self, path, *, decode=False, after=None, seq=None, wait=True):
        """Prepare and enqueue an entire local program in the existing owner.

        The owner decodes once when requested, then publishes all bounded
        segments together. Completion does not select the program or start
        playback. An unknown command outcome requires normal reconciliation.
        """
        try:
            path = os.fspath(path)
            if not isinstance(path, str) or not path or "\x00" in path or "://" in path:
                raise ValueError("invalid path")
            path = os.path.abspath(path)
            if (len(path.encode("utf-8")) > 1024 or type(decode) is not bool
                    or after is not None and not _integer(after)):
                raise ValueError("invalid program import")
        except (OSError, TypeError, ValueError, UnicodeError):
            raise ClientError("invalid_program_import", session=self.session) from None
        payload = {"command": "import_program", "path": path, "decode": decode}
        if after is not None:
            payload["after"] = after
        return self.command(payload, seq=seq, wait=wait)

    def replace_program(self, path, *, decode=False, play=False, seq=None, wait=True):
        """Prepare a complete local program before replacing the owner's queue.

        Default completion observes the previous receivers stopped and the new
        program selected while paused. With play=True, completion waits for
        the replacement's observed receiver START. Reconcile an unknown outcome
        against this exact session and sequence before retrying the command.
        """
        try:
            path = os.fspath(path)
            if not isinstance(path, str) or not path or "\x00" in path or "://" in path:
                raise ValueError("invalid path")
            path = os.path.abspath(path)
            if (len(path.encode("utf-8")) > 1024 or type(decode) is not bool
                    or type(play) is not bool):
                raise ValueError("invalid program replacement")
        except (OSError, TypeError, ValueError, UnicodeError):
            raise ClientError("invalid_program_replacement", session=self.session) from None
        return self.command({"command": "replace_program", "path": path,
                             "decode": decode, "play": play}, seq=seq, wait=wait)

    def _playlist_command(self, kind, path, *, decode, after=None, play=False, seq=None, wait=True):
        replacing = kind == "replace_playlist"
        try:
            path = os.fspath(path)
            if not isinstance(path, str) or not path or "\x00" in path or "://" in path:
                raise ValueError("invalid path")
            path = os.path.abspath(path)
            if (len(path.encode("utf-8")) > 1024 or type(decode) is not bool
                    or type(play) is not bool or after is not None and not _integer(after)):
                raise ValueError("invalid playlist request")
        except (OSError, TypeError, ValueError, UnicodeError):
            raise ClientError("invalid_playlist_replacement" if replacing else "invalid_playlist_import",
                              session=self.session) from None
        payload = {"command": kind, "path": path, "decode": decode}
        if replacing:
            payload["play"] = play
        elif after is not None:
            payload["after"] = after
        return self.command(payload, seq=seq, wait=wait)

    def import_playlist(self, path, *, decode=False, after=None, seq=None, wait=True):
        """Prepare and enqueue every excerpt or whole file in one local manifest.

        The whole selection publishes together, retaining independent program
        boundaries. Completion records admission without interrupting playback.
        Manifest-relative media paths are resolved on the owner's filesystem.
        """
        return self._playlist_command("import_playlist", path, decode=decode, after=after, seq=seq, wait=wait)

    def replace_playlist(self, path, *, decode=False, play=False, seq=None, wait=True):
        """Prepare a complete playlist before replacing the running queue.

        Default completion selects its first program paused after old STOP.
        With play=True, normal completion waits for the replacement's actual
        START; interruption is reported explicitly by the owner. The ordinary
        exact-session reconciliation rules apply to an unknown outcome.
        """
        return self._playlist_command("replace_playlist", path, decode=decode, play=play, seq=seq, wait=wait)

    def import_rtp(self, path, *, rate, payload_type, after=None, seq=None, wait=True):
        """Admit a complete offline stereo L16 capture into the existing owner.

        The worker validates packet continuity and sender timing, converts
        44.1 kHz once when selected, and returns the actual canonical horizon.
        Completion admits one queue entry without replacing current playback.
        """
        try:
            path = os.fspath(path)
            if not isinstance(path, str) or not path or "\x00" in path or "://" in path:
                raise ValueError("invalid path")
            path = os.path.abspath(path)
            if (len(path.encode("utf-8")) > 1024 or type(rate) is not int
                    or rate not in (44_100, 48_000) or type(payload_type) is not int
                    or not (96 <= payload_type <= 127 or rate == 44_100 and payload_type == 10)
                    or after is not None and not _integer(after)):
                raise ValueError("invalid RTP source")
        except (OSError, TypeError, ValueError, UnicodeError):
            raise ClientError("invalid_rtp_import", session=self.session) from None
        payload = {"command": "import_rtp", "path": path, "rate": rate, "payload_type": payload_type}
        if after is not None:
            payload["after"] = after
        return self.command(payload, seq=seq, wait=wait)

    def halt(self, *, seq=None, wait=True):
        """Stop and rewind the current program while retaining the owner.

        Completion confirms receiver STOP and an explicit program position of
        zero. Use play or resume to start a fresh attempt in the same session.
        """
        return self.command({"command": "halt"}, seq=seq, wait=wait)

    def _check_repeat(self, mode):
        if type(mode) is not str or mode not in _REPEAT_MODES:
            raise ClientError("invalid_repeat_mode", session=self.session)

    def set_repeat(self, mode, *, seq=None, wait=True):
        """Set natural-completion behavior without interrupting current audio.

        ``off`` finishes the queue, ``program`` repeats the current complete
        program, and ``queue`` wraps after the final queued program. Completion
        acknowledges the policy change; it does not start, stop or seek audio.
        """
        return self.command({"command": "set_repeat", "mode": mode}, seq=seq, wait=wait)

    def clear_queue(self, *, seq=None, wait=True):
        """Clear queued occurrences after observed STOP, retaining admitted sources.

        The owner remains paused and available for later imports or enqueues.
        Admission alone does not establish that the current audio has stopped.
        """
        return self.command({"command": "clear_queue"}, seq=seq, wait=wait)

    def _check_import_cancel(self, import_seq):
        if not _integer(import_seq):
            raise ClientError("invalid_import_sequence", session=self.session)
        if self.session is None:
            # An import sequence belongs to an existing incarnation. Learning
            # a new incarnation during this command could cancel another job.
            raise ClientError("session_required")

    def cancel_import(self, import_seq, *, seq=None, wait=True):
        """Cancel one pending import without ending playback or the owner.

        Bind this client through an earlier connection or expected_session.
        Completion confirms producer cleanup; admission alone does not. The
        cancellation has its own sequence, separate from the target import.
        """
        self._check_import_cancel(import_seq)
        return self.command({"command": "cancel_import", "import_seq": import_seq}, seq=seq, wait=wait)

    def command(self, payload, *, seq=None, wait=True):
        """Submit once; return observed completion/rejection, or explicit admission.

        The returned terminal event includes ``session`` and ``cursor``. A
        ``rejected`` record is a known outcome, not a transport exception. Keep
        ``OutcomeUnknown.session`` and ``.seq`` for a read-only result lookup;
        ``result_unavailable`` does not establish that the operation was absent.
        """
        if (not isinstance(payload, dict) or "seq" in payload
                or not isinstance(payload.get("command"), str) or type(wait) is not bool):
            raise ClientError("invalid_command", session=self.session)
        if payload["command"] == "set_repeat":
            self._check_repeat(payload.get("mode"))
        if payload["command"] == "replace_programs":
            self._check_program_selection(payload.get("source_programs"),
                                          play=payload.get("play", False),
                                          queue_revision=payload.get("queue_revision"))
        try:
            encoded = _encode(payload)
            payload = _decode(encoded)
        except (TypeError, ValueError, RecursionError, UnicodeError):
            raise ClientError("invalid_command", session=self.session) from None
        if len(encoded) > MAX_REQUEST_BYTES - 256:
            raise ClientError("request_too_large", session=self.session)
        if payload["command"] == "cancel_import":
            self._check_import_cancel(payload.get("import_seq"))
        fingerprint = hashlib.sha256(encoded).digest()
        if seq is not None:
            if not _integer(seq):
                raise ClientError("invalid_sequence", session=self.session)
            if not self._explicit_session and seq not in self._issued:
                raise ClientError("session_required", session=self.session, seq=seq)
            if seq in self._issued and self._issued[seq] != fingerprint:
                raise ClientError("sequence_conflict", session=self.session, seq=seq)
        with self._operation() as deadline:
            self._connect(deadline)
            try:
                baseline = self._roundtrip("claim", deadline)
                # A prior disconnected writer may have queued duplicate retries.
                # Wait under our lease until their replay events precede the
                # subscription cursor; they cannot prove our payload succeeded.
                while baseline["pending_commands"]:
                    poll_at = min(deadline, time.monotonic() + 0.05)
                    while time.monotonic() < poll_at:
                        self._pump(deadline, wake_at=poll_at)
                    baseline = self._roundtrip("state", deadline)
                if seq is None:
                    seq = baseline["next_seq"]
                    if seq is None:
                        raise ClientError("sequence_exhausted", session=self.session)
                self._roundtrip("subscribe", deadline, after=baseline["cursor"])
                self._active = {"seq": seq, "sent": False, "terminal": None, "replay_seen": False,
                                "retry": baseline["next_seq"] is None or seq < baseline["next_seq"]}
                self._issued[seq] = fingerprint
                self._issued.move_to_end(seq)
                while len(self._issued) > MAX_HISTORY_EVENTS:
                    self._issued.popitem(last=False)
                request_id = self._request("command", deadline, mutation=True, lease=self._lease,
                                           command={"seq": seq, **payload})
                queued = self._response(request_id, deadline)
                if not wait:
                    return queued
                while self._active["terminal"] is None:
                    self._pump(deadline)
                return self._active["terminal"]
            except ClientError as error:
                sent = self._active is not None and self._active["sent"]
                refused = isinstance(error, RemoteError) and error.operation == "command"
                if sent and not refused:
                    self._disconnect()
                    raise OutcomeUnknown(error.code, session=self.session, seq=seq) from None
                raise
            finally:
                self._active = None
                self._release()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, help="private Unix socket of an existing playback service")
    parser.add_argument("--session", help="require this exact service incarnation; required for cancel-import and external --seq retry")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="total operation deadline in seconds (greater than 0, at most 60; default 10)")
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("catalog", help="list named groups, stable room IDs and receiver profiles")
    commands.add_parser("status", help="read the owner's observed state")
    commands.add_parser("queue", help="read queue metadata")
    commands.add_parser("programs", help="read complete programs at one queue revision")
    commands.add_parser("sources", help="list retained source programs, including media removed from the queue")
    result = commands.add_parser("result", help="reconcile a sequence without submitting another command")
    result.add_argument("seq", type=int)
    events = commands.add_parser("events", help="read a bounded event prefix through the current cursor")
    events.add_argument("--after", type=int, default=0)
    events.add_argument("--wait", type=float, default=0, metavar="SECONDS",
                        help="if no retained events, wait up to 0..60 seconds for the first new event; also capped by --timeout")
    command = commands.add_parser("command", help="submit one existing Session command as a JSON object without seq")
    command.add_argument("json")
    command.add_argument("--seq", type=int, help="deliberately retry an identical command in the expected session")
    command.add_argument("--no-wait", action="store_true", help="return admission only; the queued operation continues")
    halt = commands.add_parser("halt", help="stop and rewind the current program while keeping the owner available")
    halt.add_argument("--seq", type=int, help="retry the exact halt request in the expected session")
    halt.add_argument("--no-wait", action="store_true", help="return command admission only")
    repeat = commands.add_parser("set-repeat", help="set repeat behavior at natural program or queue completion")
    repeat.add_argument("mode", choices=_REPEAT_MODES)
    repeat.add_argument("--seq", type=int, help="retry the exact repeat request in the expected session")
    repeat.add_argument("--no-wait", action="store_true", help="return command admission only")
    clear = commands.add_parser("clear-queue", help="stop and clear the queue while retaining the owner and sources")
    clear.add_argument("--seq", type=int, help="retry the exact clear command in the expected session")
    clear.add_argument("--no-wait", action="store_true", help="return admission before receiver STOP completes")
    cancel = commands.add_parser("cancel-import", help="cancel one pending import in the required --session")
    cancel.add_argument("import_seq", type=int, help="target import sequence from that session")
    cancel.add_argument("--seq", type=int, help="retry the exact cancellation command in the expected session")
    cancel.add_argument("--no-wait", action="store_true", help="return admission before producer cleanup completes")
    source = commands.add_parser("import", help="freeze a new local excerpt and enqueue it in the same owner")
    source.add_argument("path")
    source.add_argument("--frames", required=True, type=int, help="finite length in 48 kHz stereo frames")
    source.add_argument("--start-frame", type=int, default=0)
    source.add_argument("--decode", action="store_true", help="use the owner's FFmpeg decoder for WAV/FLAC/MP3/Ogg/AAC/M4A")
    source.add_argument("--after", type=int, help="insert after this stable queue entry ID (default append)")
    source.add_argument("--seq", type=int, help="retry the exact import in the expected session")
    source.add_argument("--no-wait", action="store_true", help="return admission only; preparation continues")
    program = commands.add_parser("import-program", help="prepare and enqueue a complete local music file")
    program.add_argument("path")
    program.add_argument("--decode", action="store_true", help="decode once through verified EOF with the owner's FFmpeg")
    program.add_argument("--after", type=int, help="insert the complete program after this stable queue entry")
    program.add_argument("--seq", type=int, help="retry the exact request in the expected session")
    program.add_argument("--no-wait", action="store_true", help="return admission only; preparation continues")
    replacement = commands.add_parser("replace-program", help="prepare a whole local program and replace the queue")
    replacement.add_argument("path")
    replacement.add_argument("--decode", action="store_true", help="decode once through verified EOF with the owner's FFmpeg")
    replacement.add_argument("--play", action="store_true", help="start the prepared replacement after the previous audio stops")
    replacement.add_argument("--seq", type=int, help="retry the exact request in the expected session")
    replacement.add_argument("--no-wait", action="store_true", help="return admission only; preparation and replacement continue")
    for name in ("import-playlist", "replace-playlist"):
        selection = commands.add_parser(name, help="prepare and publish a complete excerpt or whole-file playlist")
        selection.add_argument("path", help="local ffw.playlist.v1 or ffw.program-playlist.v1 manifest")
        selection.add_argument("--decode", action="store_true", help="decode every selected excerpt with the owner's FFmpeg")
        if name == "replace-playlist":
            selection.add_argument("--play", action="store_true", help="start the replacement only after old receiver STOP")
        else:
            selection.add_argument("--after", type=int, help="insert the complete selection after this stable queue entry")
        selection.add_argument("--seq", type=int, help="retry the exact request in the expected session")
        selection.add_argument("--no-wait", action="store_true", help="return admission only; preparation continues")
    retained = commands.add_parser("replace-programs", help="replace the queue with complete retained source programs")
    retained.add_argument("source_programs", nargs="+", type=int, help="ordered source program IDs from sources; repeats allowed")
    retained.add_argument("--play", action="store_true", help="wait for the new START after confirmed old STOP")
    retained.add_argument("--queue-revision", type=int, help="require this observed queue revision")
    retained.add_argument("--seq", type=int, help="retry the exact selection in the expected session")
    retained.add_argument("--no-wait", action="store_true", help="return command admission only")
    for name in ("next-program", "previous-program", "select-program", "seek-program",
                 "enqueue-program", "move-program", "remove-program"):
        navigation = commands.add_parser(name, help="control complete programs in the existing queue")
        if name in {"select-program", "seek-program", "move-program", "remove-program"}:
            navigation.add_argument("program", type=int, help="program occurrence ID from programs")
        if name == "seek-program":
            navigation.add_argument("frame", type=int, help="position in this program's 48 kHz frames")
        if name == "enqueue-program":
            navigation.add_argument("source_program", type=int, help="retained source program ID from sources")
            navigation.add_argument("--after-program", type=int, help="insert after this occurrence (default append)")
        if name == "move-program":
            navigation.add_argument("--before-program", type=int, help="move before this occurrence (default append)")
        navigation.add_argument("--queue-revision", type=int, help="require this observed queue revision")
        navigation.add_argument("--seq", type=int, help="retry the exact request in the expected session")
        navigation.add_argument("--no-wait", action="store_true", help="return command admission only")
    rtp = commands.add_parser("import-rtp", help="validate and enqueue an offline stereo L16 rtpdump capture")
    rtp.add_argument("path")
    rtp.add_argument("--rate", required=True, type=int, choices=(44100, 48000),
                     help="negotiated stereo L16 clock rate")
    rtp.add_argument("--payload-type", required=True, type=int, help="negotiated RTP payload type")
    rtp.add_argument("--after", type=int, help="insert after this stable queue entry ID (default append)")
    rtp.add_argument("--seq", type=int, help="retry the exact capture import in the expected session")
    rtp.add_argument("--no-wait", action="store_true", help="return admission only; preparation continues")
    args = parser.parse_args(argv)
    status = 0
    try:
        client = SessionClient(args.socket, expected_session=args.session, timeout=args.timeout)
        payload = None
        if args.operation == "command":
            try:
                if len(args.json.encode("utf-8")) > MAX_REQUEST_BYTES:
                    raise ValueError("oversize command")
                payload = _decode(args.json.encode("utf-8"))
            except (UnicodeError, ValueError, RecursionError):
                raise ClientError("invalid_command", session=client.session) from None
        # A one-shot CLI has no earlier connection binding its target import.
        # Enforce the same fence for both the convenience and raw JSON forms
        # before __enter__ learns the current service incarnation.
        if args.operation == "cancel-import":
            client._check_import_cancel(args.import_seq)
        elif isinstance(payload, dict) and payload.get("command") == "cancel_import":
            client._check_import_cancel(payload.get("import_seq"))
        if isinstance(payload, dict) and payload.get("command") == "set_repeat":
            client._check_repeat(payload.get("mode"))
        if args.operation == "replace-programs":
            client._check_program_selection(args.source_programs, play=args.play,
                                            queue_revision=args.queue_revision)
        elif isinstance(payload, dict) and payload.get("command") == "replace_programs":
            client._check_program_selection(payload.get("source_programs"), play=payload.get("play", False),
                                            queue_revision=payload.get("queue_revision"))
        with client:
            if args.operation == "status":
                output = {"schema": SCHEMA, "event": "state", "session": client.session,
                          "state": client.state(), "cursor": client.cursor,
                          "oldest_cursor": client.oldest_cursor, "next_seq": client.next_seq}
            elif args.operation == "catalog":
                output = {"schema": SCHEMA, "event": "catalog", "session": client.session,
                          "catalog": client.catalog()}
            elif args.operation == "queue":
                output = {"schema": SCHEMA, "event": "queue", "session": client.session, "queue": client.queue()}
            elif args.operation == "programs":
                output = {"schema": SCHEMA, "event": "programs", "session": client.session,
                          "programs": client.programs()}
            elif args.operation == "sources":
                output = {"schema": SCHEMA, "event": "sources", "session": client.session,
                          "sources": client.sources()}
            elif args.operation == "result":
                output = {"schema": SCHEMA, "event": "result", "session": client.session,
                          "seq": args.seq, "result": client.result(args.seq)}
            elif args.operation == "events":
                output = client.events(args.after, wait_timeout=args.wait)
            elif args.operation == "halt":
                output = client.halt(seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "set-repeat":
                output = client.set_repeat(args.mode, seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "clear-queue":
                output = client.clear_queue(seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "cancel-import":
                output = client.cancel_import(args.import_seq, seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "import":
                output = client.import_source(args.path, frames=args.frames, start_frame=args.start_frame,
                                              decode=args.decode, after=args.after, seq=args.seq,
                                              wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "import-program":
                output = client.import_program(args.path, decode=args.decode, after=args.after,
                                               seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "replace-programs":
                output = client.replace_programs(args.source_programs, play=args.play,
                                                 queue_revision=args.queue_revision, seq=args.seq,
                                                 wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "replace-program":
                output = client.replace_program(args.path, decode=args.decode, play=args.play,
                                                seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation in {"import-playlist", "replace-playlist"}:
                options = {"decode": args.decode, "seq": args.seq, "wait": not args.no_wait}
                if args.operation == "replace-playlist":
                    options["play"] = args.play
                else:
                    options["after"] = args.after
                output = getattr(client, args.operation.replace("-", "_"))(args.path, **options)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation in {"next-program", "previous-program", "select-program", "seek-program",
                                    "enqueue-program", "move-program", "remove-program"}:
                options = {"queue_revision": args.queue_revision, "seq": args.seq, "wait": not args.no_wait}
                if args.operation in {"select-program", "seek-program", "move-program", "remove-program"}:
                    options["program"] = args.program
                if args.operation == "seek-program":
                    options["frame"] = args.frame
                if args.operation == "enqueue-program":
                    options.update(source_program=args.source_program, after_program=args.after_program)
                if args.operation == "move-program":
                    options["before_program"] = args.before_program
                output = getattr(client, args.operation.replace("-", "_"))(**options)
                if output["event"] == "rejected":
                    status = 2
            elif args.operation == "import-rtp":
                output = client.import_rtp(args.path, rate=args.rate, payload_type=args.payload_type,
                                           after=args.after, seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
            else:
                output = client.command(payload, seq=args.seq, wait=not args.no_wait)
                if output["event"] == "rejected":
                    status = 2
    except OutcomeUnknown as error:
        output, status = error.record(), 3
    except ClientError as error:
        output, status = error.record(), 1
    # Closing/releasing precedes stdout: a slow pipe never holds the writer lease.
    try:
        print(json.dumps(output, sort_keys=True, separators=(",", ":"), allow_nan=False))
    except (BrokenPipeError, OSError):
        return 1
    return status


if __name__ == "__main__":
    sys.exit(main())
