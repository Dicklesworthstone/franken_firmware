"""Bounded, single-threaded local control for one finite playback Session.

The socket is created once inside an owner-only directory. Playback checkpoints
only touch nonblocking socket descriptors and in-memory bounded queues. A client
disconnect is never Session EOF. The lease authorizes admission to the FIFO;
losing it cannot revoke commands already admitted to the sole playback owner.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import errno
import json
import math
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import time

from session_queue import QueueError


SCHEMA = "ffw.session-control.v1"
SESSION_SCHEMA = "ffw.playback-session.v1"
MAX_SAFE_INT = (1 << 53) - 1
MAX_CLIENTS = 8
MAX_INPUT_BYTES = 4096
MAX_JSON_DEPTH = 16
MAX_OUTPUT_BYTES = 64 * 1024
MAX_HISTORY_EVENTS = 128
MAX_HISTORY_BYTES = 512 * 1024
MAX_PENDING_COMMANDS = 32
MAX_RECORD_BYTES = 4096
MAX_RESPONSE_BYTES = 16 * 1024
MAX_ACCEPTS_PER_SERVICE = 2
MAX_REPLAY_PER_SERVICE = 2
MAX_WRITE_BYTES = 8192
WAIT_SECONDS = 0.05
ACCEPT_RETRY_SECONDS = 0.05

# Failed admission affects a new connection, not the already admitted writer
# or media session. Invalid descriptors/configuration are deliberately absent:
# those errors still fail the owner rather than pretending the listener works.
_TRANSIENT_ACCEPT_ERRORS = {
    errno.EMFILE: "process_descriptor_limit",
    errno.ENFILE: "system_descriptor_limit",
    errno.ENOBUFS: "socket_buffer_pressure",
    errno.ENOMEM: "memory_pressure",
    errno.ECONNABORTED: "connection_aborted",
    errno.ECONNRESET: "connection_reset",
    errno.EINTR: "interrupted",
}

_FIELDS = {
    "hello": {"op", "id"},
    "state": {"op", "id", "session"},
    "catalog": {"op", "id", "session", "offset"},
    "programs": {"op", "id", "session", "offset", "queue_revision"},
    "sources": {"op", "id", "session", "offset", "source_revision"},
    "claim": {"op", "id", "session"},
    "heartbeat": {"op", "id", "session", "lease"},
    "release": {"op", "id", "session", "lease"},
    "command": {"op", "id", "session", "lease", "command"},
    "result": {"op", "id", "session", "seq"},
    "subscribe": {"op", "id", "session", "after"},
}


class SocketControlError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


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


def _encode(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def _decode(line):
    value = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs,
                       parse_constant=_constant, parse_float=_float)
    # Keep nested caller data well below the recursion limit of the owner's
    # fingerprint and validation paths, regardless of JSON decoder headroom.
    pending = [(value, 1)]
    while pending:
        node, depth = pending.pop()
        if depth > MAX_JSON_DEPTH:
            raise ValueError("nested request")
        if isinstance(node, dict):
            pending.extend((child, depth + 1) for child in node.values())
        elif isinstance(node, list):
            pending.extend((child, depth + 1) for child in node)
    return value


@dataclass(eq=False)
class _Client:
    socket: socket.socket
    incoming: bytearray = field(default_factory=bytearray)
    outgoing: deque = field(default_factory=deque)
    output_bytes: int = 0
    next_cursor: int | None = None
    subscription_id: int | None = None
    closing: bool = False


class SocketControl:
    """Commands + Events adapter; all methods run on the Session owner thread."""

    def __init__(self, path, *, snapshot, result, catalog=None, programs=None, sources=None, lease_seconds=10,
                 clock=time.monotonic, incarnation=None):
        if (not callable(snapshot) or not callable(result) or not callable(clock)
                or catalog is not None and not callable(catalog)
                or programs is not None and not callable(programs)
                or sources is not None and not callable(sources)
                or type(lease_seconds) not in (int, float)
                or not 1 <= lease_seconds <= 60 or not math.isfinite(lease_seconds)):
            raise SocketControlError("invalid_control_configuration")
        if incarnation is None:
            incarnation = secrets.token_hex(16)
        if (not isinstance(incarnation, str)
                or re.fullmatch(r"[A-Za-z0-9_-]{1,64}", incarnation) is None):
            raise SocketControlError("invalid_session_incarnation")
        self.incarnation = incarnation
        self._snapshot, self._result, self._clock = snapshot, result, clock
        self._catalog = catalog
        self._programs = programs
        self._sources = sources
        self.lease_seconds = float(lease_seconds)
        self._last_time = float("-inf")
        self._clients = []
        self._commands = deque()
        self._holder = None
        self._lease = 0
        self._expires = 0.0
        self._history = deque()
        self._history_bytes = 0
        self._cursor = 0
        self._closed = False
        self._listener = None
        self._accept_after = float("-inf")
        self._admission_failures = 0
        self._last_admission_error = None
        # No callback is evaluated during construction. The owner can bind its
        # snapshot/result methods immediately after this adapter is constructed.
        try:
            self.path = Path(path).absolute()
            parent = self.path.parent.lstat()
            if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.getuid()
                    or stat.S_IMODE(parent.st_mode) != 0o700):
                raise SocketControlError("socket_directory_not_private")
            try:
                self.path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise SocketControlError("socket_path_exists")
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._listener = listener
            listener.setblocking(False)
            listener.bind(str(self.path))
            os.chmod(self.path, 0o600)
            listener.listen(MAX_CLIENTS)
        except (OSError, TypeError, ValueError) as error:
            if self._listener is not None:
                self._listener.close()
                self._listener = None
            if isinstance(error, SocketControlError):
                raise
            raise SocketControlError("socket_startup_failed") from None

    @property
    def cursor(self):
        return self._cursor

    @property
    def oldest_cursor(self):
        return self._history[0][0] if self._history else self._cursor + 1

    def _now(self):
        value = self._clock()
        if type(value) not in (int, float) or not math.isfinite(value):
            raise SocketControlError("invalid_control_clock")
        self._last_time = max(self._last_time, value)
        return self._last_time

    def _expire(self, now):
        if self._holder is not None and now >= self._expires:
            self._holder = None

    def _drop(self, client):
        if self._holder is client:
            self._holder = None
        if client in self._clients:
            self._clients.remove(client)
        client.socket.close()
        client.incoming.clear()
        client.outgoing.clear()
        client.output_bytes = 0

    def _queue(self, client, data):
        if client not in self._clients:
            return False
        if client.output_bytes + len(data) > MAX_OUTPUT_BYTES:
            self._drop(client)
            return False
        client.outgoing.append(data)
        client.output_bytes += len(data)
        return True

    def _reply(self, client, request_id, event, **fields):
        data = _encode({"schema": SCHEMA, "event": event, "id": request_id,
                        "session": self.incarnation, **fields})
        if len(data) > MAX_RESPONSE_BYTES:
            raise SocketControlError("control_response_limit")
        return self._queue(client, data)

    def _error(self, client, request_id, reason):
        return self._reply(client, request_id, "error", reason=reason)

    def _state(self):
        state = self._snapshot()
        if (not isinstance(state, dict) or not _integer(state.get("sequence"), zero=True)
                or type(state.get("done")) is not bool):
            raise SocketControlError("invalid_control_snapshot")
        return state

    def _next_sequence(self, state):
        # Session, not this transport, owns fingerprint replay/conflict checks.
        # read() and owner admission are synchronous between service passes.
        # Invalid commands rejected before admission must not reserve forever.
        highest = max([state["sequence"]] + [command["seq"] for command in self._commands])
        return highest + 1 if highest < MAX_SAFE_INT else None

    def _lease_valid(self, client, lease):
        return _integer(lease) and self._holder is client and lease == self._lease

    def _admission_state(self, now):
        # Publish a fixed-size summary, never a stream of per-failure events.
        # Keep the last observed error after recovery so inspection cannot
        # erase evidence of resource pressure merely by waiting for a retry.
        delay = min(ACCEPT_RETRY_SECONDS, max(0.0, self._accept_after - now))
        return {"failures": self._admission_failures,
                "last_error": self._last_admission_error,
                "retry_after_ms": math.ceil(delay * 1000)}

    def _request(self, client, request, now):
        if not isinstance(request, dict) or not _integer(request.get("id")):
            self._drop(client)
            return
        request_id, operation = request["id"], request.get("op")
        if (not isinstance(operation, str) or operation not in _FIELDS
                or set(request) != _FIELDS[operation]):
            self._error(client, request_id, "invalid_request")
            return
        if operation != "hello" and request["session"] != self.incarnation:
            self._error(client, request_id, "session_mismatch")
            return
        if operation in {"hello", "state"}:
            state = self._state()
            fields = {"cursor": self._cursor, "oldest_cursor": self.oldest_cursor,
                      "next_seq": self._next_sequence(state),
                      "pending_commands": len(self._commands),
                      "admission": self._admission_state(now)}
            if operation == "state":
                fields["state"] = state
            self._reply(client, request_id, operation, **fields)
        elif operation == "catalog":
            offset = request["offset"]
            if type(offset) is not int or not 0 <= offset < 64 or offset % 4:
                self._error(client, request_id, "invalid_catalog_offset")
            elif self._catalog is None:
                self._error(client, request_id, "group_catalog_required")
            else:
                self._reply(client, request_id, "catalog", **self._catalog(offset))
        elif operation == "programs":
            offset, revision = request["offset"], request["queue_revision"]
            # Each owner validates its own inventory limit. Album owners can
            # expose 128 songs; finite owners still reject offsets at 32.
            if type(offset) is not int or not 0 <= offset < 128 or offset % 4:
                self._error(client, request_id, "invalid_program_offset")
            elif revision is not None and not _integer(revision, zero=True):
                self._error(client, request_id, "invalid_queue_revision")
            elif self._programs is None:
                self._error(client, request_id, "program_catalog_required")
            else:
                try:
                    page = self._programs(offset, revision)
                except QueueError as error:
                    self._error(client, request_id, error.code)
                else:
                    self._reply(client, request_id, "programs", **page)
        elif operation == "sources":
            offset, revision = request["offset"], request["source_revision"]
            if type(offset) is not int or not 0 <= offset < 32 or offset % 4:
                self._error(client, request_id, "invalid_source_offset")
            elif revision is not None and not _integer(revision, zero=True):
                self._error(client, request_id, "invalid_source_revision")
            elif self._sources is None:
                self._error(client, request_id, "source_catalog_required")
            else:
                try:
                    page = self._sources(offset, revision)
                except QueueError as error:
                    self._error(client, request_id, error.code)
                else:
                    self._reply(client, request_id, "sources", **page)
        elif operation == "claim":
            if self._holder is not None and self._holder is not client:
                self._error(client, request_id, "writer_busy")
                return
            if self._holder is None:
                if self._lease == MAX_SAFE_INT:
                    self._error(client, request_id, "lease_exhausted")
                    return
                self._lease += 1
                self._holder = client
            self._expires = now + self.lease_seconds
            self._reply(client, request_id, "claimed", lease=self._lease,
                        lease_seconds=self.lease_seconds,
                        next_seq=self._next_sequence(self._state()), cursor=self._cursor,
                        pending_commands=len(self._commands),
                        admission=self._admission_state(now))
        elif operation in {"heartbeat", "release", "command"}:
            if not self._lease_valid(client, request["lease"]):
                self._error(client, request_id, "lease_invalid")
                return
            if operation == "heartbeat":
                self._expires = now + self.lease_seconds
                self._reply(client, request_id, "renewed", lease=self._lease,
                            lease_seconds=self.lease_seconds)
            elif operation == "release":
                self._holder = None
                self._reply(client, request_id, "released", lease=self._lease)
            else:
                command = request["command"]
                if (not isinstance(command, dict) or not _integer(command.get("seq"))
                        or not isinstance(command.get("command"), str)):
                    self._error(client, request_id, "invalid_request")
                    return
                if self._state()["done"]:
                    self._error(client, request_id, "session_ended")
                    return
                if len(self._commands) >= MAX_PENDING_COMMANDS:
                    self._error(client, request_id, "command_backpressure")
                    return
                # Ownership is accepted here, before response delivery. Neither
                # a lost reply nor a lost lease retracts an admitted operation.
                self._commands.append(command)
                self._reply(client, request_id, "queued", seq=command["seq"])
        elif operation == "result":
            sequence = request["seq"]
            if not _integer(sequence):
                self._error(client, request_id, "invalid_request")
                return
            result = self._result(sequence)
            if result is None:
                pending = next((command for command in self._commands
                                if command["seq"] == sequence), None)
                if pending is not None:
                    result = {"event": "queued", "seq": sequence,
                              "command": pending["command"]}
            if result is None:
                self._error(client, request_id, "result_unavailable")
            else:
                self._reply(client, request_id, "result", result=result)
        elif operation == "subscribe":
            after = request["after"]
            if not _integer(after, zero=True) or after > self._cursor:
                self._error(client, request_id, "invalid_cursor")
            elif after < self.oldest_cursor - 1:
                self._error(client, request_id, "event_history_unavailable")
            else:
                if self._reply(client, request_id, "subscribed", after=after,
                               cursor=self._cursor, oldest_cursor=self.oldest_cursor):
                    client.next_cursor = after + 1
                    client.subscription_id = request_id

    def _receive(self, client, now):
        # At most one JSON decode per client per checkpoint. Pipelining does
        # not multiply owner work or monopolize the other seven clients.
        if b"\n" not in client.incoming:
            try:
                data = client.socket.recv(MAX_INPUT_BYTES - len(client.incoming))
            except BlockingIOError:
                return
            except OSError:
                self._drop(client)
                return
            if not data:
                self._drop(client)
                return
            client.incoming.extend(data)
        line, separator, tail = client.incoming.partition(b"\n")
        if not separator:
            if len(client.incoming) >= MAX_INPUT_BYTES:
                self._drop(client)
            return
        client.incoming = bytearray(tail)
        try:
            request = _decode(line)
        except (UnicodeError, ValueError, RecursionError):
            self._drop(client)
            return
        self._request(client, request, now)

    def _replay(self, client):
        if client.next_cursor is None or client.closing:
            return
        if client.next_cursor < self.oldest_cursor:
            # Report a gap explicitly; never pretend omitted events were seen.
            client.next_cursor = None
            client.closing = True
            self._error(client, client.subscription_id, "event_history_unavailable")
            return
        offset = client.next_cursor - self.oldest_cursor
        for row in list(self._history)[offset:offset + MAX_REPLAY_PER_SERVICE]:
            if not self._queue(client, row[1]):
                return
            client.next_cursor = row[0] + 1

    def _send(self, client):
        remaining = MAX_WRITE_BYTES
        # A byte budget alone allows thousands of tiny sends. Also cap calls.
        for _ in range(8):
            if not client.outgoing or not remaining:
                break
            data = client.outgoing[0]
            try:
                written = client.socket.send(data[:remaining])
            except BlockingIOError:
                break
            except OSError:
                self._drop(client)
                return
            if not written:
                self._drop(client)
                return
            client.output_bytes -= written
            remaining -= written
            if written == len(data):
                client.outgoing.popleft()
            else:
                client.outgoing[0] = data[written:]
        if client.closing and not client.outgoing:
            self._drop(client)

    def _defer_admission(self, error, now):
        reason = _TRANSIENT_ACCEPT_ERRORS.get(error.errno)
        if reason is None:
            raise error
        self._admission_failures = min(MAX_SAFE_INT, self._admission_failures + 1)
        self._last_admission_error = reason
        self._accept_after = now + ACCEPT_RETRY_SECONDS

    def _accept_clients(self, now):
        if now < self._accept_after:
            return
        for _ in range(MAX_ACCEPTS_PER_SERVICE):
            try:
                endpoint, _ = self._listener.accept()
            except BlockingIOError:
                break
            except OSError as error:
                self._defer_admission(error, now)
                break
            try:
                endpoint.setblocking(False)
            except OSError as error:
                # This descriptor has not entered the admitted client set.
                # Retire it even when the setup error is fatal to the owner.
                endpoint.close()
                self._defer_admission(error, now)
                break
            if len(self._clients) >= MAX_CLIENTS:
                endpoint.close()
            else:
                self._clients.append(_Client(endpoint))

    def service(self):
        """One bounded nonblocking pass; untrusted peers cannot stall playback."""
        if self._closed:
            return
        now = self._now()
        self._expire(now)
        self._accept_clients(now)
        for client in tuple(self._clients):
            if not client.closing:
                self._receive(client, now)
            if client in self._clients:
                self._replay(client)
            if client in self._clients:
                self._send(client)

    def read(self):
        """Return one previously admitted command, or None; never Session EOF."""
        return self._commands.popleft() if self._commands else None

    def emit(self, record):
        """Retain an immutable bounded event, without callbacks or socket I/O."""
        if self._closed:
            return
        try:
            if not isinstance(record, dict):
                raise ValueError("invalid event")
            qualified = {"schema": SESSION_SCHEMA, **record}
            if qualified["schema"] != SESSION_SCHEMA or len(_encode(qualified)) > MAX_RECORD_BYTES:
                raise ValueError("invalid event")
            cursor = self._cursor + 1
            if cursor > MAX_SAFE_INT:
                raise ValueError("cursor exhausted")
            data = _encode({"schema": SCHEMA, "event": "session_event",
                            "session": self.incarnation, "cursor": cursor, "record": qualified})
        except (TypeError, ValueError, RecursionError):
            raise SocketControlError("control_event_limit") from None
        self._cursor = cursor
        self._history.append((cursor, data))
        self._history_bytes += len(data)
        while (len(self._history) > MAX_HISTORY_EVENTS
               or self._history_bytes > MAX_HISTORY_BYTES):
            self._history_bytes -= len(self._history.popleft()[1])

    def _has_replay(self, client):
        return client.next_cursor is not None and client.next_cursor <= self._cursor

    def _wait(self, timeout, *, commands=True):
        if self._closed or (commands and self._commands):
            return
        if any(b"\n" in client.incoming or self._has_replay(client)
               for client in self._clients):
            return
        retry_in = max(0.0, self._accept_after - self._now())
        # A queued connection keeps the listener readable during EMFILE or
        # memory pressure. Do not let that readiness spin the idle owner while
        # admission is backing off; existing clients remain selectable.
        readers = ([] if retry_in else [self._listener]) + [
            client.socket for client in self._clients if not client.closing]
        if retry_in:
            timeout = min(timeout, retry_in)
        writers = [client.socket for client in self._clients if client.outgoing]
        select.select(readers, writers, [], timeout)

    def wait(self):
        """Idle for at most 50ms; expiry and signals remain checkpoint bounded."""
        self._wait(WAIT_SECONDS)

    def drain(self, timeout=1.0):
        """Flush queued replies AND retained subscription tails until a deadline.

        Delivery is best effort, never receiver STOP proof. Return False when a
        slow subscriber still has output at the deadline. The caller closes the
        adapter afterwards, preserving the Session's independent exit status.
        """
        if (type(timeout) not in (int, float) or not 0 <= timeout <= 60
                or not math.isfinite(timeout)):
            raise SocketControlError("invalid_drain_timeout")
        deadline = time.monotonic() + timeout
        while not self._closed:
            self.service()
            if not any(client.outgoing or self._has_replay(client) for client in self._clients):
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self._wait(min(WAIT_SECONDS, remaining), commands=False)
        return True

    def close(self):
        """Close descriptors exactly once; retain the path as an incarnation fence."""
        if self._closed:
            return
        self._closed = True
        for client in tuple(self._clients):
            self._drop(client)
        if self._listener is not None:
            self._listener.close()
            self._listener = None
        self._commands.clear()
