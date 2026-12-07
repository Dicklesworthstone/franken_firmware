"""Inject listener resource failures at the local control syscall boundary.

The socket methods below are deterministic failure fixtures. These tests run
the production admission, lease, FIFO, response and wait code; they do not
claim Unix-socket interoperability or physical playback qualification.
"""
from collections import deque
import errno
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_socket as control


class Endpoint:
    def __init__(self, *, setup_error=None):
        self.input = bytearray()
        self.output = bytearray()
        self.closed = False
        self.setup_error = setup_error

    def setblocking(self, _blocking):
        if self.setup_error is not None:
            raise self.setup_error

    def recv(self, size):
        if not self.input:
            raise BlockingIOError(errno.EAGAIN, "not ready")
        data = bytes(self.input[:size])
        del self.input[:size]
        return data

    def send(self, data):
        self.output.extend(data)
        return len(data)

    def close(self):
        self.closed = True


class AdmissionFailureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.clock = [100.0]
        self.state = {"sequence": 0, "done": False, "state": "playing"}
        self.accepts = deque()
        self.listener = mock.Mock()
        self.listener.accept.side_effect = self.accept
        with mock.patch.object(control.socket, "socket", return_value=self.listener), \
                mock.patch.object(control.os, "chmod"):
            self.owner = control.SocketControl(
                self.directory / "control.sock", snapshot=lambda: dict(self.state),
                result=lambda _sequence: None, clock=lambda: self.clock[0],
                incarnation="admission-test")
        self.addCleanup(self.owner.close)
        self.endpoint = Endpoint()
        self.accepts.append(self.endpoint)
        self.owner.service()
        self.client = self.owner._clients[0]
        self.request_id = 0

    def accept(self):
        if not self.accepts:
            raise BlockingIOError(errno.EAGAIN, "not ready")
        outcome = self.accepts.popleft()
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome, None

    def request(self, operation, **fields):
        self.request_id += 1
        row = {"op": operation, "id": self.request_id, **fields}
        if operation != "hello":
            row["session"] = self.owner.incarnation
        self.endpoint.input.extend((json.dumps(row) + "\n").encode())
        self.owner.service()
        responses = [json.loads(line) for line in self.endpoint.output.splitlines()]
        self.endpoint.output.clear()
        return next(row for row in responses if row.get("id") == self.request_id)

    def test_each_transient_failure_preserves_existing_writer_and_commands(self):
        cases = (
            (errno.EMFILE, "process_descriptor_limit"),
            (errno.ENFILE, "system_descriptor_limit"),
            (errno.ENOBUFS, "socket_buffer_pressure"),
            (errno.ENOMEM, "memory_pressure"),
            (errno.ECONNABORTED, "connection_aborted"),
            (errno.ECONNRESET, "connection_reset"),
            (errno.EINTR, "interrupted"),
        )
        lease = self.request("claim")["lease"]
        for index, (number, reason) in enumerate(cases, 1):
            with self.subTest(errno=number):
                self.clock[0] += 1
                self.accepts.append(OSError(number, "private listener detail"))
                status = self.request("state")
                self.assertEqual(status["state"], self.state)
                self.assertEqual(status["admission"], {
                    "failures": index, "last_error": reason, "retry_after_ms": 50})
                self.assertNotIn("private listener detail", json.dumps(status))
                self.assertIs(self.owner._holder, self.client)
                queued = self.request("command", lease=lease,
                                      command={"seq": index, "command": "pause"})
                self.assertEqual(queued["event"], "queued")
                self.assertEqual(self.owner.read(), {"seq": index, "command": "pause"})
                self.assertFalse(self.endpoint.closed)
                self.assertEqual(self.state["state"], "playing")

    def test_backoff_retries_once_after_deadline_and_preserves_failure_count(self):
        self.accepts.append(OSError(errno.EMFILE, "descriptor pressure"))
        self.owner.service()
        calls = self.listener.accept.call_count
        replacement = Endpoint()
        self.accepts.append(replacement)
        self.clock[0] += 0.025
        for _ in range(20):
            self.owner.service()
        self.assertEqual(self.listener.accept.call_count, calls)
        self.assertEqual(len(self.owner._clients), 1)
        self.clock[0] += 0.025
        self.owner.service()
        self.assertEqual(len(self.owner._clients), 2)
        self.assertIs(self.owner._clients[1].socket, replacement)
        status = self.request("hello")
        self.assertEqual(status["admission"], {
            "failures": 1, "last_error": "process_descriptor_limit", "retry_after_ms": 0})

    def test_idle_wait_excludes_readable_listener_only_until_retry(self):
        self.accepts.append(OSError(errno.ENOMEM, "pressure"))
        self.owner.service()
        self.clock[0] += 0.02
        with mock.patch.object(control.select, "select") as select_call:
            self.owner.wait()
        readers, writers, _, timeout = select_call.call_args.args
        self.assertEqual(readers, [self.endpoint])
        self.assertEqual(writers, [])
        self.assertAlmostEqual(timeout, 0.03)
        self.clock[0] += 0.03
        with mock.patch.object(control.select, "select") as select_call:
            self.owner.wait()
        self.assertIn(self.listener, select_call.call_args.args[0])
        self.assertEqual(select_call.call_args.args[-1], control.WAIT_SECONDS)

    def test_writer_expiry_and_reclaim_continue_while_admission_is_paused(self):
        lease = self.request("claim")["lease"]
        self.clock[0] += self.owner.lease_seconds
        self.accepts.append(OSError(errno.ENOBUFS, "pressure"))
        response = self.request("heartbeat", lease=lease)
        self.assertEqual(response["reason"], "lease_invalid")
        self.assertIsNone(self.owner._holder)
        claimed = self.request("claim")
        self.assertGreater(claimed["lease"], lease)
        self.assertEqual(claimed["admission"]["last_error"], "socket_buffer_pressure")

    def test_failed_endpoint_setup_closes_only_unadmitted_connection(self):
        failed = Endpoint(setup_error=OSError(errno.ENOMEM, "pressure"))
        self.accepts.append(failed)
        status = self.request("state")
        self.assertTrue(failed.closed)
        self.assertFalse(self.endpoint.closed)
        self.assertEqual(self.owner._clients, [self.client])
        self.assertEqual(status["admission"]["last_error"], "memory_pressure")

    def test_broken_listener_and_invalid_endpoint_are_not_hidden_as_pressure(self):
        for number in (errno.EBADF, errno.EINVAL, errno.ENOTSOCK):
            with self.subTest(errno=number):
                self.accepts.append(OSError(number, "broken listener"))
                with self.assertRaises(OSError) as caught:
                    self.owner.service()
                self.assertEqual(caught.exception.errno, number)
        failed = Endpoint(setup_error=OSError(errno.EBADF, "invalid endpoint"))
        self.accepts.append(failed)
        with self.assertRaises(OSError) as caught:
            self.owner.service()
        self.assertEqual(caught.exception.errno, errno.EBADF)
        self.assertTrue(failed.closed)
        self.assertFalse(self.endpoint.closed)

    def test_failure_counter_is_saturating_without_unbounded_event_history(self):
        self.owner._admission_failures = control.MAX_SAFE_INT
        self.accepts.append(OSError(errno.ENFILE, "pressure"))
        status = self.request("state")
        self.assertEqual(status["admission"]["failures"], control.MAX_SAFE_INT)
        self.assertEqual(self.owner.cursor, 0)
        self.assertFalse(self.owner._history)


if __name__ == "__main__":
    unittest.main()
