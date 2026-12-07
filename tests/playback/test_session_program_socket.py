"""Real Unix socket reads for bounded, revision-fenced logical program pages.

These checks never start a renderer or contact a network device.
"""
import json
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
from session_queue import PlaybackQueue
from session_socket import SocketControl, SocketControlError, MAX_RESPONSE_BYTES


class _Idle:
    def read(self):
        return None

    def wait(self):
        pass

    def check(self):
        pass

    def service(self):
        pass

    def emit(self, _record):
        pass


class ProgramSocketTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ffw-prog-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.owner = self.make_owner(7)
        self.control = SocketControl(
            self.directory / "control.sock", snapshot=lambda: self.owner.snapshot(),
            result=lambda seq: self.owner._result(seq),
            programs=lambda offset, revision: self.owner.program_page(offset, revision),
            incarnation="program_owner")
        self.addCleanup(self.control.close)
        self.peer = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.peer.close)
        self.peer.connect(str(self.control.path))
        self.peer.setblocking(False)
        self.request_id = 0
        self.incoming = bytearray()

    def make_owner(self, count):
        tracks = tuple(session.Track(self.directory / f"source-{index}.wav", 0, 1000)
                       for index in range(count))
        inert = _Idle()
        return session.Session("no-renderer", self.directory, tracks,
                               {"members": 1, "profiles": ["prepared"]}, inert, inert, inert,
                               play=mock.Mock(side_effect=AssertionError("unexpected audio start")))

    def request(self, op, **fields):
        self.request_id += 1
        request = {"op": op, "id": self.request_id, "session": "program_owner", **fields}
        self.peer.sendall((json.dumps(request) + "\n").encode())
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            self.control.service()
            try:
                data = self.peer.recv(32 * 1024)
            except BlockingIOError:
                data = None
            if data == b"":
                self.fail("control peer disconnected")
            if data:
                self.incoming.extend(data)
            line, separator, tail = self.incoming.partition(b"\n")
            if separator:
                self.incoming = bytearray(tail)
                result = json.loads(line)
                self.assertEqual(result["id"], self.request_id)
                return result, len(line) + 1
            time.sleep(0.001)
        self.fail("timed out reading program page")

    def test_program_pages_are_read_only_and_return_one_revision(self):
        first, _ = self.request("programs", offset=0, queue_revision=None)
        second, _ = self.request("programs", offset=4, queue_revision=first["queue_revision"])
        self.assertEqual((first["event"], first["queue_revision"], first["next_offset"]),
                         ("programs", 0, 4))
        self.assertEqual(second["next_offset"], None)
        self.assertEqual([row["program"] for row in first["programs"] + second["programs"]],
                         list(range(1, 8)))
        self.assertEqual((self.owner.sequence, self.owner.command_count, self.control.cursor), (0, 0, 0))
        self.assertIsNone(self.control.read())

    def test_revision_change_refuses_old_page_without_stopping_owner(self):
        first, _ = self.request("programs", offset=0, queue_revision=None)
        self.owner.queue.commit(self.owner.queue.prepare({"command": "select", "entry": 5}))
        stale, _ = self.request("programs", offset=4, queue_revision=first["queue_revision"])
        self.assertEqual((stale["event"], stale["reason"]), ("error", "queue_revision_mismatch"))
        state, _ = self.request("state")
        self.assertFalse(state["state"]["done"])
        self.assertEqual(state["state"]["entry"], 5)
        fresh, _ = self.request("programs", offset=0, queue_revision=None)
        self.assertEqual((fresh["queue_revision"], fresh["current_program"]), (1, 5))

    def test_invalid_offset_and_revision_are_bounded_protocol_errors(self):
        for offset in (True, -4, 1, 32, []):
            with self.subTest(offset=offset):
                reply, _ = self.request("programs", offset=offset, queue_revision=None)
                self.assertEqual(reply["reason"], "invalid_program_offset")
        for revision in (True, -1, "0", []):
            with self.subTest(revision=revision):
                reply, _ = self.request("programs", offset=0, queue_revision=revision)
                self.assertEqual(reply["reason"], "invalid_queue_revision")
        reply, _ = self.request("programs", offset=0, queue_revision=0)
        self.assertEqual(reply["event"], "programs")
        self.assertFalse(self.owner.done)

    def test_maximum_source_inventory_and_entry_ids_fit_response_budget(self):
        self.owner = self.make_owner(32)
        state = self.owner.queue.export_state()
        first_id = (1 << 53) - 32
        for index, row in enumerate(state["entries"]):
            row["entry"] = first_id + index
        state["current_entry"] = first_id
        state["next_entry"] = (1 << 53)
        self.owner.queue = PlaybackQueue.restore_state(state, track_count=32)
        all_rows = []
        for offset in range(0, 32, 4):
            reply, size = self.request("programs", offset=offset, queue_revision=0)
            self.assertLessEqual(size, MAX_RESPONSE_BYTES)
            self.assertLessEqual(size, 4096)
            all_rows.extend(reply["programs"])
        self.assertEqual(len(all_rows), 32)
        self.assertEqual(all_rows[-1]["program"], (1 << 53) - 1)
        self.assertEqual(self.control.cursor, 0)

    def test_noncallable_program_callback_fails_before_creating_socket(self):
        with self.assertRaisesRegex(SocketControlError, "invalid_control_configuration"):
            SocketControl(self.directory / "invalid.sock", snapshot=lambda: {},
                          result=lambda seq: None, programs=True)
        self.assertFalse((self.directory / "invalid.sock").exists())


class ProgramRequestTests(unittest.TestCase):
    """Exercise owner callbacks and actual wire encoding without OS sockets."""

    def setUp(self):
        from session_socket import _Client
        inert = _Idle()
        self.owner = session.Session(
            "no-renderer", "unused",
            tuple(session.Track(Path(f"source-{index}.wav"), 0, 1000) for index in range(32)),
            {"members": 1, "profiles": ["prepared"]}, inert, inert, inert)
        self.control = object.__new__(SocketControl)
        self.control.incarnation = "program_owner"
        self.control._programs = self.owner.program_page
        self.peer = _Client(socket=None)
        self.control._clients = [self.peer]

    def request(self, *, offset=0, revision=None):
        self.control._request(self.peer, {"op": "programs", "id": 1, "session": "program_owner",
                                         "offset": offset, "queue_revision": revision}, 0.0)
        data = self.peer.outgoing.pop()
        self.peer.output_bytes -= len(data)
        return json.loads(data), len(data)

    def test_real_owner_callback_and_serialized_page_need_no_playback_command(self):
        result, size = self.request()
        self.assertEqual((result["event"], result["queue_revision"], result["next_offset"]),
                         ("programs", 0, 4))
        self.assertEqual([row["program"] for row in result["programs"]], [1, 2, 3, 4])
        self.assertLess(size, 4096)
        self.assertEqual((self.owner.sequence, self.owner.command_count, self.owner.attempt), (0, 0, 0))
        self.assertFalse(self.owner.done)

    def test_revision_fencing_and_strict_offset_types_use_wire_errors(self):
        self.owner.queue.commit(self.owner.queue.prepare({"command": "select", "entry": 9}))
        for fields, reason in (({"revision": 0}, "queue_revision_mismatch"),
                               ({"offset": 4}, "program_revision_required"),
                               ({"revision": False}, "invalid_queue_revision"),
                               ({"offset": True}, "invalid_program_offset"),
                               ({"offset": 32}, "invalid_program_offset")):
            with self.subTest(fields=fields):
                result, size = self.request(**fields)
                self.assertEqual((result["event"], result["reason"]), ("error", reason))
                self.assertLess(size, 512)
        result, _ = self.request(offset=4, revision=1)
        self.assertEqual((result["event"], result["current_program"]), ("programs", 9))

    def test_largest_ids_fit_wire_limit_in_every_page(self):
        state = self.owner.queue.export_state()
        first = (1 << 53) - 32
        for index, entry in enumerate(state["entries"]):
            entry["entry"] = first + index
        state["current_entry"], state["next_entry"] = first, 1 << 53
        self.owner.queue = PlaybackQueue.restore_state(state, track_count=32)
        ids = []
        for offset in range(0, 32, 4):
            result, size = self.request(offset=offset, revision=0)
            self.assertLess(size, 4096)
            ids.extend(row["program"] for row in result["programs"])
        self.assertEqual(ids, list(range(first, 1 << 53)))

    def test_noncallable_callback_is_rejected_before_any_socket_operation(self):
        with mock.patch("session_socket.socket.socket") as create:
            with self.assertRaisesRegex(SocketControlError, "invalid_control_configuration"):
                SocketControl("unused.sock", snapshot=lambda: {}, result=lambda seq: None, programs=True)
            create.assert_not_called()


if __name__ == "__main__":
    unittest.main()
