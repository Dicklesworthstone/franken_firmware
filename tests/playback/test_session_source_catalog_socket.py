"""Source reads use the real owner and wire encoder without OS socket access.

The protocol harness does not stand in for real Unix socket lifecycle coverage.
No source read here can claim a writer or enter the playback command FIFO.
"""
from collections import deque
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
from session_socket import _Client, SocketControl, SocketControlError, MAX_RESPONSE_BYTES
from test_session_import_async import Input, Output, Signals


class SourceRequestTests(unittest.TestCase):
    def setUp(self):
        self.owner = session.Session(
            "no-renderer", "/private/owner",
            tuple(session.Track(Path(f"/private/source-{i}.wav"), 0, 1000000) for i in range(32)),
            {"members": 1, "profiles": ["prepared"]}, Input(), Output(), Signals())
        self.control = object.__new__(SocketControl)
        self.control.incarnation = "source_owner"
        self.control._sources = self.owner.source_page
        self.control._holder = object()
        self.control._lease = 7
        self.control._cursor = 19
        self.control._commands = deque([{"seq": 41, "command": "pause"}])
        self.peer = _Client(socket=None)
        self.control._clients = [self.peer]

    def request(self, **fields):
        request = {"op": "sources", "id": 1, "session": "source_owner",
                   "offset": 0, "source_revision": None, **fields}
        self.control._request(self.peer, request, 0.0)
        data = self.peer.outgoing.pop()
        self.peer.output_bytes -= len(data)
        return json.loads(data), len(data)

    def test_readers_can_enumerate_maximum_inventory_while_writer_has_pending_work(self):
        holder = self.control._holder
        commands = list(self.control._commands)
        programs = []
        for offset in range(0, 32, 4):
            reply, size = self.request(offset=offset, source_revision=None if not offset else 32)
            self.assertEqual((reply["event"], reply["session"], reply["source_revision"]),
                             ("sources", "source_owner", 32))
            self.assertEqual(reply["next_offset"], offset + 4 if offset < 28 else None)
            self.assertLessEqual(size, min(MAX_RESPONSE_BYTES, 4096))
            programs.extend(reply["source_programs"])
        self.assertEqual([row["source_program"] for row in programs], list(range(1, 33)))
        self.assertEqual([row["tracks"] for row in programs], [[i] for i in range(32)])
        self.assertIs(self.control._holder, holder)
        self.assertEqual((self.control._lease, self.control._cursor), (7, 19))
        self.assertEqual(list(self.control._commands), commands)
        self.assertEqual((self.owner.sequence, self.owner.command_count, self.owner.attempt), (0, 0, 0))
        self.assertNotIn("/private", json.dumps(programs))

    def test_clear_between_pages_keeps_inventory_and_revision_valid(self):
        first, _ = self.request()
        self.owner.queue.commit(self.owner.queue.prepare({"command": "clear_queue"}))
        second, _ = self.request(offset=4, source_revision=first["source_revision"])
        self.assertEqual((second["event"], second["source_revision"]), ("sources", 32))
        self.assertEqual(second["source_programs"][0]["source_program"], 5)
        self.assertEqual(self.owner.program_page()["programs"], [])

    def test_invalid_types_missing_revision_and_stale_revision_are_wire_refusals(self):
        cases = [
            ({"offset": True}, "invalid_source_offset"),
            ({"offset": -4}, "invalid_source_offset"),
            ({"offset": 1}, "invalid_source_offset"),
            ({"offset": 32}, "invalid_source_offset"),
            ({"source_revision": False}, "invalid_source_revision"),
            ({"source_revision": -1}, "invalid_source_revision"),
            ({"source_revision": "32"}, "invalid_source_revision"),
            ({"offset": 4}, "source_revision_required"),
            ({"offset": 4, "source_revision": 31}, "source_revision_mismatch")]
        for fields, reason in cases:
            with self.subTest(fields=fields):
                reply, size = self.request(**fields)
                self.assertEqual((reply["event"], reply["reason"]), ("error", reason))
                self.assertLess(size, 512)
        self.assertEqual(self.owner.sequence, 0)

    def test_incarnation_and_exact_request_shape_are_checked_before_callback(self):
        callback = mock.Mock(side_effect=AssertionError("invalid read invoked source callback"))
        self.control._sources = callback
        for fields, reason in (({"session": "retired_owner"}, "session_mismatch"),
                               ({"lease": 7}, "invalid_request")):
            reply, _ = self.request(**fields)
            self.assertEqual(reply["reason"], reason)
        callback.assert_not_called()
        self.control._sources = None
        reply, _ = self.request()
        self.assertEqual(reply["reason"], "source_catalog_required")

    def test_noncallable_source_callback_is_rejected_before_socket_creation(self):
        with mock.patch("session_socket.socket.socket") as create:
            with self.assertRaisesRegex(SocketControlError, "invalid_control_configuration"):
                SocketControl("unused.sock", snapshot=lambda: {}, result=lambda seq: None, sources=True)
            create.assert_not_called()


if __name__ == "__main__":
    unittest.main()
