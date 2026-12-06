"""Whole-program commands retain the attached client's sequence and lease rules."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_client as client
from test_session_client import Peer, simulated


class ProgramClientTests(unittest.TestCase):
    def make(self, **kwargs):
        return client.SessionClient("/unused/control.sock", timeout=3, **kwargs)

    def test_complete_program_admission_has_no_range_and_keeps_owner_sequence(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make() as controller:
            result = controller.import_program(Path("media/new song.flac"),
                                               decode=True, after=4, wait=False)
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"seq": 9, "command": "import_program",
                                "path": str(Path("media/new song.flac").absolute()),
                                "decode": True, "after": 4})
        self.assertEqual((result["event"], result["seq"], result["session"]),
                         ("queued", 9, "session_a"))
        self.assertTrue(peer.closed)

    def test_invalid_program_request_never_connects_or_claims_a_writer(self):
        for extra in ({"path": b"file.wav"}, {"path": "https://example.invalid/media"},
                      {"path": "a" * 1025}, {"path": ""}, {"path": "bad\x00path"},
                      {"decode": 1}, {"after": True}, {"after": 0}):
            peer = Peer()
            with self.subTest(extra=extra), simulated(peer), self.assertRaisesRegex(
                    client.ClientError, "invalid_program_import"):
                self.make().import_program(**{"path": "new.wav", **extra})
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)

    def test_program_retry_requires_the_exact_owner_incarnation(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().import_program("new.wav", seq=7)
        self.assertEqual(peer.connections, 0)

    def test_terminal_receipt_contains_the_entire_admitted_program(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("accepted", seq=seq, command="import_program")
            peer.event("completed", seq=seq, command="import_program", state="playing",
                       effect="program_imported", imported_tracks=[1, 2], imported_entries=[3, 4],
                       imported_sources=2, imported_frames=480257, queue_revision=7)
            return True
        peer = Peer(handler)
        with simulated(peer), self.make() as controller:
            result = controller.import_program("new.wav")
        self.assertEqual(result["imported_entries"], [3, 4])
        self.assertEqual(result["imported_tracks"], [1, 2])
        self.assertEqual((result["event"], result["effect"], result["queue_revision"]),
                         ("completed", "program_imported", 7))
        self.assertEqual(len([row for row in peer.requests if row["op"] == "command"]), 1)

    def test_cli_submits_complete_file_and_closes_before_printing_admission(self):
        peer = Peer(next_seq=12)
        owner = self

        class CheckedOutput(io.StringIO):
            def write(self, text):
                owner.assertTrue(peer.closed)
                return super().write(text)

        output = CheckedOutput()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            status = client.main(["--socket", "/unused/control.sock", "import-program", "new.flac",
                                  "--decode", "--after", "2", "--no-wait"])
        record = json.loads(output.getvalue())
        self.assertEqual((status, record["event"], record["seq"]), (0, "queued", 12))
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"seq": 12, "command": "import_program",
                                "path": str(Path("new.flac").absolute()),
                                "decode": True, "after": 2})


if __name__ == "__main__":
    unittest.main()
