"""Captured audio uses the attached client's existing authority and retry rules."""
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
from test_session_rtp_control import metadata


class RtpClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=3, **options)

    def test_capture_import_keeps_negotiated_format_and_owner_sequence(self):
        peer = Peer(next_seq=7)
        with simulated(peer), self.make() as owner:
            result = owner.import_rtp(Path("capture.rtpdump"), rate=44100,
                                      payload_type=10, after=2, wait=False)
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"command": "import_rtp", "seq": 7,
                                "path": str(Path("capture.rtpdump").absolute()),
                                "rate": 44100, "payload_type": 10, "after": 2})
        self.assertEqual((result["event"], result["seq"], result["session"]),
                         ("queued", 7, "session_a"))
        self.assertTrue(peer.closed)

    def test_invalid_source_never_connects_or_claims_authority(self):
        for extra in ({"path": b"capture"}, {"path": ""}, {"path": "a" * 1025},
                      {"path": "rtp://127.0.0.1/live"}, {"path": "bad\x00path"},
                      {"rate": True}, {"rate": 96000}, {"payload_type": True},
                      {"payload_type": 10}, {"payload_type": 128}, {"after": 0}):
            peer = Peer()
            with self.subTest(extra=extra), simulated(peer), self.assertRaisesRegex(
                    client.ClientError, "invalid_rtp_import"):
                self.make().import_rtp(**{"path": "capture.rtpdump", "rate": 48000,
                                          "payload_type": 97, **extra})
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)

    def test_deliberate_retry_requires_original_session(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().import_rtp("capture.rtpdump", rate=48000, payload_type=97, seq=3)
        self.assertEqual(peer.connections, 0)

    def test_complete_capture_result_can_be_reconciled_without_a_writer_lease(self):
        def respond(peer, request):
            if request["op"] != "result":
                return False
            peer.reply(request, "result", result={
                "event": "completed", "command": "import_rtp", "seq": request["seq"],
                "imported_frames": 257, "rtp": metadata()})
            return True

        peer = Peer(respond, next_seq=8)
        with simulated(peer), self.make(expected_session="session_a") as owner:
            receipt = owner.result(7)
        self.assertEqual(receipt["rtp"], metadata())
        self.assertEqual((receipt["command"], receipt["seq"]), ("import_rtp", 7))
        self.assertEqual([row["op"] for row in peer.requests], ["hello", "result"])

    def test_cli_releases_writer_before_printing_admission(self):
        peer = Peer(next_seq=12)
        test = self

        class Output(io.StringIO):
            def write(self, value):
                test.assertTrue(peer.closed)
                return super().write(value)

        output = Output()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            result = client.main(["--socket", "/unused/control.sock", "import-rtp", "capture.rtpdump",
                                  "--rate", "44100", "--payload-type", "10", "--no-wait"])
        self.assertEqual(result, 0)
        self.assertEqual(json.loads(output.getvalue())["seq"], 12)
        command = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(command["command"], "import_rtp")
        self.assertNotIn("frames", command)
        self.assertNotIn("decode", command)


if __name__ == "__main__":
    unittest.main()
