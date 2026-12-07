"""The nonterminal halt control uses the fenced command result lifecycle."""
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


class HaltClientTests(unittest.TestCase):
    def make(self, **kwargs):
        return client.SessionClient("/unused/control.sock", timeout=3, **kwargs)

    def test_halt_waits_for_confirmed_completion_and_sends_only_halt(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("accepted", seq=seq, command="halt")
            peer.scheduled.append((100.5, lambda: peer.event(
                "completed", seq=seq, command="halt", state="paused",
                effect="playback_halted", stop_confirmed=True, frame=0,
                program=7, program_frame=0)))
            return True

        peer = Peer(handler, next_seq=17)
        with simulated(peer) as clock, self.make() as controller:
            result = controller.halt()
            self.assertEqual(clock.now, 100.5)
            self.assertFalse(peer.closed)
        self.assertEqual(
            [row["command"] for row in peer.requests if row["op"] == "command"],
            [{"seq": 17, "command": "halt"}])
        self.assertEqual(
            (result["event"], result["command"], result["effect"], result["session"]),
            ("completed", "halt", "playback_halted", "session_a"))
        self.assertEqual((result["seq"], result["frame"], result["program_frame"]), (17, 0, 0))
        self.assertTrue(result["stop_confirmed"])
        self.assertTrue(peer.closed)

    def test_explicit_fenced_halt_retry_returns_retained_completion(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("completed", seq=seq, command="halt", state="paused",
                       effect="playback_halted", frame=0, program_frame=0, replayed=True)
            return True

        peer = Peer(handler, next_seq=20)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.halt(seq=12)
        self.assertEqual(
            [row["command"] for row in peer.requests if row["op"] == "command"],
            [{"seq": 12, "command": "halt"}])
        self.assertEqual((result["seq"], result["event"], result["replayed"]),
                         (12, "completed", True))
        self.assertTrue(all(row["session"] == "session_a"
                            for row in peer.requests if row["op"] != "hello"))

    def test_external_halt_retry_requires_incarnation_before_connecting(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().halt(seq=12)
        self.assertEqual(peer.connections, 0)
        self.assertFalse(peer.requests)

    def test_cli_no_wait_preserves_sequence_and_reports_only_admission(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            peer.reply(request, "queued", seq=request["command"]["seq"])
            return True

        peer = Peer(handler, next_seq=20)
        owner = self

        class Output(io.StringIO):
            def write(self, text):
                owner.assertTrue(peer.closed)
                return super().write(text)

        output = Output()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                "halt", "--seq", "12", "--no-wait"])
            self.assertEqual(clock.now, 100)
        result = json.loads(output.getvalue())
        self.assertEqual((code, result["event"], result["seq"], result["session"]),
                         (0, "queued", 12, "session_a"))
        self.assertNotIn("stop_confirmed", result)
        self.assertNotIn("effect", result)
        self.assertEqual(
            [row["command"] for row in peer.requests if row["op"] == "command"],
            [{"seq": 12, "command": "halt"}])
        self.assertEqual([row["op"] for row in peer.requests],
                         ["hello", "claim", "subscribe", "command", "release"])

    def test_cli_returns_exit_two_for_known_halt_rejection(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("accepted", seq=seq, command="halt")
            peer.event("rejected", seq=seq, command="halt", reason="stop_unconfirmed")
            return True

        peer, output = Peer(handler), io.StringIO()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "halt"])
        result = json.loads(output.getvalue())
        self.assertEqual((code, result["event"], result["reason"]),
                         (2, "rejected", "stop_unconfirmed"))
        self.assertEqual((result["command"], result["seq"], result["session"]),
                         ("halt", 1, "session_a"))
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)
        self.assertTrue(peer.closed)


if __name__ == "__main__":
    unittest.main()
