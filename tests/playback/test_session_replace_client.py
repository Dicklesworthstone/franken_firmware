"""Prepared replacement uses the client's existing lease and retry protocol.

Scripted peers verify controller framing, deadlines and terminal observations;
owner and process tests separately establish actual STOP and START behavior.
"""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session_client as client
from test_session_client import Peer, simulated


class ReplaceProgramClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=8, **options)

    def test_default_request_normalizes_local_path_and_selects_paused_replacement(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make() as controller:
            receipt = controller.replace_program(Path("media/new song.wav"), wait=False)
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"seq": 9, "command": "replace_program",
                                "path": str(Path("media/new song.wav").absolute()),
                                "decode": False, "play": False})
        self.assertEqual((receipt["event"], receipt["seq"], receipt["session"]),
                         ("queued", 9, "session_a"))
        self.assertEqual(sum(row["op"] == "claim" for row in peer.requests), 1)
        self.assertEqual(sum(row["op"] == "release" for row in peer.requests), 1)
        self.assertTrue(peer.closed)

    def test_invalid_paths_and_nonboolean_options_never_connect(self):
        cases = ({"path": b"file.wav"}, {"path": ""},
                 {"path": "https://example.invalid/media"}, {"path": "bad\x00path"},
                 {"path": "a" * 1025}, {"path": "é" * 600}, {"path": "\ud800"},
                 {"decode": 1}, {"decode": None}, {"play": 1},
                 {"play": "true"}, {"play": None})
        for fields in cases:
            peer = Peer()
            with self.subTest(fields=fields), simulated(peer), self.assertRaisesRegex(
                    client.ClientError, "invalid_program_replacement"):
                self.make().replace_program(**{"path": "new.wav", **fields})
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)

    def test_explicit_retry_requires_session_and_retired_incarnation_is_not_mutated(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().replace_program("new.wav", seq=7)
        self.assertEqual(peer.connections, 0)
        peer = Peer(incarnation="new_owner")
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_mismatch"):
            self.make(expected_session="retired_owner").replace_program("new.wav", seq=7)
        self.assertEqual([row["op"] for row in peer.requests], ["hello"])

    def test_wait_renews_lease_and_returns_only_observed_terminal_replacement(self):
        for play in (False, True):
            def handler(peer, request):
                if request["op"] != "command":
                    return False
                seq = request["command"]["seq"]
                peer.reply(request, "queued", seq=seq)
                peer.event("accepted", seq=seq, command="replace_program")
                if play:
                    peer.scheduled.append((104.0, lambda: peer.event(
                        "started", seq=seq, command="replace_program", state="playing")))
                peer.scheduled.append((104.5, lambda: peer.event(
                    "completed", seq=seq, command="replace_program",
                    state="playing" if play else "paused", effect="program_replaced",
                    stop_confirmed=True, imported_tracks=[2, 3], imported_entries=[8, 9],
                    source_program=3, imported_frames=480017, queue_revision=7)))
                return True

            peer = Peer(handler, next_seq=9)
            with self.subTest(play=play), simulated(peer) as clock, self.make() as controller:
                receipt = controller.replace_program("new.flac", decode=True, play=play)
                self.assertEqual(clock.now, 104.5)
            self.assertEqual((receipt["event"], receipt["effect"], receipt["state"]),
                             ("completed", "program_replaced", "playing" if play else "paused"))
            self.assertEqual(receipt["imported_entries"], [8, 9])
            self.assertEqual(receipt["source_program"], 3)
            self.assertTrue(receipt["stop_confirmed"])
            self.assertIn("heartbeat", [row["op"] for row in peer.requests])
            self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)

    def test_retry_preserves_entire_payload_and_changed_play_intent_conflicts(self):
        seen = set()

        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("completed", seq=seq, command="replace_program", state="paused",
                       effect="program_replaced", replayed=seq in seen)
            seen.add(seq)
            peer.next_seq = max(peer.next_seq, seq + 1)
            return True

        peer = Peer(handler, next_seq=9)
        with simulated(peer), self.make() as controller:
            first = controller.replace_program("new.wav")
            replay = controller.replace_program("new.wav", seq=first["seq"])
            with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                controller.replace_program("new.wav", play=True, seq=first["seq"])
        self.assertFalse(first["replayed"])
        self.assertTrue(replay["replayed"])
        sent = [row["command"] for row in peer.requests if row["op"] == "command"]
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0], sent[1])

    def test_lost_command_outcome_keeps_identity_without_automatic_resubmission(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            peer.eof = True
            return True

        peer = Peer(handler, next_seq=9)
        with simulated(peer), self.make() as controller:
            with self.assertRaises(client.OutcomeUnknown) as caught:
                controller.replace_program("new.wav", play=True)
        self.assertEqual((caught.exception.session, caught.exception.seq), ("session_a", 9))
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)
        self.assertEqual(peer.connections, 1)

    def test_cli_forwards_decode_play_and_explicit_retry_and_closes_before_output(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            peer.reply(request, "queued", seq=request["command"]["seq"])
            return True

        peer, test = Peer(handler, next_seq=20), self

        class Output(io.StringIO):
            def write(self, value):
                test.assertTrue(peer.closed)
                return super().write(value)

        output = Output()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                "replace-program", "new.flac", "--decode", "--play",
                                "--seq", "12", "--no-wait"])
            self.assertEqual(clock.now, 100)
        receipt = json.loads(output.getvalue())
        self.assertEqual((code, receipt["event"], receipt["seq"]), (0, "queued", 12))
        self.assertNotIn("stop_confirmed", receipt)
        self.assertEqual(next(row["command"] for row in peer.requests if row["op"] == "command"),
                         {"seq": 12, "command": "replace_program",
                          "path": str(Path("new.flac").absolute()), "decode": True, "play": True})

    def test_cli_preserves_completed_refused_and_unknown_outcomes(self):
        for outcome, code, event in (("complete", 0, "completed"),
                                     ("refuse", 2, "rejected"), ("lost", 3, "outcome_unknown"),
                                     ("accepted_only", 3, "outcome_unknown")):
            def handler(peer, request):
                if request["op"] != "command":
                    return False
                seq = request["command"]["seq"]
                if outcome == "lost":
                    peer.eof = True
                    return True
                peer.reply(request, "queued", seq=seq)
                peer.event("accepted", seq=seq, command="replace_program")
                if outcome == "complete":
                    peer.event("completed", seq=seq, command="replace_program",
                               state="paused", effect="program_replaced", stop_confirmed=True)
                elif outcome == "refuse":
                    peer.event("rejected", seq=seq, command="replace_program", reason="stop_unconfirmed")
                return True

            peer, output = Peer(handler), io.StringIO()
            with self.subTest(outcome=outcome), simulated(peer), mock.patch.object(sys, "stdout", output):
                observed = client.main(["--socket", "/unused/control.sock", "--timeout", "1",
                                        "replace-program", "new.wav"])
            receipt = json.loads(output.getvalue())
            self.assertEqual((observed, receipt["event"], receipt["seq"]), (code, event, 1))
            if outcome == "accepted_only":
                self.assertEqual(receipt["reason"], "timeout")
            self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)
            self.assertTrue(peer.closed)

    def test_cli_has_no_excerpt_or_append_options(self):
        for option in ("--after", "--frames", "--start-frame"):
            peer = Peer()
            with self.subTest(option=option), simulated(peer), mock.patch.object(
                    sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as caught:
                client.main(["--socket", "/unused/control.sock", "replace-program",
                             "new.wav", option, "1"])
            self.assertEqual(caught.exception.code, 2)
            self.assertEqual(peer.connections, 0)


if __name__ == "__main__":
    unittest.main()
