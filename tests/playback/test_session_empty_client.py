"""Empty queue reads and STOP-fenced clear commands through the real client."""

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
from test_session_program_navigation_client import page, rows


def empty_state(*, sources=0, revision=0):
    return {"state": "paused", "sequence": 0, "done": False, "sources": sources,
            "track": None, "entry": None, "queue_index": None, "frame": None,
            "queue_frame": None, "program": None, "program_frame": None,
            "queue_frames": 0, "program_frames": 0, "resume_available": False,
            "queue_revision": revision,
            "queue": {"revision": revision, "current_entry": None, "entries": []}}


class EmptySessionClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=3, **options)

    def test_empty_status_queue_and_programs_preserve_null_selection_without_writer_lease(self):
        for sources in (0, 3):
            def handler(peer, request):
                if request["op"] != "programs":
                    return False
                peer.reply(request, "programs", **page([], 0, revision=7, current=None))
                return True

            peer = Peer(handler, next_seq=20)
            peer.state = empty_state(sources=sources, revision=7)
            with self.subTest(sources=sources), simulated(peer), self.make() as owner:
                self.assertEqual(owner.status(), peer.state)
                self.assertEqual(owner.queue(), peer.state["queue"])
                self.assertEqual(owner.programs(),
                                 {"queue_revision": 7, "current_program": None, "programs": []})
                self.assertEqual(owner.next_seq, 20)
            self.assertEqual([request["op"] for request in peer.requests],
                             ["hello", "state", "state", "programs"])
            self.assertTrue(peer.closed)

    def test_empty_program_page_must_be_explicit_terminal_and_without_current_program(self):
        invalid = (
            {"current_program": 1}, {"current_program": False}, {"next_offset": 4},
            {"queue_revision": True}, {"offset": 4}, {"programs": None},
        )
        for mutation in (*invalid, "current_program", "next_offset"):
            malformed = page([], 0, current=None)
            if isinstance(mutation, str):
                malformed.pop(mutation)
            else:
                malformed.update(mutation)
            owner = self.make(expected_session="session_a")
            with self.subTest(mutation=mutation), mock.patch.object(owner, "_connect"), \
                    mock.patch.object(owner, "_roundtrip", return_value=malformed), \
                    self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
                owner.programs()

    def test_empty_page_cannot_replace_an_already_read_nonempty_prefix(self):
        owner = self.make(expected_session="session_a")
        first = page(rows(5), 0)
        empty_tail = {"offset": 4, "next_offset": None, "queue_revision": 7,
                      "current_program": None, "programs": []}
        with mock.patch.object(owner, "_connect"), mock.patch.object(
                owner, "_roundtrip", side_effect=[first, empty_tail]) as read, \
                self.assertRaisesRegex(client.ProtocolError, "invalid_response"):
            owner.programs()
        self.assertEqual(read.call_count, 2)

    def test_clear_waits_for_observed_stop_and_returns_the_empty_owner_state(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            command = request["command"]
            peer.reply(request, "queued", seq=command["seq"])
            peer.event("accepted", **command)

            def complete():
                peer.state = empty_state(sources=2, revision=8)
                peer.event("completed", **command,
                           **{key: value for key, value in peer.state.items() if key != "sequence"},
                           effect="queue_cleared", stop_confirmed=True, queue_changed=True)

            peer.scheduled.append((100.5, complete))
            return True

        peer = Peer(handler, next_seq=9)
        peer.state["state"] = "playing"
        with simulated(peer) as clock, self.make() as owner:
            receipt = owner.clear_queue()
            self.assertEqual(clock.now, 100.5)
            self.assertEqual(owner.status(), empty_state(sources=2, revision=8))
        self.assertEqual(next(request["command"] for request in peer.requests if request["op"] == "command"),
                         {"seq": 9, "command": "clear_queue"})
        self.assertEqual((receipt["event"], receipt["effect"], receipt["state"], receipt["entry"]),
                         ("completed", "queue_cleared", "paused", None))
        self.assertTrue(receipt["stop_confirmed"])
        self.assertTrue(peer.closed)

    def test_clear_retry_uses_the_same_incarnation_and_fingerprint(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().clear_queue(seq=4)
        self.assertEqual(peer.connections, 0)

        seen = set()

        def handler(peer, request):
            if request["op"] != "command":
                return False
            command = request["command"]
            peer.reply(request, "queued", seq=command["seq"])
            peer.event("completed", **command, state="paused", entry=None,
                       effect="queue_cleared", stop_confirmed=True,
                       queue_changed=False, replayed=command["seq"] in seen)
            seen.add(command["seq"])
            peer.next_seq = command["seq"] + 1
            return True

        peer = Peer(handler)
        with simulated(peer), self.make() as owner:
            original = owner.clear_queue()
            replayed = owner.command({"command": "clear_queue"}, seq=original["seq"])
            with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                owner.command({"command": "halt"}, seq=original["seq"])
        self.assertTrue(replayed["replayed"])
        self.assertFalse(original["queue_changed"])
        self.assertEqual(sum(request["op"] == "command" for request in peer.requests), 2)

    def test_clear_cli_and_raw_command_preserve_terminal_and_unknown_outcomes(self):
        for operation in (("clear-queue",), ("command", '{"command":"clear_queue"}')):
            for outcome, code, event in (("complete", 0, "completed"),
                                         ("refused", 2, "rejected"),
                                         ("lost", 3, "outcome_unknown")):
                def handler(peer, request):
                    if request["op"] != "command":
                        return False
                    command = request["command"]
                    if outcome == "lost":
                        peer.eof = True
                        return True
                    peer.reply(request, "queued", seq=command["seq"])
                    if outcome == "complete":
                        peer.event("completed", **command, state="paused", entry=None,
                                   effect="queue_cleared", stop_confirmed=True, queue_changed=True)
                    else:
                        peer.event("rejected", **command, reason="stop_unconfirmed")
                    return True

                peer, output = Peer(handler), io.StringIO()
                with self.subTest(operation=operation, outcome=outcome), simulated(peer), \
                        mock.patch.object(sys, "stdout", output):
                    observed = client.main(["--socket", "/unused/control.sock", *operation])
                receipt = json.loads(output.getvalue())
                self.assertEqual((observed, receipt["event"], receipt["seq"]), (code, event, 1))
                self.assertEqual(sum(request["op"] == "command" for request in peer.requests), 1)
                self.assertTrue(peer.closed)

    def test_cli_no_wait_and_explicit_retry_return_only_admission(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            peer.reply(request, "queued", seq=request["command"]["seq"])
            return True

        peer, output = Peer(handler, next_seq=20), io.StringIO()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                "clear-queue", "--seq", "12", "--no-wait"])
            self.assertEqual(clock.now, 100)
        receipt = json.loads(output.getvalue())
        self.assertEqual((code, receipt["event"], receipt["seq"]), (0, "queued", 12))
        self.assertNotIn("stop_confirmed", receipt)
        self.assertEqual(next(request["command"] for request in peer.requests if request["op"] == "command"),
                         {"command": "clear_queue", "seq": 12})
        self.assertTrue(peer.closed)


if __name__ == "__main__":
    unittest.main()
