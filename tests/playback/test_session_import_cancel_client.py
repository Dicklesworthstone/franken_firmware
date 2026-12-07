"""Import cancellation binds its target to one owner and awaits producer cleanup."""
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


def cancellation_reply(peer, request, *, replayed=False):
    command = request["command"]
    peer.reply(request, "queued", seq=command["seq"])
    peer.event("completed", **command, effect="source_import_cancelled",
               state="playing", replayed=replayed)


class CancelImportClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=3, **options)

    def test_waits_for_cancel_completion_after_the_original_import_receipt(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            command = request["command"]
            peer.reply(request, "queued", seq=command["seq"])
            peer.event("accepted", **command)
            peer.event("rejected", seq=command["import_seq"], command="import_program",
                       reason="source_import_cancelled")
            peer.scheduled.append((100.5, lambda: peer.event(
                "completed", **command, state="playing", effect="source_import_cancelled")))
            return True

        peer = Peer(handler, next_seq=8)
        owner = self.make(expected_session="session_a")
        with simulated(peer) as clock:
            receipt = owner.cancel_import(4)
            self.assertEqual(clock.now, 100.5)
            owner.close()
        self.assertEqual([row["command"] for row in peer.requests if row["op"] == "command"],
                         [{"seq": 8, "command": "cancel_import", "import_seq": 4}])
        self.assertEqual((receipt["seq"], receipt["import_seq"], receipt["event"], receipt["effect"]),
                         (8, 4, "completed", "source_import_cancelled"))
        self.assertEqual((receipt["state"], receipt["session"]), ("playing", "session_a"))
        self.assertTrue(peer.closed)

    def test_same_client_can_cancel_its_import_without_an_explicit_session_option(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            command = request["command"]
            peer.next_seq = command["seq"] + 1
            if command["command"] == "import_program":
                peer.reply(request, "queued", seq=command["seq"])
                peer.event("accepted", **command)
            else:
                cancellation_reply(peer, request)
            return True

        peer = Peer(handler, next_seq=4)
        with simulated(peer), self.make() as owner:
            imported = owner.import_program("music.wav", wait=False)
            cancelled = owner.cancel_import(imported["seq"])
        self.assertEqual((imported["seq"], cancelled["seq"], cancelled["import_seq"]), (4, 5, 4))
        self.assertEqual([row["command"]["command"] for row in peer.requests if row["op"] == "command"],
                         ["import_program", "cancel_import"])
        self.assertEqual(peer.connections, 1)

    def test_unfenced_typed_and_raw_cancellation_never_connect(self):
        for raw in (False, True):
            peer = Peer()
            owner = self.make()
            with self.subTest(raw=raw), simulated(peer), self.assertRaisesRegex(
                    client.ClientError, "session_required"):
                if raw:
                    owner.command({"command": "cancel_import", "import_seq": 4})
                else:
                    owner.cancel_import(4)
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)

    def test_invalid_target_is_rejected_before_connecting(self):
        for target in (True, False, 0, -1, client.MAX_SAFE_INT + 1, 4.0, "4", None, [], {}):
            peer = Peer()
            with self.subTest(target=target), simulated(peer), self.assertRaisesRegex(
                    client.ClientError, "invalid_import_sequence"):
                self.make(expected_session="session_a").cancel_import(target)
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)

    def test_target_range_includes_the_largest_valid_import_sequence(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make(expected_session="session_a") as owner:
            owner.cancel_import(client.MAX_SAFE_INT, wait=False)
        command = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(command["import_seq"], client.MAX_SAFE_INT)

    def test_established_session_fence_survives_reconnect_and_refuses_a_new_owner(self):
        first, restarted = Peer(), Peer(incarnation="new_owner")
        owner = self.make()
        with simulated(first, restarted):
            owner.status()
            owner.close()
            with self.assertRaisesRegex(client.ProtocolError, "session_mismatch"):
                owner.cancel_import(4)
        self.assertEqual(owner.session, "session_a")
        self.assertEqual([row["op"] for row in restarted.requests], ["hello"])
        self.assertTrue(restarted.closed)

    def test_deliberate_retry_keeps_target_identity_and_ordinary_retry_rules(self):
        seen = set()

        def handler(peer, request):
            if request["op"] != "command":
                return False
            sequence = request["command"]["seq"]
            cancellation_reply(peer, request, replayed=sequence in seen)
            seen.add(sequence)
            peer.next_seq = max(peer.next_seq, sequence + 1)
            return True

        peer = Peer(handler, next_seq=8)
        with simulated(peer), self.make() as owner:
            # Merely connecting fences the target, not an unknown retry command.
            with self.assertRaisesRegex(client.ClientError, "session_required"):
                owner.cancel_import(4, seq=8)
            original = owner.cancel_import(4)
            retried = owner.cancel_import(4, seq=original["seq"])
            with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                owner.cancel_import(5, seq=original["seq"])
        self.assertTrue(retried["replayed"])
        self.assertEqual(retried["import_seq"], 4)
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 2)

        peer = Peer(handler, next_seq=10)
        with simulated(peer), self.make(expected_session="session_a") as owner:
            recovered = owner.cancel_import(4, seq=8)
        self.assertEqual((recovered["seq"], recovered["import_seq"], recovered["replayed"]), (8, 4, True))

    def test_no_wait_returns_admission_and_cancelling_state_stays_observable(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            peer.reply(request, "queued", seq=request["command"]["seq"])
            peer.event("accepted", **request["command"])
            peer.state["source_import"] = {"seq": 4, "state": "cancelling"}
            return True

        peer = Peer(handler, next_seq=8)
        with simulated(peer) as clock, self.make(expected_session="session_a") as owner:
            receipt = owner.cancel_import(4, wait=False)
            self.assertEqual(clock.now, 100)
            self.assertEqual(owner.status()["source_import"], {"seq": 4, "state": "cancelling"})
        self.assertEqual((receipt["event"], receipt["seq"], receipt["session"]), ("queued", 8, "session_a"))
        self.assertNotIn("effect", receipt)
        self.assertTrue(peer.closed)

    def test_cli_requires_session_before_hello_for_typed_and_raw_commands(self):
        for operation in (("cancel-import", "4"),
                          ("command", '{"command":"cancel_import","import_seq":4}')):
            peer, output = Peer(), io.StringIO()
            with self.subTest(operation=operation), simulated(peer), mock.patch.object(sys, "stdout", output):
                code = client.main(["--socket", "/unused/control.sock", *operation])
            self.assertEqual(code, 1)
            self.assertEqual(json.loads(output.getvalue())["reason"], "session_required")
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)

    def test_cli_validates_target_before_connecting_even_with_session(self):
        peer, output = Peer(), io.StringIO()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                "cancel-import", "0"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.getvalue())["reason"], "invalid_import_sequence")
        self.assertEqual(peer.connections, 0)

    def test_cli_closes_before_printing_terminal_refusal_or_unknown_outcome(self):
        for disposition, expected_code, expected_event in (
                ("complete", 0, "completed"), ("refuse", 2, "rejected"),
                ("lost", 3, "outcome_unknown"), ("accepted_only", 3, "outcome_unknown")):
            def handler(peer, request):
                if request["op"] != "command":
                    return False
                command = request["command"]
                if disposition == "lost":
                    peer.eof = True
                elif disposition == "complete":
                    cancellation_reply(peer, request)
                else:
                    peer.reply(request, "queued", seq=command["seq"])
                    peer.event("accepted", **command)
                    if disposition == "refuse":
                        peer.event("rejected", **command, reason="source_import_already_finished")
                return True

            peer = Peer(handler, next_seq=8)
            test = self

            class Output(io.StringIO):
                def write(self, value):
                    test.assertTrue(peer.closed)
                    return super().write(value)

            output = Output()
            with self.subTest(disposition=disposition), simulated(peer), mock.patch.object(sys, "stdout", output):
                code = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                    "--timeout", "3", "cancel-import", "4"])
            receipt = json.loads(output.getvalue())
            self.assertEqual((code, receipt["event"], receipt["session"], receipt["seq"]),
                             (expected_code, expected_event, "session_a", 8))
            if disposition == "refuse":
                self.assertEqual(receipt["reason"], "source_import_already_finished")
            if disposition == "accepted_only":
                self.assertEqual(receipt["reason"], "timeout")
            self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)

    def test_cli_no_wait_retry_preserves_target_and_reports_only_admission(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            peer.reply(request, "queued", seq=request["command"]["seq"])
            return True

        peer, output = Peer(handler, next_seq=20), io.StringIO()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                "cancel-import", "4", "--seq", "12", "--no-wait"])
            self.assertEqual(clock.now, 100)
        receipt = json.loads(output.getvalue())
        self.assertEqual((code, receipt["event"], receipt["seq"]), (0, "queued", 12))
        self.assertNotIn("effect", receipt)
        command = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(command, {"command": "cancel_import", "import_seq": 4, "seq": 12})
        self.assertTrue(peer.closed)


if __name__ == "__main__":
    unittest.main()
