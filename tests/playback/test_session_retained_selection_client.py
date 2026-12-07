"""Retained selection uses the client's existing lease, retry and outcome fences."""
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


class RetainedSelectionClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=8, **options)

    def test_order_duplicates_default_pause_and_revision_are_preserved(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make() as controller:
            result = controller.replace_programs([31, 1, 31], queue_revision=0, wait=False)
        self.assertEqual(result["event"], "queued")
        self.assertEqual([row["command"] for row in peer.requests if row["op"] == "command"],
                         [{"seq": 9, "command": "replace_programs", "source_programs": [31, 1, 31],
                           "play": False, "queue_revision": 0}])
        self.assertTrue(peer.closed)

    def test_invalid_selections_refuse_before_connection_for_both_entry_points(self):
        class ListSubclass(list):
            pass

        cases = [{"source_programs": value} for value in
                 (None, (), [], [1] * 33, [0], [33], [True], [1.0], ["1"], ListSubclass([1]))]
        cases += [{"source_programs": [1], "play": value} for value in (None, 0, 1, "true")]
        cases += [{"source_programs": [1], "queue_revision": value}
                  for value in (-1, True, 1.0, client.MAX_SAFE_INT + 1)]
        for fields in cases:
            for generic in (False, True):
                peer = Peer()
                with self.subTest(fields=fields, generic=generic), simulated(peer):
                    with self.assertRaisesRegex(client.ClientError, "invalid_program_selection"):
                        if generic:
                            self.make().command({"command": "replace_programs", **fields})
                        else:
                            self.make().replace_programs(**fields)
                self.assertEqual(peer.connections, 0)
                self.assertFalse(peer.requests)

    def test_play_waits_for_actual_completion_and_renews_lease_during_start(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("accepted", seq=seq, command="replace_programs")
            peer.scheduled.append((104.0, lambda: peer.event(
                "started", seq=seq, state="playing", queue_revision=7)))
            peer.scheduled.append((104.5, lambda: peer.event(
                "completed", seq=seq, command="replace_programs", state="playing", frame=None,
                effect="programs_replaced", stop_confirmed=True, source_programs=[31, 1, 31],
                enqueued_programs=[33, 34, 36], enqueued_entries=[33, 34, 35, 36], queue_revision=7)))
            return True

        peer = Peer(handler, next_seq=17)
        with simulated(peer) as clock, self.make() as controller:
            result = controller.replace_programs([31, 1, 31], play=True)
            self.assertEqual(clock.now, 104.5)
        self.assertEqual((result["event"], result["state"], result["effect"], result["stop_confirmed"]),
                         ("completed", "playing", "programs_replaced", True))
        self.assertEqual(result["enqueued_programs"], [33, 34, 36])
        self.assertEqual(result["enqueued_entries"], [33, 34, 35, 36])
        self.assertIsNone(result["frame"])
        self.assertIn("heartbeat", [row["op"] for row in peer.requests])
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)
        self.assertEqual(sum(row["op"] == "release" for row in peer.requests), 1)

    def test_external_retry_requires_same_owner_and_a_replayed_observation(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().replace_programs([1], seq=12)
        self.assertEqual(peer.connections, 0)
        peer = Peer(incarnation="replacement_owner")
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_mismatch"):
            self.make(expected_session="old_owner").replace_programs([1], seq=12)
        self.assertEqual([row["op"] for row in peer.requests], ["hello"])

        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("completed", seq=seq, command="replace_programs", source_programs=[3])
            peer.event("completed", seq=seq, command="replace_programs", source_programs=[1],
                       enqueued_programs=[6], enqueued_entries=[6, 7], replayed=True)
            return True

        peer = Peer(handler, next_seq=20)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.replace_programs([1], seq=12)
        self.assertEqual((result["source_programs"], result["replayed"]), ([1], True))
        self.assertEqual(result["enqueued_entries"], [6, 7])
        self.assertTrue(all(row["session"] == "session_a" for row in peer.requests if row["op"] != "hello"))

    def test_changed_order_or_play_policy_cannot_reuse_an_issued_sequence(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make() as controller:
            issued = controller.replace_programs([3, 1, 3], wait=False)["seq"]
            controller.replace_programs([3, 1, 3], seq=issued, wait=False)
            for selection, play in (([1, 3, 3], False), ([3, 1, 3], True)):
                with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                    controller.replace_programs(selection, play=play, seq=issued, wait=False)
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 2)

    def test_unknown_outcome_reconciles_new_occurrences_without_resubmitting(self):
        def lose(peer, request):
            if request["op"] == "command":
                peer.eof = True
                return True
            return False

        def reconcile(peer, request):
            if request["op"] != "result":
                return False
            peer.reply(request, "result", result={
                "event": "completed", "seq": request["seq"], "command": "replace_programs",
                "effect": "programs_replaced", "source_programs": [5, 1], "enqueued_programs": [6, 7],
                "enqueued_entries": [6, 7, 8], "state": "paused", "stop_confirmed": True})
            return True

        first, second = Peer(lose, next_seq=12), Peer(reconcile, next_seq=13)
        with simulated(first, second):
            controller = self.make()
            with self.assertRaises(client.OutcomeUnknown) as caught:
                controller.replace_programs([5, 1])
            self.assertEqual((caught.exception.session, caught.exception.seq), ("session_a", 12))
            self.assertEqual(second.connections, 0)
            result = controller.result(caught.exception.seq)
            controller.close()
        self.assertEqual(result["enqueued_programs"], [6, 7])
        self.assertEqual(result["enqueued_entries"], [6, 7, 8])
        self.assertEqual(sum(row["op"] == "command" for row in first.requests), 1)
        self.assertEqual([row["op"] for row in second.requests], ["hello", "result"])

    def test_cli_no_wait_preserves_exact_selection_and_closes_before_output(self):
        peer, owner = Peer(next_seq=20), self

        class Output(io.StringIO):
            def write(self, text):
                owner.assertTrue(peer.closed)
                return super().write(text)

        output = Output()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            status = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                  "replace-programs", "31", "1", "31", "--play", "--queue-revision", "6",
                                  "--seq", "12", "--no-wait"])
            self.assertEqual(clock.now, 100)
        receipt = json.loads(output.getvalue())
        self.assertEqual((status, receipt["event"], receipt["seq"]), (0, "queued", 12))
        self.assertNotIn("effect", receipt)
        self.assertNotIn("enqueued_entries", receipt)
        self.assertEqual([row["command"] for row in peer.requests if row["op"] == "command"],
                         [{"seq": 12, "command": "replace_programs", "source_programs": [31, 1, 31],
                           "play": True, "queue_revision": 6}])

    def test_cli_known_rejections_and_invalid_raw_input_are_distinct(self):
        def reject(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("rejected", seq=seq, command="replace_programs", reason="queue_revision_mismatch")
            return True

        peer, output = Peer(reject), io.StringIO()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            status = client.main(["--socket", "/unused/control.sock", "replace-programs", "1", "--queue-revision", "6"])
        self.assertEqual(status, 2)
        self.assertEqual(json.loads(output.getvalue())["reason"], "queue_revision_mismatch")
        self.assertTrue(peer.closed)

        operations = [["replace-programs", "0"], ["replace-programs", "1", "--queue-revision", "-1"],
                      ["command", json.dumps({"command": "replace_programs", "source_programs": [True]})],
                      ["command", json.dumps({"command": "replace_programs", "source_programs": [1], "play": 1})]]
        for operation in operations:
            peer, output = Peer(), io.StringIO()
            with self.subTest(operation=operation), simulated(peer), mock.patch.object(sys, "stdout", output):
                status = client.main(["--socket", "/unused/control.sock", *operation])
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(output.getvalue())["reason"], "invalid_program_selection")
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)


if __name__ == "__main__":
    unittest.main()
