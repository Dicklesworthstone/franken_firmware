"""Whole-program queue edits use the existing fenced client command lifecycle."""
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


class ProgramEditClientTests(unittest.TestCase):
    def make(self, **kwargs):
        return client.SessionClient("/unused/control.sock", timeout=3, **kwargs)

    def test_typed_edits_submit_one_command_with_correct_identity_and_revision(self):
        cases = [
            ("enqueue_program", (7,), {"after_program": 19},
             {"command": "enqueue_program", "source_program": 7, "after_program": 19}),
            ("move_program", (19,), {"before_program": 5},
             {"command": "move_program", "program": 19, "before_program": 5}),
            ("remove_program", (19,), {}, {"command": "remove_program", "program": 19}),
        ]
        for method, args, options, payload in cases:
            with self.subTest(method=method):
                peer = Peer(next_seq=17)
                with simulated(peer), self.make() as controller:
                    result = getattr(controller, method)(*args, **options, queue_revision=3, wait=False)
                sent = [row["command"] for row in peer.requests if row["op"] == "command"]
                self.assertEqual(sent, [{"seq": 17, "queue_revision": 3, **payload}])
                self.assertEqual((result["event"], result["seq"], result["session"]),
                                 ("queued", 17, "session_a"))
                self.assertTrue(peer.closed)

    def test_omitted_insert_targets_mean_append_without_null_fields(self):
        cases = [
            ("enqueue_program", {"command": "enqueue_program", "source_program": 2}),
            ("move_program", {"command": "move_program", "program": 2}),
            ("remove_program", {"command": "remove_program", "program": 2}),
        ]
        for method, payload in cases:
            with self.subTest(method=method):
                peer = Peer(next_seq=4)
                with simulated(peer), self.make() as controller:
                    getattr(controller, method)(2, wait=False)
                sent = next(row["command"] for row in peer.requests if row["op"] == "command")
                self.assertEqual(sent, {"seq": 4, **payload})

    def test_invalid_source_or_occurrence_references_never_connect(self):
        cases = [
            ("enqueue_program", (True,), {}),
            ("enqueue_program", (0,), {}),
            ("enqueue_program", (33,), {}),
            ("enqueue_program", (1,), {"after_program": False}),
            ("enqueue_program", (1,), {"after_program": 0}),
            ("enqueue_program", (1,), {"after_program": client.MAX_SAFE_INT + 1}),
            ("move_program", (False,), {}),
            ("move_program", (1,), {"before_program": "2"}),
            ("move_program", (1,), {"before_program": 0}),
            ("remove_program", (None,), {}),
            ("remove_program", (client.MAX_SAFE_INT + 1,), {}),
            ("remove_program", (1,), {"queue_revision": True}),
            ("enqueue_program", (1,), {"queue_revision": -1}),
        ]
        for method, args, options in cases:
            with self.subTest(method=method, args=args, options=options):
                peer = Peer()
                with simulated(peer), self.assertRaisesRegex(client.ClientError, "invalid_program_command"):
                    getattr(self.make(), method)(*args, **options)
                self.assertEqual(peer.connections, 0)
                self.assertFalse(peer.requests)

    def test_external_edit_retry_requires_incarnation_fence(self):
        for method in ("enqueue_program", "move_program", "remove_program"):
            with self.subTest(method=method):
                peer = Peer()
                with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
                    getattr(self.make(), method)(1, seq=9)
                self.assertEqual(peer.connections, 0)

    def test_explicit_fenced_sequence_is_preserved(self):
        peer = Peer(next_seq=20)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.move_program(19, before_program=5, queue_revision=8, seq=12, wait=False)
        sent = next(row["command"] for row in peer.requests if row["op"] == "command")
        self.assertEqual(sent, {"seq": 12, "command": "move_program", "program": 19,
                                "before_program": 5, "queue_revision": 8})
        self.assertEqual(result["seq"], 12)

    def test_cli_maps_queue_edit_arguments_and_closes_before_output(self):
        cases = [
            (["enqueue-program", "7", "--after-program", "19"],
             {"command": "enqueue_program", "source_program": 7, "after_program": 19}),
            (["move-program", "19", "--before-program", "5"],
             {"command": "move_program", "program": 19, "before_program": 5}),
            (["remove-program", "19"], {"command": "remove_program", "program": 19}),
        ]
        for argv, expected in cases:
            with self.subTest(argv=argv):
                peer = Peer(next_seq=12)
                owner = self

                class Output(io.StringIO):
                    def write(self, text):
                        owner.assertTrue(peer.closed)
                        return super().write(text)

                output = Output()
                with simulated(peer), mock.patch.object(sys, "stdout", output):
                    code = client.main(["--socket", "/unused/control.sock", *argv,
                                        "--queue-revision", "3", "--no-wait"])
                self.assertEqual((code, json.loads(output.getvalue())["event"]), (0, "queued"))
                sent = next(row["command"] for row in peer.requests if row["op"] == "command")
                self.assertEqual(sent, {"seq": 12, "queue_revision": 3, **expected})

    def test_cli_reports_known_owner_rejection_as_rejected(self):
        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            peer.event("rejected", seq=seq, reason="queue_revision_mismatch")
            return True

        peer, output = Peer(handler), io.StringIO()
        with simulated(peer), mock.patch.object(sys, "stdout", output):
            code = client.main(["--socket", "/unused/control.sock", "remove-program", "19",
                                "--queue-revision", "2"])
        self.assertEqual(code, 2)
        result = json.loads(output.getvalue())
        self.assertEqual((result["event"], result["reason"]), ("rejected", "queue_revision_mismatch"))
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)


if __name__ == "__main__":
    unittest.main()
