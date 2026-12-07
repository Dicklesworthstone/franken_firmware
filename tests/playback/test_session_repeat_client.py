"""Repeat controls retain the existing command and reconciliation guarantees.

Scripted protocol peers exercise real client framing and deadlines without
opening Unix sockets or starting playback owners.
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


class RepeatClientTests(unittest.TestCase):
    def make(self, **options):
        return client.SessionClient("/unused/control.sock", timeout=8, **options)

    def test_each_mode_waits_for_observed_change_and_renews_without_transport_commands(self):
        for mode in ("off", "program", "queue"):
            def handler(peer, request):
                if request["op"] != "command":
                    return False
                seq = request["command"]["seq"]
                peer.reply(request, "queued", seq=seq)
                peer.event("accepted", seq=seq, command="set_repeat")
                peer.scheduled.append((104.5, lambda: peer.event(
                    "completed", seq=seq, command="set_repeat", state="playing",
                    effect="repeat_changed", changed=True, repeat=mode,
                    frame=256, program=8, program_frame=1280)))
                return True

            peer = Peer(handler, next_seq=17)
            with self.subTest(mode=mode), simulated(peer) as clock, self.make() as controller:
                result = controller.set_repeat(mode)
                self.assertEqual(clock.now, 104.5)
            self.assertEqual([row["command"] for row in peer.requests if row["op"] == "command"],
                             [{"seq": 17, "command": "set_repeat", "mode": mode}])
            self.assertEqual((result["event"], result["effect"], result["repeat"], result["changed"]),
                             ("completed", "repeat_changed", mode, True))
            self.assertEqual((result["state"], result["frame"], result["program_frame"]),
                             ("playing", 256, 1280))
            self.assertIn("heartbeat", [row["op"] for row in peer.requests])
            self.assertEqual(sum(row["op"] == "release" for row in peer.requests), 1)
            self.assertTrue(peer.closed)

    def test_strict_invalid_modes_are_rejected_before_connect_for_both_entry_points(self):
        class NamedMode(str):
            pass

        invalid = (None, True, 1, b"queue", ["queue"], {"mode": "queue"},
                   "", "QUEUE", "program ", "track", NamedMode("queue"))
        for mode in invalid:
            for generic in (False, True):
                peer = Peer()
                with self.subTest(mode=repr(mode), generic=generic), simulated(peer):
                    with self.assertRaisesRegex(client.ClientError, "invalid_repeat_mode"):
                        if generic:
                            self.make().command({"command": "set_repeat", "mode": mode})
                        else:
                            self.make().set_repeat(mode)
                self.assertEqual(peer.connections, 0)
                self.assertFalse(peer.requests)

    def test_external_retry_is_fenced_and_returns_only_identified_replay(self):
        peer = Peer()
        with simulated(peer), self.assertRaisesRegex(client.ClientError, "session_required"):
            self.make().set_repeat("program", seq=12)
        self.assertEqual(peer.connections, 0)
        changed_owner = Peer(incarnation="replacement_owner")
        with simulated(changed_owner), self.assertRaisesRegex(client.ClientError, "session_mismatch"):
            self.make(expected_session="old_owner").set_repeat("program", seq=12)
        self.assertEqual([row["op"] for row in changed_owner.requests], ["hello"])

        def handler(peer, request):
            if request["op"] != "command":
                return False
            seq = request["command"]["seq"]
            peer.reply(request, "queued", seq=seq)
            # The original command may complete while this retry is queued;
            # only a replay observation can confirm this exact retry's result.
            peer.event("completed", seq=seq, command="set_repeat", repeat="queue",
                       changed=True, effect="repeat_changed")
            peer.event("completed", seq=seq, command="set_repeat", repeat="program",
                       changed=True, effect="repeat_changed", replayed=True)
            return True

        peer = Peer(handler, next_seq=20)
        with simulated(peer), self.make(expected_session="session_a") as controller:
            result = controller.set_repeat("program", seq=12)
        self.assertEqual((result["seq"], result["repeat"], result["replayed"]), (12, "program", True))
        self.assertTrue(all(row["session"] == "session_a" for row in peer.requests if row["op"] != "hello"))
        self.assertEqual([row["command"] for row in peer.requests if row["op"] == "command"],
                         [{"seq": 12, "command": "set_repeat", "mode": "program"}])

    def test_same_instance_exact_retry_is_allowed_but_changed_mode_never_submits(self):
        peer = Peer(next_seq=9)
        with simulated(peer), self.make() as controller:
            first = controller.set_repeat("queue", wait=False)
            controller.set_repeat("queue", seq=first["seq"], wait=False)
            with self.assertRaisesRegex(client.ClientError, "sequence_conflict"):
                controller.set_repeat("program", seq=first["seq"], wait=False)
        commands = [row["command"] for row in peer.requests if row["op"] == "command"]
        self.assertEqual(commands, [{"seq": 9, "command": "set_repeat", "mode": "queue"}] * 2)

    def test_unknown_outcome_preserves_identity_and_reconciles_without_resubmission(self):
        def lose(peer, request):
            if request["op"] == "command":
                peer.eof = True
                return True
            return False

        def reconcile(peer, request):
            if request["op"] != "result":
                return False
            peer.reply(request, "result", result={"event": "completed", "seq": request["seq"],
                       "command": "set_repeat", "effect": "repeat_changed", "repeat": "program", "changed": True})
            return True

        first, second = Peer(lose, next_seq=12), Peer(reconcile, next_seq=13)
        with simulated(first, second):
            controller = self.make()
            with self.assertRaises(client.OutcomeUnknown) as caught:
                controller.set_repeat("program")
            self.assertEqual((caught.exception.session, caught.exception.seq), ("session_a", 12))
            self.assertEqual(second.connections, 0)
            result = controller.result(caught.exception.seq)
            controller.close()
        self.assertEqual((result["command"], result["repeat"], result["seq"]), ("set_repeat", "program", 12))
        self.assertEqual(sum(row["op"] == "command" for row in first.requests), 1)
        self.assertEqual([row["op"] for row in second.requests], ["hello", "result"])

    def test_lease_refusal_after_admission_is_an_unknown_command_outcome(self):
        def handler(peer, request):
            if request["op"] == "command":
                seq = request["command"]["seq"]
                peer.reply(request, "queued", seq=seq)
                peer.event("accepted", seq=seq, command="set_repeat")
                return True
            if request["op"] == "heartbeat":
                peer.reply(request, "error", reason="lease_invalid")
                return True
            return False

        peer = Peer(handler, next_seq=5)
        peer.lease_seconds = 1
        with simulated(peer) as clock, self.assertRaises(client.OutcomeUnknown) as caught:
            self.make().set_repeat("off")
        self.assertEqual((caught.exception.code, caught.exception.session, caught.exception.seq),
                         ("lease_invalid", "session_a", 5))
        self.assertLess(clock.now, 101)
        self.assertEqual(sum(row["op"] == "command" for row in peer.requests), 1)
        self.assertTrue(peer.closed)

    def test_cli_no_wait_preserves_fence_and_closes_before_reporting_admission(self):
        def handler(peer, request):
            if request["op"] == "command":
                peer.reply(request, "queued", seq=request["command"]["seq"])
                return True
            return False

        peer = Peer(handler, next_seq=20)
        owner = self

        class Output(io.StringIO):
            def write(self, text):
                owner.assertTrue(peer.closed)
                return super().write(text)

        output = Output()
        with simulated(peer) as clock, mock.patch.object(sys, "stdout", output):
            status = client.main(["--socket", "/unused/control.sock", "--session", "session_a",
                                  "set-repeat", "queue", "--seq", "12", "--no-wait"])
            self.assertEqual(clock.now, 100)
        receipt = json.loads(output.getvalue())
        self.assertEqual((status, receipt["event"], receipt["seq"]), (0, "queued", 12))
        self.assertNotIn("changed", receipt)
        self.assertNotIn("effect", receipt)
        self.assertEqual([row["command"] for row in peer.requests if row["op"] == "command"],
                         [{"seq": 12, "command": "set_repeat", "mode": "queue"}])

    def test_cli_reports_no_change_completion_and_known_rejection(self):
        for rejected in (False, True):
            def handler(peer, request):
                if request["op"] != "command":
                    return False
                seq = request["command"]["seq"]
                peer.reply(request, "queued", seq=seq)
                if rejected:
                    peer.event("rejected", seq=seq, command="set_repeat", reason="invalid_repeat_mode")
                else:
                    peer.event("completed", seq=seq, command="set_repeat", state="paused",
                               effect="repeat_changed", changed=False, repeat="off")
                return True

            peer, output = Peer(handler), io.StringIO()
            with self.subTest(rejected=rejected), simulated(peer), mock.patch.object(sys, "stdout", output):
                status = client.main(["--socket", "/unused/control.sock", "set-repeat", "off"])
            receipt = json.loads(output.getvalue())
            self.assertEqual(status, 2 if rejected else 0)
            self.assertEqual(receipt["event"], "rejected" if rejected else "completed")
            if not rejected:
                self.assertIs(receipt["changed"], False)
                self.assertEqual(receipt["repeat"], "off")
            self.assertTrue(peer.closed)

    def test_cli_invalid_modes_and_raw_commands_never_connect(self):
        for mode in ("track", "Queue", "none"):
            with self.subTest(mode=mode), mock.patch.object(client, "SessionClient") as factory:
                with mock.patch.object(sys, "stderr", io.StringIO()), self.assertRaises(SystemExit) as caught:
                    client.main(["--socket", "/unused/control.sock", "set-repeat", mode])
                self.assertEqual(caught.exception.code, 2)
                factory.assert_not_called()
        for payload in ({"command": "set_repeat"}, {"command": "set_repeat", "mode": True},
                        {"command": "set_repeat", "mode": "track"}):
            peer, output = Peer(), io.StringIO()
            with self.subTest(payload=payload), simulated(peer), mock.patch.object(sys, "stdout", output):
                status = client.main(["--socket", "/unused/control.sock", "command", json.dumps(payload)])
            self.assertEqual(status, 1)
            self.assertEqual(json.loads(output.getvalue())["reason"], "invalid_repeat_mode")
            self.assertEqual(peer.connections, 0)
            self.assertFalse(peer.requests)


if __name__ == "__main__":
    unittest.main()
