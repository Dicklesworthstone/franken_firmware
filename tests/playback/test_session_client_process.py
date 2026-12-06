"""Exercise the shipped client CLI against a real session service and UDP peers.

Each CLI invocation is a new process and connection. Source samples are checked
with the existing independent authenticated receiver fixture; no client or
transport implementation is imported into this test module.
"""
import json
from pathlib import Path
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_service_process as service_fixture
import test_session_process as receiver_fixture


CLIENT = ROOT / "scripts/playback/session_client.py"
SCHEMA = "ffw.session-control.v1"
SESSION_SCHEMA = "ffw.playback-session.v1"


class SessionClientProcessTests(unittest.TestCase):
    # Compose the service/independent-receiver setup without inheriting any of
    # its seven transport tests or using its raw client to drive these cases.
    setUp = service_fixture.SessionServiceProcessTests.setUp
    write_wave = staticmethod(service_fixture.SessionServiceProcessTests.write_wave)
    retire = service_fixture.SessionServiceProcessTests.retire
    failure_context = service_fixture.SessionServiceProcessTests.failure_context
    start_service = service_fixture.SessionServiceProcessTests.start_service
    assert_captures = service_fixture.SessionServiceProcessTests.assert_captures

    def cli(self, operation, *arguments, expected_exit=0, expected_session=None):
        incarnation = self.incarnation if expected_session is None else expected_session
        result = subprocess.run(
            [sys.executable, str(CLIENT), "--socket", str(self.socket_path),
             "--session", incarnation, "--timeout", "12", operation, *arguments],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=15, cwd=ROOT)
        self.assertEqual(result.returncode, expected_exit,
                         f"client stdout={result.stdout!r}; stderr={result.stderr!r}; "
                         + self.failure_context("client exit"))
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(len(lines), 1, f"expected one CLI result, received {result.stdout!r}")
        row = json.loads(lines[0])
        schema = SESSION_SCHEMA if row.get("event") in {"completed", "rejected"} else SCHEMA
        self.assertEqual(row["schema"], schema)
        self.assertEqual(row["session"], incarnation)
        return row

    def command(self, payload, *, seq=None, no_wait=False,
                expected_exit=0, expected_session=None):
        arguments = [json.dumps(payload, sort_keys=True, separators=(",", ":"))]
        if seq is not None:
            arguments.extend(("--seq", str(seq)))
        if no_wait:
            arguments.append("--no-wait")
        return self.cli("command", *arguments, expected_exit=expected_exit,
                        expected_session=expected_session)

    def stop_cli(self, sequence):
        completed = self.command({"command": "stop"})
        self.assertEqual((completed["event"], completed["command"], completed["seq"]),
                         ("completed", "stop", sequence))
        self.assertTrue(completed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 0)

    def test_cli_lists_catalog_then_selects_unlisted_combination(self):
        self.start_service(fault="no-hold", lease_seconds=60)
        visible = self.cli("catalog")["catalog"]
        self.assertEqual({r["id"] for r in visible["rooms"]}, {19, 701, 900})
        self.assertIn("downstairs", {g["id"] for g in visible["groups"]})
        result = self.command({"command": "group", "group_id": "downstairs", "rooms": [19, 900]})
        self.assertEqual((result["seq"], result["effect"]), (1, "group_selected"))
        self.assertEqual([r["id"] for r in self.cli("status")["state"]["group"]["members"]], [19, 900])
        self.stop_cli(2)

    def test_no_wait_client_exit_preserves_audio_and_readonly_reconnect_observes_completion(self):
        self.start_service(fault="no-hold", lease_seconds=60)
        queued = self.command({"command": "play"}, no_wait=True)
        self.assertEqual((queued["event"], queued["seq"]), ("queued", 1))
        # subprocess.run has reaped the submitting CLI. Its socket release and
        # process exit must leave the same playback owner alive.
        self.assertIsNone(self.process.poll())
        initial = self.cli("status")["state"]
        self.assertEqual((initial["sequence"], initial["attempt"]), (1, 1))
        self.assertIn(initial["state"], {"starting", "playing", "ended"})
        self.assertFalse(initial["done"])

        cursor = 0
        deadline = time.monotonic() + 12
        while not any(row["event"] == "queue_ended" for row in self.events):
            self.assertLess(time.monotonic(), deadline, "CLI replay did not observe track completion")
            batch = self.cli("events", "--after", str(cursor), "--wait", "5")
            self.assertEqual((batch["event"], batch["after"]), ("events", cursor))
            for envelope in batch["events"]:
                self.assertEqual((envelope["schema"], envelope["event"], envelope["session"]),
                                 (SCHEMA, "session_event", self.incarnation))
                self.assertEqual(envelope["cursor"], cursor + 1)
                cursor = envelope["cursor"]
                record = envelope["record"]
                self.assertEqual(record["schema"], SESSION_SCHEMA)
                self.events.append(record)
            self.assertEqual(batch["cursor"], cursor)
            if not any(row["event"] == "queue_ended" for row in self.events):
                time.sleep(0.02)

        self.assertEqual(sum(row["event"] == "started" for row in self.events), 1)
        self.assertEqual(sum(row["event"] == "completed" and row.get("seq") == 1
                             for row in self.events), 1)
        receipt = self.cli("result", "1")
        self.assertEqual(receipt["event"], "result")
        self.assertEqual((receipt["result"]["event"], receipt["result"]["command"],
                          receipt["result"]["seq"]), ("completed", "play", 1))
        snapshot = self.cli("status")
        self.assertEqual(snapshot["next_seq"], 2)
        self.assertEqual((snapshot["state"]["state"], snapshot["state"]["sequence"],
                          snapshot["state"]["attempt"], snapshot["state"]["frame"]),
                         ("ended", 1, 1, receiver_fixture.FRAMES))
        self.assertFalse(snapshot["state"]["done"])
        self.assert_captures(1, {19: self.pcm, 701: self.pcm})
        self.assertFalse((self.run / "attempt-0002").exists())
        for member in (19, 701):
            directory = self.run / "attempt-0001"
            self.assertFalse((directory / f"member-{member}.stop-received").exists())
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "END"])
        self.stop_cli(2)

    def test_fenced_cli_retries_conflicts_and_stale_session_preserve_queue_and_mix(self):
        self.start_service(lease_seconds=60)
        enqueue = {"command": "enqueue", "track": 0}
        original = self.command(enqueue)
        self.assertEqual((original["event"], original["command"], original["seq"],
                          original["affected_entry"]), ("completed", "enqueue", 1, 2))
        stored = self.command({
            "command": "mix", "ramp_frames": 32,
            "master": {"gain_percent": 50},
            "members": {"19": {"gain_percent": 40}, "701": {"muted": True}}})
        self.assertEqual((stored["event"], stored["seq"], stored["effect"]),
                         ("completed", 2, "stored_for_next_start"))
        baseline = self.cli("status")["state"]
        expected_queue = {
            "revision": 1, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 0}]}
        self.assertEqual((baseline["sequence"], baseline["queue"]), (2, expected_queue))
        self.assertEqual(baseline["mix"]["master"]["gain_percent"], 50)
        self.assertEqual(baseline["mix"]["members"]["19"]["gain_percent"], 40)
        self.assertTrue(baseline["mix"]["members"]["701"]["muted"])
        self.assertEqual(self.cli("queue")["queue"], expected_queue)
        original_result = self.cli("result", "1")["result"]

        # A fresh process has no in-memory retry ledger. --session plus --seq
        # explicitly fences this retry to the original owner's cached command.
        replay = self.command(enqueue, seq=1)
        self.assertTrue(replay["replayed"])
        self.assertGreater(replay["cursor"], original["cursor"])
        self.assertEqual(
            {key: value for key, value in replay.items() if key not in {"cursor", "replayed"}},
            {key: value for key, value in original.items() if key != "cursor"})

        # This payload would insert another entry if executed. A conflict is a
        # known owner rejection (exit 2), not an unknown transport outcome.
        conflict = self.command({**enqueue, "after": 1}, seq=1, expected_exit=2)
        self.assertEqual((conflict["event"], conflict["seq"], conflict["reason"]),
                         ("rejected", 1, "sequence_conflict"))
        self.assertEqual(self.cli("result", "1")["result"], original_result)

        stale = self.incarnation + "-old"
        refused = self.command({"command": "remove", "entry": 2}, seq=3,
                               expected_session=stale, expected_exit=1)
        self.assertEqual((refused["event"], refused["reason"]), ("error", "session_mismatch"))
        final = self.cli("status")
        self.assertEqual(final["next_seq"], 3)
        self.assertEqual((final["state"]["sequence"], final["state"]["queue"],
                          final["state"]["mix"]), (2, expected_queue, baseline["mix"]))
        self.assertEqual((final["state"]["state"], final["state"]["attempt"]), ("paused", 0))
        self.assertFalse((self.run / "attempt-0001").exists())
        self.stop_cli(3)

    def test_cli_import_disconnect_reconcile_retry_and_play_preserve_same_owner(self):
        source = self.root / "new media with spaces.wav"
        imported_pcm = self.pcm[1000 * 4:2000 * 4]
        self.write_wave(source, imported_pcm)
        self.start_service(fault="no-hold", lease_seconds=60)
        args = (str(source), "--start-frame", "37", "--frames", "513", "--after", "1")
        admitted = self.cli("import", *args, "--no-wait")
        self.assertEqual((admitted["event"], admitted["seq"]), ("queued", 1))
        # The submitter has exited. Read-only clients reconcile the same owner,
        # without assigning another sequence or issuing another preparation.
        deadline = time.monotonic() + 12
        while True:
            self.assertLess(time.monotonic(), deadline, "source import did not complete")
            observed = self.cli("status")["state"]
            if observed["sequence"] >= 1:
                receipt = self.cli("result", "1")["result"]
                if receipt["event"] != "accepted":
                    break
            time.sleep(0.02)
        observed = self.cli("status")["state"]
        self.assertEqual((receipt["event"], receipt["effect"], receipt["imported_track"],
                          receipt["affected_entry"], receipt["imported_frames"]),
                         ("completed", "source_imported", 1, 2, 513))
        self.assertEqual((observed["state"], observed["entry"], observed["frame"]), ("paused", 1, 0))
        self.assertEqual(observed["sources"], 2)
        self.assertIsNone(observed["source_import"])
        self.write_wave(source, b"\0" * len(imported_pcm))
        replay = self.cli("import", *args, "--seq", "1")
        self.assertTrue(replay["replayed"])
        self.assertEqual(self.cli("result", "1")["result"], receipt)
        self.assertEqual(self.cli("status")["state"]["sources"], 2)
        self.assertEqual(self.command({"command": "select", "entry": 2})["seq"], 2)
        self.assertEqual(self.command({"command": "play"})["seq"], 3)
        deadline = time.monotonic() + 12
        while self.cli("status")["state"]["state"] != "ended":
            self.assertLess(time.monotonic(), deadline, "imported source did not finish")
            time.sleep(0.02)
        expected = imported_pcm[37 * 4:(37 + 513) * 4]
        self.assert_captures(1, {19: expected, 701: expected})
        self.assertFalse((self.run / "attempt-0002").exists())
        self.stop_cli(4)


if __name__ == "__main__":
    unittest.main()
