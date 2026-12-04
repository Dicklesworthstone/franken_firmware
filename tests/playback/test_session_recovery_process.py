"""Recover command service after a real group failure with observed STOP.

The actual session CLI validates independent child START replies, retires the
failed group, and later sends authenticated PCM to new local receiver processes.
The fixture deliberately corrupts one START's clock uncertainty on the first
attempt; later attempts use the existing independent packet/sample contract.
This is software process evidence, not Rust-renderer or physical qualification.
"""
import json
import os
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture
import test_session_group_process as group_fixture


def receiver(argv):
    """Inject an ordinary admission failure without changing STOP behavior."""
    _mode, *flags = argv
    options = dict(zip(flags[::2], flags[1::2]))
    first = Path(options["--output"]).parent.name == "attempt-0001"
    member = int(options["--peer-id"])
    original = fixture.emit

    def emit(name, **fields):
        if first and member == 19 and name == "started":
            # group.validate_started rejects this real process response before
            # any source packets are released; both peers still own START.
            fields["uncertainty_ns"] = 3_000_000
        if (first and member == 701 and name == "done"
                and os.environ.get("FFW_SESSION_PROCESS_FAULT") == "unknown-cursor"):
            # STOP is still observed, but incomplete optional counters cannot
            # establish a shared source position for automatic continuation.
            fields.pop("real_blocks", None)
        original(name, **fields)

    fixture.emit = emit
    try:
        fixture.receiver(argv)
    finally:
        fixture.emit = original


class SessionRecoveryProcessTests(unittest.TestCase):
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    start = fixture.SessionProcessTests.start
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    assert_captures = group_fixture.SessionGroupProcessTests.assert_captures
    assert_old_group_stopped = group_fixture.SessionGroupProcessTests.assert_old_group_stopped

    def setUp(self):
        fixture.SessionProcessTests.setUp(self)
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__session_recovery_peer__')\n")

    def stop_with_failure_exit(self, seq):
        self.send(seq, "stop")
        result = self.wait_event("completed", seq=seq)
        self.assertTrue(result["stop_confirmed"])
        self.wait_event("stopped")
        # A later successful output cannot erase the earlier failed attempt.
        self.assertEqual(self.process.wait(timeout=5), 1)

    def test_confirmed_failure_keeps_queue_group_mix_and_allows_explicit_retry(self):
        self.start()
        self.send(1, "mix", ramp_frames=32, master={"gain_percent": 50},
                  members={"19": {"gain_percent": 40}, "701": {"muted": True}})
        self.wait_event("completed", seq=1)
        self.send(2, "enqueue", track=0)
        self.wait_event("completed", seq=2)
        self.send(3, "move", entry=2, before=1)
        self.wait_event("completed", seq=3)
        self.send(4, "status")
        original = self.wait_event("completed", seq=4)
        self.send(5, "seek", frame=257)
        self.wait_event("completed", seq=5)
        self.send(6, "play")
        rejected = self.wait_event("rejected", seq=6)
        self.assertEqual(rejected["reason"], "playback_failed")
        self.assertTrue(rejected["stop_confirmed"])
        failure = self.wait_event("playback_failed")
        self.assertEqual((failure["state"], failure["frame"], failure["group_id"]),
                         ("paused", 257, "selected"))
        self.assertTrue(failure["resume_available"])
        self.assertTrue(failure["recoverable"])
        self.assertTrue(failure["stop_confirmed"])
        self.assertEqual((failure["failure_count"], failure["attempt"]), (1, 1))
        self.assertEqual(failure["failure_kind"], "validation_failed")
        self.assertIsNone(self.process.poll())
        self.assert_old_group_stopped()
        report = json.loads((self.run / "attempt-0001/failure-stop.json").read_text())
        self.assertEqual(report["schema"], "ffw.host-group-failure-stop.v1")
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["resume_position"]["source_frame"], 0)
        self.assertEqual(report["stopped_members"], [19, 701])
        self.assertEqual(report["member_errors"], {})
        self.assertFalse((self.run / "attempt-0002").exists())

        # Retrying the failed command ID only reconciles its cached rejection.
        # Inspecting status/queue keeps the controller responsive but cannot
        # trigger another attempt or drop the user's previously admitted intent.
        self.send(6, "play")
        self.assertEqual(self.wait_event("rejected", seq=6), {**rejected, "replayed": True})
        self.send(7, "status")
        paused = self.wait_event("completed", seq=7)
        self.assertEqual((paused["state"], paused["frame"], paused["attempt"]), ("paused", 257, 1))
        self.assertEqual(paused["failure_count"], 1)
        self.assertEqual(paused["last_failure"], {
            "attempt": 1, "failure_kind": failure["failure_kind"], "phase": failure["phase"]})
        self.assertEqual(paused["group"], original["group"])
        self.assertEqual(paused["mix"], original["mix"])
        self.send(8, "queue")
        queue = self.wait_event("completed", seq=8)["queue"]
        self.assertEqual(queue, {
            "revision": 2, "current_entry": 1,
            "entries": [{"entry": 2, "track": 0}, {"entry": 1, "track": 0}]})
        self.assertFalse((self.run / "attempt-0002").exists())

        self.send(9, "resume")
        started = self.wait_event("started", seq=9)
        self.assertEqual((started["attempt"], started["source_frame"], started["group_id"]),
                         (2, 257, "selected"))
        self.wait_event("queue_ended")
        suffix = self.pcm[257 * 4:]
        self.assert_captures(2, {
            19: group_fixture.scaled(suffix, master=50, room=40),
            701: b"\0" * len(suffix)})
        self.assertEqual(len([row for row in self.events if row["event"] == "started"]), 1)
        self.send(10, "status")
        completed = self.wait_event("completed", seq=10)
        self.assertEqual((completed["state"], completed["attempt"], completed["failure_count"]),
                         ("ended", 2, 1))
        self.assertEqual(completed["last_failure"], paused["last_failure"])
        self.assertEqual(completed["mix"], original["mix"])
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop_with_failure_exit(11)

    def test_confirmed_stop_with_unknown_cursor_requires_seek_before_retry(self):
        self.start(fault="unknown-cursor")
        self.send(1, "play")
        self.wait_event("rejected", seq=1)
        failure = self.wait_event("playback_failed")
        self.assertEqual(failure["state"], "paused")
        self.assertTrue(failure["recoverable"])
        self.assertTrue(failure["stop_confirmed"])
        self.assertIsNone(failure["frame"])
        self.assertFalse(failure["resume_available"])
        self.assert_old_group_stopped()
        self.send(2, "resume")
        self.assertEqual(self.wait_event("rejected", seq=2)["reason"], "resume_position_unknown")
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(3, "seek", frame=777)
        self.assertEqual(self.wait_event("completed", seq=3)["frame"], 777)
        self.send(4, "play")
        self.assertEqual(self.wait_event("started", seq=4)["source_frame"], 777)
        self.wait_event("queue_ended")
        self.assert_captures(2, {19: self.pcm[777 * 4:], 701: self.pcm[777 * 4:]})
        self.assertEqual(sum(row["event"] == "playback_failed" for row in self.events), 1)
        self.stop_with_failure_exit(5)

    def test_unconfirmed_stop_remains_terminal_after_the_same_start_failure(self):
        self.start(fault="unconfirmed")
        self.send(1, "play")
        rejected = self.wait_event("rejected", seq=1)
        self.assertEqual(rejected["reason"], "playback_failed")
        self.assertFalse(rejected["stop_confirmed"])
        failure = self.wait_event("failed")
        self.assertEqual(failure["reason"], "playback_failed")
        self.assertFalse(failure["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse(any(row["event"] == "playback_failed" for row in self.events))
        self.assertFalse(any(row["event"] == "started" for row in self.events))
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assert_old_group_stopped()
        report = json.loads((self.run / "attempt-0001/failure-stop.json").read_text())
        self.assertFalse(report["stop_confirmed"])
        self.assertEqual(report["stopped_members"], [19])
        self.assertEqual(report["member_errors"], {"701": "stop_deadline"})


if __name__ == "__session_recovery_peer__":
    receiver(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()

