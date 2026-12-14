"""Automatically resume continuous albums through real process and UDP paths.

Independent peers authenticate each packet and hold the first attempt at an
exact prefix until the actual sender times out and observes STOP. They model
the host process contract; these tests do not qualify native or physical output.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture
import test_album_group_process as group_fixture
import test_album_process as album_fixture
import test_session_recovery_process as failure_fixture
from test_session_group_process import scaled


class AlbumRecoveryProcessTests(unittest.TestCase):
    setUp = album_fixture.AlbumProcessTests.setUp
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    window = album_fixture.AlbumProcessTests.window
    held = album_fixture.AlbumProcessTests.held
    assert_retired = album_fixture.AlbumProcessTests.assert_retired
    assert_captures = group_fixture.AlbumGroupProcessTests.assert_captures
    stop_with_failure_exit = failure_fixture.SessionRecoveryProcessTests.stop_with_failure_exit

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(fixture.SESSION), "--binary", str(self.binary),
             "--album", str(self.manifest), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run),
             "--recover-attempts", "1"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": ""}, cwd=ROOT)
        ready = self.wait_event("ready")
        self.assertEqual((ready["mode"], ready["state"], ready["queue_frames"]),
                         ("album", "paused", len(self.album_pcm) // 4))
        self.assertEqual(ready["recovery"], {"max_attempts": 1, "attempts": 0,
                                             "remaining_attempts": 1, "pending": None})

    def fail_playback(self, *, pause=False):
        self.start()
        self.send(1, "mix", ramp_frames=32, master={"gain_percent": 50},
                  members={"19": {"gain_percent": 40}, "701": {"muted": True}})
        self.assertEqual(self.wait_event("completed", seq=1)["effect"], "stored_for_next_start")
        self.send(2, "status")
        initial = self.wait_event("completed", seq=2)
        self.send(3, "play")
        first = self.wait_event("started", attempt=1)
        self.wait_event("completed", seq=3)
        self.held()
        failed = self.wait_event("playback_failed", attempt=1, timeout=30)
        self.assertEqual((failed["state"], failed["queue_frame"], failed["program_frame"]),
                         ("paused", 256, 256))
        self.assertTrue(failed["stop_confirmed"])
        self.assertTrue(failed["resume_available"])
        if pause:
            # Submit cancellation before inspecting disk artifacts so their I/O
            # cannot consume the bounded backoff in this command-order test.
            self.wait_event("recovery_scheduled")
            self.send(4, "pause")

        # This report was produced by group.play inside continuous.schedule.
        # Observing an automatic successor below establishes that the actual
        # exception, not a reconstructed/mock report, passed retry admission.
        report = json.loads((self.window(1) / "failure-stop.json").read_text())
        self.assertEqual((report["schema"], report["failure_kind"], report["phase"]),
                         ("ffw.host-group-failure-stop.v1", "transport_failed", "playback"))
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["stopped_members"], list(fixture.MEMBERS))
        self.assertEqual(report["resume_position"]["source_frame"], 256)
        self.assertEqual(report["member_errors"], {})
        self.assert_retired()
        self.assertFalse((self.run / "attempt-0001/audio").exists())
        return first, initial

    def assert_suffix(self, attempt=2):
        suffix = self.album_pcm[256 * 4:]
        receipt = self.assert_captures(attempt, {
            19: scaled(suffix, master=50, room=40), 701: b"\0" * len(suffix)})
        self.assertEqual(receipt["playlist"]["first_song_offset_frames"], 256)
        self.assertEqual(receipt["playlist"]["first_song"], 1)
        self.assertFalse((self.run / f"attempt-{attempt:04}" / "segment-0001").exists())

    def test_exact_retry_preserves_samples_mix_fresh_identity_and_failure_history(self):
        first, initial = self.fail_playback()
        scheduled = self.wait_event("recovery_scheduled")
        self.assertEqual((scheduled["retry"], scheduled["delay_ms"]), (1, 250))
        self.assertEqual(self.wait_event("recovery_retry")["retry"], 1)
        second = self.wait_event("started", attempt=2)
        self.assertIsNone(second.get("seq"))
        self.assertEqual(second["queue_start_frame"], 256)
        self.assertNotEqual(first["stream_id"], second["stream_id"])
        self.assertNotEqual(first["anchor_ns"], second["anchor_ns"])
        self.wait_event("queue_ended", attempt=2)
        self.assert_suffix()
        self.assert_retired()
        for member in fixture.MEMBERS:
            before = json.loads((self.window(1) / f"member-{member}.identity.json").read_text())
            after = json.loads((self.window(2) / f"member-{member}.identity.json").read_text())
            self.assertNotEqual(before["key_sha256"], after["key_sha256"])
        self.assertEqual(sum(row["event"] == "completed" and row.get("seq") == 3
                             for row in self.events), 1)
        self.send(4, "status")
        status = self.wait_event("completed", seq=4)
        self.assertEqual(status["recovery"], {"max_attempts": 1, "attempts": 1,
                                              "remaining_attempts": 0, "pending": None})
        self.assertEqual((status["state"], status["failure_count"], status["attempt"],
                          status["exit_code"]), ("ended", 1, 2, 1))
        self.assertEqual(status["last_failure"], {"reason": "playback_failed", "attempt": 1})
        self.assertEqual(status["mix"], initial["mix"])
        self.assertEqual(status["group"], initial["group"])
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop_with_failure_exit(5)

    def test_pause_cancels_timer_before_manual_resume_at_observed_prefix(self):
        _, initial = self.fail_playback(pause=True)
        paused = self.wait_event("completed", seq=4)
        self.assertEqual((paused["state"], paused["queue_frame"]), ("paused", 256))
        self.assertTrue(paused["stop_confirmed"])
        cancelled = [row for row in self.events if row["event"] == "recovery_cancelled"]
        self.assertEqual([(row.get("seq"), row["reason"]) for row in cancelled],
                         [(4, "playback_command")])
        time.sleep(0.35)
        self.send(5, "status")
        status = self.wait_event("completed", seq=5)
        self.assertEqual(status["recovery"], {"max_attempts": 1, "attempts": 0,
                                              "remaining_attempts": 1, "pending": None})
        self.assertEqual((status["failure_count"], status["exit_code"]), (1, 1))
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "recovery_retry" for row in self.events))
        self.send(6, "resume")
        self.assertEqual(self.wait_event("started", attempt=2)["queue_start_frame"], 256)
        self.wait_event("completed", seq=6)
        self.wait_event("queue_ended", attempt=2)
        self.assert_suffix()
        self.send(7, "status")
        status = self.wait_event("completed", seq=7)
        self.assertEqual(status["mix"], initial["mix"])
        self.assertEqual(status["recovery"]["attempts"], 0)
        self.assertEqual((status["failure_count"], status["exit_code"]), (1, 1))
        self.stop_with_failure_exit(8)


if __name__ == "__main__":
    unittest.main()
