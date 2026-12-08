"""Recover real host playback after missing UDP credit with observed STOP.

The independent peers validate authenticated packets and exact PCM. They are
process-contract fixtures, not native renderer or physical-device evidence.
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
import test_session_recovery_process as failure_fixture


class AutomaticRecoveryProcessTests(unittest.TestCase):
    setUp = fixture.SessionProcessTests.setUp
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    held = fixture.SessionProcessTests.held
    assert_capture = fixture.SessionProcessTests.assert_capture
    stop_with_failure_exit = failure_fixture.SessionRecoveryProcessTests.stop_with_failure_exit

    def start(self, *, fault="", invalid_start=False):
        if invalid_start:
            self.binary.write_text(
                f"#!{sys.executable}\nimport runpy\n"
                f"runpy.run_path({str(Path(failure_fixture.__file__).resolve())!r}, "
                "run_name='__session_recovery_peer__')\n")
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(fixture.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run),
             "--recover-attempts", "1"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assertEqual(ready["state"], "paused")
        return ready

    def fail_playback(self, *, fault=""):
        self.start(fault=fault)
        self.send(1, "play")
        started = self.wait_event("started", seq=1)
        self.wait_event("completed", seq=1)
        self.held()
        failed = self.wait_event("playback_failed", timeout=30)
        self.assertTrue(failed["stop_confirmed"])
        self.assertEqual(failed["phase"], "playback")
        self.assertEqual(failed["failure_count"], 1)
        report = json.loads((self.run / "attempt-0001/failure-stop.json").read_text())
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["stopped_members"], list(fixture.MEMBERS))
        for member in fixture.MEMBERS:
            previous = self.run / "attempt-0001"
            self.assertTrue((previous / f"member-{member}.stop-received").exists())
            with self.assertRaises(ProcessLookupError):
                os.kill(int((previous / f"member-{member}.pid").read_text()), 0)
        return started, failed

    def test_transient_credit_failure_restarts_exact_suffix_with_new_identity(self):
        first, failed = self.fail_playback()
        self.assertEqual(failed["frame"], 256)
        scheduled = self.wait_event("recovery_scheduled")
        self.assertEqual((scheduled["retry"], scheduled["delay_ms"]), (1, 250))
        retried = self.wait_event("recovery_retry")
        self.assertEqual(retried["retry"], 1)
        second = self.wait_event("started", attempt=2)
        self.assertIsNone(second["seq"])
        self.assertEqual(second["source_frame"], 256)
        self.assertNotEqual(first["stream_id"], second["stream_id"])
        self.assertNotEqual(first["anchor_ns"], second["anchor_ns"])
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[256 * 4:])
        for member in fixture.MEMBERS:
            before = json.loads((self.run / "attempt-0001" / f"member-{member}.identity.json").read_text())
            after = json.loads((self.run / "attempt-0002" / f"member-{member}.identity.json").read_text())
            self.assertNotEqual(before["key_sha256"], after["key_sha256"])
        self.send(2, "status")
        status = self.wait_event("completed", seq=2)
        self.assertEqual(status["recovery"], {
            "max_attempts": 1, "attempts": 1, "remaining_attempts": 0, "pending": None})
        self.assertEqual((status["failure_count"], status["attempt"]), (1, 2))
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop_with_failure_exit(3)

    def test_pause_cancels_scheduled_recovery_and_keeps_manual_resume_available(self):
        self.fail_playback()
        self.wait_event("recovery_scheduled")
        self.send(2, "pause")
        paused = self.wait_event("completed", seq=2)
        self.assertEqual((paused["state"], paused["frame"]), ("paused", 256))
        self.assertTrue(any(row["event"] == "recovery_cancelled" for row in self.events))
        time.sleep(0.35)
        self.send(3, "status")
        status = self.wait_event("completed", seq=3)
        self.assertEqual(status["recovery"], {
            "max_attempts": 1, "attempts": 0, "remaining_attempts": 1, "pending": None})
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "recovery_retry" for row in self.events))
        self.send(4, "resume")
        self.assertEqual(self.wait_event("started", seq=4)["source_frame"], 256)
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[256 * 4:])
        self.stop_with_failure_exit(5)

    def test_unknown_common_cursor_stays_paused_until_explicit_seek(self):
        _, failed = self.fail_playback(fault="divergent")
        self.assertIsNone(failed["frame"])
        self.assertFalse(failed["resume_available"])
        self.send(2, "status")
        status = self.wait_event("completed", seq=2)
        self.assertIsNone(status["recovery"]["pending"])
        self.assertEqual(status["recovery"]["attempts"], 0)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "recovery_scheduled" for row in self.events))
        self.send(3, "seek", frame=777)
        self.wait_event("completed", seq=3)
        self.send(4, "play")
        self.assertEqual(self.wait_event("started", seq=4)["source_frame"], 777)
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[777 * 4:])
        self.stop_with_failure_exit(5)

    def test_invalid_start_never_uses_automatic_transport_recovery(self):
        self.start(invalid_start=True)
        self.send(1, "play")
        self.wait_event("rejected", seq=1)
        failure = self.wait_event("playback_failed")
        self.assertEqual(failure["failure_kind"], "validation_failed")
        self.send(2, "status")
        status = self.wait_event("completed", seq=2)
        self.assertIsNone(status["recovery"]["pending"])
        self.assertEqual(status["recovery"]["attempts"], 0)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "recovery_scheduled" for row in self.events))
        self.stop_with_failure_exit(3)


if __name__ == "__main__":
    unittest.main()
