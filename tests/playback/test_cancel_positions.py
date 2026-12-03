"""Cancellation positions at boundaries outside the active child supervisor."""
import json
from pathlib import Path
import signal
import struct
import sys
import tempfile
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group
from cancellation import PlaybackCancelled


class CancellationPositionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def cancelled(self, control):
        error = PlaybackCancelled(signal.SIGTERM)
        control.record_cancellation(error)
        return error.report

    def completed(self, profiles):
        control = group._RunControl(None)
        control.directory = self.directory
        control.frames = 257
        control.phase = "exporting"
        control.profiles = profiles
        control.receivers = dict.fromkeys(profiles)
        control.started_members = set(profiles)
        control.completed_members = set(profiles)
        return control

    def test_cancellation_before_directory_creation_has_authoritative_zero_cursor(self):
        class BeforeAdmission:
            def check(self):
                raise PlaybackCancelled(signal.SIGTERM)

            def suspend(self):
                pass

        uncreated = self.directory / "attempt"
        with self.assertRaises(PlaybackCancelled) as caught:
            group.play(self.directory / "unused-binary", self.directory / "unused-source", 2,
                       uncreated, cancellation=BeforeAdmission())
        self.assertFalse(uncreated.exists())
        report = caught.exception.report
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["started_members"], [])
        self.assertEqual(report["member_positions"], {})
        self.assertEqual(report["resume_position"]["status"], "exact")
        self.assertEqual(report["resume_position"]["source_frame"], 0)
        self.assertEqual(report["resume_position"]["reason"], "not_started")

    def test_all_completed_prepared_members_retain_end_position_during_export(self):
        report = self.cancelled(self.completed({19: "prepared", 701: "prepared"}))
        self.assertEqual(report["completed_members"], [19, 701])
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["resume_position"]["status"], "exact")
        self.assertEqual(report["resume_position"]["source_frame"], 257)
        self.assertEqual(set(report["member_positions"]), {"19", "701"})
        self.assertEqual(json.loads((self.directory / "cancellation.json").read_bytes()), report)

    def test_started_member_without_completion_cannot_inherit_another_members_cursor(self):
        control = self.completed({19: "prepared", 701: "prepared"})
        control.completed_members.remove(701)
        report = self.cancelled(control)
        self.assertFalse(report["stop_confirmed"])
        self.assertEqual(report["member_errors"], {"701": "stop_unconfirmed"})
        self.assertEqual(set(report["member_positions"]), {"19"})
        self.assertEqual(report["resume_position"]["status"], "unknown")
        self.assertIsNone(report["resume_position"]["source_frame"])

    def test_protected_completion_is_not_recast_as_a_prepared_resume_position(self):
        report = self.cancelled(self.completed({19: "prepared", 701: "play5"}))
        self.assertTrue(report["stop_confirmed"])
        self.assertIsNone(report["member_positions"]["701"]["source_frame"])
        self.assertEqual(report["resume_position"]["status"], "unknown")
        self.assertEqual(report["resume_position"]["reason"], "member_position_unknown")

    def test_cleanup_failure_invalidates_an_existing_exact_resume_qualification(self):
        control = self.completed({19: "prepared"})
        first = self.cancelled(control)
        self.assertEqual(first["resume_position"]["status"], "exact")
        control.stopped = first
        control.directory = None
        error = PlaybackCancelled(signal.SIGTERM)
        error.cleanup_failed = True
        control.record_cancellation(error)
        self.assertFalse(error.report["stop_confirmed"])
        self.assertEqual(error.report["resume_position"]["status"], "unknown")
        self.assertIsNone(error.report["resume_position"]["source_frame"])
        self.assertEqual(error.report["resume_position"]["reason"], "stop_unconfirmed")

    def test_cancellation_after_real_receiver_completion_retains_source_end(self):
        source = self.directory / "source.wav"
        with wave.open(str(source), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(struct.pack("<hh", 73, -41) * 257)
        receiver = self.directory / "receiver"
        fixture = ROOT / "tests/playback/test_wave_group.py"
        receiver.write_text(f"#!{sys.executable}\nimport runpy\n"
                            f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n")
        receiver.chmod(0o700)
        directory = self.directory / "attempt"
        with mock.patch.object(group, "export_member", side_effect=PlaybackCancelled(signal.SIGTERM)):
            with self.assertRaises(PlaybackCancelled) as caught:
                group.play(receiver, source, 2, directory)
        self.assertFalse((directory / "audio").exists())
        report = caught.exception.report
        self.assertEqual(report["phase"], "exporting")
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["completed_members"], [1, 2])
        self.assertEqual(report["resume_position"]["source_frame"], 257)


if __name__ == "__main__":
    unittest.main()
