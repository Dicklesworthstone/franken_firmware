"""Signals at publication boundaries must not expose cancelled group audio.

The peers are independent localhost protocol fixtures. These checks exercise
real transport, captured samples, WAV export and deferred signal handling; they
make no claim about firmware rendering or physical output.
"""
import json
import os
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
from cancellation import Cancellation, PlaybackCancelled


class CancellationPublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.binary = self.directory / "independent-wave-peer"
        fixture = ROOT / "tests/playback/test_wave_group.py"
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n",
            encoding="utf-8")
        self.binary.chmod(0o700)
        self.source = self.directory / "program.wav"

    def program(self, frames):
        pcm = b"".join(struct.pack("<hh", (index * 7237 % 65536) - 32768,
                                   32767 - (index * 5743 % 65536))
                       for index in range(frames))
        with wave.open(str(self.source), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(pcm)
        return pcm

    def assert_wav(self, path, expected):
        with wave.open(str(path), "rb") as reader:
            self.assertEqual(reader.getparams()[:4], (2, 2, 48000, len(expected) // 4))
            self.assertEqual(reader.readframes(reader.getnframes()), expected)

    def assert_cancelled(self, output, error, signum):
        self.assertEqual(error.signum, signum)
        self.assertFalse((output / "audio").exists())
        self.assertEqual(list(output.glob("partial/*.wav")), [])
        report = json.loads((output / "cancellation.json").read_text())
        self.assertEqual(report, error.report)
        self.assertEqual(report["signal"], signal.Signals(signum).name)
        self.assertTrue(report["stop_confirmed"], report)
        self.assertEqual(report["member_errors"], {})
        return report

    def test_cancel_while_failed_peer_stop_is_pending_keeps_healthy_audio_private(self):
        # Member 2 receives its initial credit window but cannot drain the full
        # program. Member 1 has a complete, independently checked capture.
        expected = self.program(20 * 256 + 13)
        output = self.directory / "partial-stop-race"
        original = group._CancellableChildren.completed
        injected = []

        def signal_during_failed_stop(supervisor, child, *args, **kwargs):
            if child["name"] == "member-2" and not injected:
                injected.append(True)
                signal.raise_signal(signal.SIGINT)
            return original(supervisor, child, *args, **kwargs)

        environment = {"FFW_TEST_WAVE_STALL_PEER": "2", "FFW_TEST_WAVE_CORRUPT_CAPTURE": "0"}
        with mock.patch.dict(os.environ, environment), \
                mock.patch.object(group._CancellableChildren, "completed", signal_during_failed_stop), \
                Cancellation() as cancellation:
            with self.assertRaises(PlaybackCancelled) as caught:
                group.play(self.binary, self.source, 2, output, cancellation=cancellation)

        self.assertEqual(injected, [True], "the test must reach the failed member's STOP wait")
        report = self.assert_cancelled(output, caught.exception, signal.SIGINT)
        self.assertEqual(report["started_members"], [1, 2])
        self.assertEqual(report["completed_members"], [1])
        self.assertEqual(report["stopped_members"], [2])
        # A fully validated WAV existed before the cancellation. Its presence
        # in private staging cannot become a published partial success.
        self.assert_wav(output / "partial-preparing/member-1.wav", expected)
        self.assertFalse((output / "transport-failure.json").exists())

    def test_cancel_during_last_full_group_export_prevents_audio_publication(self):
        expected = self.program(257)
        output = self.directory / "complete-export-race"
        original = group.export_member
        exported = []

        def signal_after_last_export(directory, staged, member, *args, **kwargs):
            result = original(directory, staged, member, *args, **kwargs)
            exported.append(member)
            if member == 2:
                signal.raise_signal(signal.SIGTERM)
            return result

        environment = {"FFW_TEST_WAVE_STALL_PEER": "", "FFW_TEST_WAVE_CORRUPT_CAPTURE": "0"}
        with mock.patch.dict(os.environ, environment), \
                mock.patch.object(group, "export_member", signal_after_last_export), \
                Cancellation() as cancellation:
            with self.assertRaises(PlaybackCancelled) as caught:
                group.play(self.binary, self.source, 2, output, cancellation=cancellation)

        self.assertEqual(exported, [1, 2], "both real WAV exports must finish before the signal")
        report = self.assert_cancelled(output, caught.exception, signal.SIGTERM)
        self.assertEqual(report["phase"], "exporting")
        self.assertEqual(report["completed_members"], [1, 2])
        self.assertEqual(report["stopped_members"], [])
        for member in (1, 2):
            self.assert_wav(output / f"preparing/member-{member}.wav", expected)
            events = json.loads((output / f"member-{member}.events.json").read_text())
            terminal = [event for event in events if event["event"] == "done"]
            self.assertEqual(len(terminal), 1)
            self.assertIs(terminal[0]["finish_permitted"], True)


if __name__ == "__main__":
    unittest.main()
