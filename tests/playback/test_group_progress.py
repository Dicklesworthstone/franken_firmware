"""Transport credit reflects all admitted members, even when output fails."""
from collections import deque
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group
import wave_source
from test_wave_source import EPOCH, KEY, STREAM, feedback


class GroupProgressTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / "peer"
        fixture = ROOT / "tests/playback/test_wave_group.py"
        self.binary.write_text(f"#!{sys.executable}\nimport runpy\n"
                               f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n")
        self.binary.chmod(0o700)
        self.wav = self.root / "source.wav"
        with wave.open(str(self.wav), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(bytes(257 * 4))

    def test_observe_authenticated_minimum_through_short_tail_and_reordering(self):
        # Release one feedback batch per publisher pass, after each packet
        # pair. Claims for unsent packets, the wrong epoch or a different
        # member must not move the group minimum.
        loopback = "127.0.0.1"
        peers = {n: ((loopback, 1000 + n), (loopback, 2000 + n)) for n in (1, 2)}
        sender = mock.Mock(family=socket.AF_INET)
        sender.getsockopt.return_value = socket.SOCK_DGRAM
        sender.getsockname.return_value = (loopback, 999)
        sender.sendto.side_effect = lambda packet, _peer: len(packet)
        one, two = peers[1][1], peers[2][1]
        reports = deque([
            None,
            (feedback(1, 1), one), (feedback(2, 2), two),
            (feedback(2, 1, epoch=EPOCH + 1), two), (feedback(2, 1, key=bytes(32)), two),
            (feedback(2, 1), one), None,
            (feedback(1, 2), one), (feedback(2, 1), two), None,
            (feedback(2, 0), two), (feedback(2, 1), two), (feedback(1, 1), one), None,
            (feedback(2, 3), two), (feedback(2, 3), two), None,
            (feedback(1, 3), one), None,
        ])

        def receive(_size):
            report = reports.popleft()
            if report is None:
                raise BlockingIOError
            return report

        sender.recvfrom.side_effect = receive
        observed = []
        reader, writer = os.pipe()
        with os.fdopen(reader, "rb") as pipe, os.fdopen(writer, "wb", buffering=0) as source:
            source.write(bytes(513 * 4))
            with mock.patch.object(wave_source.time, "monotonic_ns", return_value=0), \
                    mock.patch.object(wave_source.time, "time_ns", return_value=0), \
                    mock.patch.object(wave_source.select, "poll"):
                _, counts = wave_source.publish_stream(
                    sender, pipe, 513, peers, key=KEY, stream=STREAM, epoch=EPOCH,
                    anchor_ns=100_000_000, on_progress=lambda n: observed.append((n, len(reports))))
            self.assertTrue(os.get_blocking(reader))
        self.assertEqual(observed, [(256, 9), (512, 2), (513, 0)])
        self.assertEqual([counts[n]["rejected_reports"] for n in (1, 2)], [1, 3])

    def test_live_group_callback_after_start_before_capture_verification(self):
        observed = []
        directory = self.root / "run"
        with mock.patch.dict(os.environ, {"FFW_TEST_WAVE_CORRUPT_CAPTURE": "1"}):
            with self.assertRaises(ValueError):
                group.play(self.binary, self.wav, 2, directory,
                           on_started=lambda _: observed.append(0), on_progress=observed.append)
        self.assertEqual(observed[0], 0)
        self.assertEqual(observed[-1], 257)
        self.assertEqual(observed, sorted(set(observed)))
        self.assertFalse((directory / "audio").exists())

    def test_a_stalled_member_never_disappears_from_the_minimum(self):
        with wave.open(str(self.wav), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(bytes(256 * 4 * 65))
        observed = []
        with mock.patch.dict(os.environ, {"FFW_TEST_WAVE_STALL_PEER": "2"}):
            with self.assertRaises(wave_source.WaveTransferError) as failed:
                group.play(self.binary, self.wav, 2, self.root / "run", on_progress=observed.append)
        self.assertEqual(failed.exception.peers[1]["consumed_next"], 65)
        self.assertEqual(failed.exception.peers[2]["consumed_next"], 0)
        self.assertEqual(observed, [])

    def test_callback_failure_stops_members_and_invalid_observer_is_preflighted(self):
        directory = self.root / "run"
        with self.assertRaisesRegex(ValueError, "must be callable"):
            group.play(self.binary, self.wav, 2, directory, on_progress=1)
        with self.assertRaisesRegex(ValueError, "PCM source"):
            group.play(self.binary, self.root / "source.ogg", 2, directory, on_progress=lambda _: None)
        self.assertFalse(directory.exists())

        def fail(_frames):
            raise OSError("progress unavailable")

        with wave.open(str(self.wav), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(bytes(256 * 4 * 65))
        with self.assertRaisesRegex(OSError, "progress unavailable"):
            group.play(self.binary, self.wav, 2, directory, on_progress=fail)
        failure = json.loads((directory / "failure-stop.json").read_text())
        self.assertEqual(failure["stopped_members"], [1, 2])
        self.assertTrue(failure["stop_confirmed"])
        self.assertFalse((directory / "audio").exists())


if __name__ == "__main__":
    unittest.main()
