"""Whole-program timing with independent localhost UDP receiver processes."""
import hashlib
import json
from pathlib import Path
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import continuous
import group
from cancellation import Cancellation, PlaybackCancelled
import session_program
from session_sources import PreparedTrack
import test_wave_group as fixtures


class ContinuousTests(unittest.TestCase):
    setUp = fixtures.WaveGroupTests.setUp
    make_program = fixtures.WaveGroupTests.make_program

    def test_successor_launch_spacing_uses_only_unused_lead_and_respects_abort(self):
        now = 0
        waits = []
        abort = threading.Event()
        control = continuous._SegmentControl(Cancellation(), abort)
        launch = control.launch_pacer(2_000_000_000)

        def advance(seconds):
            nonlocal now
            duration = round(seconds * 1_000_000_000)
            waits.append(duration)
            now += duration

        with mock.patch.object(continuous, "time") as clock, mock.patch.object(abort, "wait", advance):
            clock.time_ns.side_effect = clock.monotonic_ns.side_effect = lambda: now
            launch()
            now += 30_000_000
            launch()  # Only the remaining 70 ms are needed.
            now += 130_000_000
            launch()  # Slow spawn already exceeded the desired spacing.
            now = 970_000_000
            launch()
            launch()  # Only 30 ms remain before the READY budget.
            launch()
            self.assertEqual(waits, [70_000_000, 30_000_000])
            self.assertEqual(now, 1_000_000_000)
            abort.set()
            with self.assertRaisesRegex(ValueError, "another program segment failed"):
                launch()

    def test_clock_discards_descheduled_sample_without_reusing_its_wall_time(self):
        with mock.patch.object(continuous, "time") as clock:
            clock.monotonic_ns.side_effect = [0, 5_000_000, 5_000_100, 5_000_200]
            clock.time_ns.side_effect = [1_000_000_000, 1_005_000_150]
            self.assertEqual(continuous._clock_offset(), 1_000_000_000)
            self.assertEqual(clock.time_ns.call_count, 2)

    def test_continually_uncertain_clock_refuses_start_after_bounded_retries(self):
        track = PreparedTrack(self.source, 257, "a", "b")
        with mock.patch.object(continuous, "time") as clock, mock.patch.object(group, "play") as play:
            clock.monotonic_ns.side_effect = [i * 1_000_001 for i in range(6)]
            with self.assertRaisesRegex(continuous.ProgramClockError, "program_clock_uncertain"):
                continuous.schedule(self.receiver, self.directory, (track,), 2, Cancellation())
            self.assertEqual(clock.time_ns.call_count, 3)
            play.assert_not_called()

    def test_precise_clock_step_is_never_retried_or_rebased(self):
        track = PreparedTrack(self.source, 257, "a", "b")
        with mock.patch.object(continuous, "time") as clock, mock.patch.object(group, "play") as play:
            clock.monotonic_ns.side_effect = [0, 100, 120, 200, 300]
            clock.time_ns.side_effect = [1_000_000_050, 1_002_000_251]
            with self.assertRaisesRegex(continuous.ProgramClockError, "program_clock_changed"):
                continuous.schedule(self.receiver, self.directory, (track,), 2, Cancellation())
            self.assertEqual(clock.time_ns.call_count, 2)
            play.assert_not_called()

    def test_whole_program_crosses_real_receiver_limit_on_one_timeline(self):
        frames = 480_000 + 257
        pcm = self.make_program(frames)
        directory = self.directory / "whole"
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts/playback/continuous.py"),
             "--binary", str(self.receiver), "--program", str(self.source),
             "--members", "2", "--output-dir", str(directory)],
            capture_output=True, timeout=45)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(json.loads((directory / "audio/session.json").read_text()), summary)
        self.assertEqual(summary["source_pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        self.assertEqual([row["frames"] for row in summary["segments"]], [480_000, 257])
        first = summary["anchor_ns"]
        for index in (0, 1):
            part = directory / f"segment-{index:04}"
            receipt = json.loads((part / "audio/session.json").read_text())
            self.assertEqual(receipt["anchor_ns"], first + index * 10**10)
            for member in (1, 2):
                records = (part / f"member-{member}.jsonl").read_bytes().splitlines()
                for block, encoded in enumerate(records):
                    row = json.loads(encoded)
                    position = index * 480_000 + block * 256
                    self.assertEqual(row["presentation_ns"], first + position * 10**9 // 48_000)
        for member in (1, 2):
            with wave.open(str(directory / f"audio/member-{member}.wav"), "rb") as audio:
                self.assertEqual(audio.getnframes(), frames)
                self.assertEqual(audio.readframes(frames), pcm)

    def test_missed_start_does_not_issue_a_rebased_start(self):
        children = mock.Mock()
        control = group._RunControl(None, target_anchor_ns=time.time_ns() + 50_000_000)
        with self.assertRaisesRegex(ValueError, "START window"):
            group.start_timeline(children, {1: object()}, ("127.0.0.1", 9999),
                                 257, {1: "prepared"}, session=control)
        children.command.assert_not_called()
        self.assertFalse(control.started_members)

    def test_overlapping_provisioning_and_bounded_window(self):
        rendezvous = threading.Barrier(2, timeout=5)
        calls = {}
        lock = threading.Lock()
        running = peak = 0

        def send(binary, source, members, directory, **options):
            nonlocal running, peak
            with lock:
                running += 1
                peak = max(peak, running)
                calls[directory.name] = options["target_anchor_ns"]
            if directory.name in ("segment-0000", "segment-0001"):
                rendezvous.wait()
            with lock:
                running -= 1
            return {"anchor_ns": options["target_anchor_ns"]}

        tracks = tuple(PreparedTrack(self.source, count, "a", "b") for count in (1, 1, 1, 257))
        with mock.patch.object(group, "play", side_effect=send), mock.patch.object(continuous, "assemble") as join:
            continuous.schedule(self.receiver, self.directory, tracks, 2, Cancellation())
        join.assert_called_once()
        self.assertEqual(peak, 2)
        self.assertEqual([calls[f"segment-{i:04}"] - calls["segment-0000"] for i in range(4)],
                         [0, 20833, 41666, 62500])

    def test_failed_successor_stops_predecessor_and_never_publishes(self):
        ready = threading.Event()
        retired = threading.Event()

        def send(binary, source, members, directory, **options):
            if directory.name == "segment-0000":
                ready.set()
                try:
                    for _ in range(500):
                        time.sleep(.01)
                        options["cancellation"].check()
                    self.fail("sibling failure did not abort receiver")
                finally:
                    retired.set()
            self.assertTrue(ready.wait(5))
            raise ValueError("second receiver failed")

        tracks = (PreparedTrack(self.source, 257, "a", "b"),) * 3
        with mock.patch.object(group, "play", side_effect=send) as play, mock.patch.object(continuous, "assemble") as join:
            with self.assertRaisesRegex(ValueError, "second receiver failed"):
                continuous.schedule(self.receiver, self.directory, tracks, 1, Cancellation())
        self.assertTrue(retired.is_set())
        self.assertEqual(play.call_count, 2)
        join.assert_not_called()

    def test_cancellation_reaches_both_finite_groups_and_prevents_publication(self):
        self.make_program(24_000 + 257)
        directory = self.directory / "cancelled"
        signals = Cancellation()
        play = group.play
        started = set()
        lock = threading.Lock()

        def start(binary, source, members, folder, **options):
            def observe(event):
                with lock:
                    started.add(folder.name)
                    if len(started) == 2:
                        signals._record(signal.SIGTERM, None)
            return play(binary, source, members, folder, on_started=observe, **options)

        with mock.patch.object(group, "play", side_effect=start), \
                mock.patch.object(session_program, "SEGMENT_FRAMES", 24_000):
            with self.assertRaises(PlaybackCancelled):
                continuous.play_program(self.receiver, self.source, directory, members=2, signals=signals)
        self.assertEqual(len(started), 2)
        for index in (0, 1):
            report = json.loads((directory / f"segment-{index:04}/cancellation.json").read_text())
            self.assertTrue(report["stop_confirmed"])
            self.assertEqual(report["stopped_members"], [1, 2])
        self.assertFalse((directory / "audio").exists())


if __name__ == "__main__":
    unittest.main()
