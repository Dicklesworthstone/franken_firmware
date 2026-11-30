import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import wave

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/q03"))
import output_skew as skew


class OutputSkewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "capture.wav"

    def write(self, channels, rate=48000):
        with wave.open(str(self.path), "wb") as out:
            out.setparams((len(channels), 2, rate, 0, "NONE", ""))
            out.writeframes(np.stack(channels, axis=1).astype("<i2").tobytes())

    def track(self, offsets, gain=1.0):
        samples = np.full(skew.RATE * len(offsets), 40, dtype="<i2")
        for index, offset in enumerate(offsets):
            if offset is not None:
                at = index * skew.RATE + skew.FIRST + offset
                samples[at:at + skew.LENGTH] += (gain * skew.marker(index)).astype("<i2")
        return samples

    def test_stimulus_cli_round_trip_and_exclusive_output(self):
        cmd = [sys.executable, str(ROOT / "scripts/q03/output_skew.py")]
        args = ["generate", str(self.path), "--markers", "2"]
        subprocess.run(cmd + args, check=True)
        self.assertEqual(subprocess.run(cmd + args, capture_output=True).returncode, 2)
        result = subprocess.run(cmd + ["analyze", *args[1:]], capture_output=True, check=True)
        report = json.loads(result.stdout)
        self.assertTrue(report["within_window_limits"])
        self.assertEqual(report["pairs"][0]["measured"], 2)
        self.assertEqual(report["pairs"][0]["max_abs_frames"], 0)

    def test_signed_delays_all_pairs_including_non_reference_pair(self):
        self.write([self.track([0, 0]), self.track([-80, -80], -0.75),
                    self.track([70, 90], 0.5)])
        report = skew.analyze(self.path, 2, skew.FIRST)
        self.assertFalse(report["within_window_limits"])
        self.assertEqual([r["worst_signed_frames"] for r in report["pairs"]], [-80, 90, 170])
        self.assertEqual(report["pairs"][2]["worst_marker"], 1)

    def test_wrong_marker_duplicate_clip_and_missing_window_count(self):
        clean = self.track([0] * 3)
        bad = clean.copy()
        at = skew.FIRST
        bad[at:at + skew.LENGTH] = skew.marker(2)
        at += skew.RATE
        bad[at + 1500:at + 1500 + skew.LENGTH] = skew.marker(1)
        bad[at + skew.RATE + 10] = 32767
        self.write([clean, bad])
        report = skew.analyze(self.path, 4, skew.FIRST)
        self.assertFalse(report["within_window_limits"])
        self.assertEqual(report["pairs"][0]["measured"], 0)
        self.assertEqual(report["detection_errors"],
                         {"missing": 1, "ambiguous": 1, "clipped": 1, "incomplete_window": 1})
        self.assertIsNone(report["pairs"][0]["p99_abs_frames"])

    def test_percentile_boundary_and_single_delayed_outlier(self):
        self.write([self.track([0] * 100), self.track([96] * 99 + [240])])
        report = skew.analyze(self.path, 100, skew.FIRST)
        self.assertTrue(report["within_window_limits"])
        self.assertEqual(report["pairs"][0]["p99_abs_frames"], 96)
        self.assertEqual(report["pairs"][0]["max_abs_frames"], 240)
        self.write([self.track([0]), self.track([241])])
        self.assertFalse(skew.analyze(self.path, 1, skew.FIRST)["within_window_limits"])

    def test_program_relative_delays_through_cli(self):
        rng = np.random.default_rng(162)
        dry = np.convolve(rng.normal(0, 700, 2 * skew.RATE), [0.25, 0.5, 0.25], mode="same")
        self.write([dry, -0.7 * np.roll(dry, 48) + 22, 1.5 * np.roll(dry, -24)])
        cmd = [sys.executable, str(ROOT / "scripts/q03/output_skew.py"), "analyze-program",
               str(self.path), "--windows", "2"]
        report = json.loads(subprocess.run(cmd, check=True, capture_output=True).stdout)
        self.assertEqual(report["expected_windows"], 2)
        self.assertEqual([p["worst_signed_frames"] for p in report["pairs"]], [48, -24, -72])
        self.assertEqual([p["measured"] for p in report["pairs"]], [2, 2, 2])

    def test_program_refuses_silence_periodicity_unrelated_or_clipped_audio(self):
        rng = np.random.default_rng(984)
        noise = rng.integers(-1000, 1000, skew.RATE, dtype="<i2")
        tone = np.round(np.sin(np.arange(skew.RATE) * 2 * np.pi / 48) * 1000)
        clipped = noise.copy()
        clipped[skew.FIRST + 5] = 32767
        for first, second, reason in (
                (noise * 0, noise, "quiet_reference"), (tone, tone, "ambiguous"),
                (noise, noise[::-1], "missing"), (clipped, noise, "clipped_reference")):
            with self.subTest(reason=reason):
                self.write([first, second])
                report = skew.analyze(self.path, 1, skew.FIRST, program=True)
                self.assertEqual(report["detection_errors"], {reason: 1})
                self.assertFalse(report["within_window_limits"])

    def test_program_counts_partial_capture_and_skew_outlier(self):
        noise = np.random.default_rng(234).integers(-1000, 1000, skew.RATE, dtype="<i2")
        self.write([noise, np.roll(noise, -300)])
        report = skew.analyze(self.path, 2, skew.FIRST, program=True)
        self.assertFalse(report["within_window_limits"])
        self.assertEqual(report["pairs"][0]["worst_signed_frames"], -300)
        self.assertEqual(report["pairs"][0]["measured"], 1)
        self.assertEqual(report["first_detection_failure"], {"window": 1, "reason": "incomplete_window"})

    def test_common_transient_cannot_hide_late_program(self):
        rng = np.random.default_rng(123)
        a = rng.integers(-100, 100, skew.RATE, dtype="<i2")
        b = np.roll(a, 300)
        for samples in (a, b):
            samples[skew.FIRST + 1200] = 24000
        self.write([a, b])
        report = skew.analyze(self.path, 1, skew.FIRST, program=True)
        self.assertFalse(report["within_window_limits"])
        self.assertEqual(report["detection_errors"], {"inconsistent_program_delay": 1})
        self.assertEqual(report["pairs"][0]["measured"], 0)

    def test_single_click_cannot_establish_program_alignment(self):
        click = np.zeros(skew.RATE, dtype="<i2")
        click[skew.FIRST + 300] = 20000
        self.write([click, click])
        report = skew.analyze(self.path, 1, skew.FIRST, program=True)
        self.assertFalse(report["within_window_limits"])
        self.assertEqual(report["detection_errors"], {"insufficient_program_support": 1})

    def test_music_excerpt_with_quiet_intro_drums_and_harmonics(self):
        rng = np.random.default_rng(55)
        t = np.arange(skew.RATE)
        # A pitched chord under two independent, short percussive bursts.
        mix = 140 * np.sin(t * (2 * np.pi * 220 / skew.RATE))
        mix += 120 * np.sin(t * (2 * np.pi * 329.63 / skew.RATE))
        for offset in (1400, 2800):
            start = skew.FIRST + offset
            mix[start:start + 500] += rng.normal(0, 1600, 500) * np.exp(-np.arange(500) / 200)
        mix[skew.FIRST:skew.FIRST + 1024] = 0
        self.write([mix, np.roll(mix, -63) * -0.8 + 17])
        report = skew.analyze(self.path, 1, skew.FIRST, program=True)
        self.assertTrue(report["within_window_limits"], report)
        self.assertEqual(report["pairs"][0]["worst_signed_frames"], -63)

    def test_in_place_change_after_hash_invalidates_capture(self):
        self.write([self.track([0]), self.track([0])])
        original = skew.observe_markers

        def change_audio(pcm, index):
            with self.path.open("ab") as out:
                out.write(b"changed")
            return original(pcm, index)

        with mock.patch.object(skew, "observe_markers", side_effect=change_audio):
            with self.assertRaisesRegex(ValueError, "capture changed"):
                skew.analyze(self.path, 1, skew.FIRST)

    def test_invalid_capture_geometry(self):
        for channels, rate in ((1, 48000), (2, 44100)):
            self.write([self.track([0])] * channels, rate)
            with self.assertRaises(ValueError):
                skew.analyze(self.path, 1, skew.FIRST)


if __name__ == "__main__":
    unittest.main()
