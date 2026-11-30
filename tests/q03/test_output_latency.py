import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import wave

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/q03"))
import output_latency as latency
from output_skew import FIRST, LENGTH, RATE, marker


class OutputLatencyTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.capture = Path(temp.name) / "capture.wav"

    def recording(self, specs, channels=3):
        samples = np.full((RATE * len(specs), channels), 87, dtype=np.int16)
        for index, offsets in enumerate(specs):
            for chan, offset in enumerate(offsets):
                if offset is not None:
                    at = index * RATE + FIRST + offset
                    samples[at:at + LENGTH, chan] += marker(index) * (-1 if chan else 1)
        return samples

    def write(self, samples):
        with wave.open(str(self.capture), "wb") as out:
            out.setparams((samples.shape[1], 2, RATE, 0, "NONE", ""))
            out.writeframes(samples.astype("<i2").tobytes())

    def measure(self, markers=2, **changes):
        profile = dict(markers=markers, reference=2, outputs=[latency.Output(1, 50, 3),
                                                             latency.Output(3, -50, 8)],
                       first_frame=FIRST, search_frames=10000, p99_limit=4000, max_limit=4100)
        return latency.analyze(self.capture, **(profile | changes))

    def test_jittering_recorded_reference_and_signed_per_channel_calibration(self):
        self.write(self.recording([(4050, 200, 4050), (3250, -600, 3250)]))
        result = self.measure()
        self.assertTrue(result["within_window_limits"])
        self.assertEqual(result["capture_sha256"], hashlib.sha256(self.capture.read_bytes()).hexdigest())
        a, b = result["outputs"]
        self.assertEqual((a["p99_frames"], b["p99_frames"]), (3800, 3900))
        self.assertEqual((a["max_raw_frames"], b["max_raw_frames"]), (3850, 3850))
        self.assertEqual((a["measured"], b["measured"]), (2, 2))

    def test_equal_room_arrivals_can_both_be_late(self):
        self.write(self.recording([(0, -5000, 0)]))
        report = self.measure(markers=1)
        self.assertEqual([out["status"] for out in report["outputs"]], ["outside_limits"] * 2)
        self.assertFalse(report["within_window_limits"])

    def test_uncertainty_includes_integer_onset_precision(self):
        self.write(self.recording([(4046, 0, 0)]))
        profile = {"markers": 1, "outputs": [latency.Output(1, 50, 3)]}
        row = self.measure(**profile)["outputs"][0]
        self.assertEqual((row["p99_frames"], row["status"]), (3996, "within_limits"))
        self.write(self.recording([(4047, 0, 0)]))
        self.assertEqual(self.measure(**profile)["outputs"][0]["status"], "threshold_uncertain")
        self.write(self.recording([(4055, 0, 0)]))
        self.assertEqual(self.measure(**profile)["outputs"][0]["status"], "outside_limits")

    def test_repeated_clipped_stale_and_missing_markers_keep_denominators(self):
        samples = self.recording([(244, 0, 244), (244, 0, 244), (244, 0, 244), (244, None, 244)])
        samples[FIRST + 1200:FIRST + 1200 + LENGTH, 0] += marker(0)
        samples[RATE + FIRST + 245, 0] = 32767
        at = 2 * RATE + FIRST + 244
        samples[at:at + LENGTH, 0] = marker(1)
        self.write(samples)
        a, b = self.measure(markers=5)["outputs"]
        self.assertEqual((a["expected"], a["measured"], a["status"]), (5, 0, "incomplete"))
        self.assertEqual(a["errors"], {"ambiguous": 1, "clipped": 1, "missing": 1, "unmeasured_reference": 2})
        self.assertEqual((b["expected"], b["measured"], b["errors"]), (5, 3, {"unmeasured_reference": 2}))

    def test_guard_excludes_marker_just_outside_admitted_search(self):
        self.write(self.recording([(-2, 0, 300)]))
        row = self.measure(markers=1, outputs=[latency.Output(1, 0, 0)])["outputs"][0]
        self.assertEqual(row["errors"], {"outside_search_window": 1})

    def test_incomplete_output_search_with_valid_reference(self):
        self.write(self.recording([(300, 0, 300)])[:FIRST + 10200])
        row = self.measure(markers=1)["outputs"][0]
        self.assertEqual(row["errors"], {"incomplete_window": 1})
        self.assertIsNone(row["max_frames"])

    def test_nearest_rank_p99_does_not_hide_single_maximum_excursion(self):
        stats = latency.summarize(latency.Output(1, 5, 0), [(350, i) for i in range(99)] + [(700, 99)],
                                  {}, 100, (400, 650))
        self.assertEqual((stats["p99_frames"], stats["max_frames"], stats["worst_marker"]), (350, 700, 99))
        self.assertEqual(stats["status"], "outside_limits")

    def test_changes_during_measurement_invalidate_capture(self):
        self.write(self.recording([(300, 0, 300)]))
        detect = latency.find_onset

        def changing(*args):
            with self.capture.open("ab") as raw:
                raw.write(b"changed")
            return detect(*args)

        with patch.object(latency, "find_onset", side_effect=changing), self.assertRaisesRegex(ValueError, "changed"):
            self.measure(markers=1)

    def test_cli_measures_delayed_reference_and_fails_invalid_channel_selection(self):
        self.write(self.recording([(9500, 7500, 9300)]))
        command = [sys.executable, str(ROOT / "scripts/q03/output_latency.py"), str(self.capture),
                   "--markers", "1", "--reference", "2", "--output", "1:0:2",
                   "--search-frames", "4000", "--p99-limit", "2500", "--max-limit", "3500"]
        result = subprocess.run(command, capture_output=True, check=True)
        self.assertEqual(json.loads(result.stdout)["outputs"][0]["max_frames"], 2000)
        for extra in (["--output", "2:0:0"], ["--output", "1:0:0"], ["--output", "4:0:0"],
                      ["--output", "3:0:-1"], ["--max-limit", "4001"]):
            self.assertEqual(subprocess.run(command + extra, capture_output=True).returncode, 2)
        self.assertEqual(subprocess.run(command + ["--p99-limit", "1500"], capture_output=True).returncode, 1)


if __name__ == "__main__":
    unittest.main()
