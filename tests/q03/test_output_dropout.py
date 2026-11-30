"""Independent capture and frame-level oracles for relative output inactivity."""

from dataclasses import replace
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import random
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import wave


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("q03_output_dropout", ROOT / "scripts/q03/output_dropout.py")
dropout = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = dropout
SPEC.loader.exec_module(dropout)


class Dropouts(unittest.TestCase):
    def setUp(self):
        self.area = tempfile.TemporaryDirectory()
        self.addCleanup(self.area.cleanup)
        self.path = Path(self.area.name) / "simultaneous.wav"
        self.profile = dropout.Profile(48000, 24, 4, 0, 1, (3, 2), 10, 100, 5)

    def capture(self, frames, rate=48000):
        flat = [sample for frame in frames for sample in frame]
        with wave.open(str(self.path), "wb") as out:
            out.setparams((len(frames[0]), 2, rate, 0, "NONE", "not compressed"))
            data = struct.pack("<" + "h" * len(flat), *flat)
            out.writeframes(data)
        return data

    def tones(self, levels, rate=48000):
        return self.capture([tuple(value if i % 2 else -value for value in frame)
                             for i, frame in enumerate(levels)], rate)

    def test_separate_outputs_and_source_silence_with_exact_coverage(self):
        # One active-reference dropout spans two adjacent windows only on channel 1.
        # Source silence in the next window is shared by one output only.
        blocks = [(100, 5, 6), (-100, 0, -6), (10, 0, 15),
                  (50, 0, 0), (200, 6, 0), (200, 5, 0)]
        raw = self.tones([frame for frame in blocks for _ in range(4)])
        result = dropout.measure(self.path, self.profile)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["measured_pcm_sha256"], hashlib.sha256(raw).hexdigest())
        a, b = reversed(result["outputs"])
        self.assertEqual(a["intervals"], [{"first_frame": 0, "end_frame_exclusive": 8},
                                          {"first_frame": 20, "end_frame_exclusive": 24}])
        self.assertEqual(b["intervals"], [{"first_frame": 16, "end_frame_exclusive": 24}])
        self.assertEqual(a["frames"]["shared_quiet"], 4)
        self.assertEqual(b["frames"]["output_during_reference_quiet"], 4)
        for channel in (a, b):
            self.assertEqual(channel["frames"]["reference_indeterminate"], 4)
            self.assertEqual(channel["reference_active_frames"], 16)
            self.assertEqual(channel["longest_inactivity_frames"], 8)
            self.assertEqual(sum(channel["frames"].values()), 24)
            self.assertEqual(sum(channel["windows"].values()), 6)

    def test_sample_shift_envelope_matches_brute_force_each_offset(self):
        rng = random.Random(7)
        for size, delay in ((2, 0), (4, 1), (5, 5), (7, 3)):
            for count in (25, 32, 35):
                profile = replace(self.profile, expected_frames=count, window_frames=size, delay_frames=delay,
                                  reference_active_rms=70, reference_quiet_rms=40)
                ref = [rng.choice((0, -90, 15, 25, 100)) for _ in range(count)]
                self.capture([(value, 0, 0) for value in ref])
                report = dropout.measure(self.path, profile)
                predicted = dict.fromkeys(dropout._STATES, 0)
                for start in range(0, count, size):
                    end = min(start + size, count)
                    n = end - start
                    if n < 2:
                        state = "reference_indeterminate"
                    elif start - delay < 0 or end + delay > count:
                        state = "alignment_unobserved"
                    else:
                        windows = [ref[start+k:end+k] for k in range(-delay, delay+1)]
                        energies = [n * sum(x*x for x in samples) - sum(samples)**2 for samples in windows]
                        if all(x >= (70*n)**2 for x in energies):
                            state = "relative_inactivity"
                        elif all(x <= (40*n)**2 for x in energies):
                            state = "shared_quiet"
                        else:
                            state = "reference_indeterminate"
                    predicted[state] += n
                self.assertEqual(report["outputs"][0]["frames"], predicted, (size, delay, count))

    def test_sparse_onsets_and_known_capture_lag_do_not_count_as_dropouts(self):
        reference = [0] * 8 + [200] * 4 + [0] * 4 + [200] * 16
        delayed = [0, 0] + reference[:-2]
        self.tones(list(zip(reference, delayed, delayed)))
        measured = dropout.measure(self.path, replace(self.profile, expected_frames=32, delay_frames=2))
        for ch in measured["outputs"]:
            self.assertEqual(ch["inactivity_intervals"], 0)
            self.assertGreater(ch["reference_active_frames"], 0)
            self.assertEqual(ch["frames"]["alignment_unobserved"], 8)

    def test_constant_recorder_bias_and_held_nonzero_samples_are_quiet(self):
        self.capture([(1000 + (200 if i % 2 else -200), 3000, -2500 + (25 if i % 2 else -25))
                      for i in range(24)])
        results = dropout.measure(self.path, self.profile)["outputs"]
        self.assertEqual(results[0]["frames"]["active_output_present"], 24)
        self.assertEqual(results[1]["frames"]["relative_inactivity"], 24)

    def test_capped_intervals_keep_exact_totals_and_longest(self):
        values = [0, 9, 0, 9, 0, 0]
        self.tones([(100, x, x) for x in values for _ in range(4)])
        for limit in (0, 1, 2):
            out = dropout.measure(self.path, replace(self.profile, interval_limit=limit))["outputs"][0]
            self.assertEqual((out["inactivity_intervals"], out["longest_inactivity_frames"]), (3, 8))
            self.assertEqual(len(out["intervals"]), limit)
            self.assertEqual(out["frames"]["relative_inactivity"], 16)

    def test_expected_capture_denominator_and_short_or_long_input(self):
        profile = replace(self.profile, expected_frames=18)
        complete = [(200, 0, 0)] * 18
        self.tones(complete)
        good = dropout.measure(self.path, profile)
        self.assertEqual(good["status"], "complete")
        self.assertEqual(good["outputs"][0]["windows"]["relative_inactivity"], 5)
        self.assertEqual(good["outputs"][0]["longest_inactivity_frames"], 18)
        self.path.write_bytes(self.path.read_bytes()[:-6])
        truncated = dropout.measure(self.path, profile)
        self.assertEqual(truncated["reason"], "short_capture")
        self.assertEqual((truncated["declared_capture_frames"], truncated["measured_frames"],
                          truncated["missing_frames"]), (18, 17, 1))
        self.tones(complete[:5])
        short = dropout.measure(self.path, profile)
        self.assertEqual((short["reason"], short["missing_frames"]), ("short_capture", 13))
        self.tones(complete + complete)
        too_long = dropout.measure(self.path, profile)
        self.assertEqual((too_long["reason"], too_long["measured_frames"]), ("long_capture", 18))

    def test_unavailable_malformed_partial_wrong_format_and_program_silence(self):
        self.assertEqual(dropout.measure(self.path, self.profile)["missing_frames"], 24)
        self.path.write_bytes(b"bad!")
        self.assertEqual(dropout.measure(self.path, self.profile)["reason"], "malformed_wave")
        self.capture([(0, 0, 0)] * 24, rate=44100)
        self.assertEqual(dropout.measure(self.path, self.profile)["reason"], "capture_format_mismatch")
        self.capture([(0, 0, 0)] * 24)
        silent = dropout.measure(self.path, self.profile)
        self.assertEqual((silent["status"], silent["reason"]), ("inconclusive", "no_active_reference_windows"))
        quiet = silent["outputs"][0]
        self.assertEqual(quiet["observation"], "no_active_reference_windows")
        self.assertEqual(quiet["frames"]["shared_quiet"], 24)
        self.path.write_bytes(self.path.read_bytes()[:-1])
        partial = dropout.measure(self.path, self.profile)
        self.assertEqual((partial["reason"], partial["measured_frames"]), ("partial_pcm_frame", 23))

    def test_windows_bound_each_read_and_summaries_survive_many_events(self):
        # Simulate 20,000 frames without building a full recording in memory.
        class AlternatingBlocks:
            count = 0

            def getnchannels(self): return 2
            def getsampwidth(self): return 2
            def getframerate(self): return 48000
            def getcomptype(self): return "NONE"
            def getnframes(self): return 20000

            def readframes(reader, frames):
                self.assertLessEqual(frames, 100)
                if reader.count == 20000:
                    return b""
                output = 0 if (reader.count // 100) % 2 == 0 else 200
                reader.count += frames
                return struct.pack("<4h", 200, output, -200, -output) * (frames // 2)

        reader = AlternatingBlocks()
        self.capture([(0, 0)])
        profile = replace(self.profile, expected_frames=20000, output_channels=(2,),
                          window_frames=100, interval_limit=2)
        with patch.object(dropout.wave, "open") as opened:
            opened.return_value.__enter__.return_value = reader
            report = dropout.measure(self.path, profile)
        self.assertEqual(report["status"], "complete")
        output = report["outputs"][0]
        self.assertEqual(output["reference_active_frames"], 20000)
        self.assertEqual(output["inactivity_intervals"], 100)
        self.assertEqual(len(output["intervals"]), 2)
        self.assertEqual(output["frames"]["relative_inactivity"], 10000)

    def test_cli_and_profile_bounds(self):
        for profile in (replace(self.profile, reference_channel=2), replace(self.profile, delay_frames=5),
                        replace(self.profile, output_channels=()), replace(self.profile, interval_limit=257)):
            with self.assertRaises(ValueError):
                dropout.measure(self.path, profile)
        self.tones([(200, 0, 0)] * 24)
        args = [str(self.path), "--sample-rate", "48000", "--expected-frames", "24",
                "--window-frames", "4", "--delay-frames", "0", "--reference-channel", "1",
                "--output-channel", "3", "--reference-quiet-rms", "10",
                "--reference-active-rms", "100", "--output-quiet-rms", "5"]
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            self.assertEqual(dropout.main(args), 1)
        self.assertEqual(json.loads(out.getvalue())["outputs"][0]["frames"]["relative_inactivity"], 24)
        for frames, code in (([(0, 0, 0)] * 24, 2), ([(200, 200, 200)] * 23, 2),
                             ([(200, 200, 200)] * 24, 0)):
            self.tones(frames)
            with patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(dropout.main(args), code)


if __name__ == "__main__":
    unittest.main()
