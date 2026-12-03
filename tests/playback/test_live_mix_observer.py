"""Observe common PCM mix choices without claiming delivery or physical playout."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group
from live_mix import LiveMix, MAX_LINE, MAX_SEQUENCE
from mix import MixError


FRAMES = 4096
PCM = struct.pack("<hh", 20_000, -10_000) * 256


def command(sequence, gain=0):
    return {"seq": sequence, "ramp_frames": 128, "master": {"gain_percent": gain}}


class LiveMixObserverTests(unittest.TestCase):
    def pipe(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, writer)
        self.addCleanup(os.close, reader)
        os.set_blocking(reader, False)
        return reader, writer

    def write(self, writer, value):
        data = (json.dumps(value, separators=(",", ":")) + "\n").encode()
        self.assertEqual(os.write(writer, data), len(data))

    def test_applied_observer_sees_new_snapshot_and_cannot_rewrite_it(self):
        reader, writer = self.pipe()
        observations, snapshots = [], []

        def applied(record):
            observations.append(json.loads(json.dumps(record)))
            snapshots.append(live.plan)
            rendered = live.plan.render(1, record["at_frame"], PCM)
            self.assertEqual(struct.unpack_from("<hh", rendered, 0), (20_000, -10_000))
            self.assertEqual(struct.unpack_from("<hh", rendered, 64 * 4), (10_000, -5_000))
            self.assertEqual(struct.unpack_from("<hh", rendered, 128 * 4), (0, 0))
            record["master"]["gain_percent"] = 100
            record["seq"] = 999

        live = LiveMix(reader, None, (1,), FRAMES, on_applied=applied)
        original = live.plan
        self.write(writer, command(7))
        selected = live.before_block(256)
        self.assertIsNot(selected, original)
        self.assertIs(selected, snapshots[0])
        self.assertEqual(observations, [{"seq": 7, "at_frame": 256, "ramp_frames": 128,
                                        "master": {"gain_percent": 0}}])
        self.assertEqual(live.metadata()["events"], [{"at_frame": 256, "ramp_frames": 128,
                                                     "master": {"gain_percent": 0}}])
        self.assertEqual(live.receipt()["applied"], [{"seq": 7, "at_frame": 256}])
        live.before_block(512)
        self.assertEqual(len(observations), 1)

    def test_rejected_command_is_correlated_and_next_valid_change_still_applies(self):
        reader, writer = self.pipe()
        rejected, applied = [], []
        live = LiveMix(reader, None, (1,), FRAMES,
                       on_applied=applied.append, on_rejected=rejected.append)
        self.write(writer, command(1, gain=101))
        self.assertEqual(live.before_block(0).render(1, 0, PCM), PCM)
        self.assertEqual(rejected, [{"seq": 1, "code": "invalid_gain"}])
        self.assertEqual(applied, [])
        self.write(writer, command(2))
        selected = live.before_block(256)
        self.assertEqual(struct.unpack_from("<hh", selected.render(1, 256, PCM), 128 * 4), (0, 0))
        self.assertEqual(applied[0]["seq"], 2)
        self.assertEqual(applied[0]["at_frame"], 256)
        self.write(writer, command(2, gain=100))
        live.before_block(512)
        self.assertEqual(rejected[-1], {"seq": 2, "code": "stale_sequence"})
        self.assertEqual(len(applied), 1)
        self.assertEqual(live.receipt()["rejected"], {"invalid_gain": 1, "stale_sequence": 1})

    def test_rejection_never_guesses_sequence_from_malformed_or_unbounded_values(self):
        cases = [
            (b'{"seq":true,"ramp_frames":128,"master":{"gain_percent":0}}\n', "invalid_sequence"),
            (b'{"seq":0,"ramp_frames":128,"master":{"gain_percent":0}}\n', "invalid_sequence"),
            ((json.dumps(command(MAX_SEQUENCE + 1)) + "\n").encode(), "invalid_sequence"),
            (b'{"seq":1,"seq":2,"ramp_frames":128,"master":{"gain_percent":0}}\n', "duplicate_field"),
            (b'"private-input-sentinel"\n', "invalid_command"),
            (b'{"seq":17,"private-input-sentinel":\n', "invalid_json"),
        ]
        for wire, code in cases:
            with self.subTest(code=code, wire=wire):
                reader, writer = self.pipe()
                rejected = []
                live = LiveMix(reader, None, (1,), FRAMES, on_rejected=rejected.append)
                os.write(writer, wire)
                live.before_block(0)
                self.assertEqual(rejected, [{"seq": None, "code": code}])
                self.assertNotIn("private-input-sentinel", json.dumps(rejected))
                self.assertEqual(live.receipt()["applied"], [])

    def test_oversized_record_is_reported_once_and_valid_successor_survives(self):
        reader, writer = self.pipe()
        rejected, applied = [], []
        live = LiveMix(reader, None, (1,), FRAMES,
                       on_applied=applied.append, on_rejected=rejected.append)
        os.write(writer, b"x" * (MAX_LINE + 1))
        live.before_block(0)
        self.assertEqual(rejected, [{"seq": None, "code": "oversized_command"}])
        os.write(writer, b"\n")
        self.write(writer, command(3))
        live.before_block(256)
        live.before_block(512)
        self.assertEqual(len(rejected), 1)
        self.assertEqual(applied, [{"seq": 3, "at_frame": 512, "ramp_frames": 128,
                                   "master": {"gain_percent": 0}}])

    def test_applied_observer_error_propagates_without_becoming_input_rejection(self):
        reader, writer = self.pipe()
        failure = MixError("observer_unavailable")
        observed = []

        def unavailable(record):
            observed.append(record)
            raise failure

        live = LiveMix(reader, None, (1,), FRAMES, on_applied=unavailable)
        self.write(writer, command(9))
        with self.assertRaises(MixError) as caught:
            live.before_block(0)
        self.assertIs(caught.exception, failure)
        self.assertEqual(live.receipt()["rejected"], {})
        self.assertEqual(live.receipt()["applied"], [{"seq": 9, "at_frame": 0}])
        self.assertEqual(struct.unpack_from("<hh", live.plan.render(1, 0, PCM), 128 * 4), (0, 0))
        live.before_block(256)
        self.assertEqual(len(observed), 1)

    def test_rejected_observer_error_keeps_original_rejection_and_propagates(self):
        reader, writer = self.pipe()
        failure = MixError("observer_unavailable")

        def unavailable(record):
            self.assertEqual(record, {"seq": 12, "code": "invalid_gain"})
            raise failure

        live = LiveMix(reader, None, (1,), FRAMES, on_rejected=unavailable)
        self.write(writer, command(12, gain=101))
        with self.assertRaises(MixError) as caught:
            live.before_block(0)
        self.assertIs(caught.exception, failure)
        self.assertEqual(live.receipt()["rejected"], {"invalid_gain": 1})
        self.assertEqual(live.receipt()["applied"], [])

    def test_invalid_live_mix_observers_fail_before_plan_or_input_work(self):
        for name in ("on_applied", "on_rejected"):
            with self.subTest(name=name):
                with self.assertRaisesRegex(MixError, "invalid_observer"):
                    LiveMix(-1, None, (), 0, **{name: object()})

    def test_group_observers_are_validated_before_input_and_output_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("on_mix_applied", "on_mix_rejected"):
                for options in ({name: object(), "mix_control_fd": -1}, {name: lambda record: None}):
                    with self.subTest(name=name, with_pipe="mix_control_fd" in options):
                        directory = root / "must-not-exist"
                        with self.assertRaisesRegex(ValueError, "observer"):
                            group.play(root / "missing-binary", root / "missing-source.wav", 1,
                                       directory, **options)
                        self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main()
