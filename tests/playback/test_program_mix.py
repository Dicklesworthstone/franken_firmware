"""Sample-level controls keep one program clock across receiver windows."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import continuous
from cancellation import Cancellation
import mix
import session_program
import test_wave_group as fixtures


class ProgramMixTests(unittest.TestCase):
    setUp = fixtures.WaveGroupTests.setUp

    def test_compiled_windows_preserve_exact_rounding_at_interrupted_ramps(self):
        path = self.directory / "mix.json"
        path.write_text(json.dumps({
            "schema": mix.SCHEMA, "active_rooms": [1],
            "members": {"2": {"gain_percent": 97, "role": "mono"}},
            "events": [
                {"at_frame": 479_973, "ramp_frames": 99, "active_rooms": [2]},
                {"at_frame": 480_015, "ramp_frames": 37, "active_rooms": [1, 2],
                 "master": {"gain_delta_percent": -39}},
                {"at_frame": 959_900, "ramp_frames": 200, "members": {"2": {"muted": True}}},
                {"at_frame": 960_000, "ramp_frames": 7, "master": {"gain_percent": 100}},
            ]}))
        count = 1_021_345
        with self.assertRaises(mix.MixError):
            mix.read_plan(path, members=(1, 2), frames=count)
        plan = mix.read_program_plan(path, members=(1, 2), frames=count)
        for start, size in ((0, 480_000), (480_000, 480_000), (960_000, 61_345)):
            window = mix.program_window(plan, start, size)
            for member in (1, 2):
                for offset in (0, 257, size - 256):
                    pcm = struct.pack("<hh", 32767, -22768) * 256
                    self.assertEqual(window.render(member, offset, pcm),
                                     plan.render(member, start + offset, pcm))
        for start, size in ((-1, 1), (count, 1), (0, True), (0, 1_000_001)):
            with self.assertRaises(mix.MixError):
                mix.program_window(plan, start, size)

    def test_receiver_samples_follow_the_same_fade_through_both_segments(self):
        boundary = 24_000
        frames = boundary + 257
        pcm = struct.pack("<hh", 16000, -16000) * frames
        with wave.open(str(self.source), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(pcm)
        path = self.directory / "mix.json"
        path.write_text(json.dumps({"schema": mix.SCHEMA, "active_rooms": [1],
                                    "events": [{"at_frame": boundary - 32, "ramp_frames": 64,
                                                "active_rooms": [2]}]}))
        directory = self.directory / "render"
        with mock.patch.object(session_program, "SEGMENT_FRAMES", boundary):
            result = continuous.play_program(self.receiver, self.source, directory, members=2,
                                             mix_path=path, signals=Cancellation())
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        for member in (1, 2):
            with wave.open(str(directory / f"audio/member-{member}.wav"), "rb") as reader:
                samples = reader.readframes(frames)
            expected = bytearray()
            for i in range(frames):
                incoming = min(64, max(0, i - boundary + 32)) * 250
                gain = incoming if member == 2 else 16000 - incoming
                expected.extend(struct.pack("<hh", gain, -gain))
            self.assertEqual(samples, expected)
            self.assertEqual(result["members"][f"member-{member}"]["pcm_sha256"],
                             hashlib.sha256(expected).hexdigest())


if __name__ == "__main__":
    unittest.main()
