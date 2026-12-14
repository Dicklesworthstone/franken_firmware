"""Whole-album playback through the same sender and verified receiver window path."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import album
from cancellation import Cancellation
import continuous
import mix
import test_wave_group as fixtures


class AlbumPlaybackTests(unittest.TestCase):
    def setUp(self):
        fixtures.WaveGroupTests.setUp(self)
        self.manifest = self.directory / "album.json"
        self.out = self.directory / "render"
        self.sample = struct.pack("<hh", 12000, -16000)
        self.songs(128, 3)

    def songs(self, count, frames):
        with wave.open(str(self.source), "wb") as writer:
            writer.setparams((2, 2, 48_000, 0, "NONE", ""))
            writer.writeframes(self.sample * frames)
        self.manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                             "tracks": [{"path": self.source.name}] * count}))

    def test_one_control_changes_all_subsequent_songs_using_common_frame_numbers(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        os.write(writer, b'{"seq":17,"ramp_frames":8,"active_rooms":[2]}\n')
        proc = subprocess.run([sys.executable, str(ROOT / "scripts/playback/continuous.py"),
                               "--binary", str(self.receiver), "--album", str(self.manifest),
                               "--mix-control-fd", str(reader), "--output-dir", str(self.out)],
                              capture_output=True, pass_fds=(reader,), timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertTrue(os.get_blocking(reader))
        self.assertEqual(result["mix_control"]["applied"], [{"seq": 17, "at_frame": 0}])
        self.assertEqual(result["playlist"]["programs"], [
            {"start_frame": i * 3, "frames": 3} for i in range(128)])
        self.assertEqual(result["frames"], 384)
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(self.sample * 384).hexdigest())
        self.assertNotIn(str(self.directory), str(result))
        for i in (1, 2):
            with wave.open(str(self.out / f"audio/member-{i}.wav"), "rb") as wav:
                actual = wav.readframes(385)
            self.assertEqual(actual, self.sample * 384 if i == 2 else
                             b"".join(struct.pack("<hh", g * 1500, -g * 2000)
                                      for g in range(8, 0, -1)) + bytes(376 * 4))

    def test_mismatched_song_map_blocks_start(self):
        prepare = album.prepare_album

        def tamper(*args, **kwargs):
            windows, mapping = prepare(*args, **kwargs)
            mapping["programs"][-1]["start_frame"] -= 1
            return windows, mapping

        with patch.object(continuous, "prepare_album", side_effect=tamper), \
                patch.object(continuous.group, "play") as send, self.assertRaises(ValueError):
            continuous.play_program(self.receiver, None, self.out, album_path=self.manifest,
                                    signals=Cancellation())
        send.assert_not_called()

    def test_album_mix_schedules_the_last_frame_with_a_bounded_horizon(self):
        end = album.MAX_ALBUM_FRAMES
        event = {"at_frame": end-9, "ramp_frames": 8, "master": {"muted": True}}
        path = self.directory / "mix.json"
        path.write_text(json.dumps({"schema": mix.SCHEMA, "events": [event]}))
        plan = mix.read_program_plan(path, members=(1,), frames=end)
        final = mix.program_window(plan, end-480000, 480000)
        self.assertEqual(final.render(1, 479999, self.sample), bytes(4))
        self.assertEqual(final.render(1, 479991, self.sample), self.sample)
        with self.assertRaises(mix.MixError):
            mix.read_program_plan(path, members=(1,), frames=end+1)

    def test_insufficient_capture_space_refuses_before_start(self):
        self.songs(2, 256)
        with patch.object(album, "disk_usage") as usage, patch.object(continuous.group, "play") as send:
            usage.return_value.free = 1024
            with self.assertRaisesRegex(ValueError, "album_capture_space"):
                continuous.play_program(self.receiver, None, self.out, album_path=self.manifest,
                                        signals=Cancellation())
            send.assert_not_called()
        self.assertFalse((self.out / "audio").exists())


if __name__ == "__main__":
    unittest.main()
