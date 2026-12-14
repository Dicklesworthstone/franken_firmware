"""Whole-album playback through the same sender and verified receiver window path."""
import hashlib
import json
import os
from pathlib import Path
import shutil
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

    def test_range_cli_skips_unselected_files_and_starts_on_exact_sample(self):
        first = fixtures.WaveGroupTests.make_program(self, 517)
        second = self.directory / "second.wav"
        with wave.open(str(second), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(self.sample * 257)
        songs = ["absent.wav", self.source.name, second.name, "also-absent.wav"]
        self.manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                             "tracks": [{"path": name} for name in songs]}))
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        proc = subprocess.run([sys.executable, str(ROOT / "scripts/playback/continuous.py"),
                               "--binary", str(self.receiver), "--album", str(self.manifest),
                               "--start-song", "2", "--end-song", "3", "--song-offset-frames", "516",
                               "--progress-fd", str(write_fd), "--output-dir", str(self.out)],
                              pass_fds=(write_fd,), capture_output=True, timeout=20)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(os.get_blocking(write_fd))
        os.set_blocking(read_fd, False)
        events = [json.loads(line) for line in os.read(read_fd, 65536).splitlines()]
        self.assertEqual((events[0]["song"], events[0]["frame_in_song"]), (2, 516))
        self.assertEqual(events[-1]["event"], "complete")
        self.assertEqual((events[-1]["song"], events[-1]["frame_in_song"]), (3, 257))
        self.assertEqual(events[-1]["transport_credit_frames"], 258)
        self.assertEqual(events[-1]["verified_frames"], 258)
        self.assertNotIn(str(self.directory), str(events))
        result = json.loads(proc.stdout)
        self.assertEqual(result["playlist"], {
            "manifest_sha256": hashlib.sha256(self.manifest.read_bytes()).hexdigest(),
            "first_song": 2, "last_song": 3, "first_song_offset_frames": 516,
            "programs": [{"start_frame": 0, "frames": 1}, {"start_frame": 1, "frames": 257}]})
        for room in (1, 2):
            with wave.open(str(self.out / f"audio/member-{room}.wav"), "rb") as reader:
                self.assertEqual(reader.readframes(259), first[-4:] + self.sample * 257)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires FFmpeg")
    def test_seek_across_decoder_windows_preserves_the_final_partial_packet(self):
        frames = 480_000 + 413
        pcm = fixtures.WaveGroupTests.make_program(self, frames)
        self.out.mkdir(mode=0o700)
        tracks, mapping = album.prepare_album(self.out, self.manifest, {1: "prepared"}, "ffmpeg",
                                              None, start_song=128, song_offset_frames=480_007)
        self.assertEqual(mapping["programs"], [{"start_frame": 0, "frames": 406}])
        with wave.open(str(tracks[0].path), "rb") as reader:
            self.assertEqual(reader.readframes(407), pcm[480_007 * 4:])

    def test_bad_song_ranges_and_seek_past_first_song_never_advance_or_start(self):
        self.songs(2, 257)
        selections = [{"start_song": 0}, {"end_song": 3}, {"start_song": 2, "end_song": 1},
                      {"song_offset_frames": True}, {"song_offset_frames": -1},
                      {"song_offset_frames": 257}, {"start_song": 2, "song_offset_frames": 258}]
        with patch.object(continuous.group, "play") as send:
            for i, options in enumerate(selections):
                with self.subTest(options=options), self.assertRaises(ValueError):
                    continuous.play_program(self.receiver, None, self.directory / f"invalid-{i}",
                                            album_path=self.manifest, signals=Cancellation(), **options)
            with self.assertRaises(ValueError):
                continuous.play_program(self.receiver, self.source, self.out,
                                        start_song=1, signals=Cancellation())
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

    def test_final_publication_failure_reports_interruption_even_with_full_credit(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        self.addCleanup(os.close, write_fd)
        with patch.object(continuous, "assemble", side_effect=OSError("write failed")), self.assertRaises(OSError):
            continuous.play_program(self.receiver, self.source, self.out, members=1,
                                    progress_fd=write_fd, signals=Cancellation())
        os.set_blocking(read_fd, False)
        events = [json.loads(line) for line in os.read(read_fd, 65536).splitlines()]
        self.assertEqual(events[-1]["verified_frames"], 3)
        self.assertEqual(events[-1]["transport_credit_frames"], 3)
        self.assertEqual(events[-1]["event"], "interrupted")
        self.assertFalse(any(row["event"] == "complete" for row in events))
        self.assertFalse((self.out / "audio").exists())
        self.assertTrue(os.get_blocking(write_fd))


if __name__ == "__main__":
    unittest.main()
