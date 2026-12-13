"""Continuous playlists through authenticated localhost fixture receivers."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_wave_group as fixtures

FFMPEG = shutil.which("ffmpeg")


class ContinuousPlaylistTests(unittest.TestCase):
    setUp = fixtures.WaveGroupTests.setUp

    def song(self, name, frames, seed):
        # Signed multiples of eight make the four-frame ramps below exact.
        pcm = b"".join(struct.pack("<hh", 8 * ((i * 43 + seed) % 8192 - 4096),
                                   8 * (4095 - (i * 71 + seed) % 8192)) for i in range(frames))
        with wave.open(str(self.directory / name), "wb") as out:
            out.setparams((2, 2, 48000, 0, "NONE", ""))
            out.writeframes(pcm)
        return pcm

    def run_playlist(self, output, tracks, *options):
        manifest = self.directory / "programs.json"
        manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1", "tracks": tracks},
                                       indent=2) + "\n")
        return subprocess.run([sys.executable, str(ROOT / "scripts/playback/continuous.py"),
                               "--binary", str(self.receiver), "--program-playlist", str(manifest),
                               "--members", "2", "--output-dir", str(output), *options],
                              capture_output=True, timeout=45)

    def check_group(self, songs, *options, rendered=None):
        output = self.directory / "run"
        result = self.run_playlist(output, [{"path": name} for name, _ in songs], *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(json.loads((output / "audio/session.json").read_bytes()), summary)
        source = b"".join(pcm for _, pcm in songs)
        self.assertEqual(summary["source_pcm_sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(summary["frames"], len(source) // 4)
        programs, start = [], 0
        for _, pcm in songs:
            programs.append({"start_frame": start, "frames": len(pcm) // 4})
            start += len(pcm) // 4
        digest = hashlib.sha256((self.directory / "programs.json").read_bytes()).hexdigest()
        self.assertEqual(summary["playlist"], {"manifest_sha256": digest, "programs": programs})
        self.assertEqual([(s["start_frame"], s["frames"], s["anchor_ns"]) for s in summary["segments"]],
                         [(i, min(480_000, start - i), summary["anchor_ns"] + i * 10**9 // 48000)
                          for i in range(0, start, 480_000)])
        for member, expected in enumerate(rendered or (source, source), 1):
            with wave.open(str(output / f"audio/member-{member}.wav"), "rb") as capture:
                self.assertEqual(capture.getparams()[:4], (2, 2, 48000, start))
                self.assertEqual(capture.readframes(start + 1), expected)

    def test_one_frame_files_repeated_song_and_cross_song_room_transition(self):
        first = self.song("first.wav", 1, 3)
        middle = self.song("middle song.wav", 253, 21)
        last = self.song("last.wav", 271, 789)
        songs = [("first.wav", first), ("middle song.wav", middle),
                 ("first.wav", first), ("last.wav", last)]
        mix = self.directory / "mix.json"
        mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "active_rooms": [1],
                                   "events": [{"at_frame": 253, "ramp_frames": 4,
                                               "active_rooms": [2]}]}))
        # Cross the one-frame repeat, the final song and a packet boundary.
        outputs = [bytearray(), bytearray()]
        for i, (left, right) in enumerate(struct.iter_unpack("<hh", first + middle + first + last)):
            step = max(0, min(4, i - 253))
            for target, gain in zip(outputs, (4 - step, step)):
                target.extend(struct.pack("<hh", left * gain // 4, right * gain // 4))
        self.check_group(songs, "--mix", str(mix), rendered=outputs)

    def test_program_boundary_and_ten_second_receiver_boundary_are_independent(self):
        first = self.song("a.wav", 479_997, 13)
        second = self.song("b.wav", 260, 33)
        self.check_group([("a.wav", first), ("b.wav", second)])

    @unittest.skipUnless(FFMPEG, "FFmpeg required for mixed WAV and FLAC playback")
    def test_decode_preserves_each_complete_song(self):
        first = self.song("a.wav", 257, 67)
        second = self.song("b.wav", 511, 501)
        subprocess.run([FFMPEG, "-nostdin", "-v", "error", "-i", str(self.directory / "b.wav"),
                        "-c:a", "flac", str(self.directory / "b.flac")],
                       capture_output=True, check=True, timeout=10)
        self.check_group([("a.wav", first), ("b.flac", second)], "--decode")

    def test_invalid_manifest_and_late_missing_source_never_start_a_receiver(self):
        self.song("a.wav", 300, 51)
        marker = self.directory / "receiver-started"
        self.receiver.write_text(f"#!{sys.executable}\nfrom pathlib import Path\nPath({str(marker)!r}).touch()\n")
        for i, invalid in enumerate(({"path": "a.wav", "frames": 1}, {"path": "missing.wav"})):
            with self.subTest(invalid=invalid):
                output = self.directory / f"failed-{i}"
                result = self.run_playlist(output, [{"path": "a.wav"}, invalid])
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(marker.exists())
                self.assertFalse((output / "audio").exists())


if __name__ == "__main__":
    unittest.main()
