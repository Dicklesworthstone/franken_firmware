"""Independent sample and admission checks for long local albums."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import album
import decoder
import playlist
import session_playlist


class AlbumTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "album.json"
        self.output = self.root / "output"
        self.output.mkdir(mode=0o700)
        self.write("first.wav", b"\x01\x02\x03\x04")

    def write(self, name, *payloads):
        with wave.open(str(self.root / name), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            for block in payloads:
                writer.writeframesraw(block)

    def prepare(self, names, binary=None, checkpoint=None):
        self.manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                            "tracks": [{"path": n} for n in names]}))
        return album.prepare_album(self.output, self.manifest, {7: "prepared", 73: "prepared"},
                                   binary, checkpoint)

    def verify(self, windows, metadata, counts, expected_digest):
        digest = hashlib.sha256()
        total = 0
        programs = []
        for count in counts:
            programs.append({"start_frame": total, "frames": count})
            total += count
        self.assertEqual(metadata, {"programs": programs, "manifest_sha256":
                                    hashlib.sha256(self.manifest.read_bytes()).hexdigest()})
        self.assertEqual(len(windows), (total + 479999) // 480000)
        for i, window in enumerate(windows):
            self.assertEqual(window.path, self.output / f"source-{i:03}.wav")
            self.assertEqual(window.frames, min(total - i * 480000, 480000))
            self.assertEqual(hashlib.sha256(window.path.read_bytes()).hexdigest(), window.wav_sha256)
            with wave.open(str(window.path), "rb") as reader:
                self.assertEqual(reader.getparams()[:4], (2, 2, 48000, window.frames))
                pcm = reader.readframes(window.frames + 1)
                self.assertEqual(hashlib.sha256(pcm).hexdigest(), window.pcm_sha256)
                digest.update(pcm)
        self.assertEqual(digest.hexdigest(), expected_digest)

    def test_all_128_songs_share_one_packet_without_extending_interactive_limit(self):
        windows, metadata = self.prepare(["first.wav"] * 128)
        self.verify(windows, metadata, [1] * 128, hashlib.sha256(b"\x01\x02\x03\x04" * 128).hexdigest())
        with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_queue"):
            session_playlist.read_manifest(self.manifest, allow_programs=True)
        with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_queue"):
            self.prepare(["first.wav"] * 129)
        self.manifest.write_text(json.dumps({"schema": "ffw.playlist.v1",
                                            "tracks": [{"path": "first.wav", "frames": 1}] * 33}))
        with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_queue"):
            session_playlist.read_manifest(self.manifest, allow_programs=True, max_programs=128)

    def test_more_than_32_raw_windows_and_unaligned_track_boundaries(self):
        block = b"".join(struct.pack("<hh", n, -n) for n in range(4800)) * 100
        self.write("full.wav", block)
        names = ["first.wav"] + ["full.wav"] * 35 + ["first.wav"]
        expected = hashlib.sha256(b"\x01\x02\x03\x04")
        for _ in range(35):
            expected.update(block)
        expected.update(b"\x01\x02\x03\x04")
        self.verify(*self.prepare(names), [1] + [480000] * 35 + [1], expected.hexdigest())

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires FFmpeg")
    def test_long_song_decoded_once_after_all_files_are_pinned(self):
        # Both the previous decoder byte cap and the 32-window cap are exceeded.
        chunk = b"\xf2\x13\x9c\x7b" * 65536
        self.write("long.wav", *([chunk] * 257))
        subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-i", str(self.root / "first.wav"),
                        "-c:a", "flac", str(self.root / "first.flac")], check=True, timeout=10)
        expected = hashlib.sha256(b"\x01\x02\x03\x04")
        for _ in range(257):
            expected.update(chunk)

        def open_pinned(*args, **kwargs):
            if launch.call_count == 1:
                self.write("long.wav", bytes(4))
            return decoder.DecodedSource(*args, **kwargs)

        with mock.patch.object(album, "DecodedSource", side_effect=open_pinned) as launch:
            windows, metadata = self.prepare(["first.flac", "long.wav"], "ffmpeg")
        self.assertEqual(launch.call_count, 2)
        self.verify(windows, metadata, [1, 257 * 65536], expected.hexdigest())

    def test_later_missing_or_unsupported_input_prevents_every_launch(self):
        (self.root / "bad").write_bytes(b"not music")
        with mock.patch.object(album, "DecodedSource") as launch:
            for invalid in ("missing", "bad", "https://example.invalid/song"):
                with self.subTest(path=invalid), self.assertRaises(ValueError):
                    self.prepare(["first.wav", invalid], "ffmpeg")
            launch.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_total_frames_and_original_bytes_refused_before_output(self):
        with mock.patch.object(album, "MAX_ALBUM_FRAMES", 1):
            with self.assertRaisesRegex(playlist.PlaylistError, "album_frame_limit"):
                self.prepare(["first.wav"] * 2)
        with mock.patch.object(album, "MAX_ALBUM_SOURCE_BYTES", 95):
            with self.assertRaisesRegex(playlist.PlaylistError, "snapshot_byte_limit"):
                self.prepare(["first.wav"] * 2)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_snapshot_change_during_assembly_aborts_admission(self):
        self.write("large.wav", bytes(480001 * 4))
        target = self.output / "album-sources/track-000.container"
        changed = False

        def change():
            nonlocal changed
            if (self.output / "source-000.wav").exists() and not changed:
                changed = True
                target.chmod(0o600)
                with target.open("r+b") as handle:
                    handle.write(b"JUNK")

        with self.assertRaisesRegex(playlist.PlaylistError, "snapshot_changed"):
            self.prepare(["large.wav"], checkpoint=change)
        self.assertTrue(changed)

    def test_one_deadline_and_cancellation_cover_admission(self):
        with mock.patch.object(album, "MAX_ALBUM_SECONDS", 0):
            with self.assertRaisesRegex(playlist.PlaylistError, "preparation_timeout"):
                self.prepare(["first.wav"])

        def cancel():
            if (self.output / "album-sources").exists():
                raise KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.prepare(["first.wav"], checkpoint=cancel)
        self.assertFalse((self.output / "source-000.wav").exists())

    def test_album_decoder_requires_pinned_whole_file_and_bounded_horizon(self):
        source = self.root / "first.wav"
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        valid = dict(frames=None, program_limit=album.MAX_ALBUM_FRAMES, album_song=True,
                     checkpoint=lambda: None, expected_sha256=digest)
        with mock.patch.object(decoder.subprocess, "Popen") as spawn:
            for patch in ({"album_song": False}, {"album_song": 1}, {"expected_sha256": None},
                          {"checkpoint": None}, {"frames": 1}, {"expected_sha256": "0" * 64},
                          {"program_limit": 2 * 60 * 60 * 48000 + 1}):
                with self.subTest(patch=patch), self.assertRaises(decoder.DecoderError):
                    decoder.DecodedSource(source, **{**valid, **patch})
            spawn.assert_not_called()

    def test_decoded_album_enforces_total_even_for_partial_final_window(self):
        binary = self.root / "fixture-decoder"
        binary.write_text(f"#!{sys.executable}\nimport os\nos.write(1, bytes(8))\n")
        binary.chmod(0o700)
        with mock.patch.object(album, "MAX_ALBUM_FRAMES", 3):
            with self.assertRaisesRegex(decoder.DecoderError, "program_frame_limit"):
                self.prepare(["first.wav"] * 2, binary)
        self.assertFalse((self.output / "source-000.wav").exists())


if __name__ == "__main__":
    unittest.main()
