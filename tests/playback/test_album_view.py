"""Exact song navigation and bounded reusable PCM selections."""
from dataclasses import FrozenInstanceError, replace
import hashlib
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import album
import album_view
from album_view import AlbumView, PreparedAlbum
from session_sources import PreparedTrack
from wave_source import read_wave


class AlbumViewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        segment_size = mock.patch.object(album, "SEGMENT_FRAMES", 8)
        segment_size.start()
        self.addCleanup(segment_size.stop)
        self.pcm = b"".join(struct.pack("<hh", n * 101 - 1300, 1700 - n * 43)
                            for n in range(27))
        self.tracks = tuple(self.write(f"source-{n}.wav", self.pcm[n * 32:(n + 1) * 32])
                            for n in range(4))
        self.mapping = {"manifest_sha256": "a" * 64,
                        "programs": [{"start_frame": 0, "frames": 5},
                                     {"start_frame": 5, "frames": 12},
                                     {"start_frame": 17, "frames": 10}]}
        self.prepared = PreparedAlbum(self.tracks, self.mapping)
        self.output = self.root / "attempt"
        self.output.mkdir(mode=0o700)

    def write(self, name, pcm):
        path = self.root / name
        with wave.open(str(path), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(pcm)
        path.chmod(0o400)
        return PreparedTrack(path, len(pcm) // 4,
                             hashlib.sha256(path.read_bytes()).hexdigest(),
                             hashlib.sha256(pcm).hexdigest())

    def joined(self, view):
        blocks = []
        for track in view.tracks:
            clip = read_wave(track.path, expected_sha256=track.wav_sha256)
            self.assertEqual(clip.frames, track.frames)
            self.assertEqual(clip.source_frames, track.frames)
            self.assertEqual(clip.start_frame, 0)
            self.assertEqual(clip.sha256, track.pcm_sha256)
            self.assertEqual(track.path.stat().st_mode & 0o777, 0o400)
            blocks.append(clip.pcm)
        return b"".join(blocks)

    def test_exact_two_edge_selection_reuses_whole_middle_windows(self):
        view = self.prepared.select(self.output, start_frame=4, end_frame=26)
        self.assertEqual((view.origin_frame, view.end_frame, view.frames), (4, 26, 22))
        self.assertEqual(tuple(t.frames for t in view.tracks), (4, 8, 8, 2))
        self.assertIs(view.tracks[1], self.tracks[1])
        self.assertIs(view.tracks[2], self.tracks[2])
        self.assertEqual(self.joined(view), self.pcm[4 * 4:26 * 4])
        self.assertEqual(view.playlist,
                         {"manifest_sha256": "a" * 64, "first_song": 1, "last_song": 3,
                          "first_song_offset_frames": 4,
                          "programs": [{"start_frame": 0, "frames": 1},
                                       {"start_frame": 1, "frames": 12},
                                       {"start_frame": 13, "frames": 9}]})
        self.assertEqual(sorted(p.name for p in self.output.iterdir()),
                         ["selection-000.wav", "selection-003.wav"])

    def test_whole_album_and_aligned_range_make_no_copies(self):
        for start, end, expected in ((0, 27, self.tracks), (8, 24, self.tracks[1:3]),
                                      (24, 27, self.tracks[3:])):
            with self.subTest(start=start, end=end):
                view = self.prepared.select(self.output, start, end)
                self.assertEqual(view.tracks, expected)
                for actual, original in zip(view.tracks, expected):
                    self.assertIs(actual, original)
                self.assertEqual(self.joined(view), self.pcm[start * 4:end * 4])
        self.assertEqual(list(self.output.iterdir()), [])

    def test_both_edges_in_one_window_write_once(self):
        view = self.prepared.select(self.output, 10, 13)
        self.assertEqual(len(view.tracks), 1)
        self.assertEqual(view.frames, 3)
        self.assertEqual(self.joined(view), self.pcm[40:52])
        self.assertEqual(view.playlist["programs"], [{"start_frame": 0, "frames": 3}])
        self.assertEqual((view.playlist["first_song"], view.playlist["last_song"],
                          view.playlist["first_song_offset_frames"]), (2, 2, 5))
        self.assertEqual(len(list(self.output.iterdir())), 1)

    def test_last_single_frame_and_song_boundary_exclude_next_song(self):
        view = self.prepared.select(self.output, 26)
        self.assertEqual(self.joined(view), self.pcm[-4:])
        self.assertEqual(view.playlist["first_song_offset_frames"], 9)
        other = self.root / "bounded"
        other.mkdir(mode=0o700)
        view = self.prepared.select(other, 5, 17)
        self.assertEqual(self.joined(view), self.pcm[20:68])
        self.assertEqual(view.playlist["programs"], [{"start_frame": 0, "frames": 12}])
        self.assertEqual((view.playlist["first_song"], view.playlist["last_song"]), (2, 2))

    def test_song_positions_cover_boundaries_and_end_without_rounding(self):
        self.assertEqual((self.prepared.frames, self.prepared.song_count), (27, 3))
        for frame, song, offset in ((0, 1, 0), (4, 1, 4), (5, 2, 0), (16, 2, 11),
                                    (17, 3, 0), (26, 3, 9), (27, 3, 10)):
            with self.subTest(frame=frame):
                self.assertEqual(self.prepared.song_at(frame), (song, offset))
                self.assertEqual(self.prepared.locate_song(song, offset), frame)
        self.assertEqual(self.prepared.locate_song(2), 5)
        self.assertEqual(self.prepared.locate_song(1, 5), 5)

    def test_selected_original_song_numbers_and_offsets_survive_further_seek(self):
        metadata = {**self.mapping, "first_song": 7, "last_song": 9,
                    "first_song_offset_frames": 11}
        source = PreparedAlbum(self.tracks, metadata)
        self.assertEqual(source.song_at(0), (7, 11))
        self.assertEqual(source.song_at(4), (7, 15))
        self.assertEqual(source.song_at(5), (8, 0))
        self.assertEqual(source.song_at(27), (9, 10))
        self.assertEqual(source.locate_song(7, 11), 0)
        self.assertEqual(source.locate_song(8), 5)
        with self.assertRaisesRegex(ValueError, "invalid_album_position"):
            source.locate_song(7, 10)
        view = source.select(self.output, 3, 19)
        self.assertEqual((view.playlist["first_song"], view.playlist["last_song"],
                          view.playlist["first_song_offset_frames"]), (7, 9, 14))
        reopened = PreparedAlbum(view.tracks, view.playlist)
        self.assertEqual(reopened.song_at(0), (7, 14))
        self.assertEqual(reopened.song_at(16), (9, 2))

    def test_tracks_and_metadata_cannot_mutate_prepared_or_selected_identity(self):
        tracks = list(self.tracks)
        source = PreparedAlbum(tracks, self.mapping)
        tracks.clear()
        self.mapping["programs"][0]["frames"] = 999
        self.mapping["manifest_sha256"] = "b" * 64
        snapshot = source.playlist
        snapshot["programs"].clear()
        self.assertEqual(source.frames, 27)
        self.assertEqual(source.playlist["programs"][0]["frames"], 5)
        self.assertEqual(source.playlist["manifest_sha256"], "a" * 64)
        with self.assertRaises(FrozenInstanceError):
            source.frames = 5
        view = source.select(self.output, 8, 24)
        view.playlist["programs"][0]["frames"] = 1
        self.assertEqual(view.playlist["programs"][0]["frames"], 9)
        with self.assertRaises(FrozenInstanceError):
            view.origin_frame = 0

    def test_every_original_is_verified_even_when_it_is_outside_the_selection(self):
        for number in (0, 3):
            with self.subTest(corrupted=number):
                path = self.tracks[number].path
                original = path.read_bytes()
                path.chmod(0o600)
                altered = bytearray(original)
                altered[-1] ^= 1
                path.write_bytes(altered)
                with self.assertRaisesRegex(ValueError, "album_source_changed"):
                    self.prepared.select(self.output, 10, 13)
                self.assertEqual(list(self.output.iterdir()), [])
                path.write_bytes(original)
                path.chmod(0o400)

    def test_pcm_digest_and_frame_geometry_are_both_bound(self):
        tracks = (replace(self.tracks[0], pcm_sha256="0" * 64), *self.tracks[1:])
        source = PreparedAlbum(tracks, self.mapping)
        with self.assertRaisesRegex(ValueError, "album_source_changed"):
            source.verify()
        path = self.tracks[-1].path
        shorter = self.write("shorter.wav", self.pcm[-8:])
        tracks = (*self.tracks[:-1], replace(shorter, frames=3))
        source = PreparedAlbum(tracks, self.mapping)
        with self.assertRaisesRegex(ValueError, "album_source_changed"):
            source.verify()
        self.assertTrue(path.exists())

    def test_missing_and_symlink_replacements_fail_without_exposing_paths(self):
        path = self.tracks[0].path
        original = self.root / "original.wav"
        path.rename(original)
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                if symlink:
                    path.symlink_to(original)
                with self.assertRaises(ValueError) as failure:
                    self.prepared.select(self.output, 10, 13)
                self.assertIn("album_source_changed", str(failure.exception))
                self.assertNotIn(str(self.root), str(failure.exception))
                self.assertEqual(list(self.output.iterdir()), [])

    def test_replacement_after_full_verification_is_rejected_when_edge_is_read(self):
        original_read = album_view.read_wave
        reads = 0

        def replace_before_trim(path, **kwargs):
            nonlocal reads
            reads += 1
            if reads == 5:
                target = self.tracks[1].path
                target.chmod(0o600)
                data = bytearray(target.read_bytes())
                data[-1] ^= 1
                target.write_bytes(data)
            return original_read(path, **kwargs)

        with mock.patch.object(album_view, "read_wave", side_effect=replace_before_trim):
            with self.assertRaisesRegex(ValueError, "album_source_changed"):
                self.prepared.select(self.output, 10, 13)
        self.assertEqual(reads, 5)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_checkpoint_cancels_verification_before_any_output(self):
        checked = 0

        def cancel():
            nonlocal checked
            checked += 1
            if checked == 3:
                raise KeyboardInterrupt

        with mock.patch.object(album_view, "read_wave", wraps=album_view.read_wave) as reader:
            with self.assertRaises(KeyboardInterrupt):
                self.prepared.select(self.output, 3, 20, checkpoint=cancel)
            self.assertEqual(reader.call_count, 1)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_checkpoints_cover_edge_writes_and_use_bounded_reads(self):
        def cancel_write():
            if list(self.output.iterdir()):
                raise KeyboardInterrupt

        with mock.patch.object(album_view, "read_wave", wraps=album_view.read_wave) as reader:
            with self.assertRaises(KeyboardInterrupt):
                self.prepared.select(self.output, 3, 20, checkpoint=cancel_write)
            self.assertTrue(all(call.kwargs["frame_count"] <= 8
                                for call in reader.call_args_list))
        self.assertEqual(len(list(self.output.iterdir())), 1)

    def test_invalid_ranges_and_bool_values_are_rejected_before_reads(self):
        with mock.patch.object(album_view, "read_wave") as reader:
            for start, end in ((-1, 3), (0, 0), (4, 3), (27, None), (0, 28),
                               (True, 3), (0, True), (0.0, 3), (0, 3.0)):
                with self.subTest(start=start, end=end), self.assertRaises(ValueError):
                    self.prepared.select(self.output, start, end)
            for frame in (-1, 28, True, False, 1.0, "1"):
                with self.subTest(frame=frame), self.assertRaises(ValueError):
                    self.prepared.song_at(frame)
            for song, offset in ((0, 0), (4, 0), (True, 0), (1, True), (1, -1),
                                 (1, 6), (2, 13), (1.0, 0), (1, 0.0)):
                with self.subTest(song=song, offset=offset), self.assertRaises(ValueError):
                    self.prepared.locate_song(song, offset)
            reader.assert_not_called()

    def test_invalid_geometry_and_metadata_are_rejected(self):
        cases = [([], self.mapping),
                 ((replace(self.tracks[0], frames=True), *self.tracks[1:]), self.mapping),
                 ((self.tracks[0], replace(self.tracks[1], frames=7), *self.tracks[2:]), self.mapping),
                 ((replace(self.tracks[0], path=Path("relative.wav")), *self.tracks[1:]), self.mapping),
                 (self.tracks, {**self.mapping, "first_song": True}),
                 (self.tracks, {**self.mapping, "first_song": 127, "last_song": 129}),
                 (self.tracks, {**self.mapping, "first_song_offset_frames": True}),
                 (self.tracks, {**self.mapping, "last_song": 2}),
                 (self.tracks, {**self.mapping, "manifest_sha256": "bad"}),
                 (self.tracks, {**self.mapping, "path": "/private/source"}),
                 (self.tracks, {**self.mapping, "programs": [{"start_frame": 0, "frames": 26}]}),
                 (self.tracks, {**self.mapping, "programs": [{"start_frame": True, "frames": 27}]})]
        for tracks, mapping in cases:
            with self.subTest(tracks=tracks, mapping=mapping), self.assertRaises(ValueError):
                PreparedAlbum(tracks, mapping)
        for origin, end in ((True, 28), (0, True), (1, 27), (-1, 26), (2, 2)):
            with self.subTest(origin=origin, end=end), self.assertRaises(ValueError):
                AlbumView(self.tracks, self.mapping, origin, end)

    def test_private_attempt_directory_and_valid_checkpoint_required(self):
        public = self.root / "public"
        public.mkdir(mode=0o755)
        linked = self.root / "linked"
        linked.symlink_to(self.output, target_is_directory=True)
        for path in (public, linked, self.root / "missing", self.tracks[0].path):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "private_album_directory"):
                self.prepared.select(path)
        for invalid in (True, 1, "checkpoint"):
            with self.subTest(checkpoint=invalid), self.assertRaisesRegex(ValueError, "invalid_album_checkpoint"):
                self.prepared.verify(invalid)

    def test_two_hour_and_128_song_metadata_fit_without_loading_audio(self):
        with mock.patch.object(album, "SEGMENT_FRAMES", 480000):
            windows = tuple(PreparedTrack(self.root / f"large-{n}.wav", 480000,
                                          "a" * 64, "b" * 64) for n in range(720))
            length = 2 * 60 * 60 * 48000
            song_frames = length // 128
            metadata = {"manifest_sha256": "c" * 64,
                        "programs": [{"start_frame": n * song_frames, "frames": song_frames}
                                     for n in range(128)]}
            source = PreparedAlbum(windows, metadata)
            self.assertEqual(source.frames, length)
            self.assertEqual(source.song_count, 128)
            self.assertEqual(source.song_at(length), (128, song_frames))
            self.assertEqual(source.locate_song(128), length - song_frames)


if __name__ == "__main__":
    unittest.main()
