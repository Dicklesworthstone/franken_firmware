"""Whole-file playlist parsing, complete preparation and original-file groups."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import playlist
import session_imports
import session_playlist
import session_program
from session_imports import LocalSourceImporter, PreparedPlaylist, SourceImportError
from session_sources import SessionSourceError
import test_session_imports as fixture


class ProgramPlaylistImportTests(unittest.TestCase):
    def setUp(self):
        fixture.SourceImportTests.setUp(self)
        self.second = self.directory / "second.wav"
        self.second_data = fixture.samples(900, 377)
        fixture.write_wave(self.second, self.second_data)
        self.manifest = self.directory / "programs.json"
        self.write_manifest()
        self.source_cost = self.source.stat().st_size + self.second.stat().st_size
        self.canonical_cost = len(self.data) + len(self.second_data) + 5 * 44

    importer = fixture.SourceImportTests.importer
    frozen = fixture.SourceImportTests.frozen

    def write_manifest(self, rows=None):
        self.manifest.write_text(json.dumps({"schema": session_playlist.PROGRAM_SCHEMA,
                                            "tracks": rows if rows is not None else
                                            [{"path": self.source.name}, {"path": self.second.name}]}))

    def command(self, **fields):
        return {"command": "import_playlist", "seq": 7, "path": str(self.manifest), **fields}

    def test_whole_manifest_is_explicit_and_path_only_without_invented_frame_counts(self):
        with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_queue"):
            session_playlist.read_manifest(self.manifest)
        parsed = session_playlist.read_manifest(self.manifest, allow_programs=True)
        self.assertIs(type(parsed), session_playlist.ProgramPlaylistSpec)
        self.assertEqual([track.path for track in parsed.tracks], [self.source, self.second])
        self.assertFalse(any(hasattr(track, "frames") or hasattr(track, "start_frame") for track in parsed.tracks))
        self.assertEqual(parsed.manifest_sha256, hashlib.sha256(self.manifest.read_bytes()).hexdigest())
        for row in ({"path": self.source.name, "frames": 100},
                    {"path": self.source.name, "start_frame": 0},
                    {"path": self.source.name, "label": "private"},
                    {"path": "https://invalid/source"}, {"path": ""}, {}, {"path": True}):
            with self.subTest(row=row):
                self.write_manifest([row])
                with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_track"):
                    session_playlist.read_manifest(self.manifest, allow_programs=True)
        self.write_manifest([])
        with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_queue"):
            session_playlist.read_manifest(self.manifest, allow_programs=True)

    def test_raw_selection_has_distinct_original_program_groups_and_contiguous_owned_outputs(self):
        importer = self.importer(source_bytes=19, canonical_bytes=23)
        digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            prepared = importer.prepare(self.command(), self.profiles, max_tracks=5)
        self.assertIs(type(prepared), PreparedPlaylist)
        self.assertEqual(prepared.program_segments, (3, 2))
        self.assertEqual([track.frames for track in prepared.tracks], [500, 500, 200, 500, 400])
        self.assertEqual([track.path.name for track in prepared.tracks],
                         [f"source-{index:03}.wav" for index in range(5)])
        self.assertTrue(all(track.start_frame == 0 for track in prepared.tracks))
        self.assertEqual(prepared.manifest_sha256, digest)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                         (1, 19 + self.source_cost, 23 + self.canonical_cost))
        self.source.write_bytes(b"original changed")
        self.second.write_bytes(b"another original changed")
        self.manifest.write_bytes(b"manifest changed")
        self.assertEqual(b"".join(self.frozen(track).pcm for track in prepared.tracks[:3]), self.data)
        self.assertEqual(b"".join(self.frozen(track).pcm for track in prepared.tracks[3:]), self.second_data)

    @unittest.skipUnless(shutil.which("ffmpeg"), "ffmpeg is unavailable")
    def test_all_inputs_are_snapshotted_before_each_single_decode_and_changes_cannot_replace_later_music(self):
        importer = self.importer()
        original = session_program.prepare_program
        observations = []

        def prepare(directory, path, profiles, **options):
            self.assertEqual(len(list((directory / "sources").glob("track-*.container"))), 2)
            self.assertEqual((importer.attempts, importer.source_bytes), (1, self.source_cost))
            observations.append((options["output_offset"], options["deadline"]))
            if len(observations) == 1:
                self.second.write_bytes(b"changed after all snapshots")
            return original(directory, path, profiles, **options)

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_program, "prepare_program", side_effect=prepare), \
                mock.patch.object(session_program, "DecodedSource", wraps=session_program.DecodedSource) as decoder:
            prepared = importer.prepare(self.command(decode=True), self.profiles, max_tracks=5)
        self.assertEqual(decoder.call_count, 2)
        self.assertEqual([offset for offset, _deadline in observations], [0, 3])
        self.assertIs(observations[0][1], observations[1][1])
        self.assertEqual(prepared.program_segments, (3, 2))
        self.assertEqual(b"".join(self.frozen(track).pcm for track in prepared.tracks[3:]), self.second_data)

    def test_missing_late_path_and_invalid_profiles_leave_no_retained_attempt(self):
        importer = self.importer()
        with mock.patch.object(importer, "_open_program_sources", side_effect=AssertionError("source open")):
            for profiles in ({}, {True: "prepared"}, {1: "unknown"}):
                with self.subTest(profiles=profiles), self.assertRaisesRegex(SourceImportError, "invalid_group_selection"):
                    importer.prepare(self.command(), profiles)
        self.write_manifest([{"path": self.source.name}, {"path": "missing.wav"}])
        with self.assertRaisesRegex(SourceImportError, "source_unavailable"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes), (0, 0, 0))

    def test_late_invalid_container_preflights_before_any_decoder_or_canonical_output(self):
        self.second.write_bytes(b"unsupported container")
        source_cost = self.source.stat().st_size + self.second.stat().st_size
        for decode, expected in ((False, "invalid_wave_source"), (True, "unsupported_local_format")):
            with self.subTest(decode=decode):
                directory = self.output / str(decode)
                directory.mkdir(mode=0o700)
                importer = LocalSourceImporter(directory)
                with mock.patch.object(session_program, "prepare_program", side_effect=AssertionError("program started")), \
                        self.assertRaisesRegex(SourceImportError, expected):
                    importer.prepare(self.command(decode=decode), self.profiles)
                self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                                 (1, source_cost, 0))

    def test_raw_total_segment_and_canonical_preflight_refuse_before_first_segment(self):
        for name, options, slots, expected in (
                ("segments", {}, 4, "program_segment_limit"),
                ("canonical", {"canonical_bytes": session_imports.MAX_CANONICAL_BYTES - self.canonical_cost + 1},
                 5, "canonical_byte_limit")):
            with self.subTest(limit=name):
                directory = self.output / name
                directory.mkdir(mode=0o700)
                importer = LocalSourceImporter(directory, **options)
                with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                        mock.patch.object(session_program, "prepare_program", side_effect=AssertionError("prefix prepared")), \
                        self.assertRaisesRegex(SourceImportError, expected):
                    importer.prepare(self.command(), self.profiles, max_tracks=slots)
                self.assertEqual((importer.attempts, importer.source_bytes), (1, self.source_cost))
                self.assertEqual(importer.canonical_bytes, options.get("canonical_bytes", 0))

    def test_every_segment_is_charged_before_its_output_write_under_one_attempt(self):
        importer = self.importer()
        original, charged = session_program._write_wave, []

        def write(path, pcm, deadline, index):
            charged.append(44 + len(pcm))
            self.assertEqual(importer.canonical_bytes, sum(charged))
            self.assertEqual((importer.attempts, importer.source_bytes), (1, self.source_cost))
            self.assertEqual(path.name, f"source-{len(charged) - 1:03}.wav")
            self.assertFalse(path.exists())
            return original(path, pcm, deadline, index)

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_program, "_write_wave", side_effect=write):
            importer.prepare(self.command(), self.profiles, max_tracks=5)
        self.assertEqual(charged, [2044, 2044, 844, 2044, 1644])

    def test_all_programs_share_one_deadline_including_the_first_completed_file(self):
        importer = self.importer()
        original, clock, deadlines = session_program.prepare_program, [100.0], []

        def prepare(*args, **options):
            deadlines.append(options["deadline"])
            clock[0] += 31
            return original(*args, **options)

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_imports.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(session_program, "prepare_program", side_effect=prepare), \
                self.assertRaisesRegex(SourceImportError, "preparation_timeout"):
            importer.prepare(self.command(), self.profiles, max_tracks=5)
        self.assertEqual(len(deadlines), 2)
        self.assertIs(deadlines[0], deadlines[1])
        self.assertEqual(importer.canonical_bytes, len(self.data) + 3 * 44)

    def test_cancellation_before_any_segment_keeps_full_source_reservation_and_no_prefix(self):
        class Cancelled(BaseException):
            pass

        importer = self.importer()
        last = self.output / "imports/attempt-0001/sources/track-001.container"

        def checkpoint():
            if last.exists() and last.stat().st_size == self.second.stat().st_size:
                raise Cancelled()

        with self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, checkpoint=checkpoint)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                         (1, self.source_cost, 0))
        self.assertFalse(importer._preparing)

    def test_late_cleanup_failure_keeps_earlier_file_private_and_poisons_future_admission(self):
        importer = self.importer()
        original = session_program.prepare_program
        failure = SessionSourceError("decoder_exit")
        failure.cleanup_failed = True

        def prepare(*args, **options):
            if options["output_offset"]:
                raise failure
            return original(*args, **options)

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_program, "prepare_program", side_effect=prepare), \
                self.assertRaises(SourceImportError) as caught:
            importer.prepare(self.command(), self.profiles, max_tracks=5)
        self.assertTrue(caught.exception.cleanup_failed)
        self.assertEqual(importer.canonical_bytes, len(self.data) + 3 * 44)
        self.assertTrue((self.output / "imports/attempt-0001/source-002.wav").exists())
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            importer.prepare(self.command(seq=8), self.profiles)

    def test_raw_padded_program_keeps_64_mib_input_limit_while_decoded_input_keeps_32_mib(self):
        self.write_manifest([{"path": self.source.name}])
        with self.source.open("ab") as source:
            source.truncate(playlist.MAX_SOURCE_BYTES + 1)
        importer = self.importer()
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            prepared = importer.prepare(self.command(), self.profiles, max_tracks=3)
        self.assertEqual(prepared.program_segments, (3,))
        self.assertEqual(importer.source_bytes, playlist.MAX_SOURCE_BYTES + 1)
        self.assertEqual(b"".join(self.frozen(track).pcm for track in prepared.tracks), self.data)
        other = self.output / "decoded"
        other.mkdir(mode=0o700)
        rejected = LocalSourceImporter(other)
        with self.assertRaisesRegex(SourceImportError, "invalid_source_file"):
            rejected.prepare(self.command(decode=True), self.profiles)
        self.assertEqual((rejected.attempts, rejected.source_bytes, rejected.canonical_bytes), (0, 0, 0))

    def test_large_raw_inputs_still_obey_one_aggregate_source_pool_before_writes(self):
        for path in (self.source, self.second):
            with path.open("ab") as source:
                source.truncate(playlist.MAX_SOURCE_BYTES + 1)
        importer = self.importer()
        with self.assertRaisesRegex(SourceImportError, "snapshot_byte_limit"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes), (0, 0, 0))

    def test_shared_program_helper_rejects_invalid_offsets_and_deadlines_before_io(self):
        invalid = [{"output_offset": True}, {"output_offset": -1}, {"output_offset": 32},
                   {"output_offset": 31, "max_tracks": 2}, {"deadline": True},
                   {"deadline": playlist._Budget(float("inf"))},
                   {"deadline": playlist._Budget(session_program.time.monotonic() + 1000)},
                   {"deadline": playlist._Budget(session_program.time.monotonic() + 30, 7)}]
        with mock.patch.object(os, "open", side_effect=AssertionError("source open")):
            for options in invalid:
                with self.subTest(options=options), self.assertRaises(SessionSourceError):
                    session_program.prepare_program(self.output, self.source, self.profiles, **options)


if __name__ == "__main__":
    unittest.main()
