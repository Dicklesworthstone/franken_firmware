"""Whole-program preparation retains bounded, immutable canonical segments."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_imports
import session_program
from decoder import DecoderError
from session_imports import PreparedProgram, SourceImportError, validate_import
import test_session_imports as fixture


class ProgramImportTests(unittest.TestCase):
    setUp = fixture.SourceImportTests.setUp
    importer = fixture.SourceImportTests.importer
    frozen = fixture.SourceImportTests.frozen

    def command(self, **fields):
        return {"command": "import_program", "seq": 7, "path": str(self.source), **fields}

    def test_program_validation_is_memory_only_and_has_no_excerpt_ranges(self):
        original = self.command(after=19)
        with mock.patch.object(os, "open", side_effect=AssertionError("filesystem open")), \
                mock.patch.object(os, "stat", side_effect=AssertionError("filesystem read")):
            admitted = validate_import(original)
        self.assertEqual(admitted, {**original, "decode": False})
        admitted["path"] = "/different.wav"
        self.assertEqual(original["path"], str(self.source))
        for extra in ({"frames": 4}, {"start_frame": 0}, {"max_tracks": 2},
                      {"decode": 1}, {"after": True}, {"seq": False}, {"path": "relative.wav"}):
            with self.subTest(extra=extra), self.assertRaises(SourceImportError):
                validate_import(self.command(**extra))

    def test_complete_wave_segments_are_exact_and_charge_only_retained_wavs(self):
        importer = self.importer(source_bytes=99, canonical_bytes=17)
        charges = []
        original_write = session_program._write_wave

        def observe(path, pcm, deadline, index):
            charges.append(importer.canonical_bytes)
            self.assertFalse(path.exists())
            self.assertEqual(importer.canonical_bytes, 17 + sum(
                44 + count * 4 for count in (500, 500, 200)[:index + 1]))
            return original_write(path, pcm, deadline, index)

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_program, "_write_wave", side_effect=observe):
            prepared = importer.prepare(self.command(), self.profiles, max_tracks=3)
        self.assertIs(type(prepared), PreparedProgram)
        self.assertEqual([track.frames for track in prepared.tracks], [500, 500, 200])
        self.assertEqual([track.start_frame for track in prepared.tracks], [0, 0, 0])
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                         (1, 99, 17 + len(self.data) + 44 * 3))
        self.assertEqual(len(charges), 3)
        self.source.write_bytes(b"original replaced")
        self.assertEqual(b"".join(self.frozen(track).pcm for track in prepared.tracks), self.data)
        for index, track in enumerate(prepared.tracks):
            self.assertEqual(track.path, self.output / "imports/attempt-0001" / f"source-{index:03}.wav")
            self.assertEqual(track.path.stat().st_mode & 0o777, 0o400)
            self.assertEqual(hashlib.sha256(track.path.read_bytes()).hexdigest(), track.source_sha256)
        self.assertFalse((self.output / "imports/attempt-0001/sources").exists())

    def test_capacity_rejection_writes_no_segments_and_later_import_still_works(self):
        importer = self.importer()
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            with self.assertRaisesRegex(SourceImportError, "program_segment_limit"):
                importer.prepare(self.command(), self.profiles, max_tracks=2)
            self.assertEqual((importer.attempts, importer.canonical_bytes), (1, 0))
            self.assertEqual(list((self.output / "imports/attempt-0001").iterdir()), [])
            prepared = importer.prepare(self.command(seq=8), self.profiles, max_tracks=3)
        self.assertEqual(len(prepared.tracks), 3)
        self.assertEqual(importer.attempts, 2)

    def test_canonical_capacity_includes_each_wave_header_and_is_not_precharged(self):
        need = len(self.data) + 3 * 44
        importer = self.importer(canonical_bytes=session_imports.MAX_CANONICAL_BYTES - need + 1)
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            with self.assertRaisesRegex(SourceImportError, "canonical_byte_limit"):
                importer.prepare(self.command(), self.profiles, max_tracks=3)
        self.assertEqual(importer.canonical_bytes, session_imports.MAX_CANONICAL_BYTES - need + 1)
        self.assertFalse(list((self.output / "imports").glob("attempt-*/*.wav")))
        fixture.write_wave(self.source, self.data[:32])
        prepared = importer.prepare(self.command(seq=8), self.profiles, max_tracks=1)
        self.assertEqual(prepared.tracks[0].frames, 8)
        self.assertEqual(importer.canonical_bytes, session_imports.MAX_CANONICAL_BYTES - need + 1 + 76)

    def test_cancellation_preserves_only_already_reserved_segment_bytes(self):
        class Cancelled(BaseException):
            pass

        importer = self.importer()

        def immediate():
            raise Cancelled()

        with self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, checkpoint=immediate)
        self.assertEqual((importer.attempts, importer.canonical_bytes), (0, 0))

        def during_write():
            if (self.output / "imports/attempt-0001/source-000.wav").exists():
                raise Cancelled()

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, max_tracks=3, checkpoint=during_write)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes), (1, 0, 2044))
        self.assertFalse((self.output / "imports/attempt-0001/source-001.wav").exists())
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            prepared = importer.prepare(self.command(seq=8), self.profiles, max_tracks=3)
        self.assertEqual(len(prepared.tracks), 3)
        self.assertEqual(importer.canonical_bytes, 2044 + len(self.data) + 132)

    def test_failed_output_write_remains_charged_without_poisoning_normal_import(self):
        importer = self.importer()
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_program, "_write_wave", side_effect=OSError("disk failure")):
            with self.assertRaisesRegex(SourceImportError, "preparation_io_failed"):
                importer.prepare(self.command(), self.profiles, max_tracks=3)
        self.assertEqual((importer.attempts, importer.canonical_bytes, importer.source_bytes), (1, 2044, 0))
        prepared = importer.prepare({"command": "import", "seq": 8, "path": str(self.source),
                                     "frames": 11}, self.profiles)
        self.assertEqual(self.frozen(prepared).pcm, self.data[:44])
        self.assertEqual(importer.canonical_bytes, 2044)
        self.assertEqual(importer.source_bytes, self.source.stat().st_size)

    def test_source_change_after_first_segment_never_returns_a_partial_program(self):
        importer = self.importer()
        changed = False

        def change():
            nonlocal changed
            if (self.output / "imports/attempt-0001/source-000.wav").exists() and not changed:
                os.utime(self.source, ns=(1, 1))
                changed = True

        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500):
            with self.assertRaisesRegex(SourceImportError, "program_source_changed"):
                importer.prepare(self.command(), self.profiles, max_tracks=3, checkpoint=change)
        self.assertTrue(changed)
        self.assertEqual(importer.source_bytes, 0)
        self.assertEqual(importer.canonical_bytes, len(self.data) + 132)

    def test_invalid_caps_and_profiles_do_not_reserve_attempts(self):
        importer = self.importer()
        for capacity in (0, True, 33, "2", 2.0):
            with self.subTest(capacity=capacity), self.assertRaisesRegex(SourceImportError, "invalid_program_limits"):
                importer.prepare(self.command(), self.profiles, max_tracks=capacity)
        with self.assertRaisesRegex(SourceImportError, "invalid_group_selection"):
            importer.prepare(self.command(), {True: "prepared"}, max_tracks=2)
        self.assertEqual((importer.attempts, importer.canonical_bytes), (0, 0))
        with self.assertRaisesRegex(SourceImportError, "invalid_program_limits"):
            importer.prepare({"command": "import", "seq": 9, "path": str(self.source),
                              "frames": 11}, self.profiles, max_tracks=2)

    def test_cleanup_failure_disables_future_program_and_excerpt_preparation(self):
        importer = self.importer()
        failure = DecoderError("decoder_exit", returncode=9)
        failure.cleanup_failed = True
        with mock.patch.object(session_program, "DecodedSource") as decoder:
            decoder.return_value.__enter__.side_effect = failure
            with self.assertRaises(SourceImportError) as caught:
                importer.prepare(self.command(decode=True), self.profiles, max_tracks=2)
        self.assertEqual(caught.exception.code, "decoder_exit")
        self.assertTrue(caught.exception.cleanup_failed)
        for command in (self.command(seq=8),
                        {"command": "import", "seq": 9, "path": str(self.source), "frames": 11}):
            with self.subTest(kind=command["command"]), self.assertRaisesRegex(
                    SourceImportError, "source_import_cleanup_failed"):
                importer.prepare(command, self.profiles)
        self.assertEqual(importer.attempts, 1)
        self.assertEqual(importer.canonical_bytes, 0)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires FFmpeg for complete FLAC")
    def test_complete_flac_uses_one_decoder_and_preserves_every_frame(self):
        encoded = self.directory / "program.flac"
        subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", str(self.source),
                        "-c:a", "flac", str(encoded)], check=True, timeout=15)
        importer = self.importer()
        with mock.patch.object(session_program, "SEGMENT_FRAMES", 500), \
                mock.patch.object(session_program, "DecodedSource", wraps=session_program.DecodedSource) as decoder:
            prepared = importer.prepare(self.command(path=str(encoded), decode=True),
                                         self.profiles, max_tracks=3)
        self.assertEqual(decoder.call_count, 1)
        self.assertEqual([track.frames for track in prepared.tracks], [500, 500, 200])
        self.assertEqual(b"".join(self.frozen(track).pcm for track in prepared.tracks), self.data)
        self.assertEqual((importer.source_bytes, importer.canonical_bytes), (0, len(self.data) + 132))


if __name__ == "__main__":
    unittest.main()
