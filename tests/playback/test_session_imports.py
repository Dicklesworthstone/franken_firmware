"""Runtime local admission: exact PCM, immutable inputs and lifetime bounds."""
from dataclasses import FrozenInstanceError
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import playlist
import session_imports
import decoder
from decoder import DecoderError
from session_imports import LocalSourceImporter, SourceImportError, validate_import
from wave_source import read_wave

FFMPEG = shutil.which("ffmpeg")


def samples(frames, seed=0):
    return b"".join(struct.pack("<hh", (index * 977 + seed) % 65536 - 32768,
                                32767 - (index * 353 + seed) % 65536)
                    for index in range(frames))


def write_wave(path, data):
    with wave.open(str(path), "wb") as writer:
        writer.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
        writer.writeframes(data)


class ImportValidationTests(unittest.TestCase):
    def command(self, **fields):
        return {"command": "import", "seq": 7, "path": "/private/input.wav", "frames": 257,
                **fields}

    def test_validation_is_detached_and_performs_no_io(self):
        original = self.command(after=19)
        with mock.patch.object(os, "stat", side_effect=AssertionError("filesystem read")), \
                mock.patch.object(os, "open", side_effect=AssertionError("filesystem open")):
            admitted = validate_import(original)
        self.assertEqual(admitted, {**original, "start_frame": 0, "decode": False})
        admitted["path"] = "/different.wav"
        self.assertEqual(original["path"], "/private/input.wav")
        self.assertNotIn("decode", original)

    def test_invalid_fields_types_ranges_and_entries(self):
        bad = [None, [], {}, self.command(command="play"), self.command(extra=1),
               self.command(seq=True), self.command(seq=0),
               self.command(seq=session_imports.MAX_SEQUENCE + 1),
               self.command(frames=True), self.command(frames=0),
               self.command(frames=session_imports.MAX_FRAMES + 1),
               self.command(start_frame=True), self.command(start_frame=-1),
               self.command(start_frame=(1 << 63) - 1),
               self.command(decode=1), self.command(decode="true"),
               self.command(after=False), self.command(after=0),
               self.command(after=session_imports.MAX_ENTRY_ID + 1)]
        for field in ("command", "seq", "path", "frames"):
            missing = self.command()
            del missing[field]
            bad.append(missing)
        for command in bad:
            with self.subTest(command=command), self.assertRaises(SourceImportError):
                validate_import(command)

    def test_path_bounds_are_utf8_and_local_absolute_only(self):
        bad = [None, 7, "", "relative.wav", "~/audio.wav", "file:///audio.wav",
               "https://example.invalid/audio.wav", "/bad\x00name", "/bad\ud800name",
               "/" + "x" * session_imports.MAX_PATH_BYTES, "/" + "é" * 512]
        for path in bad:
            with self.subTest(path=repr(path)), self.assertRaises(SourceImportError) as caught:
                validate_import(self.command(path=path))
            self.assertEqual(caught.exception.code, "invalid_import_path")
        path = "/" + "x" * (session_imports.MAX_PATH_BYTES - 1)
        self.assertEqual(validate_import(self.command(path=path))["path"], path)


class SourceImportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "private new content.wav"
        self.data = samples(1200)
        write_wave(self.source, self.data)
        self.output = self.directory / "session"
        self.output.mkdir(mode=0o700)
        self.profiles = {19: "prepared", 701: "prepared"}

    def command(self, **fields):
        return {"command": "import", "seq": 7, "path": str(self.source),
                "start_frame": 37, "frames": 257, **fields}

    def importer(self, **options):
        return LocalSourceImporter(self.output, **options)

    def frozen(self, prepared):
        return read_wave(prepared.path, start_frame=prepared.start_frame,
                         frame_count=prepared.frames, expected_sha256=prepared.source_sha256)

    def test_raw_admission_pins_exact_range_and_remains_after_original_changes(self):
        source_hash = hashlib.sha256(self.source.read_bytes()).hexdigest()
        importer = self.importer(source_bytes=99, canonical_bytes=11)
        prepared = importer.prepare(self.command(), self.profiles)
        expected = self.data[37 * 4:294 * 4]
        self.assertEqual((prepared.start_frame, prepared.frames), (37, 257))
        self.assertEqual(prepared.source_sha256, source_hash)
        self.assertEqual(prepared.pcm_sha256, hashlib.sha256(expected).hexdigest())
        self.assertEqual(self.frozen(prepared).pcm, expected)
        self.assertEqual(stat.S_IMODE(prepared.path.stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE((self.output / "imports").stat().st_mode), 0o700)
        self.assertEqual(importer.source_bytes, 99 + self.source.stat().st_size)
        self.assertEqual((importer.canonical_bytes, importer.attempts), (11, 1))
        write_wave(self.source, samples(1200, 811))
        self.assertEqual(self.frozen(prepared).pcm, expected)
        with self.assertRaises(FrozenInstanceError):
            prepared.frames = 8
        facts = prepared.metadata()
        facts["frames"] = 8
        self.assertEqual(prepared.metadata()["frames"], 257)
        self.assertNotIn(str(self.directory), repr(prepared))
        self.assertNotIn("private", json.dumps(prepared.metadata()))

    def test_two_imports_keep_distinct_snapshots_and_cumulative_counters(self):
        importer = self.importer()
        one = importer.prepare(self.command(), self.profiles)
        two = importer.prepare(self.command(start_frame=90, frames=111), self.profiles)
        self.assertNotEqual(one.path, two.path)
        self.assertEqual(self.frozen(one).pcm, self.data[37 * 4:294 * 4])
        self.assertEqual(self.frozen(two).pcm, self.data[90 * 4:201 * 4])
        self.assertEqual(importer.source_bytes, 2 * self.source.stat().st_size)
        self.assertEqual(importer.attempts, 2)

    def test_profile_geometry_is_checked_before_source_open_or_reservation(self):
        importer = self.importer()
        with mock.patch.object(playlist, "_open_sources") as opened:
            for profiles in ({}, [], {True: "prepared"}, {0: "prepared"}, {19: "bad"}):
                with self.subTest(profiles=profiles), self.assertRaises(SourceImportError):
                    importer.prepare(self.command(), profiles)
            with self.assertRaisesRegex(SourceImportError, "receiver_frame_limit"):
                importer.prepare(self.command(frames=session_imports.MAX_FRAMES), self.profiles)
            opened.assert_not_called()
        self.assertEqual(importer.attempts, 0)
        self.assertEqual(list((self.output / "imports").iterdir()), [])

    def test_invalid_source_kind_never_creates_an_attempt(self):
        importer = self.importer()
        link = self.directory / "link"
        link.symlink_to(self.source)
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        for path in (link, fifo, self.directory, self.directory / "missing"):
            with self.subTest(path=path.name), self.assertRaises(SourceImportError) as caught:
                importer.prepare(self.command(path=str(path)), self.profiles)
            self.assertNotIn(str(path), str(caught.exception))
        self.assertEqual((importer.source_bytes, importer.attempts), (0, 0))
        self.assertEqual(list((self.output / "imports").iterdir()), [])

    def test_invalid_wave_or_range_retains_charged_snapshot(self):
        importer = self.importer()
        for start, frames in ((1200, 1), (1199, 2)):
            with self.assertRaisesRegex(SourceImportError, "invalid_wave_source"):
                importer.prepare(self.command(start_frame=start, frames=frames), self.profiles)
        self.source.write_bytes(b"not audio")
        with self.assertRaisesRegex(SourceImportError, "invalid_wave_source"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual(importer.attempts, 3)
        retained = list((self.output / "imports").glob("attempt-*/sources/*.container"))
        self.assertEqual(len(retained), 3)
        self.assertEqual(importer.source_bytes, sum(path.stat().st_size for path in retained))

    def test_source_mutation_during_snapshot_rejects_before_decoder(self):
        importer = self.importer()
        changed = False

        def checkpoint():
            nonlocal changed
            if not changed and list((self.output / "imports").glob("attempt-*/sources/*.container")):
                changed = True
                write_wave(self.source, samples(1200, 991))

        with mock.patch.object(playlist, "_decode") as decoder:
            with self.assertRaisesRegex(SourceImportError, "source_changed"):
                importer.prepare(self.command(decode=True), self.profiles, checkpoint=checkpoint)
            decoder.assert_not_called()
        self.assertTrue(changed)
        self.assertEqual(importer.source_bytes, self.source.stat().st_size)
        self.assertEqual(importer.canonical_bytes, 44 + 257 * 4)

    def test_opened_source_size_is_reserved_before_copy_and_replacement_is_rejected(self):
        importer = self.importer()
        original_snapshot = playlist._snapshot_sources
        original_size = self.source.stat().st_size

        def swap(spec, readers, directory, stack, deadline):
            self.assertEqual(importer.source_bytes, original_size)
            self.assertEqual(importer.attempts, 1)
            replacement = self.directory / "replacement.wav"
            write_wave(replacement, samples(2400))
            replacement.replace(self.source)
            return original_snapshot(spec, readers, directory, stack, deadline)

        with mock.patch.object(playlist, "_snapshot_sources", side_effect=swap):
            with self.assertRaisesRegex(SourceImportError, "source_changed"):
                importer.prepare(self.command(), self.profiles)
        retained, = (self.output / "imports").glob("attempt-*/sources/*.container")
        self.assertLessEqual(retained.stat().st_size, original_size)
        self.assertEqual(importer.source_bytes, original_size)

    def test_source_budget_includes_startup_and_failed_imports_before_writes(self):
        size = self.source.stat().st_size
        with mock.patch.object(session_imports, "MAX_SOURCE_BYTES", size * 2 + 17):
            importer = self.importer(source_bytes=17)
            for _ in range(2):
                with self.assertRaisesRegex(SourceImportError, "invalid_wave_source"):
                    importer.prepare(self.command(start_frame=1200, frames=1), self.profiles)
            with mock.patch.object(playlist, "_snapshot_sources") as snapshot:
                with self.assertRaisesRegex(SourceImportError, "snapshot_byte_limit"):
                    importer.prepare(self.command(), self.profiles)
                snapshot.assert_not_called()
            self.assertEqual(importer.source_bytes, size * 2 + 17)
            self.assertEqual(importer.attempts, 2)
        self.assertEqual(len(list((self.output / "imports").iterdir())), 2)

    def test_canonical_budget_charges_failed_decode_and_wav_header_before_writes(self):
        size = 44 + 257 * 4
        with mock.patch.object(session_imports, "MAX_CANONICAL_BYTES", size + 23):
            importer = self.importer(canonical_bytes=23, decoder_binary="/missing-decoder")
            with self.assertRaisesRegex(SourceImportError, "source_or_decoder_unavailable"):
                importer.prepare(self.command(decode=True), self.profiles)
            with mock.patch.object(playlist, "_snapshot_sources") as snapshot:
                with self.assertRaisesRegex(SourceImportError, "canonical_byte_limit"):
                    importer.prepare(self.command(decode=True), self.profiles)
                snapshot.assert_not_called()
            self.assertEqual((importer.canonical_bytes, importer.attempts), (size + 23, 1))
            # Raw admission consumes no canonical budget and is still permitted.
            prepared = importer.prepare(self.command(), self.profiles)
            self.assertEqual(self.frozen(prepared).pcm, self.data[37 * 4:294 * 4])

    def test_attempt_count_bounds_retained_directories_even_for_tiny_inputs(self):
        self.source.write_bytes(b"x")
        importer = self.importer()
        with mock.patch.object(session_imports, "MAX_ATTEMPTS", 3):
            for _ in range(3):
                with self.assertRaisesRegex(SourceImportError, "invalid_wave_source"):
                    importer.prepare(self.command(), self.profiles)
            with self.assertRaisesRegex(SourceImportError, "import_attempt_limit"):
                importer.prepare(self.command(), self.profiles)
        self.assertEqual((importer.attempts, importer.source_bytes), (3, 3))
        self.assertEqual(len(list((self.output / "imports").iterdir())), 3)

    def test_checkpoint_cancellation_before_and_after_reservation_preserves_bound(self):
        class Cancelled(BaseException):
            pass

        importer = self.importer()

        def immediately():
            raise Cancelled()

        with self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, checkpoint=immediately)
        self.assertEqual((importer.attempts, importer.source_bytes), (0, 0))

        def during_snapshot():
            if list((self.output / "imports").glob("attempt-*/sources/*.container")):
                raise Cancelled()

        with self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, checkpoint=during_snapshot)
        self.assertEqual((importer.attempts, importer.source_bytes), (1, self.source.stat().st_size))
        prepared = importer.prepare(self.command(), self.profiles)
        self.assertEqual(self.frozen(prepared).pcm, self.data[37 * 4:294 * 4])
        self.assertEqual(importer.attempts, 2)

    def test_reentrant_import_is_rejected_without_consuming_a_second_attempt(self):
        importer = self.importer()
        checked = False

        def checkpoint():
            nonlocal checked
            if not checked:
                checked = True
                with self.assertRaisesRegex(SourceImportError, "source_import_busy"):
                    importer.prepare(self.command(), self.profiles)

        prepared = importer.prepare(self.command(), self.profiles, checkpoint=checkpoint)
        self.assertTrue(checked)
        self.assertEqual(importer.attempts, 1)
        self.assertEqual(prepared.frames, 257)

    def test_private_directory_and_exclusive_attempts_do_not_overwrite(self):
        self.output.chmod(0o755)
        with self.assertRaisesRegex(SourceImportError, "private_session_directory_required"):
            self.importer()
        self.output.chmod(0o700)
        importer = self.importer()
        with self.assertRaisesRegex(SourceImportError, "import_directory_exists"):
            self.importer()
        existing = self.output / "imports/attempt-0001"
        existing.mkdir(mode=0o700)
        sentinel = existing / "prior-work"
        sentinel.write_bytes(b"preserved")
        with self.assertRaisesRegex(SourceImportError, "preparation_io_failed"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual(sentinel.read_bytes(), b"preserved")
        self.assertEqual(importer.attempts, 1)

    def test_invalid_startup_budgets_do_not_create_directory(self):
        for options in ({"source_bytes": True}, {"source_bytes": -1},
                        {"source_bytes": session_imports.MAX_SOURCE_BYTES + 1},
                        {"canonical_bytes": "1"}, {"canonical_bytes": -1},
                        {"canonical_bytes": session_imports.MAX_CANONICAL_BYTES + 1}):
            with self.subTest(options=options), self.assertRaisesRegex(
                    SourceImportError, "invalid_import_budget"):
                self.importer(**options)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_io_failure_is_path_free_and_reservation_is_retained(self):
        importer = self.importer()
        with mock.patch.object(playlist, "_snapshot_sources", side_effect=OSError(str(self.source))):
            with self.assertRaises(SourceImportError) as caught:
                importer.prepare(self.command(), self.profiles)
        self.assertEqual(caught.exception.code, "preparation_io_failed")
        self.assertNotIn(str(self.source), str(caught.exception))
        self.assertEqual(importer.source_bytes, self.source.stat().st_size)
        self.assertEqual(importer.attempts, 1)

    def test_decoder_cleanup_failure_survives_translation_and_disables_importer(self):
        importer = self.importer()
        failure = DecoderError("decoder_exit", returncode=9)
        failure.cleanup_failed = True
        with mock.patch.object(playlist, "DecodedSource") as decoder:
            decoder.return_value.__enter__.side_effect = failure
            with self.assertRaises(SourceImportError) as caught:
                importer.prepare(self.command(decode=True), self.profiles)
        self.assertEqual(caught.exception.code, "decoder_exit")
        self.assertTrue(caught.exception.cleanup_failed)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual(importer.attempts, 1)

    def test_real_decoder_read_fault_and_failed_cleanup_poison_every_error_translation(self):
        executable = self.directory / "sleeping-decoder"
        executable.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(30)\n", encoding="utf-8")
        executable.chmod(0o700)
        original_close = decoder.DecodedSource.close
        failures = (OSError(str(self.source)), ValueError(str(self.source)),
                    TypeError(str(self.source)), SourceImportError("source_read_failed"))
        for index, failure in enumerate(failures):
            with self.subTest(kind=type(failure).__name__):
                output = self.directory / f"read-fault-{index}"
                output.mkdir(mode=0o700)
                importer = LocalSourceImporter(output, decoder_binary=executable)
                owned = []

                def failed_cleanup(source):
                    owned.append(source)
                    raise OSError("injected owned-group cleanup failure")

                try:
                    with mock.patch.object(decoder._CountedOutput, "read1", side_effect=failure), \
                            mock.patch.object(decoder.DecodedSource, "close", failed_cleanup):
                        with self.assertRaises(SourceImportError) as caught:
                            importer.prepare(self.command(decode=True), self.profiles)
                finally:
                    # The injected failure deliberately leaves a real owned
                    # child. Retire it independently after observing the error.
                    for source in owned:
                        original_close(source)
                self.assertEqual(len(owned), 1)
                self.assertTrue(failure.cleanup_failed)
                self.assertTrue(caught.exception.cleanup_failed)
                self.assertTrue(importer._cleanup_failed)
                self.assertNotIn(str(self.source), str(caught.exception))
                if isinstance(failure, SourceImportError):
                    self.assertIs(caught.exception, failure)
                else:
                    self.assertEqual(caught.exception.code, "preparation_io_failed")
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
                    importer.prepare(self.command(), self.profiles)
                self.assertEqual(importer.attempts, 1)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(owned[0]._process.pid, os.WNOHANG)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for canonical import")
    def test_real_flac_is_exact_canonical_pcm_and_consumes_separate_budgets(self):
        flac = self.directory / "private lossless.flac"
        process = subprocess.run([FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
                                  "-i", str(self.source), "-c:a", "flac", "-threads", "1", str(flac)],
                                 capture_output=True, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr)
        importer = self.importer(decoder_binary=FFMPEG)
        prepared = importer.prepare(self.command(path=str(flac), decode=True), self.profiles)
        self.assertEqual((prepared.start_frame, prepared.frames), (0, 257))
        self.assertEqual(self.frozen(prepared).pcm, self.data[37 * 4:294 * 4])
        self.assertEqual(prepared.source_sha256, hashlib.sha256(prepared.path.read_bytes()).hexdigest())
        self.assertNotEqual(prepared.source_sha256, hashlib.sha256(flac.read_bytes()).hexdigest())
        self.assertEqual(importer.source_bytes, flac.stat().st_size)
        self.assertEqual(importer.canonical_bytes, 44 + 257 * 4)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for rate conversion")
    def test_real_conversion_offsets_are_canonical_frames(self):
        mono = self.directory / "mono.wav"
        with wave.open(str(mono), "wb") as writer:
            writer.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
            writer.writeframes(b"".join(struct.pack("<h", 1000 + index % 200) for index in range(4410)))
        reference = self.directory / "reference.wav"
        process = subprocess.run([
            FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error", "-i", str(mono),
            "-af", "aresample=48000,aformat=sample_fmts=s16:channel_layouts=stereo",
            "-ac", "2", "-ar", "48000", "-c:a", "pcm_s16le", str(reference)],
            capture_output=True, timeout=10)
        self.assertEqual(process.returncode, 0, process.stderr)
        importer = self.importer(decoder_binary=FFMPEG)
        prepared = importer.prepare(self.command(path=str(mono), decode=True, start_frame=317,
                                                 frames=777), self.profiles)
        self.assertEqual(self.frozen(prepared).pcm,
                         read_wave(reference, start_frame=317, frame_count=777).pcm)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for cancellation")
    def test_cancellation_after_decode_reaps_child_and_keeps_reservation(self):
        class Cancelled(BaseException):
            pass

        importer = self.importer(decoder_binary=FFMPEG)
        original_decode = playlist._decode
        complete = False

        def decode(*args):
            nonlocal complete
            result = original_decode(*args)
            complete = True
            return result

        def checkpoint():
            if complete:
                raise Cancelled()

        with mock.patch.object(playlist, "_decode", side_effect=decode):
            with self.assertRaises(Cancelled):
                importer.prepare(self.command(decode=True), self.profiles, checkpoint=checkpoint)
        self.assertTrue(complete)
        self.assertEqual(importer.source_bytes, self.source.stat().st_size)
        self.assertEqual(importer.canonical_bytes, 44 + 257 * 4)
        self.assertFalse(list((self.output / "imports").glob("attempt-*/source.wav")))


if __name__ == "__main__":
    unittest.main()
