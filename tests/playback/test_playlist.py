"""Exact playlist preparation with ordinary files and owned decoder processes."""
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import playlist
from playlist import PlaylistError, prepare, read_manifest

FFMPEG = shutil.which("ffmpeg")


def pcm(frames, seed=0):
    return b"".join(struct.pack("<hh", ((index + seed) * 991 % 65536) - 32768,
                                32767 - ((index + seed) * 349 % 65536))
                    for index in range(frames))


def write_wave(path, data):
    with wave.open(str(path), "wb") as target:
        target.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
        target.writeframes(data)


class PlaylistTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "private source.wav"
        self.other = self.directory / "another private source.wav"
        self.original = pcm(1200)
        self.second = pcm(1100, 357)
        write_wave(self.source, self.original)
        write_wave(self.other, self.second)
        self.manifest = self.directory / "private playlist.json"
        self.output = self.directory / "run"
        self.output.mkdir(mode=0o700)
        self.counter = self.directory / "decoder-count"
        self.pids = self.directory / "decoder-pids"

    def entries(self):
        return [{"path": self.source.name, "start_frame": 37, "frames": 257},
                {"path": self.other.name, "start_frame": 29, "frames": 510},
                {"path": self.source.name, "start_frame": 9, "frames": 133}]

    def specification(self, tracks=None):
        self.manifest.write_text(json.dumps({"schema": playlist.SCHEMA,
                                            "tracks": self.entries() if tracks is None else tracks}),
                                 encoding="utf-8")
        return read_manifest(self.manifest)

    def producer(self, *, fault=None, delay=0):
        """A real decoder child; faults are selected only after a successful clip."""
        executable = self.directory / "scripted-decoder"
        executable.write_text(
            f"#!{sys.executable}\n" +
            "import os, re, sys, time, wave\nfrom pathlib import Path\n" +
            f"counter = Path({str(self.counter)!r})\n"
            "index = int(counter.read_text()) + 1 if counter.exists() else 1\n"
            "counter.write_text(str(index))\n" +
            f"with open({str(self.pids)!r}, 'a') as report: report.write(str(os.getpid()) + '\\n')\n" +
            f"time.sleep({delay!r})\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n" +
            f"fault = {fault!r} if index == 2 else None\n"
            "if fault == 'hang': time.sleep(30)\n"
            "if fault == 'short': data = data[:-4]\n"
            "if fault == 'surplus': data += b'\\x00' * 4\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n"
            "if fault == 'tail-hang': time.sleep(30)\n"
            "if fault == 'exit': sys.exit(7)\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def assert_children_reaped(self):
        if self.pids.exists():
            for value in self.pids.read_text().splitlines():
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(value), 0)

    def test_manifest_resolves_paths_and_retains_exact_identity(self):
        entries = self.entries()
        entries[1]["path"] = str(self.other)
        entries[2].pop("start_frame")
        spec = self.specification(entries)
        self.assertEqual(spec.frames, 900)
        self.assertEqual(tuple(track.path for track in spec.tracks), (self.source, self.other, self.source))
        self.assertEqual(tuple(track.start_frame for track in spec.tracks), (37, 29, 0))
        self.assertEqual(spec.manifest_sha256, hashlib.sha256(self.manifest.read_bytes()).hexdigest())
        self.assertNotIn(str(self.directory), repr(spec))
        self.assertFalse((self.output / "playlist-sources").exists())

    def test_manifest_rejects_ambiguous_json_and_unbounded_structure(self):
        invalid = [
            b'{"schema":"ffw.playlist.v1","schema":"ffw.playlist.v1","tracks":[]}',
            b'{"schema":"ffw.playlist.v1","tracks":[{"path":"x","frames":1,"frames":2}]}',
            b'{"schema":"ffw.playlist.v1","tracks":[{"path":"x","frames":NaN}]}',
            b'{"schema":"ffw.playlist.v1","tracks":[{"path":"x","frames":Infinity}]}',
            b"[]", b"null", b"\xff", b"[" * 1200 + b"]" * 1200,
            json.dumps({"schema": playlist.SCHEMA, "tracks": []}).encode(),
            json.dumps({"schema": playlist.SCHEMA, "tracks": self.entries(), "secret": "private"}).encode(),
            json.dumps({"schema": "ffw.playlist.v2", "tracks": self.entries()}).encode(),
        ]
        for raw in invalid:
            with self.subTest(raw=raw[:60]):
                self.manifest.write_bytes(raw)
                with self.assertRaises(PlaylistError) as caught:
                    read_manifest(self.manifest)
                self.assertNotIn(str(self.directory), str(caught.exception))
                self.assertNotIn("private", str(caught.exception))

    def test_track_fields_paths_and_ranges_are_strict(self):
        good = {"path": self.source.name, "frames": 1}
        invalid = [None, [], {}, {"path": self.source.name},
                   {**good, "source": "unexpected"}, {**good, "path": ""},
                   {**good, "path": "https://example.invalid/audio.wav"},
                   {**good, "path": "a\x00b"}, {**good, "path": "x" * 4097},
                   {**good, "path": 3}, {**good, "path": "\ud800"}]
        for key, values in (("frames", [0, -1, True, 1.0, "1", 1_000_001]),
                            ("start_frame", [-1, True, 1.0, "1", (1 << 63) - 1])):
            invalid.extend({**good, key: value} for value in values)
        for entry in invalid:
            with self.subTest(entry=repr(entry)[:80]):
                with self.assertRaises(PlaylistError):
                    self.specification([entry])

    def test_manifest_frame_track_and_byte_caps_accept_exact_boundary(self):
        spec = self.specification([{"path": "later.wav", "frames": 1_000_000}])
        self.assertEqual(spec.frames, 1_000_000)
        with self.assertRaisesRegex(PlaylistError, "playlist_frame_limit"):
            self.specification([{"path": "later.wav", "frames": 1_000_000},
                                {"path": "later.wav", "frames": 1}])
        entry = {"path": "later.wav", "frames": 1}
        self.assertEqual(len(self.specification([entry] * 32).tracks), 32)
        with self.assertRaises(PlaylistError):
            self.specification([entry] * 33)
        self.specification([entry])
        raw = self.manifest.read_bytes()
        exact = raw + b" " * (playlist.MAX_MANIFEST_BYTES - len(raw))
        self.manifest.write_bytes(exact)
        self.assertEqual(read_manifest(self.manifest).frames, 1)
        self.manifest.write_bytes(exact + b" ")
        with self.assertRaisesRegex(PlaylistError, "invalid_manifest_file"):
            read_manifest(self.manifest)

    def test_manifest_and_sources_require_ordinary_nonsymlink_files(self):
        spec = self.specification()
        link = self.directory / "manifest-link"
        link.symlink_to(self.manifest)
        fifo = self.directory / "manifest-fifo"
        os.mkfifo(fifo)
        for path in (link, fifo, self.directory):
            with self.subTest(path=path.name), self.assertRaises(PlaylistError):
                read_manifest(path)
        source_link = self.directory / "source-link"
        source_link.symlink_to(self.source)
        for path in (source_link, fifo, self.directory, self.directory / "missing"):
            bad = self.specification([{"path": str(path), "frames": 1}])
            with self.subTest(path=path.name), mock.patch.object(playlist, "DecodedSource") as decoder:
                with self.assertRaises(PlaylistError) as caught:
                    prepare(bad, self.output)
                self.assertNotIn(str(path), str(caught.exception))
                decoder.assert_not_called()
        self.assertEqual(spec.frames, 900)

    def test_input_byte_caps_refuse_before_snapshots_or_decoders(self):
        spec = self.specification()
        total = self.source.stat().st_size * 2 + self.other.stat().st_size
        for variable, limit in (("MAX_SOURCE_BYTES", self.source.stat().st_size - 1),
                                ("MAX_SNAPSHOT_BYTES", total - 1)):
            with self.subTest(variable=variable), mock.patch.object(playlist, variable, limit):
                with mock.patch.object(playlist, "DecodedSource") as decoder:
                    with self.assertRaises(PlaylistError):
                        prepare(spec, self.output)
                    decoder.assert_not_called()
                self.assertFalse((self.output / "playlist-sources").exists())
        with mock.patch.object(playlist, "MAX_SNAPSHOT_BYTES", total):
            result = prepare(spec, self.output, executable=self.producer())
        self.assertEqual(result.clip.frames, 900)
        self.assert_children_reaped()

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for actual WAV/FLAC decoding")
    def test_real_wav_flac_ranges_and_repetition_are_sample_contiguous(self):
        flac = self.directory / "private lossless.flac"
        encoded = subprocess.run([FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
                                  "-i", str(self.other), "-c:a", "flac", "-threads", "1", str(flac)],
                                 capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        entries = self.entries()
        entries[1]["path"] = flac.name
        spec = self.specification(entries)
        result = prepare(spec, self.output, executable=FFMPEG)
        parts = [self.original[37 * 4:294 * 4], self.second[29 * 4:539 * 4],
                 self.original[9 * 4:142 * 4]]
        expected = b"".join(parts)
        self.assertEqual(result.clip.pcm, expected)
        self.assertEqual((result.clip.frames, result.clip.start_frame, result.clip.source_frames), (900, 0, 900))
        report = result.metadata()
        self.assertEqual(report["pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(report["manifest_sha256"], spec.manifest_sha256)
        self.assertEqual([(row["index"], row["start_frame"], row["end_frame"]) for row in report["tracks"]],
                         [(0, 0, 257), (1, 257, 767), (2, 767, 900)])
        for index, row in enumerate(report["tracks"]):
            self.assertEqual(row["pcm_sha256"], hashlib.sha256(parts[index]).hexdigest())
            self.assertEqual(row["source_sha256"], hashlib.sha256(spec.tracks[index].path.read_bytes()).hexdigest())
            self.assertEqual(row["source_start_frame"], spec.tracks[index].start_frame)
            self.assertEqual((row["decoder"]["placement"], row["decoder"]["decoder"],
                              row["decoder"]["complete"], row["decoder"]["returncode"]),
                             ("host_external", "ffmpeg", True, 0))
        self.assertNotIn(str(self.directory), json.dumps(report))
        self.assertNotIn("private", json.dumps(report))
        report["tracks"][0]["decoder"]["complete"] = False
        self.assertTrue(result.metadata()["tracks"][0]["decoder"]["complete"])
        for snapshot in (self.output / "playlist-sources").iterdir():
            self.assertEqual(stat.S_IMODE(snapshot.stat().st_mode), 0o400)

    def test_all_sources_are_snapshotted_before_decode_and_originals_can_then_change(self):
        spec = self.specification()
        original_decode = playlist._decode
        seen = []

        def decode(*args):
            seen.append(len(list((self.output / "playlist-sources").iterdir())))
            if len(seen) == 1:
                write_wave(self.other, pcm(1100, 999))
            return original_decode(*args)

        with mock.patch.object(playlist, "_decode", side_effect=decode):
            result = prepare(spec, self.output, executable=self.producer())
        self.assertEqual(seen, [3, 3, 3])
        expected = self.original[37 * 4:294 * 4] + self.second[29 * 4:539 * 4] + self.original[9 * 4:142 * 4]
        self.assertEqual(result.clip.pcm, expected)
        self.assert_children_reaped()

    def test_source_mutation_during_snapshot_refuses_before_decode(self):
        spec = self.specification()
        original_remaining = playlist._remaining
        changed = False

        def inject(deadline, index=None):
            nonlocal changed
            remaining = original_remaining(deadline, index)
            if not changed and (self.output / "playlist-sources/track-000.container").exists():
                changed = True
                with self.source.open("r+b") as writer:
                    writer.seek(44)
                    writer.write(b"\x01\x02\x03\x04")
            return remaining

        with mock.patch.object(playlist, "_remaining", side_effect=inject):
            with mock.patch.object(playlist, "DecodedSource") as decoder:
                with self.assertRaisesRegex(PlaylistError, "source_changed"):
                    prepare(spec, self.output)
                decoder.assert_not_called()
        self.assertTrue(changed)

    def test_owned_bytes_changed_before_decoder_open_cannot_keep_old_source_hash(self):
        spec = self.specification()
        original_decode = playlist._decode

        def inject(track, path, *rest):
            if path.name == "track-001.container":
                path.chmod(0o600)
                with path.open("r+b") as writer:
                    writer.seek(44 + track.start_frame * 4)
                    writer.write(b"\x01\x02\x03\x04")
                path.chmod(0o400)
            return original_decode(track, path, *rest)

        with mock.patch.object(playlist, "_decode", side_effect=inject):
            with self.assertRaises(PlaylistError) as caught:
                prepare(spec, self.output, executable=self.producer())
        self.assertEqual((caught.exception.code, caught.exception.track), ("snapshot_changed", 1))
        self.assert_children_reaped()

    def test_later_decoder_failure_never_returns_a_prepared_program(self):
        spec = self.specification()
        for fault, code in (("exit", "decoder_exit"), ("short", "output_short"),
                            ("surplus", "output_surplus")):
            output = self.directory / f"failed-{fault}"
            output.mkdir()
            # The scripted child counts invocations; restart that count by
            # truncation without removing any files from the owned directory.
            self.counter.write_text("0")
            with self.subTest(fault=fault), self.assertRaises(PlaylistError) as caught:
                prepare(spec, output, executable=self.producer(fault=fault))
            self.assertEqual((caught.exception.code, caught.exception.track), (code, 1))
            self.assertEqual(self.counter.read_text(), "2")
            self.assertFalse((output / "audio").exists())
            self.assert_children_reaped()

    def test_hanging_decoder_and_unterminated_complete_output_are_stopped(self):
        spec = self.specification()
        for fault in ("hang", "tail-hang"):
            output = self.directory / f"failed-{fault}"
            output.mkdir()
            self.counter.write_text("0")
            started = time.monotonic()
            with self.subTest(fault=fault), self.assertRaises(PlaylistError) as caught:
                prepare(spec, output, executable=self.producer(fault=fault), timeout=0.5)
            self.assertIn(caught.exception.code, ("preparation_timeout", "completion_timeout"))
            self.assertEqual(caught.exception.track, 1)
            self.assertLess(time.monotonic() - started, 2.5)
            self.assert_children_reaped()

    def test_preparation_deadline_is_shared_across_tracks(self):
        spec = self.specification([{"path": self.source.name, "frames": 1}] * 4)
        started = time.monotonic()
        with self.assertRaises(PlaylistError) as caught:
            prepare(spec, self.output, executable=self.producer(delay=0.2), timeout=0.65)
        self.assertEqual(caught.exception.code, "preparation_timeout")
        self.assertGreaterEqual(int(self.counter.read_text()), 2)
        self.assertLess(time.monotonic() - started, 2.5)
        self.assert_children_reaped()

    def test_timeout_validation_and_existing_snapshot_directory_have_no_overwrite(self):
        spec = self.specification()
        for timeout in (False, 0, -1, "1", math.inf, math.nan, 61):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(PlaylistError, "invalid_preparation_timeout"):
                prepare(spec, self.output, timeout=timeout)
        existing = self.output / "playlist-sources"
        existing.mkdir()
        sentinel = existing / "previous"
        sentinel.write_text("preserve")
        with mock.patch.object(playlist, "DecodedSource") as decoder:
            with self.assertRaises(PlaylistError):
                prepare(spec, self.output)
            decoder.assert_not_called()
        self.assertEqual(sentinel.read_text(), "preserve")


if __name__ == "__main__":
    unittest.main()
