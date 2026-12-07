"""Transactional multi-file preparation, exact excerpts and whole-job limits."""
from dataclasses import FrozenInstanceError
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import playlist
import session_imports
import session_playlist
import session_sources
from session_imports import LocalSourceImporter, PreparedPlaylist, SourceImportError, validate_import
from pcm import MAX_FRAMES
from wave_source import read_wave
import test_session_imports as fixture


class PlaylistImportTests(unittest.TestCase):
    def setUp(self):
        fixture.SourceImportTests.setUp(self)
        self.second = self.directory / "another local source.wav"
        self.second_data = fixture.samples(900, 763)
        fixture.write_wave(self.second, self.second_data)
        self.manifest = self.directory / "playlist.json"
        self.rows = [{"path": self.source.name, "start_frame": 37, "frames": 257},
                     {"path": self.second.name, "start_frame": 19, "frames": 509}]
        self.write_manifest()
        self.source_cost = self.source.stat().st_size + self.second.stat().st_size
        self.canonical_cost = 88 + (257 + 509) * 4

    importer = fixture.SourceImportTests.importer
    frozen = fixture.SourceImportTests.frozen

    def write_manifest(self, rows=None):
        self.manifest.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": self.rows if rows is None else rows}))

    def command(self, **fields):
        return {"command": "import_playlist", "seq": 7, "path": str(self.manifest), **fields}

    def test_commands_are_strict_detached_and_perform_no_media_io(self):
        for kind in ("import_playlist", "replace_playlist"):
            command = self.command(command=kind)
            with mock.patch.object(os, "open", side_effect=AssertionError("source opened")):
                normalized = validate_import(command)
            self.assertEqual(normalized, {**command, "decode": False,
                                         **({"play": False} if kind == "replace_playlist" else {})})
            self.assertNotIn("decode", command)
            invalid = [dict(command, frames=1), dict(command, start_frame=0), dict(command, decode=1),
                       dict(command, decode="true"), dict(command, seq=True), dict(command, extra=0)]
            invalid += ([dict(command, after=1), dict(command, play=1)] if kind == "replace_playlist"
                        else [dict(command, play=True), dict(command, after=False)])
            for candidate in invalid:
                with self.subTest(command=candidate), self.assertRaises(SourceImportError):
                    validate_import(candidate)
        self.assertEqual(validate_import(self.command(after=9))["after"], 9)
        self.assertTrue(validate_import(self.command(command="replace_playlist", play=True))["play"])

    def test_shared_parser_retains_digest_relative_paths_and_independent_frame_limits(self):
        self.write_manifest([{"path": "first.wav", "frames": MAX_FRAMES},
                             {"path": "second.wav", "frames": MAX_FRAMES}])
        contents = self.manifest.read_bytes()
        selected = session_playlist.read_manifest(self.manifest)
        self.assertEqual(selected.frames, 2 * MAX_FRAMES)
        self.assertEqual([track.start_frame for track in selected.tracks], [0, 0])
        self.assertEqual([track.path for track in selected.tracks],
                         [self.directory / "first.wav", self.directory / "second.wav"])
        self.assertEqual(selected.manifest_sha256, hashlib.sha256(contents).hexdigest())

    def test_shared_parser_retains_strict_json_schema_track_and_file_failures(self):
        cases = [('{', "invalid_json"),
                 ('{"schema":"ffw.playlist.v1","tracks":[],"tracks":[]}', "invalid_json"),
                 ('{"schema":"ffw.playlist.v1","tracks":NaN}', "invalid_json"),
                 (json.dumps({"schema": "ffw.playlist.v1", "tracks": []}), "invalid_queue"),
                 (json.dumps({"schema": "ffw.playlist.v1", "tracks": self.rows, "extra": 0}), "invalid_queue")]
        for fields in ({"frames": True}, {"frames": MAX_FRAMES + 1}, {"start_frame": -1},
                       {"start_frame": (1 << 63) - 1}, {"path": "https://invalid/source"},
                       {"path": "bad\x00name"}, {"path": "bad\ud800name"}, {"extra": 0}):
            cases.append((json.dumps({"schema": "ffw.playlist.v1", "tracks": [{**self.rows[0], **fields}]}),
                          "invalid_track"))
        for value, expected in cases:
            with self.subTest(value=value):
                self.manifest.write_text(value)
                with self.assertRaises(session_playlist.SessionPlaylistError) as caught:
                    session_playlist.read_manifest(self.manifest)
                self.assertEqual(caught.exception.code, expected)
        for contents in (b"", bytes(playlist.MAX_MANIFEST_BYTES + 1)):
            self.manifest.write_bytes(contents)
            with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "invalid_input_file"):
                session_playlist.read_manifest(self.manifest)
        alias = self.directory / "manifest-alias"
        alias.symlink_to(self.manifest)
        with self.assertRaises(OSError):
            session_playlist.read_manifest(alias)

    def test_manifest_replacement_during_read_is_refused(self):
        replacement = self.directory / "replacement.json"
        replacement.write_bytes(self.manifest.read_bytes())
        calls = 0

        def replace():
            nonlocal calls
            calls += 1
            if calls == 2:
                replacement.replace(self.manifest)

        with self.assertRaisesRegex(session_playlist.SessionPlaylistError, "input_changed"):
            session_playlist.read_manifest(self.manifest, checkpoint=replace)

    def test_raw_batch_is_canonical_immutable_and_reserves_the_complete_job_before_writes(self):
        manifest_hash = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        importer = self.importer(source_bytes=99, canonical_bytes=13)
        snapshot = playlist._snapshot_sources

        def check_reservation(spec, readers, directory, stack, deadline):
            self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                             (1, 99 + self.source_cost, 13 + self.canonical_cost))
            self.assertEqual(len(readers), 2)
            self.assertTrue(all(not reader.closed for reader, _stamp, _size in readers))
            self.assertFalse(directory.exists())
            return snapshot(spec, readers, directory, stack, deadline)

        with mock.patch.object(playlist, "_snapshot_sources", side_effect=check_reservation):
            result = importer.prepare(self.command(), self.profiles, max_tracks=2)
        self.assertIs(type(result), PreparedPlaylist)
        self.assertEqual(result.manifest_sha256, manifest_hash)
        self.assertEqual([track.frames for track in result.tracks], [257, 509])
        self.assertEqual([track.start_frame for track in result.tracks], [0, 0])
        self.assertEqual([track.path.name for track in result.tracks], ["source-000.wav", "source-001.wav"])
        self.source.write_bytes(b"original source changed")
        self.second.write_bytes(b"other source changed")
        self.manifest.write_bytes(b"manifest changed")
        self.assertEqual([self.frozen(track).pcm for track in result.tracks],
                         [self.data[37 * 4:294 * 4], self.second_data[19 * 4:528 * 4]])
        self.assertTrue(all(stat.S_IMODE(track.path.stat().st_mode) == 0o400 for track in result.tracks))
        with self.assertRaises(FrozenInstanceError):
            result.manifest_sha256 = "0" * 64

    def test_capacity_and_missing_late_source_refuse_before_any_retained_attempt(self):
        importer = self.importer()
        with mock.patch.object(playlist, "_open_sources", side_effect=AssertionError("source opened")):
            with self.assertRaisesRegex(SourceImportError, "playlist_track_limit"):
                importer.prepare(self.command(), self.profiles, max_tracks=1)
        self.write_manifest([self.rows[0], {"path": "missing.wav", "frames": 10}])
        with self.assertRaisesRegex(SourceImportError, "source_unavailable"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes), (0, 0, 0))
        self.assertEqual(list(importer._directory.iterdir()), [])

    def test_complete_raw_batch_may_exceed_one_receiver_run_in_aggregate(self):
        frames = MAX_FRAMES // 2 + 1
        first, second = b"\x01\x02\x03\x04" * frames, b"\x05\x06\x07\x08" * frames
        fixture.write_wave(self.source, first)
        fixture.write_wave(self.second, second)
        self.write_manifest([{"path": self.source.name, "frames": frames},
                             {"path": self.second.name, "frames": frames}])
        importer = self.importer()
        prepared = importer.prepare(self.command(), self.profiles)
        self.assertEqual(sum(track.frames for track in prepared.tracks), MAX_FRAMES + 2)
        self.assertEqual([self.frozen(track).pcm for track in prepared.tracks], [first, second])
        self.assertEqual(importer.canonical_bytes, 88 + (MAX_FRAMES + 2) * 4)

    def test_both_lifetime_budgets_refuse_a_whole_batch_without_writes(self):
        for name, options, expected in (
                ("sources", {"source_bytes": session_imports.MAX_SOURCE_BYTES - self.source_cost + 1}, "snapshot_byte_limit"),
                ("canonical", {"canonical_bytes": session_imports.MAX_CANONICAL_BYTES - self.canonical_cost + 1}, "canonical_byte_limit")):
            with self.subTest(budget=name):
                directory = self.output / name
                directory.mkdir(mode=0o700)
                importer = LocalSourceImporter(directory, **options)
                with mock.patch.object(playlist, "_snapshot_sources", side_effect=AssertionError("retained write")), \
                        self.assertRaisesRegex(SourceImportError, expected):
                    importer.prepare(self.command(), self.profiles)
                self.assertEqual(importer.attempts, 0)
                self.assertEqual(list(importer._directory.iterdir()), [])

    def test_unsupported_late_container_prevents_every_decoder_and_retains_full_charge(self):
        self.second.write_bytes(b"unsupported late container")
        source_cost = self.source.stat().st_size + self.second.stat().st_size
        importer = self.importer()
        with mock.patch.object(playlist, "_decode", side_effect=AssertionError("decoder launched")), \
                self.assertRaisesRegex(SourceImportError, "unsupported_local_format"):
            importer.prepare(self.command(decode=True), self.profiles)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                         (1, source_cost, self.canonical_cost))
        self.assertEqual(list((importer._directory / "attempt-0001").glob("source-*.wav")), [])

    def test_all_sources_are_snapshotted_before_first_decode_and_original_changes_cannot_replace_later_pcm(self):
        importer = self.importer()
        calls = []

        def decode(track, path, destination, executable, deadline, index):
            calls.append(index)
            snapshots = list(path.parent.glob("track-*.container"))
            self.assertEqual(len(snapshots), 2)
            if index == 0:
                self.second.write_bytes(b"original changed after complete pin/snapshot phase")
            clip = read_wave(path, start_frame=track.start_frame, frame_count=track.frames)
            destination[:] = clip.pcm
            return clip.sha256, {}

        with mock.patch.object(playlist, "_decode", side_effect=decode):
            prepared = importer.prepare(self.command(command="replace_playlist", decode=True), self.profiles)
        self.assertEqual(calls, [0, 1])
        self.assertEqual(self.frozen(prepared.tracks[1]).pcm, self.second_data[19 * 4:528 * 4])

    def test_late_invalid_range_returns_no_prefix_and_keeps_both_reservations(self):
        self.write_manifest([self.rows[0], {**self.rows[1], "start_frame": 800}])
        importer = self.importer()
        with self.assertRaisesRegex(SourceImportError, "invalid_wave_source"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                         (1, self.source_cost, self.canonical_cost))
        self.assertTrue((importer._directory / "attempt-0001/source-000.wav").exists())
        self.assertFalse((importer._directory / "attempt-0001/source-001.wav").exists())
        self.write_manifest()
        result = importer.prepare(self.command(seq=8), self.profiles)
        self.assertEqual(len(result.tracks), 2)
        self.assertEqual(importer.source_bytes, self.source_cost * 2)
        self.assertEqual(importer.canonical_bytes, self.canonical_cost * 2)

    def test_each_entry_shares_the_one_preparation_deadline(self):
        importer = self.importer()
        clock, deadlines = [100.0], []

        def decode(track, path, destination, executable, deadline, index):
            deadlines.append(deadline)
            clip = read_wave(path, start_frame=track.start_frame, frame_count=track.frames)
            destination[:] = clip.pcm
            clock[0] += 31.0
            return clip.sha256, {}

        with mock.patch.object(session_imports.time, "monotonic", side_effect=lambda: clock[0]), \
                mock.patch.object(playlist, "_decode", side_effect=decode), \
                self.assertRaisesRegex(SourceImportError, "preparation_timeout"):
            importer.prepare(self.command(decode=True), self.profiles)
        self.assertEqual(len(deadlines), 2)
        self.assertIs(deadlines[0], deadlines[1])
        self.assertEqual(importer.canonical_bytes, self.canonical_cost)

    def test_cancellation_after_a_completed_entry_returns_no_prefix_and_preserves_full_charge(self):
        class Cancelled(BaseException):
            pass

        importer, finished = self.importer(), []
        write = session_sources._write_wave

        def canonical(*args):
            digest = write(*args)
            finished.append(args[0])
            return digest

        def checkpoint():
            if finished:
                raise Cancelled()

        with mock.patch.object(session_sources, "_write_wave", side_effect=canonical), self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, checkpoint=checkpoint)
        self.assertEqual(len(finished), 1)
        self.assertEqual((importer.attempts, importer.source_bytes, importer.canonical_bytes),
                         (1, self.source_cost, self.canonical_cost))
        self.assertFalse(importer._preparing)

    def test_cleanup_failure_on_late_entry_poisoning_survives_batch_translation(self):
        importer = self.importer()
        failure = playlist.PlaylistError("output_short")
        failure.cleanup_failed = True

        def decode(track, path, destination, executable, deadline, index):
            if index == 1:
                raise failure
            clip = read_wave(path, start_frame=track.start_frame, frame_count=track.frames)
            destination[:] = clip.pcm
            return clip.sha256, {}

        with mock.patch.object(playlist, "_decode", side_effect=decode), \
                self.assertRaises(SourceImportError) as caught:
            importer.prepare(self.command(decode=True), self.profiles)
        self.assertTrue(caught.exception.cleanup_failed)
        self.assertEqual(caught.exception.code, "output_short")
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            importer.prepare(self.command(seq=8), self.profiles)


if __name__ == "__main__":
    unittest.main()
