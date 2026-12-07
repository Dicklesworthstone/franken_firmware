"""Real playlist worker transactions and independent compact-receipt checks."""
import base64
import builtins
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_import_worker as worker_module
from session_import_worker import SourceImportWorker
from session_imports import PreparedPlaylist, SourceImportError, MAX_CANONICAL_BYTES, validate_import
from pcm import MAX_FRAMES
from wave_source import read_wave
import test_session_import_worker as fixture

FFMPEG = shutil.which("ffmpeg")


def packed_tracks(frames):
    return base64.b64encode(b"".join(struct.pack(">I32s32s", count, bytes([1]) * 32, bytes([2]) * 32)
                                  for count in frames)).decode("ascii")


class PlaylistWorkerTests(unittest.TestCase):
    def setUp(self):
        fixture.ImportWorkerTests.setUp(self)
        self.second = self.directory / "second.wav"
        self.second_data = fixture.samples(900)
        fixture.write_wave(self.second, self.second_data)
        self.manifest = self.directory / "playlist.json"
        self.rows = [{"path": self.source.name, "start_frame": 37, "frames": 257},
                     {"path": self.second.name, "start_frame": 19, "frames": 509}]
        self.write_manifest()
        self.source_cost = self.source.stat().st_size + self.second.stat().st_size
        self.canonical_cost = 88 + (257 + 509) * 4

    result = fixture.ImportWorkerTests.result
    wait_pids = fixture.ImportWorkerTests.wait_pids
    assert_not_live = fixture.ImportWorkerTests.assert_not_live
    decoder = fixture.ImportWorkerTests.decoder

    def write_manifest(self):
        self.manifest.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": self.rows}))

    def command(self, **fields):
        return {"command": "import_playlist", "seq": 7, "path": str(self.manifest), **fields}

    @staticmethod
    def retire(worker):
        try:
            worker.close()
        except SourceImportError:
            pass

    def worker(self, *, output=None, **options):
        worker = SourceImportWorker(self.output if output is None else output, **options)
        self.addCleanup(self.retire, worker)
        return worker

    def frozen(self, prepared):
        return [read_wave(track.path, start_frame=0, frame_count=track.frames,
                          expected_sha256=track.source_sha256).pcm for track in prepared.tracks]

    def second_decoder(self, *, hang=False):
        executable = self.directory / "playlist-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import os, re, subprocess, sys, time, wave\n"
            f"log = {str(self.pids)!r}\n"
            "with open(log, 'a') as target: target.write(str(os.getpid()) + '\\n')\n"
            "with open(log) as source: second = len(source.readlines()) == 2\n"
            f"if second and {hang!r}:\n"
            "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "    with open(log, 'a') as target: target.write(str(child.pid) + '\\n')\n"
            "    time.sleep(30)\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n"
            f"if second and not {hang!r}: sys.exit(7)\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def test_real_raw_append_and_replace_return_complete_canonical_batches_without_parent_media_io(self):
        expected = [self.data[37 * 4:294 * 4], self.second_data[19 * 4:528 * 4]]
        digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        for kind in ("import_playlist", "replace_playlist"):
            with self.subTest(command=kind):
                output = self.output / kind
                output.mkdir(mode=0o700)
                worker = self.worker(output=output, source_bytes=99, canonical_bytes=13)
                with mock.patch.object(builtins, "open", side_effect=AssertionError("parent read")), \
                        mock.patch.object(os, "open", side_effect=AssertionError("parent source open")), \
                        mock.patch.object(subprocess, "Popen", side_effect=AssertionError("parent spawn")):
                    worker.submit(self.command(command=kind), self.profiles, max_tracks=2)
                    result = self.result(worker)
                self.assertIsNone(result.error)
                self.assertIs(type(result.prepared), PreparedPlaylist)
                self.assertEqual(result.prepared.manifest_sha256, digest)
                self.assertEqual([track.start_frame for track in result.prepared.tracks], [0, 0])
                self.assertEqual([track.frames for track in result.prepared.tracks], [257, 509])
                self.assertEqual(self.frozen(result.prepared), expected)
                self.assertIsNone(worker.poll())
                worker.close()
                self.assertEqual(worker.storage_state(), {"source_bytes": 99 + self.source_cost,
                                                         "canonical_bytes": 13 + self.canonical_cost})

    @unittest.skipUnless(FFMPEG, "ffmpeg is unavailable")
    def test_real_ffmpeg_mixed_wave_and_flac_batch_uses_each_exact_manifest_excerpt(self):
        encoded = self.directory / "second.flac"
        subprocess.run([FFMPEG, "-v", "error", "-nostdin", "-i", str(self.second),
                        "-c:a", "flac", str(encoded)], check=True, capture_output=True)
        self.rows[1]["path"] = encoded.name
        self.write_manifest()
        worker = self.worker()
        worker.submit(self.command(decode=True), self.profiles)
        result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertEqual(self.frozen(result.prepared),
                         [self.data[37 * 4:294 * 4], self.second_data[19 * 4:528 * 4]])
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size + encoded.stat().st_size,
            "canonical_bytes": self.canonical_cost,
        })

    def test_late_raw_range_failure_returns_no_prefix_and_same_worker_retries_complete_batch(self):
        self.rows[1]["start_frame"] = 800
        self.write_manifest()
        worker = self.worker()
        worker.submit(self.command(), self.profiles)
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "invalid_wave_source")
        self.assertTrue((self.output / "imports/attempt-0001/source-000.wav").exists())
        self.assertEqual((worker._source_bytes, worker._canonical_bytes), (self.source_cost, self.canonical_cost))
        self.rows[1]["start_frame"] = 19
        self.write_manifest()
        worker.submit(self.command(seq=8), self.profiles)
        completed = self.result(worker)
        self.assertIsNone(completed.error)
        self.assertEqual(len(completed.prepared.tracks), 2)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 2 * self.source_cost,
                                                 "canonical_bytes": 2 * self.canonical_cost})

    def test_late_decoder_nonzero_exit_never_returns_a_prepared_prefix(self):
        worker = self.worker(decoder_binary=self.second_decoder())
        worker.submit(self.command(decode=True), self.profiles)
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "decoder_exit")
        self.assertFalse(result.error.cleanup_failed)
        self.assertTrue((self.output / "imports/attempt-0001/source-000.wav").exists())
        self.assertFalse((self.output / "imports/attempt-0001/source-001.wav").exists())
        for pid in self.wait_pids(2):
            self.assert_not_live(pid)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": self.source_cost,
                                                 "canonical_bytes": self.canonical_cost})

    def test_unsupported_last_format_starts_no_decoder_and_charges_all_snapshots(self):
        self.second.write_bytes(b"unsupported container")
        source_cost = self.source.stat().st_size + self.second.stat().st_size
        worker = self.worker(decoder_binary=self.decoder())
        worker.submit(self.command(decode=True), self.profiles)
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "unsupported_local_format")
        self.assertFalse(self.pids.exists())
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": source_cost,
                                                 "canonical_bytes": self.canonical_cost})

    def test_cancelling_second_decoder_reaps_descendant_retains_full_charge_and_reuses_worker(self):
        worker = self.worker(decoder_binary=self.second_decoder(hang=True))
        pid = worker._process.pid
        worker.submit(self.command(command="replace_playlist", decode=True), self.profiles)
        children = self.wait_pids(3)
        self.assertTrue((self.output / "imports/attempt-0001/source-000.wav").exists())
        self.assertTrue(worker.cancel(7))
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "source_import_cancelled")
        self.assertFalse(result.error.cleanup_failed)
        for child in children:
            self.assert_not_live(child)
        self.assertEqual((worker._attempts, worker._source_bytes, worker._canonical_bytes),
                         (1, self.source_cost, self.canonical_cost))
        worker.submit(self.command(seq=8), self.profiles)
        self.assertIsNone(self.result(worker).error)
        self.assertEqual(worker._process.pid, pid)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 2 * self.source_cost,
                                                 "canonical_bytes": 2 * self.canonical_cost})

    def test_capacity_and_remaining_canonical_budget_are_checked_before_reservation(self):
        worker = self.worker(canonical_bytes=MAX_CANONICAL_BYTES - self.canonical_cost + 1)
        worker.submit(self.command(), self.profiles, max_tracks=1)
        result = self.result(worker)
        self.assertEqual(result.error.code, "playlist_track_limit")
        self.assertEqual(worker._attempts, 0)
        worker.submit(self.command(seq=8), self.profiles, max_tracks=2)
        result = self.result(worker)
        self.assertEqual(result.error.code, "canonical_byte_limit")
        self.assertEqual(worker._attempts, 0)
        self.assertEqual(list((self.output / "imports").iterdir()), [])
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 0,
                                                 "canonical_bytes": MAX_CANONICAL_BYTES - self.canonical_cost + 1})

    def protocol_worker(self, *, max_tracks=32, command="import_playlist"):
        worker = SourceImportWorker.__new__(SourceImportWorker)
        worker._directory = self.output
        worker._source_bytes = worker._canonical_bytes = worker._attempts = 0
        worker._ready = True
        worker._pending = (validate_import(self.command(command=command)), time.monotonic(), max_tracks)
        worker._retired = worker._result = worker._fault = worker._cancel_requested = None
        worker._terminal_received = worker._cleanup_uncertain = False
        return worker

    def receipt(self, frames=(17, 509)):
        return {"event": "result", "seq": 7, "attempts": 1, "source_bytes": len(frames) * 100,
                "canonical_bytes": sum(44 + count * 4 for count in frames),
                "prepared_playlist": {"manifest_sha256": "a" * 64, "tracks_b64": packed_tracks(frames)}}

    def test_full_32_entry_receipt_is_bounded_and_accepts_arbitrary_independent_geometry(self):
        frames = (MAX_FRAMES, 1) + (509,) * 30
        record = self.receipt(frames)
        self.assertLessEqual(len(worker_module._encode(record)), worker_module.MAX_RECORD_BYTES)
        worker = self.protocol_worker()
        worker._record(record)
        self.assertIs(type(worker._result.prepared), PreparedPlaylist)
        self.assertEqual([track.frames for track in worker._result.prepared.tracks], list(frames))
        self.assertEqual(worker._result.prepared.manifest_sha256, "a" * 64)
        self.assertEqual([track.path.name for track in worker._result.prepared.tracks],
                         [f"source-{index:03}.wav" for index in range(32)])

    def test_wrong_receipt_kind_identity_geometry_digest_and_exact_success_charges_are_refused(self):
        cases = []
        for key, value in (("seq", True), ("seq", 8), ("attempts", 0), ("source_bytes", 1),
                           ("canonical_bytes", 0),
                           ("canonical_bytes", self.receipt()["canonical_bytes"] + 4)):
            record = self.receipt()
            record[key] = value
            cases.append(record)
        for digest in (None, 7, "A" * 64, "0" * 63, "0" * 65):
            record = self.receipt()
            record["prepared_playlist"]["manifest_sha256"] = digest
            cases.append(record)
        for frames in ((), (0,), (MAX_FRAMES + 1,), (1,) * 33):
            cases.append(self.receipt(frames))
        for key, value in (("extra", 1), ("path", "/untrusted.wav"), ("tracks_b64", "!")):
            record = self.receipt()
            record["prepared_playlist"][key] = value
            cases.append(record)
        record = self.receipt()
        record["prepared_program"] = record.pop("prepared_playlist")
        cases.append(record)
        record = self.receipt()
        del record["prepared_playlist"]["manifest_sha256"]
        cases.append(record)
        for record in cases:
            with self.subTest(record=record):
                worker = self.protocol_worker()
                with self.assertRaisesRegex(SourceImportError, "source_import_protocol_failed"):
                    worker._record(record)
                self.assertIsNone(worker._result)
                self.assertEqual(worker._attempts, 0)
        with self.assertRaisesRegex(SourceImportError, "source_import_protocol_failed"):
            self.protocol_worker(max_tracks=1)._record(self.receipt())

    def test_failed_jobs_keep_source_reservations_even_before_whole_file_output_begins(self):
        record = {"event": "result", "seq": 7, "attempts": 1, "source_bytes": self.source_cost,
                  "canonical_bytes": self.canonical_cost, "error": "output_short", "cleanup_failed": False}
        worker = self.protocol_worker(max_tracks=2)
        worker._record(record)
        self.assertEqual(worker._result.error.code, "output_short")
        unreserved = {**record, "attempts": 0, "source_bytes": 0, "canonical_bytes": 0}
        worker = self.protocol_worker(max_tracks=2)
        worker._record(unreserved)
        self.assertEqual(worker._attempts, 0)
        # A whole-file selection may fail after pinning every input but before
        # its first segment. Unlike successful output, this has no WAV charge.
        worker = self.protocol_worker(max_tracks=2)
        worker._record({**record, "canonical_bytes": 0})
        self.assertEqual((worker._attempts, worker._source_bytes, worker._canonical_bytes),
                         (1, self.source_cost, 0))
        for fields in ({"source_bytes": 0}, {"canonical_bytes": 47},
                       {"canonical_bytes": 49}, {"canonical_bytes": 2 * (44 + MAX_FRAMES * 4) + 4},
                       {"attempts": 0}, {"attempts": 2}, {"cleanup_failed": 0}):
            with self.subTest(fields=fields), self.assertRaisesRegex(SourceImportError, "source_import_protocol_failed"):
                self.protocol_worker(max_tracks=2)._record({**record, **fields})


if __name__ == "__main__":
    unittest.main()
