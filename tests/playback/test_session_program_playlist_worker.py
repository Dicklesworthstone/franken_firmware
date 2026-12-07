"""Whole-file batches cross the real worker as complete original-program groups."""
import base64
import builtins
import hashlib
import json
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
import playlist
import session_import_worker as worker_module
from session_import_worker import SourceImportWorker
from session_imports import PreparedPlaylist, SourceImportError
from session_program import SEGMENT_FRAMES
import test_session_import_worker as fixture
import test_session_playlist_worker as protocol
from wave_source import read_wave

FFMPEG = shutil.which("ffmpeg")


class ProgramPlaylistWorkerTests(unittest.TestCase):
    def setUp(self):
        fixture.ImportWorkerTests.setUp(self)
        self.second = self.directory / "second.wav"
        self.second_data = fixture.samples(900)
        fixture.write_wave(self.second, self.second_data)
        self.manifest = self.directory / "programs.json"
        self.write_manifest()

    result = fixture.ImportWorkerTests.result
    wait_pids = fixture.ImportWorkerTests.wait_pids
    assert_not_live = fixture.ImportWorkerTests.assert_not_live
    worker = protocol.PlaylistWorkerTests.worker
    retire = staticmethod(protocol.PlaylistWorkerTests.retire)
    protocol_worker = protocol.PlaylistWorkerTests.protocol_worker

    def write_manifest(self, paths=None):
        self.manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                            "tracks": [{"path": path.name} for path in
                                                       ((self.source, self.second) if paths is None else paths)]}))

    def command(self, **fields):
        return {"command": "import_playlist", "seq": 7, "path": str(self.manifest), **fields}

    def source_cost(self):
        return self.source.stat().st_size + self.second.stat().st_size

    def music(self, prepared):
        offset, result = 0, []
        for count in prepared.program_segments:
            result.append(b"".join(read_wave(track.path, frame_count=track.frames,
                                              expected_sha256=track.source_sha256).pcm
                                    for track in prepared.tracks[offset:offset + count]))
            offset += count
        self.assertEqual(offset, len(prepared.tracks))
        return result

    def large_inputs(self):
        self.data = b"\x01\x02\x03\x04" * SEGMENT_FRAMES + fixture.samples(13)
        self.second_data = b"\x05\x06\x07\x08" * (SEGMENT_FRAMES * 2) + fixture.samples(17)
        fixture.write_wave(self.source, self.data)
        fixture.write_wave(self.second, self.second_data)

    def decoder(self, *, fault=None, stall_at=2):
        executable = self.directory / "whole-file-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import os, subprocess, sys, time, wave\n"
            f"log = {str(self.pids)!r}\n"
            "with open(log, 'a') as target: target.write(str(os.getpid()) + '\\n')\n"
            "with open(log) as source: index = len(source.readlines())\n"
            f"fault = {fault!r}\n"
            f"if index == {stall_at} and fault == 'hang':\n"
            "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "    with open(log, 'a') as target: target.write(str(child.pid) + '\\n')\n"
            "    time.sleep(30)\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())\n"
            "if index == 2 and fault == 'empty': data = b''\n"
            "if index == 2 and fault == 'unaligned': data = data[:3]\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n"
            "if index == 2 and fault == 'exit': sys.exit(7)\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def test_raw_append_and_replace_keep_complete_files_and_group_boundaries_without_parent_media_io(self):
        self.large_inputs()
        digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        completed = []
        for kind in ("import_playlist", "replace_playlist"):
            with self.subTest(kind=kind):
                output = self.output / kind
                output.mkdir(mode=0o700)
                worker = self.worker(output=output, source_bytes=19, canonical_bytes=23)
                with mock.patch.object(builtins, "open", side_effect=AssertionError("parent media read")), \
                        mock.patch.object(os, "open", side_effect=AssertionError("parent media open")), \
                        mock.patch.object(subprocess, "Popen", side_effect=AssertionError("parent spawn")):
                    worker.submit(self.command(command=kind), self.profiles, max_tracks=5)
                    result = self.result(worker)
                self.assertIsNone(result.error)
                self.assertIs(type(result.prepared), PreparedPlaylist)
                self.assertEqual(result.prepared.program_segments, (2, 3))
                self.assertEqual(result.prepared.manifest_sha256, digest)
                self.assertEqual([track.frames for track in result.prepared.tracks],
                                 [SEGMENT_FRAMES, 13, SEGMENT_FRAMES, SEGMENT_FRAMES, 17])
                self.assertEqual(worker._attempts, 1)
                completed.append(result.prepared)
                worker.close()
                self.assertEqual(worker.storage_state(), {"source_bytes": 19 + self.source_cost(),
                                                         "canonical_bytes": 23 + len(self.data) + len(self.second_data) + 220})
        self.source.write_bytes(b"source changed")
        self.second.write_bytes(b"another source changed")
        for prepared in completed:
            self.assertEqual(self.music(prepared), [self.data, self.second_data])

    @unittest.skipUnless(FFMPEG, "ffmpeg is unavailable")
    def test_actual_ffmpeg_mixed_formats_decode_complete_files_through_eof_once_each(self):
        self.data = b"\x01\x02\x03\x04" * SEGMENT_FRAMES + fixture.samples(13)
        fixture.write_wave(self.source, self.data)
        encoded = self.directory / "second.flac"
        subprocess.run([FFMPEG, "-v", "error", "-nostdin", "-i", str(self.second),
                        "-c:a", "flac", str(encoded)], check=True, capture_output=True)
        self.write_manifest([self.source, encoded])
        worker = self.worker()
        worker.submit(self.command(decode=True), self.profiles, max_tracks=3)
        result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertEqual(result.prepared.program_segments, (2, 1))
        self.assertEqual(self.music(result.prepared), [self.data, self.second_data])
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size + encoded.stat().st_size,
            "canonical_bytes": len(self.data) + len(self.second_data) + 132,
        })

    def test_empty_unaligned_and_nonzero_exit_late_files_never_return_a_prefix(self):
        for fault, reason in (("empty", "invalid_program_output"), ("unaligned", "invalid_program_output"),
                              ("exit", "decoder_exit")):
            with self.subTest(fault=fault):
                output = self.output / fault
                output.mkdir(mode=0o700)
                self.pids = self.directory / f"{fault}-pids"
                worker = self.worker(output=output, decoder_binary=self.decoder(fault=fault))
                worker.submit(self.command(decode=True), self.profiles)
                result = self.result(worker)
                self.assertIsNone(result.prepared)
                self.assertEqual(result.error.code, reason)
                self.assertFalse(result.error.cleanup_failed)
                self.assertTrue((output / "imports/attempt-0001/source-000.wav").exists())
                self.assertFalse((output / "imports/attempt-0001/source-001.wav").exists())
                for pid in self.wait_pids(2):
                    self.assert_not_live(pid)
                worker.close()
                self.assertEqual(worker.storage_state(), {"source_bytes": self.source_cost(),
                                                         "canonical_bytes": 44 + len(self.data)})

    def test_second_decoder_cancellation_keeps_completed_first_file_private_and_worker_reusable(self):
        worker = self.worker(decoder_binary=self.decoder(fault="hang"))
        original_pid = worker._process.pid
        worker.submit(self.command(command="replace_playlist", decode=True), self.profiles)
        children = self.wait_pids(3)
        self.assertTrue((self.output / "imports/attempt-0001/source-000.wav").exists())
        self.assertTrue(worker.cancel(7))
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "source_import_cancelled")
        self.assertFalse(result.error.cleanup_failed)
        self.assertEqual((worker._source_bytes, worker._canonical_bytes), (self.source_cost(), 44 + len(self.data)))
        for child in children:
            self.assert_not_live(child)
        worker.submit(self.command(seq=8), self.profiles)
        admitted = self.result(worker)
        self.assertIsNone(admitted.error)
        self.assertEqual(self.music(admitted.prepared), [self.data, self.second_data])
        self.assertEqual(worker._process.pid, original_pid)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 2 * self.source_cost(),
                                                 "canonical_bytes": 132 + 2 * len(self.data) + len(self.second_data)})

    def test_shutdown_before_first_segment_exports_complete_source_reservation_without_a_result(self):
        worker = self.worker(decoder_binary=self.decoder(fault="hang", stall_at=1))
        worker.submit(self.command(decode=True), self.profiles)
        children = self.wait_pids(2)
        worker.close()
        for child in children:
            self.assert_not_live(child)
        self.assertEqual(worker.storage_state(), {"source_bytes": self.source_cost(), "canonical_bytes": 0})

    def test_decoded_total_capacity_cannot_silently_truncate_a_later_program(self):
        self.large_inputs()
        worker = self.worker(decoder_binary=self.decoder())
        worker.submit(self.command(decode=True), self.profiles, max_tracks=4)
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "program_frame_limit")
        outputs = sorted((self.output / "imports/attempt-0001").glob("source-*.wav"))
        self.assertEqual(len(outputs), 4)
        self.assertEqual(worker._canonical_bytes, sum(path.stat().st_size for path in outputs))
        worker.close()
        self.assertEqual(worker.storage_state()["source_bytes"], self.source_cost())

    def test_one_large_padded_raw_file_can_return_one_small_segment_without_counter_rejection(self):
        self.write_manifest([self.source])
        with self.source.open("ab") as source:
            source.truncate(playlist.MAX_SOURCE_BYTES + 1)
        worker = self.worker()
        worker.submit(self.command(), self.profiles, max_tracks=1)
        result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertEqual(result.prepared.program_segments, (1,))
        self.assertEqual(self.music(result.prepared), [self.data])
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": playlist.MAX_SOURCE_BYTES + 1,
                                                 "canonical_bytes": 44 + len(self.data)})

    def receipt(self, frames=(SEGMENT_FRAMES, 17, SEGMENT_FRAMES, 23), groups=(2, 2)):
        return {"event": "result", "seq": 7, "attempts": 1, "source_bytes": len(groups) * 100,
                "canonical_bytes": sum(44 + count * 4 for count in frames),
                "prepared_playlist": {"manifest_sha256": "a" * 64,
                                      "tracks_b64": protocol.packed_tracks(frames),
                                      "program_segments_b64": base64.b64encode(bytes(groups)).decode("ascii")}}

    def test_full_grouped_receipt_is_bounded_and_preserves_all_32_originals(self):
        record = self.receipt(frames=(SEGMENT_FRAMES,) * 32, groups=(1,) * 32)
        self.assertLessEqual(len(worker_module._encode(record)), worker_module.MAX_RECORD_BYTES)
        worker = self.protocol_worker()
        worker._record(record)
        self.assertEqual(worker._result.prepared.program_segments, (1,) * 32)
        self.assertEqual(len(worker._result.prepared.tracks), 32)

    def test_malformed_groups_nonfinal_tails_and_wrong_source_or_output_charges_are_refused(self):
        bad = []
        for encoded in (None, True, [], "", "!", "AgI", base64.b64encode(bytes([0, 4])).decode(),
                        base64.b64encode(bytes([1])).decode(), base64.b64encode(bytes([4, 1])).decode(),
                        base64.b64encode(bytes([1]) * 33).decode()):
            record = self.receipt()
            record["prepared_playlist"]["program_segments_b64"] = encoded
            bad.append(record)
        bad.extend([self.receipt(groups=(4,)), self.receipt(groups=(1, 3)),
                    self.receipt(frames=(17, 23), groups=(2,)),
                    self.receipt(frames=(SEGMENT_FRAMES + 1,), groups=(1,))])
        for key, value in (("source_bytes", 1), ("source_bytes", 0), ("canonical_bytes", 0),
                           ("canonical_bytes", self.receipt()["canonical_bytes"] - 4)):
            record = self.receipt()
            record[key] = value
            bad.append(record)
        for record in bad:
            with self.subTest(record=record):
                worker = self.protocol_worker()
                with self.assertRaisesRegex(SourceImportError, "source_import_protocol_failed"):
                    worker._record(record)
                self.assertIsNone(worker._result)
                self.assertEqual(worker._attempts, 0)
        raw = self.receipt(frames=(17,), groups=(1,))
        raw["source_bytes"] = playlist.MAX_SOURCE_BYTES + 1
        allowed = self.protocol_worker(max_tracks=1)
        allowed._record(raw)
        decoded = self.protocol_worker(max_tracks=1)
        decoded._pending[0]["decode"] = True
        with self.assertRaisesRegex(SourceImportError, "source_import_protocol_failed"):
            decoded._record(raw)


if __name__ == "__main__":
    unittest.main()
