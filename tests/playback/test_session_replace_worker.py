"""Whole-file replacement uses real preparation, bounded receipts and cancellation."""
import builtins
import os
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

from session_imports import PreparedProgram, SourceImportError
from session_program import SEGMENT_FRAMES
from wave_source import read_wave
import test_session_import_worker as fixture
import test_session_program_worker as program_fixture


class ReplacementWorkerTests(unittest.TestCase):
    setUp = fixture.ImportWorkerTests.setUp
    result = fixture.ImportWorkerTests.result
    wait_pids = fixture.ImportWorkerTests.wait_pids
    assert_not_live = fixture.ImportWorkerTests.assert_not_live
    worker = program_fixture.ProgramWorkerTests.worker
    retire = staticmethod(program_fixture.ProgramWorkerTests.retire)
    fake_worker = program_fixture.ProgramWorkerTests.fake_worker
    decoder = program_fixture.ProgramWorkerTests.decoder
    wait_segment = program_fixture.ProgramWorkerTests.wait_segment

    def command(self, **fields):
        return {"command": "replace_program", "seq": 7, "path": str(self.source), **fields}

    def test_complete_replacement_prepares_all_segments_without_parent_media_io(self):
        data = b"\x01\x02\x03\x04" * SEGMENT_FRAMES + fixture.samples(17)
        fixture.write_wave(self.source, data)
        worker = self.worker(source_bytes=99, canonical_bytes=13)
        with mock.patch.object(builtins, "open", side_effect=AssertionError("parent media read")), \
                mock.patch.object(os, "open", side_effect=AssertionError("parent media open")):
            worker.submit(self.command(play=True), self.profiles, max_tracks=2)
            result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertIs(type(result.prepared), PreparedProgram)
        tracks = result.prepared.tracks
        self.assertEqual([track.frames for track in tracks], [SEGMENT_FRAMES, 17])
        self.source.write_bytes(b"original replaced after preparation")
        observed = b"".join(read_wave(track.path, start_frame=0, frame_count=track.frames,
                                      expected_sha256=track.source_sha256).pcm for track in tracks)
        self.assertEqual(observed, data)
        self.assertIsNone(worker.poll())
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 99, "canonical_bytes": 13 + len(data) + 88})

    def test_decoded_replacement_reads_through_eof_and_retires_decoder(self):
        worker = self.worker(decoder_binary=self.decoder(SEGMENT_FRAMES + 17))
        worker.submit(self.command(decode=True), self.profiles, max_tracks=2)
        pid, = self.wait_pids()
        result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertEqual([track.frames for track in result.prepared.tracks], [SEGMENT_FRAMES, 17])
        for track in result.prepared.tracks:
            self.assertEqual(read_wave(track.path, start_frame=0, frame_count=track.frames).pcm,
                             b"\x01\x02\x03\x04" * track.frames)
        self.assert_not_live(pid)
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 0, "canonical_bytes": (SEGMENT_FRAMES + 17) * 4 + 88})

    def test_cancelled_replacement_retains_partial_charge_and_reuses_same_worker(self):
        worker = self.worker(source_bytes=9, canonical_bytes=13,
                             decoder_binary=self.decoder(SEGMENT_FRAMES, hang=True, descendant=True))
        worker_pid = worker._process.pid
        worker.submit(self.command(decode=True, play=True), self.profiles, max_tracks=2)
        children = self.wait_pids(2)
        self.wait_segment()
        self.assertTrue(worker.cancel(7))
        self.assertTrue(worker.cancel(7))
        cancelled = self.result(worker)
        self.assertEqual(cancelled.error.code, "source_import_cancelled")
        self.assertFalse(cancelled.error.cleanup_failed)
        self.assertIsNone(cancelled.prepared)
        self.assertFalse(worker.busy)
        for child in children:
            self.assert_not_live(child)
        self.assertEqual((worker._attempts, worker._source_bytes, worker._canonical_bytes),
                         (1, 9, 13 + 44 + SEGMENT_FRAMES * 4))
        worker.submit(self.command(seq=8), self.profiles, max_tracks=1)
        completed = self.result(worker)
        self.assertIsNone(completed.error)
        self.assertEqual([track.frames for track in completed.prepared.tracks], [1200])
        self.assertEqual(worker._process.pid, worker_pid)
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": 9,
            "canonical_bytes": 13 + 44 + SEGMENT_FRAMES * 4 + 44 + len(self.data),
        })

    def test_replacement_capacity_cannot_truncate_program_and_failed_charge_is_retained(self):
        worker = self.worker(decoder_binary=self.decoder(SEGMENT_FRAMES + 1))
        worker.submit(self.command(decode=True), self.profiles, max_tracks=1)
        failed = self.result(worker)
        self.assertIsNone(failed.prepared)
        self.assertEqual(failed.error.code, "program_frame_limit")
        self.assertFalse(failed.error.cleanup_failed)
        worker.submit(self.command(seq=8), self.profiles, max_tracks=1)
        self.assertIsNone(self.result(worker).error)
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": 0, "canonical_bytes": 44 + SEGMENT_FRAMES * 4 + 44 + len(self.data)})

    def test_parent_refuses_excerpt_receipt_for_replacement_and_unowned_source_charge(self):
        for mutation in ("result['prepared'] = result.pop('prepared_program')",
                         "result['source_bytes'] = 1"):
            with self.subTest(mutation=mutation):
                worker = self.fake_worker(mutation=mutation)
                worker.submit(self.command(), self.profiles, max_tracks=2)
                result = self.result(worker)
                self.assertIsNone(result.prepared)
                self.assertEqual(result.error.code, "source_import_protocol_failed")
                self.assertTrue(result.error.cleanup_failed)
                with self.assertRaises(SourceImportError):
                    worker.close()
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
                    worker.storage_state()


if __name__ == "__main__":
    unittest.main()
