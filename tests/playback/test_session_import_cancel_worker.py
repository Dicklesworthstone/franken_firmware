"""Cancel one preparation with real owned children, then reuse its bounded worker."""

import os
from pathlib import Path
import select
import signal
import sys
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_import_worker as worker_module
from session_import_worker import SourceImportWorker
from session_imports import SourceImportError
from session_program import SEGMENT_FRAMES
from wave_source import read_wave
import test_session_import_worker as fixture
import test_session_rtp_imports as rtp_fixture


class ImportCancellationTests(unittest.TestCase):
    setUp = fixture.ImportWorkerTests.setUp
    command = fixture.ImportWorkerTests.command
    decoder = fixture.ImportWorkerTests.decoder
    result = fixture.ImportWorkerTests.result
    wait_pids = fixture.ImportWorkerTests.wait_pids
    assert_not_live = fixture.ImportWorkerTests.assert_not_live
    fake_worker = fixture.ImportWorkerTests.fake_worker

    @staticmethod
    def retire(worker):
        try:
            worker.close()
        except SourceImportError:
            pass

    def worker(self, *, output=None, **options):
        worker = SourceImportWorker(output or self.output, **options)
        self.addCleanup(self.retire, worker)
        return worker

    def wait_for_result_bytes(self, worker):
        ready, _, _ = select.select([worker._process.stdout], [], [], 5)
        self.assertTrue(ready, "worker never produced its terminal receipt")

    def assert_cancelled(self, worker, seq=7):
        result = self.result(worker)
        self.assertEqual(result.seq, seq)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "source_import_cancelled")
        self.assertFalse(result.error.cleanup_failed)
        self.assertFalse(worker.busy)
        self.assertIsNone(worker.poll())

    def test_all_import_kinds_cancel_owned_decoder_and_reuse_same_worker(self):
        native, _ = rtp_fixture.samples(425)
        capture = self.directory / "capture.rtpdump"
        capture.write_bytes(rtp_fixture.capture(rtp_fixture.packet(9, 100, native)))
        cases = (
            (self.command(decode=True), self.source.stat().st_size, 44 + 257 * 4),
            ({"command": "import_program", "seq": 7, "path": str(self.source), "decode": True}, 0, 0),
            ({"command": "import_rtp", "seq": 7, "path": str(capture),
              "rate": 44100, "payload_type": 97}, 44 + (425 + 64) * 4,
             44 + ((425 * 48000 + 44099) // 44100) * 4),
        )
        for command, source_cost, canonical_cost in cases:
            with self.subTest(kind=command["command"]):
                output = self.output / command["command"]
                output.mkdir(mode=0o700)
                self.pids = self.directory / (command["command"] + "-pids")
                worker = self.worker(output=output, source_bytes=99, canonical_bytes=13,
                                     decoder_binary=self.decoder(delay=30, descendant=True))
                pid = worker._process.pid
                worker.submit(command, self.profiles)
                children = self.wait_pids(2)
                self.assertTrue(worker.cancel(7))
                self.assertTrue(worker.cancel(7))
                self.assertTrue(worker.busy)
                with self.assertRaisesRegex(SourceImportError, "source_import_busy"):
                    worker.submit(self.command(seq=8), self.profiles)
                self.assert_cancelled(worker)
                for child in children:
                    self.assert_not_live(child)
                self.assertEqual((worker._attempts, worker._source_bytes, worker._canonical_bytes),
                                 (1, 99 + source_cost, 13 + canonical_cost))
                worker.submit(self.command(seq=8), self.profiles)
                prepared = self.result(worker).prepared
                self.assertIsNotNone(prepared)
                self.assertEqual(read_wave(prepared.path, start_frame=prepared.start_frame,
                                           frame_count=prepared.frames).pcm,
                                 self.data[37 * 4:294 * 4])
                self.assertEqual(worker._process.pid, pid)
                worker.close()
                self.assertEqual(worker.storage_state(), {
                    "source_bytes": 99 + source_cost + self.source.stat().st_size,
                    "canonical_bytes": 13 + canonical_cost,
                })

    def test_immediate_cancel_shares_pipe_read_without_starting_another_job(self):
        worker = self.worker()
        pid = worker._process.pid
        # Freeze only this owned, idle child so both bounded records arrive in
        # one read. This deterministically exercises cancellation before work.
        os.kill(pid, signal.SIGSTOP)
        try:
            worker.submit(self.command(), self.profiles)
            self.assertTrue(worker.cancel(7))
            self.assertTrue(worker.cancel(7))
        finally:
            os.kill(pid, signal.SIGCONT)
        self.assert_cancelled(worker)
        self.assertEqual((worker._attempts, worker._source_bytes, worker._canonical_bytes), (0, 0, 0))
        worker.submit(self.command(seq=8), self.profiles)
        self.assertIsNone(self.result(worker).error)
        self.assertEqual(worker._process.pid, pid)
        worker.close()

    def test_cancelled_program_keeps_exact_written_segment_reservation(self):
        decoder = self.directory / "partial-program-decoder"
        decoder.write_text(
            f"#!{sys.executable}\n"
            "import os, sys, time\n"
            f"with open({str(self.pids)!r}, 'a') as log: log.write(str(os.getpid()) + '\\n')\n"
            f"sys.stdout.buffer.write(bytes({SEGMENT_FRAMES * 4}))\n"
            "sys.stdout.buffer.flush()\ntime.sleep(30)\n", encoding="utf-8")
        decoder.chmod(0o700)
        worker = self.worker(decoder_binary=decoder)
        worker.submit({"command": "import_program", "seq": 7,
                       "path": str(self.source), "decode": True}, self.profiles, max_tracks=2)
        pid, = self.wait_pids()
        segment = self.output / "imports/attempt-0001/source-000.wav"
        deadline = time.monotonic() + 5
        while not segment.exists() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(segment.exists(), "program never reserved its first segment")
        self.assertTrue(worker.cancel(7))
        self.assert_cancelled(worker)
        self.assert_not_live(pid)
        self.assertEqual((worker._source_bytes, worker._canonical_bytes), (0, 44 + SEGMENT_FRAMES * 4))
        worker.submit(self.command(seq=8), self.profiles)
        self.assertIsNone(self.result(worker).error)
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size,
            "canonical_bytes": 44 + SEGMENT_FRAMES * 4,
        })

    def test_completed_result_wins_before_cancel_and_is_delivered_once(self):
        worker = self.worker()
        worker.submit(self.command(), self.profiles)
        self.wait_for_result_bytes(worker)
        with mock.patch.object(os, "write", side_effect=AssertionError("late cancel was sent")):
            self.assertFalse(worker.cancel(7))
        self.assertTrue(worker.busy)
        completed = self.result(worker)
        self.assertIsNone(completed.error)
        self.assertIsNotNone(completed.prepared)
        self.assertIsNone(worker.poll())
        with self.assertRaisesRegex(SourceImportError, "source_import_not_pending"):
            worker.cancel(7)
        worker.submit(self.command(seq=8), self.profiles)
        self.assertIsNone(self.result(worker).error)
        worker.close()

    def test_completion_racing_cancel_does_not_poison_the_next_import(self):
        worker = self.worker()
        worker.submit(self.command(), self.profiles)
        self.wait_for_result_bytes(worker)
        # Reproduce the race after cancel's initial pump but before its write:
        # the child has completed, while the parent has no observed result.
        with mock.patch.object(worker, "_pump"):
            self.assertTrue(worker.cancel(7))
        self.assertIsNone(self.result(worker).error)
        worker.submit(self.command(seq=8), self.profiles)
        result = self.result(worker)
        self.assertEqual(result.seq, 8)
        self.assertIsNone(result.error)
        self.assertIsNone(worker.poll())
        self.assertEqual(worker._attempts, 2)
        worker.close()

    def test_stale_and_foreign_cancellation_never_targets_another_sequence(self):
        worker = self.worker(decoder_binary=self.decoder(delay=0.2))
        worker.submit(self.command(seq=8, decode=True), self.profiles)
        pid, = self.wait_pids()
        for seq in (7, 9):
            with self.subTest(seq=seq), self.assertRaisesRegex(SourceImportError, "source_import_not_pending"):
                worker.cancel(seq)
            # Exercise the child-side fence as well, independently of the
            # public parent check. Neither record is a future cancellation.
            record = worker_module._encode({"op": "cancel_import", "seq": seq})
            self.assertEqual(os.write(worker._process.stdin.fileno(), record), len(record))
        for seq in (True, 0, -1, 1 << 53):
            with self.subTest(seq=seq), self.assertRaisesRegex(SourceImportError, "invalid_import_sequence"):
                worker.cancel(seq)
        result = self.result(worker)
        self.assertEqual(result.seq, 8)
        self.assertIsNone(result.error)
        self.assertEqual(read_wave(result.prepared.path).pcm, self.data[37 * 4:294 * 4])
        self.assert_not_live(pid)
        worker.close()

    def test_close_during_unpolled_cancellation_settles_storage_once(self):
        worker = self.worker(decoder_binary=self.decoder(delay=30, descendant=True))
        worker.submit(self.command(decode=True), self.profiles)
        children = self.wait_pids(2)
        self.assertTrue(worker.cancel(7))
        worker.close()
        self.assertIsNone(worker.poll())
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size, "canonical_bytes": 44 + 257 * 4,
        })
        for pid in children:
            self.assert_not_live(pid)
        worker.close()

    def test_cleanup_failure_cannot_be_reported_as_successful_cancellation(self):
        worker = self.fake_worker(
            mutation="result.pop('prepared'); result.update(error='source_import_cancelled', cleanup_failed=True)",
            before_result="json.loads(sys.stdin.readline())")
        worker.submit(self.command(), self.profiles)
        self.assertTrue(worker.cancel(7))
        result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_cleanup_failed")
        self.assertTrue(result.error.cleanup_failed)
        self.assertIsNone(result.prepared)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.submit(self.command(seq=8), self.profiles)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()

    def test_unsolicited_cancelled_receipt_is_a_protocol_failure(self):
        worker = self.fake_worker(
            mutation="result.pop('prepared'); result.update(error='source_import_cancelled', cleanup_failed=False)")
        worker.submit(self.command(), self.profiles)
        result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_protocol_failed")
        self.assertTrue(result.error.cleanup_failed)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()

    def test_late_cancel_receipt_after_parent_timeout_preserves_final_accounting(self):
        worker = self.fake_worker(
            mutation="result.pop('prepared'); result.update(error='source_import_cancelled', cleanup_failed=False)",
            before_result="json.loads(sys.stdin.readline()); time.sleep(0.1)")
        worker.submit(self.command(), self.profiles)
        self.assertTrue(worker.cancel(7))
        with mock.patch.object(worker_module, "JOB_TIMEOUT", -1):
            result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_timeout")
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 100, "canonical_bytes": 0})
        self.assertIsNone(worker.poll())


if __name__ == "__main__":
    unittest.main()
