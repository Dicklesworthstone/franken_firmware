"""Recovery storage charges include interrupted source preparation.

Real worker/decoder processes exercise cancellation after reservation. Separate
protocol peers challenge final counters and observed-result accounting.
"""
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_import_worker as worker_module
from session_imports import MAX_SOURCE_BYTES, SourceImportError
import test_session_import_worker as fixture


class CheckpointWorkerTests(unittest.TestCase):
    setUp = fixture.ImportWorkerTests.setUp
    worker = fixture.ImportWorkerTests.worker
    command = fixture.ImportWorkerTests.command
    result = fixture.ImportWorkerTests.result
    decoder = fixture.ImportWorkerTests.decoder
    wait_pids = fixture.ImportWorkerTests.wait_pids
    assert_not_live = fixture.ImportWorkerTests.assert_not_live

    def fake_worker(self, *, result=True, terminal_mutation="", after_terminal=""):
        code = (
            "import json, sys\n"
            "def emit(value): print(json.dumps(value, separators=(',', ':')), flush=True)\n"
            "emit({'event':'ready','source_bytes':0,'canonical_bytes':0,'attempts':0})\n"
            "request = json.loads(sys.stdin.readline())\n"
            "command = request['command']\n"
            "result = {'event':'result','seq':command['seq'],'attempts':1,'source_bytes':100,"
            "'canonical_bytes':0,'prepared':{'path':'attempt-0001/sources/track-000.container',"
            "'start_frame':command['start_frame'],'frames':command['frames'],"
            "'source_sha256':'0'*64,'pcm_sha256':'1'*64}}\n"
            + ("emit(result)\n" if result else "")
            + "sys.stdin.read()\n"
            "terminal = {'event':'stopped','clean':True,'attempts':1,'source_bytes':100,'canonical_bytes':0}\n"
            f"{terminal_mutation}\n"
            "emit(terminal)\n"
            f"{after_terminal}\n"
        )
        original = subprocess.Popen

        def spawn(_command, **options):
            return original([sys.executable, "-u", "-c", code], **options)

        with mock.patch.object(subprocess, "Popen", side_effect=spawn):
            return self.worker()

    def pump_until_result(self, worker):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            worker._pump()
            if worker._result is not None:
                return
            self.assertIsNone(worker._fault)
            time.sleep(0.005)
        self.fail("worker result did not arrive")

    def test_cancelled_decoder_reservations_survive_clean_close_without_a_result(self):
        baseline_source, baseline_canonical = 123, 321
        worker = self.worker(source_bytes=baseline_source, canonical_bytes=baseline_canonical,
                             decoder_binary=self.decoder(delay=30, descendant=True))
        worker.submit(self.command(decode=True), self.profiles)
        pids = self.wait_pids(2)
        # A decoder cannot start until its source and canonical capacity have
        # both been reserved, yet the parent has received no completion.
        self.assertIsNone(worker._result)
        self.assertEqual((worker._source_bytes, worker._canonical_bytes),
                         (baseline_source, baseline_canonical))
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": baseline_source + self.source.stat().st_size,
            "canonical_bytes": baseline_canonical + 44 + 257 * 4})
        self.assertEqual(worker._attempts, 1)
        self.assertIsNone(worker.poll())
        for pid in pids:
            self.assert_not_live(pid)

    def test_timeout_retired_request_retains_its_final_reservation(self):
        worker = self.worker(decoder_binary=self.decoder(delay=30))
        worker.submit(self.command(decode=True), self.profiles)
        pids = self.wait_pids()
        with mock.patch.object(worker_module, "JOB_TIMEOUT", 0):
            result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_timeout")
        self.assertIsNotNone(worker._retired)
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size, "canonical_bytes": 44 + 257 * 4})
        for pid in pids:
            self.assert_not_live(pid)

    def test_result_observed_but_not_polled_is_not_charged_twice(self):
        worker = self.fake_worker()
        worker.submit(self.command(), self.profiles)
        self.pump_until_result(worker)
        self.assertTrue(worker.busy)
        self.assertIsNotNone(worker._result)
        self.assertEqual((worker._attempts, worker._source_bytes), (1, 100))
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 100, "canonical_bytes": 0})
        self.assertEqual(worker._attempts, 1)

    def test_polled_result_requires_the_same_final_inventory(self):
        worker = self.worker()
        worker.submit(self.command(), self.profiles)
        self.assertIsNone(self.result(worker).error)
        self.assertFalse(worker.busy)
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size, "canonical_bytes": 0})

    def test_rejected_decoder_reservation_is_retained_without_a_second_charge(self):
        worker = self.worker(decoder_binary=self.decoder(fault="short"))
        worker.submit(self.command(decode=True), self.profiles)
        self.assertEqual(self.result(worker).error.code, "output_short")
        worker.close()
        self.assertEqual(worker.storage_state(), {
            "source_bytes": self.source.stat().st_size, "canonical_bytes": 44 + 257 * 4})

    def test_idle_worker_reports_startup_inventory_unchanged(self):
        worker = self.worker(source_bytes=128, canonical_bytes=512)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 128, "canonical_bytes": 512})

    def test_unstarted_import_can_report_no_reservation(self):
        worker = self.fake_worker(result=False, terminal_mutation=(
            "terminal.update(attempts=0,source_bytes=0,canonical_bytes=0)"))
        worker.submit(self.command(), self.profiles)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 0, "canonical_bytes": 0})

    def test_pending_request_cannot_report_extra_invalid_or_out_of_bounds_reservations(self):
        mutations = [
            "terminal['attempts'] = 2", "terminal['attempts'] = True",
            "terminal['source_bytes'] = 0", "terminal['source_bytes'] = -1",
            f"terminal['source_bytes'] = {MAX_SOURCE_BYTES + 1}",
            "terminal['canonical_bytes'] = 1", "terminal['canonical_bytes'] = False",
            "terminal['source_bytes'] = None", "del terminal['attempts']",
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                worker = self.fake_worker(result=False, terminal_mutation=mutation)
                worker.submit(self.command(), self.profiles)
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
                    worker.close()
                self.assertTrue(worker._cleanup_uncertain)
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
                    worker.storage_state()

    def test_observed_result_cannot_be_charged_again_even_before_poll(self):
        worker = self.fake_worker(terminal_mutation=(
            "terminal.update(attempts=2,source_bytes=200)"))
        worker.submit(self.command(), self.profiles)
        self.pump_until_result(worker)
        self.assertTrue(worker.busy)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()
        self.assertEqual((worker._attempts, worker._source_bytes), (1, 100))
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()

    def test_final_inventory_cannot_regress_after_a_polled_result(self):
        for field, value in (("attempts", 0), ("source_bytes", 99), ("canonical_bytes", -1)):
            with self.subTest(field=field):
                worker = self.fake_worker(terminal_mutation=f"terminal[{field!r}] = {value}")
                worker.submit(self.command(), self.profiles)
                self.assertIsNone(self.result(worker).error)
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
                    worker.close()
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
                    worker.storage_state()

    def test_records_after_terminal_cannot_change_checkpoint_inventory(self):
        worker = self.fake_worker(after_terminal="emit(result)")
        worker.submit(self.command(), self.profiles)
        self.assertIsNone(self.result(worker).error)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()
        self.assertEqual((worker._attempts, worker._source_bytes), (1, 100))
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()

    def test_missing_importer_counters_do_not_establish_storage_custody(self):
        worker = self.fake_worker(result=False, terminal_mutation=(
            "terminal.update(attempts=None,source_bytes=None,canonical_bytes=None)"))
        worker.submit(self.command(), self.profiles)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()


if __name__ == "__main__":
    unittest.main()
