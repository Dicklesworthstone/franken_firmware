"""Real background admission and independent parent protocol/cleanup checks."""
import builtins
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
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
import session_import_worker as worker_module
from session_import_worker import SourceImportWorker
from session_imports import SourceImportError, MAX_SOURCE_BYTES, MAX_CANONICAL_BYTES
from wave_source import read_wave

FFMPEG = shutil.which("ffmpeg")


def samples(frames):
    return b"".join(struct.pack("<hh", index * 17 - 10000, 10000 - index * 13)
                    for index in range(frames))


def write_wave(path, data):
    with wave.open(str(path), "wb") as writer:
        writer.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
        writer.writeframes(data)


class ImportWorkerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "private source.wav"
        self.data = samples(1200)
        write_wave(self.source, self.data)
        self.output = self.directory / "run"
        self.output.mkdir(mode=0o700)
        self.profiles = {19: "prepared", 701: "prepared"}
        self.pids = self.directory / "decoder-pids"

    def command(self, **fields):
        return {"command": "import", "seq": 7, "path": str(self.source),
                "start_frame": 37, "frames": 257, **fields}

    def worker(self, **options):
        return SourceImportWorker(self.output, **options)

    def result(self, worker, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = worker.poll()
            if result is not None:
                return result
            time.sleep(0.005)
        self.fail("background preparation produced no terminal result")

    def wait_pids(self, count=1):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            values = self.pids.read_text().splitlines() if self.pids.exists() else []
            if len(values) >= count:
                return list(map(int, values))
            time.sleep(0.005)
        self.fail("decoder did not start")

    def assert_not_live(self, pid):
        path = Path(f"/proc/{pid}/stat")
        if path.exists():
            # A grandchild can be awaiting its host init's reap; it must already
            # be terminal. The directly owned decoder is reaped by the worker.
            self.assertEqual(path.read_text().split(") ", 1)[1].split()[0], "Z")
        else:
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def decoder(self, *, fault=None, delay=0, descendant=False):
        executable = self.directory / "local-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import os, re, subprocess, sys, time, wave\n"
            f"with open({str(self.pids)!r}, 'a') as writer: writer.write(str(os.getpid()) + '\\n')\n"
            f"if {descendant!r}:\n"
            "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"    with open({str(self.pids)!r}, 'a') as writer: writer.write(str(child.pid) + '\\n')\n"
            f"time.sleep({delay!r})\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n"
            f"fault = {fault!r}\n"
            "if fault == 'short': data = data[:-4]\n"
            "if fault == 'surplus': data += b'\\x00' * 4\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n"
            "if fault == 'exit': sys.exit(7)\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def test_prestarted_worker_imports_exact_raw_pcm_without_parent_media_io(self):
        worker = self.worker()
        pid = worker._process.pid
        try:
            with mock.patch.object(os, "open", side_effect=AssertionError("parent file open")), \
                    mock.patch.object(os, "stat", side_effect=AssertionError("parent file stat")), \
                    mock.patch.object(builtins, "open", side_effect=AssertionError("parent open")), \
                    mock.patch.object(hashlib, "file_digest", side_effect=AssertionError("parent hash")), \
                    mock.patch.object(subprocess, "Popen", side_effect=AssertionError("parent spawn")):
                worker.submit(self.command(), self.profiles)
                result = self.result(worker)
            self.assertTrue(worker.asynchronous)
            self.assertEqual(result.seq, 7)
            self.assertIsNone(result.error)
            self.assertEqual(worker._process.pid, pid)
            prepared = result.prepared
            self.assertEqual(read_wave(prepared.path, start_frame=prepared.start_frame,
                                       frame_count=prepared.frames,
                                       expected_sha256=prepared.source_sha256).pcm,
                             self.data[37 * 4:294 * 4])
            self.assertEqual(stat.S_IMODE(prepared.path.stat().st_mode), 0o400)
            self.assertFalse(worker.busy)
            self.assertIsNone(worker.poll())
        finally:
            worker.close()
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        worker.close()

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for background conversion")
    def test_actual_ffmpeg_decoder_runs_in_persistent_preparer(self):
        worker = self.worker(decoder_binary=FFMPEG)
        pid = worker._process.pid
        try:
            for seq, start, frames in ((1, 37, 257), (2, 81, 110)):
                worker.submit(self.command(seq=seq, start_frame=start, frames=frames, decode=True), self.profiles)
                result = self.result(worker)
                self.assertIsNone(result.error)
                self.assertEqual(result.prepared.start_frame, 0)
                self.assertEqual(read_wave(result.prepared.path).pcm, self.data[start * 4:(start + frames) * 4])
                self.assertEqual(worker._process.pid, pid)
        finally:
            worker.close()

    def test_only_one_pending_request_and_ordinary_decode_failure_is_reusable(self):
        worker = self.worker(decoder_binary=self.decoder(fault="short", delay=0.1))
        try:
            worker.submit(self.command(decode=True), self.profiles)
            with self.assertRaisesRegex(SourceImportError, "source_import_busy"):
                worker.submit(self.command(seq=8), self.profiles)
            result = self.result(worker)
            self.assertEqual(result.error.code, "output_short")
            self.assertFalse(result.error.cleanup_failed)
            self.assertIsNone(worker.poll())
            worker.submit(self.command(seq=8), self.profiles)
            self.assertIsNone(self.result(worker).error)
            self.assertEqual(worker._attempts, 2)
        finally:
            worker.close()
        for pid in self.wait_pids():
            self.assert_not_live(pid)

    def test_source_budget_includes_startup_across_multiple_requests(self):
        size = self.source.stat().st_size
        worker = self.worker(source_bytes=MAX_SOURCE_BYTES - size)
        try:
            worker.submit(self.command(), self.profiles)
            self.assertIsNone(self.result(worker).error)
            for seq in (8, 9):
                worker.submit(self.command(seq=seq), self.profiles)
                result = self.result(worker)
                self.assertEqual(result.error.code, "snapshot_byte_limit")
                self.assertFalse(result.error.cleanup_failed)
            self.assertEqual((worker._source_bytes, worker._attempts), (MAX_SOURCE_BYTES, 1))
            self.assertEqual(len(list((self.output / "imports").iterdir())), 1)
        finally:
            worker.close()

    def test_canonical_budget_retains_failed_decode_and_still_permits_raw_import(self):
        size = 44 + 257 * 4
        worker = self.worker(canonical_bytes=MAX_CANONICAL_BYTES - size,
                             decoder_binary=self.decoder(fault="short"))
        try:
            worker.submit(self.command(decode=True), self.profiles)
            self.assertEqual(self.result(worker).error.code, "output_short")
            worker.submit(self.command(seq=8, decode=True), self.profiles)
            self.assertEqual(self.result(worker).error.code, "canonical_byte_limit")
            worker.submit(self.command(seq=9), self.profiles)
            self.assertIsNone(self.result(worker).error)
            self.assertEqual((worker._canonical_bytes, worker._attempts), (MAX_CANONICAL_BYTES, 2))
        finally:
            worker.close()

    def test_private_directory_failure_reaps_startup_worker_and_keeps_error_private(self):
        self.output.chmod(0o755)
        with self.assertRaises(SourceImportError) as caught:
            self.worker()
        self.assertEqual(caught.exception.code, "private_session_directory_required")
        self.assertFalse(caught.exception.cleanup_failed)
        self.assertNotIn(str(self.output), str(caught.exception))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_invalid_startup_budget_and_cancelled_startup_do_not_spawn(self):
        class Cancelled(BaseException):
            pass

        def cancel():
            raise Cancelled()

        with mock.patch.object(subprocess, "Popen") as child:
            with self.assertRaisesRegex(SourceImportError, "invalid_import_budget"):
                self.worker(source_bytes=True)
            with self.assertRaises(Cancelled):
                self.worker(checkpoint=cancel)
            child.assert_not_called()

    def test_invalid_profile_and_range_do_not_cross_worker_pipe(self):
        worker = self.worker()
        try:
            with mock.patch.object(os, "write", side_effect=AssertionError("invalid request write")):
                for command, profiles in ((self.command(frames=0), self.profiles),
                                          (self.command(), {19: "unknown"}),
                                          (self.command(), {})):
                    with self.assertRaises(SourceImportError):
                        worker.submit(command, profiles)
            self.assertFalse(worker.busy)
            self.assertEqual(list((self.output / "imports").iterdir()), [])
        finally:
            worker.close()

    def test_largest_control_character_path_still_fits_one_atomic_request(self):
        worker = self.worker()
        try:
            worker.submit(self.command(path="/" + "\x01" * 1023), self.profiles)
            result = self.result(worker)
            self.assertEqual(result.error.code, "source_unavailable")
            self.assertFalse(result.error.cleanup_failed)
            self.assertEqual(worker._attempts, 0)
        finally:
            worker.close()

    def test_close_unwinds_a_running_decoder_and_its_descendant(self):
        worker = self.worker(decoder_binary=self.decoder(delay=30, descendant=True))
        worker.submit(self.command(decode=True), self.profiles)
        pids = self.wait_pids(2)
        started = time.monotonic()
        worker.close()
        self.assertLess(time.monotonic() - started, 5)
        for pid in pids:
            self.assert_not_live(pid)
        self.assertIsNone(worker.poll())

    def test_sigterm_cancellation_also_retires_decoder_before_clean_ack(self):
        worker = self.worker(decoder_binary=self.decoder(delay=30))
        worker.submit(self.command(decode=True), self.profiles)
        pids = self.wait_pids()
        os.kill(worker._process.pid, signal.SIGTERM)
        result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_worker_unavailable")
        self.assertFalse(result.error.cleanup_failed)
        worker.close()
        for pid in pids:
            self.assert_not_live(pid)

    def test_job_timeout_reports_once_and_cooperative_shutdown_proves_cleanup(self):
        worker = self.worker(decoder_binary=self.decoder(delay=30))
        worker.submit(self.command(decode=True), self.profiles)
        pids = self.wait_pids()
        with mock.patch.object(worker_module, "JOB_TIMEOUT", 0):
            result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_timeout")
        self.assertFalse(result.error.cleanup_failed)
        self.assertIsNone(worker.poll())
        with self.assertRaisesRegex(SourceImportError, "source_import_timeout"):
            worker.submit(self.command(seq=8), self.profiles)
        worker.close()
        for pid in pids:
            self.assert_not_live(pid)

    def test_abrupt_worker_death_is_never_claimed_as_decoder_cleanup(self):
        worker = self.worker()
        worker.submit(self.command(), self.profiles)
        os.kill(worker._process.pid, signal.SIGKILL)
        result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_cleanup_failed")
        self.assertTrue(result.error.cleanup_failed)
        self.assertIsNone(worker.poll())
        with self.assertRaises(SourceImportError):
            worker.submit(self.command(seq=8), self.profiles)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()
        with self.assertRaises(ChildProcessError):
            os.waitpid(worker._process.pid, os.WNOHANG)

    def fake_worker(self, *, mutation="", before_result="", after_result="", terminal=True):
        code = (
            "import json, os, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, lambda *_args: None)\n"
            "def emit(value):\n"
            "    print(json.dumps(value, separators=(',', ':')), flush=True)\n"
            "emit({'event':'ready','source_bytes':0,'canonical_bytes':0,'attempts':0})\n"
            "request = json.loads(sys.stdin.readline())\n"
            "command = request['command']\n"
            "result = {'event':'result','seq':command['seq'],'attempts':1,'source_bytes':100,"
            "'canonical_bytes':0,'prepared':{'path':'attempt-0001/sources/track-000.container',"
            "'start_frame':command['start_frame'],'frames':command['frames'],"
            "'source_sha256':'0'*64,'pcm_sha256':'1'*64}}\n"
            f"{mutation}\n{before_result}\n"
            "emit(result)\n"
            f"{after_result}\n"
            "sys.stdin.read()\n"
            + ("emit({'event':'stopped','clean':True,'attempts':result['attempts'],"
               "'source_bytes':result['source_bytes'],'canonical_bytes':result['canonical_bytes']})\n"
               if terminal else "")
        )
        original = subprocess.Popen

        def spawn(_command, **options):
            return original([sys.executable, "-u", "-c", code], **options)

        with mock.patch.object(subprocess, "Popen", side_effect=spawn):
            return self.worker()

    def test_parent_rejects_wrong_identity_paths_ranges_hashes_and_budget_counters(self):
        mutations = ["result['seq'] += 1", "result['prepared']['path'] = '/private/source.wav'",
                     "result['prepared']['path'] = 'attempt-0001/../../source.wav'",
                     "result['prepared']['frames'] += 1", "result['prepared']['start_frame'] += 1",
                     "result['prepared']['source_sha256'] = 'A'*64",
                     "result['prepared']['pcm_sha256'] = 'a'*63", "result['prepared']['frames'] = True",
                     "result['attempts'] = 2", f"result['source_bytes'] = {MAX_SOURCE_BYTES + 1}",
                     "result['canonical_bytes'] = 1", "result['extra'] = 0"]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                worker = self.fake_worker(mutation=mutation)
                worker.submit(self.command(), self.profiles)
                result = self.result(worker)
                self.assertIsNone(result.prepared)
                self.assertEqual(result.error.code, "source_import_protocol_failed")
                self.assertTrue(result.error.cleanup_failed)
                self.assertIsNone(worker.poll())
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
                    worker.close()

    def test_late_normal_result_after_parent_timeout_is_drained_without_replay(self):
        worker = self.fake_worker(before_result="time.sleep(0.1)")
        worker.submit(self.command(), self.profiles)
        with mock.patch.object(worker_module, "JOB_TIMEOUT", 0):
            result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_timeout")
        worker.close()
        self.assertIsNone(worker.poll())
        self.assertFalse(worker._cleanup_uncertain)

    def test_worker_reported_decoder_cleanup_failure_disables_further_imports(self):
        worker = self.fake_worker(mutation=(
            "del result['prepared']; result['error']='decoder_exit'; result['cleanup_failed']=True"))
        worker.submit(self.command(), self.profiles)
        result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_cleanup_failed")
        self.assertTrue(result.error.cleanup_failed)
        self.assertIsNone(worker.poll())
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.submit(self.command(seq=8), self.profiles)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()

    def test_cleanup_error_cannot_claim_a_reusable_worker(self):
        worker = self.fake_worker(mutation=(
            "del result['prepared']; result['error']='cleanup_failed'; result['cleanup_failed']=False"))
        worker.submit(self.command(), self.profiles)
        result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_protocol_failed")
        self.assertTrue(result.error.cleanup_failed)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()

    def test_zero_exit_without_terminal_ack_is_not_clean_shutdown(self):
        worker = self.fake_worker(terminal=False)
        worker.submit(self.command(), self.profiles)
        self.assertIsNone(self.result(worker).error)
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
            worker.close()

    def test_force_killing_unresponsive_worker_reports_cleanup_failure(self):
        worker = self.fake_worker(after_result="time.sleep(30)")
        worker.submit(self.command(), self.profiles)
        self.assertIsNone(self.result(worker).error)
        with mock.patch.object(worker_module, "CLOSE_TIMEOUT", 0.05):
            with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_failed"):
                worker.close()
        self.assertEqual(worker._process.returncode, -signal.SIGKILL)


if __name__ == "__main__":
    unittest.main()
