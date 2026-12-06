"""Program worker receipts, exact storage accounting, and decoder retirement."""
import base64
import builtins
import os
from pathlib import Path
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
from session_imports import PreparedProgram, SourceImportError
from session_program import SEGMENT_FRAMES
from wave_source import read_wave
import test_session_import_worker as fixture


def receipt(frames):
    return base64.b64encode(b"".join(
        struct.pack(">I32s32s", count, bytes([1]) * 32, bytes([2]) * 32)
        for count in frames)).decode("ascii")


class ProgramWorkerTests(unittest.TestCase):
    setUp = fixture.ImportWorkerTests.setUp
    result = fixture.ImportWorkerTests.result
    wait_pids = fixture.ImportWorkerTests.wait_pids
    assert_not_live = fixture.ImportWorkerTests.assert_not_live

    def command(self, **fields):
        return {"command": "import_program", "seq": 7, "path": str(self.source), **fields}

    @staticmethod
    def retire(worker):
        try:
            worker.close()
        except SourceImportError:
            pass

    def worker(self, **options):
        worker = SourceImportWorker(self.output, **options)
        self.addCleanup(self.retire, worker)
        return worker

    def fake_worker(self, *, frames=(SEGMENT_FRAMES, 17), emit_result=True,
                    mutation="", terminal_mutation="", before_result=""):
        cost = sum(44 + count * 4 for count in frames)
        code = (
            "import json, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, lambda *_args: None)\n"
            "def emit(value): print(json.dumps(value, separators=(',', ':')), flush=True)\n"
            "emit({'event':'ready','source_bytes':0,'canonical_bytes':0,'attempts':0})\n"
            "request = json.loads(sys.stdin.readline())\n"
            "command = request['command']\n"
            "result = {'event':'result','seq':command['seq'],'attempts':1,'source_bytes':0,"
            f"'canonical_bytes':{cost},'prepared_program':{{'tracks_b64':{receipt(frames)!r}}}}}\n"
            f"{mutation}\n{before_result}\n"
            + ("emit(result)\n" if emit_result else "")
            + "sys.stdin.read()\n"
            "terminal = {'event':'stopped','clean':True,'attempts':result['attempts'],"
            "'source_bytes':result['source_bytes'],'canonical_bytes':result['canonical_bytes']}\n"
            f"{terminal_mutation}\n"
            "emit(terminal)\n"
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
        self.fail("program result did not arrive")

    def decoder(self, frames, *, hang=False, exit_code=0, descendant=False):
        executable = self.directory / "program-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import os, subprocess, sys, time\n"
            f"with open({str(self.pids)!r}, 'a') as target: target.write(str(os.getpid()) + '\\n')\n"
            f"if {descendant!r}:\n"
            "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"    with open({str(self.pids)!r}, 'a') as target: target.write(str(child.pid) + '\\n')\n"
            f"sys.stdout.buffer.write(b'\\x01\\x02\\x03\\x04' * {frames})\n"
            "sys.stdout.buffer.flush()\n"
            + ("time.sleep(30)\n" if hang else "")
            + f"sys.exit({exit_code})\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def wait_segment(self):
        path = self.output / "imports/attempt-0001/source-000.wav"
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if path.exists() and path.stat().st_size == 44 + SEGMENT_FRAMES * 4:
                return
            time.sleep(0.005)
        self.fail("program worker did not write its first reserved segment")

    def test_real_program_worker_returns_exact_segments_without_parent_media_io(self):
        data = b"\x01\x02\x03\x04" * SEGMENT_FRAMES + fixture.samples(17)
        fixture.write_wave(self.source, data)
        worker = self.worker(source_bytes=99, canonical_bytes=17)
        with mock.patch.object(builtins, "open", side_effect=AssertionError("parent media read")), \
                mock.patch.object(os, "open", side_effect=AssertionError("parent media open")):
            worker.submit(self.command(), self.profiles, max_tracks=2)
            result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertIs(type(result.prepared), PreparedProgram)
        self.assertEqual([track.frames for track in result.prepared.tracks], [SEGMENT_FRAMES, 17])
        self.assertIsNone(worker.poll())
        self.source.write_bytes(b"original replaced")
        observed = b"".join(read_wave(track.path, start_frame=0, frame_count=track.frames,
                                      expected_sha256=track.source_sha256).pcm
                            for track in result.prepared.tracks)
        self.assertEqual(observed, data)
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 99, "canonical_bytes": 17 + len(data) + 88})

    def test_maximum_inventory_receipt_fits_one_record_and_retains_every_segment(self):
        frames = (SEGMENT_FRAMES,) * 32
        wire = worker_module._encode({"event": "result", "seq": 7, "attempts": 1,
                                      "source_bytes": 0,
                                      "canonical_bytes": sum(44 + count * 4 for count in frames),
                                      "prepared_program": {"tracks_b64": receipt(frames)}})
        self.assertLessEqual(len(wire), worker_module.MAX_RECORD_BYTES)
        worker = self.fake_worker(frames=frames)
        worker.submit(self.command(), self.profiles, max_tracks=32)
        result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertEqual(len(result.prepared.tracks), 32)
        self.assertEqual(result.prepared.tracks[-1].path,
                         self.output / "imports/attempt-0001/source-031.wav")
        worker.close()
        self.assertEqual(worker.storage_state()["canonical_bytes"], 32 * (44 + SEGMENT_FRAMES * 4))

    def test_malformed_program_receipts_never_publish_sources_or_export_storage(self):
        mutations = [
            "result['seq'] += 1", "result['attempts'] = 0", "result['source_bytes'] = 1",
            "result['canonical_bytes'] += 4",
            "result['prepared_program']['path'] = '/unowned/program.wav'",
            "result['prepared_program']['tracks_b64'] = 'bad!'",
            "result['prepared_program']['tracks_b64'] = True",
            f"result['prepared_program']['tracks_b64'] = {receipt(())!r}",
            f"result['prepared_program']['tracks_b64'] = {receipt((17, 17))!r}",
            f"result['prepared_program']['tracks_b64'] = {receipt((0,))!r}",
            f"result['prepared_program']['tracks_b64'] = {receipt((SEGMENT_FRAMES + 1,))!r}",
            f"result['prepared_program']['tracks_b64'] = {receipt((SEGMENT_FRAMES,) * 3)!r}",
            f"result['prepared_program']['tracks_b64'] = {base64.b64encode(bytes(67)).decode('ascii')!r}",
        ]
        for mutation in mutations:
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

    def test_cancelled_decoder_keeps_written_segment_charge_and_reaps_descendants(self):
        worker = self.worker(source_bytes=9, canonical_bytes=13,
                             decoder_binary=self.decoder(SEGMENT_FRAMES, hang=True, descendant=True))
        worker.submit(self.command(decode=True), self.profiles, max_tracks=2)
        pids = self.wait_pids(2)
        self.wait_segment()
        self.assertIsNone(worker._result)
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 9, "canonical_bytes": 13 + 44 + SEGMENT_FRAMES * 4})
        self.assertEqual(worker._attempts, 1)
        self.assertIsNone(worker.poll())
        for pid in pids:
            self.assert_not_live(pid)

    def test_failed_decoder_does_not_publish_prefix_and_worker_accepts_next_program(self):
        worker = self.worker(decoder_binary=self.decoder(SEGMENT_FRAMES + 17, exit_code=7))
        worker.submit(self.command(decode=True), self.profiles, max_tracks=2)
        failed = self.result(worker)
        self.assertIsNone(failed.prepared)
        self.assertEqual(failed.error.code, "decoder_exit")
        self.assertFalse(failed.error.cleanup_failed)
        worker.submit(self.command(seq=8), self.profiles, max_tracks=1)
        prepared = self.result(worker)
        self.assertIsNone(prepared.error)
        self.assertEqual([track.frames for track in prepared.prepared.tracks], [1200])
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 0, "canonical_bytes": 44 + SEGMENT_FRAMES * 4 + 44 + 4800})
        self.assertFalse((self.output / "imports/attempt-0001/source-001.wav").exists())

    def test_decoded_program_cannot_silently_truncate_to_remaining_track_capacity(self):
        worker = self.worker(decoder_binary=self.decoder(SEGMENT_FRAMES + 1))
        worker.submit(self.command(decode=True), self.profiles, max_tracks=1)
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "program_frame_limit")
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 0, "canonical_bytes": 44 + SEGMENT_FRAMES * 4})

    def test_polled_and_unpolled_program_results_are_charged_once(self):
        for poll in (False, True):
            with self.subTest(poll=poll):
                worker = self.fake_worker()
                worker.submit(self.command(), self.profiles, max_tracks=2)
                if poll:
                    self.assertIsNotNone(self.result(worker).prepared)
                else:
                    self.pump_until_result(worker)
                worker.close()
                self.assertEqual(worker.storage_state(),
                                 {"source_bytes": 0, "canonical_bytes": (SEGMENT_FRAMES + 17) * 4 + 88})
                self.assertEqual(worker._attempts, 1)

    def test_extra_final_charge_after_an_observed_result_blocks_checkpoint_storage(self):
        worker = self.fake_worker(terminal_mutation="terminal['canonical_bytes'] += 4")
        worker.submit(self.command(), self.profiles, max_tracks=2)
        self.pump_until_result(worker)
        with self.assertRaises(SourceImportError):
            worker.close()
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()

    def test_retired_program_preserves_capacity_and_final_partial_inventory(self):
        worker = self.fake_worker(frames=(SEGMENT_FRAMES,), emit_result=False)
        worker.submit(self.command(), self.profiles, max_tracks=1)
        with mock.patch.object(worker_module, "JOB_TIMEOUT", 0):
            result = self.result(worker)
        self.assertEqual(result.error.code, "source_import_timeout")
        self.assertEqual(worker._retired[2], 1)
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 0, "canonical_bytes": 44 + SEGMENT_FRAMES * 4})

    def test_unobserved_terminal_counters_cannot_exceed_capacity_or_invent_source_copies(self):
        mutations = ("terminal['source_bytes'] = 1", "terminal['canonical_bytes'] = 4",
                     "terminal['attempts'] = 2",
                     f"terminal['canonical_bytes'] = {2 * (44 + SEGMENT_FRAMES * 4)}")
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                worker = self.fake_worker(frames=(SEGMENT_FRAMES,), emit_result=False,
                                          terminal_mutation=mutation)
                worker.submit(self.command(), self.profiles, max_tracks=1)
                with self.assertRaises(SourceImportError):
                    worker.close()
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
                    worker.storage_state()


    def test_worker_requests_require_a_string_opcode_and_matching_command(self):
        command = {"command": "import_program", "seq": 7, "decode": False,
                   "path_b64": base64.b64encode(str(self.source).encode("utf-8")).decode("ascii")}
        request = {"op": "import_program", "command": command,
                   "profiles": sorted(self.profiles.items()), "max_tracks": 2}
        normalized, profiles, capacity = worker_module._worker_command(request)
        self.assertEqual(normalized, self.command(decode=False))
        self.assertEqual((profiles, capacity), (self.profiles, 2))
        # Matching outer fields ensure even unhashable opcodes reach the type
        # guard, instead of being incidentally rejected as an extra-field error.
        for opcode in ([], {}, None, True, 1, "import"):
            malformed = {key: value for key, value in request.items() if key != "max_tracks"}
            malformed["op"] = opcode
            with self.subTest(opcode=opcode), self.assertRaisesRegex(
                    SourceImportError, "source_import_protocol_failed"):
                worker_module._worker_command(malformed)
        for capacity in (None, True, 0, 33):
            with self.subTest(capacity=capacity), self.assertRaisesRegex(
                    SourceImportError, "source_import_protocol_failed"):
                worker_module._worker_command({**request, "max_tracks": capacity})

    def test_invalid_capacity_never_crosses_the_worker_pipe(self):
        worker = self.worker()
        for capacity in (0, True, 33, "2"):
            with self.subTest(capacity=capacity), self.assertRaisesRegex(SourceImportError, "invalid_program_limits"):
                worker.submit(self.command(), self.profiles, max_tracks=capacity)
        self.assertFalse(worker.busy)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 0, "canonical_bytes": 0})


if __name__ == "__main__":
    unittest.main()
