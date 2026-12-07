"""RTP preparation stays off the owner loop and obeys worker custody rules."""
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
import rtp_source
import session_import_worker as worker_module
from session_import_worker import SourceImportWorker
from session_imports import SourceImportError, MAX_CANONICAL_BYTES, MAX_SOURCE_BYTES
from wave_source import read_wave
import test_session_rtp_imports as fixture
import test_session_import_worker as process_fixture

FFMPEG = shutil.which("ffmpeg")


class RtpWorkerTests(unittest.TestCase):
    command = fixture.RtpImportTests.command
    result = process_fixture.ImportWorkerTests.result
    wait_pids = process_fixture.ImportWorkerTests.wait_pids
    assert_not_live = process_fixture.ImportWorkerTests.assert_not_live

    def setUp(self):
        fixture.RtpImportTests.setUp(self)
        self.pids = self.directory / "decoder-pids"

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

    def read(self, prepared):
        return read_wave(prepared.path, start_frame=0, frame_count=prepared.frames,
                         expected_sha256=prepared.source_sha256).pcm

    def fake_worker(self, *, mutation="", terminal_mutation="", emit_result=True):
        clip, clock = rtp_source.read_l16(self.source, rate=48000, payload_type=97)
        metadata = {"schema": rtp_source.METADATA_SCHEMA, **clock,
                    "native_pcm_sha256": clip.sha256, "canonical_pcm_sha256": clip.sha256,
                    "canonical_rate_hz": 48000, "canonical_frames": clip.frames}
        outcome = {"event": "result", "seq": 7, "attempts": 1, "source_bytes": 0,
                   "canonical_bytes": 44 + clip.frames * 4,
                   "prepared": {"path": "attempt-0001/source.wav", "start_frame": 0,
                                "frames": clip.frames, "source_sha256": "1" * 64,
                                "pcm_sha256": clip.sha256, "rtp": metadata}}
        code = (
            "import json, sys\n"
            "def emit(value): print(json.dumps(value, separators=(',', ':')), flush=True)\n"
            "emit({'event':'ready','source_bytes':0,'canonical_bytes':0,'attempts':0})\n"
            "request = json.loads(sys.stdin.readline())\n"
            f"result = {outcome!r}\n"
            f"{mutation}\n"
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

    def decoder(self, *, fault=None, hang=False, descendant=False):
        executable = self.directory / "local-converter"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import os, re, subprocess, sys, time\n"
            f"with open({str(self.pids)!r}, 'a') as target: target.write(str(os.getpid()) + '\\n')\n"
            f"if {descendant!r}:\n"
            "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"    with open({str(self.pids)!r}, 'a') as target: target.write(str(child.pid) + '\\n')\n"
            f"if {hang!r}: time.sleep(30)\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "frames = int(re.search(r'end_sample=(\\d+)', filters).group(1))\n"
            "data = b'\\x01\\x02\\x03\\x04' * frames\n"
            f"fault = {fault!r}\n"
            "if fault == 'short': data = data[:-4]\n"
            "if fault == 'surplus': data += b'\\x00' * 4\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n"
            "if fault == 'exit': sys.exit(7)\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def test_exact_rtp_import_never_reads_media_or_spawns_on_the_owner_loop(self):
        worker = self.worker(source_bytes=99, canonical_bytes=13)
        pid = worker._process.pid
        with mock.patch.object(os, "open", side_effect=AssertionError("parent open")), \
                mock.patch.object(os, "stat", side_effect=AssertionError("parent stat")), \
                mock.patch.object(builtins, "open", side_effect=AssertionError("parent media read")), \
                mock.patch.object(hashlib, "file_digest", side_effect=AssertionError("parent file hash")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("parent spawn")):
            worker.submit(self.command(), self.profiles)
            result = self.result(worker)
        self.assertIsNone(result.error)
        self.assertEqual(result.seq, 7)
        self.assertEqual(self.read(result.prepared), self.little)
        self.assertEqual(result.prepared.rtp["canonical_pcm_sha256"], result.prepared.pcm_sha256)
        self.assertEqual(result.prepared.rtp["capture_sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertIsNone(worker.poll())
        self.assertEqual(worker._process.pid, pid)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 99, "canonical_bytes": 13 + 44 + 425 * 4})
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for 44.1 kHz conversion")
    def test_real_worker_converts_44100_once_and_returns_complete_path_free_provenance(self):
        self.source.write_bytes(fixture.capture(fixture.packet(17, 101, self.big, payload_type=10))
                                + fixture.sender_report(101, 1 << 42))
        worker = self.worker(decoder_binary=FFMPEG)
        worker.submit(self.command(rate=44100, payload_type=10), self.profiles)
        result = self.result(worker)
        self.assertIsNone(result.error)
        frames = (425 * 48000 + 44099) // 44100
        self.assertEqual(result.prepared.frames, frames)
        metadata = result.prepared.rtp
        self.assertEqual(metadata["source_frames"], 425)
        self.assertEqual(metadata["canonical_frames"], frames)
        self.assertEqual(metadata["conversion"]["decoder"]["bytes_read"], frames * 4)
        self.assertTrue(metadata["conversion"]["decoder"]["complete"])
        self.assertEqual(metadata["sender_clock"]["first_frame_ntp64"], "0000040000000000")
        self.assertNotIn(str(self.source), json.dumps(result.prepared.metadata()))
        self.assertEqual(hashlib.sha256(self.read(result.prepared)).hexdigest(), metadata["canonical_pcm_sha256"])
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 44 + (425 + 64) * 4,
                                                 "canonical_bytes": 44 + frames * 4})

    def test_invalid_profile_is_refused_before_worker_pipe_submission(self):
        worker = self.worker()
        with mock.patch.object(os, "write", side_effect=AssertionError("invalid request written")):
            for command, profiles in ((self.command(rate=True), self.profiles),
                                      (self.command(payload_type=10), self.profiles),
                                      (self.command(frames=1), self.profiles),
                                      (self.command(), {19: "unknown"}), (self.command(), {})):
                with self.subTest(command=command, profiles=profiles), self.assertRaises(SourceImportError):
                    worker.submit(command, profiles)
        self.assertFalse(worker.busy)
        self.assertEqual(list((self.output / "imports").iterdir()), [])
        worker.close()

    def test_malformed_capture_does_not_poison_the_persistent_worker(self):
        worker = self.worker()
        self.source.write_bytes(fixture.capture(fixture.packet(1, 0, self.big), fixture.packet(3, 425, self.big)))
        worker.submit(self.command(), self.profiles)
        result = self.result(worker)
        self.assertIsNone(result.prepared)
        self.assertEqual(result.error.code, "invalid_rtp_source")
        self.assertFalse(result.error.cleanup_failed)
        self.source.write_bytes(fixture.capture(fixture.packet(1, 0, self.big)))
        worker.submit(self.command(seq=8), self.profiles)
        self.assertEqual(self.read(self.result(worker).prepared), self.little)
        worker.close()
        self.assertEqual(worker._attempts, 1)

    def test_failed_conversion_retains_reservation_and_accepts_later_48000_capture(self):
        self.source.write_bytes(fixture.capture(fixture.packet(1, 0, self.big, payload_type=10)))
        worker = self.worker(decoder_binary=self.decoder(fault="short"))
        worker.submit(self.command(rate=44100, payload_type=10), self.profiles)
        failed = self.result(worker)
        self.assertIsNone(failed.prepared)
        self.assertEqual(failed.error.code, "output_short")
        self.assertFalse(failed.error.cleanup_failed)
        frames = (425 * 48000 + 44099) // 44100
        self.assertEqual(worker._canonical_bytes, 44 + frames * 4)
        self.assertFalse((self.output / "imports/attempt-0001/source.wav").exists())
        self.source.write_bytes(fixture.capture(fixture.packet(1, 0, self.big)))
        worker.submit(self.command(seq=8), self.profiles)
        self.assertEqual(self.read(self.result(worker).prepared), self.little)
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": 44 + (425 + 64) * 4,
                                                 "canonical_bytes": 88 + (frames + 425) * 4})

    def test_cancelled_conversion_retires_descendants_before_exporting_reserved_storage(self):
        self.source.write_bytes(fixture.capture(fixture.packet(1, 0, self.big, payload_type=10)))
        worker = self.worker(source_bytes=9, canonical_bytes=13,
                             decoder_binary=self.decoder(hang=True, descendant=True))
        worker.submit(self.command(rate=44100, payload_type=10), self.profiles)
        pids = self.wait_pids(2)
        self.assertIsNone(worker.poll())
        worker.close()
        self.assertEqual(worker.storage_state(),
                         {"source_bytes": 9 + 44 + (425 + 64) * 4,
                          "canonical_bytes": 13 + 44 + ((425 * 48000 + 44099) // 44100) * 4})
        self.assertIsNone(worker.poll())
        self.assertFalse((self.output / "imports/attempt-0001/source.wav").exists())
        for pid in pids:
            self.assert_not_live(pid)

    def test_exhausted_reservations_reject_without_starting_a_converter(self):
        self.source.write_bytes(fixture.capture(fixture.packet(1, 0, self.big, payload_type=10)))
        worker = self.worker(source_bytes=MAX_SOURCE_BYTES, canonical_bytes=MAX_CANONICAL_BYTES,
                             decoder_binary=self.decoder())
        worker.submit(self.command(rate=44100, payload_type=10), self.profiles)
        self.assertEqual(self.result(worker).error.code, "snapshot_byte_limit")
        self.assertFalse(self.pids.exists())
        self.assertEqual(list((self.output / "imports").iterdir()), [])
        worker.close()
        self.assertEqual(worker.storage_state(), {"source_bytes": MAX_SOURCE_BYTES,
                                                 "canonical_bytes": MAX_CANONICAL_BYTES})

    def test_worker_rejects_forged_horizons_hashes_clock_profiles_paths_and_charges(self):
        mutations = ["result['seq'] += 1", "result['source_bytes'] = 1",
                     "result['canonical_bytes'] += 4", "result['attempts'] = 0",
                     "result['prepared']['path'] = '/unowned/source.wav'",
                     "result['prepared']['start_frame'] = True",
                     "result['prepared']['frames'] += 1",
                     "result['prepared']['pcm_sha256'] = '3' * 64",
                     "result['prepared']['rtp']['payload_type'] = 99",
                     "result['prepared']['rtp']['canonical_frames'] += 1",
                     "result['prepared']['rtp']['source_frames'] = 0",
                     "result['prepared']['rtp']['capture_bytes'] = 1",
                     "result['prepared']['rtp']['canonical_pcm_sha256'] = '3' * 64",
                     "result['prepared']['rtp']['sender_clock'] = {}",
                     "result['prepared']['rtp']['source_path'] = '/private/path'"]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                worker = self.fake_worker(mutation=mutation)
                worker.submit(self.command(), self.profiles)
                result = self.result(worker)
                self.assertIsNone(result.prepared)
                self.assertEqual(result.error.code, "source_import_protocol_failed")
                self.assertTrue(result.error.cleanup_failed)
                with self.assertRaises(SourceImportError):
                    worker.close()
                with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
                    worker.storage_state()

    def test_valid_receipt_fits_one_record_and_terminal_state_cannot_add_a_second_charge(self):
        worker = self.fake_worker(terminal_mutation="terminal['canonical_bytes'] += 4")
        worker.submit(self.command(), self.profiles)
        prepared = self.result(worker).prepared
        self.assertIsNotNone(prepared)
        encoded = worker_module._encode({"event": "result", "seq": 7, "attempts": 1,
                                         "source_bytes": 0, "canonical_bytes": 44 + 425 * 4,
                                         "prepared": {"path": "attempt-0001/source.wav", **prepared.metadata()}})
        self.assertLessEqual(len(encoded), worker_module.MAX_RECORD_BYTES)
        with self.assertRaises(SourceImportError):
            worker.close()
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            worker.storage_state()

    def test_unpolled_or_cancelled_result_is_charged_once_and_never_published_after_close(self):
        for emit_result in (True, False):
            with self.subTest(emit_result=emit_result):
                worker = self.fake_worker(emit_result=emit_result)
                worker.submit(self.command(), self.profiles)
                if emit_result:
                    deadline = time.monotonic() + 5
                    while worker._result is None and time.monotonic() < deadline:
                        worker._pump()
                        time.sleep(0.005)
                    self.assertIsNotNone(worker._result)
                worker.close()
                self.assertEqual(worker.storage_state(), {"source_bytes": 0, "canonical_bytes": 44 + 425 * 4})
                self.assertEqual(worker._attempts, 1)
                self.assertIsNone(worker.poll())

    def test_worker_wire_requires_matching_source_kind_and_no_unrecognized_fields(self):
        import base64
        command = self.command()
        command["path_b64"] = base64.b64encode(command.pop("path").encode()).decode()
        row = {"op": "import_rtp", "command": command, "profiles": [[19, "prepared"]]}
        normalized, profiles, maximum = worker_module._worker_command(row)
        self.assertEqual(normalized, self.command())
        self.assertEqual(profiles, {19: "prepared"})
        self.assertIsNone(maximum)
        for changed in ({**row, "op": "import"}, {**row, "max_tracks": 2},
                        {**row, "command": {**command, "decode": False}},
                        {**row, "profiles": [[19, "prepared"], [19, "prepared"]]}):
            with self.subTest(changed=changed), self.assertRaises(SourceImportError):
                worker_module._worker_command(changed)
