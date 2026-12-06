"""Checkpoint lifecycles through the real owner and independent audio peers.

These tests cover shutdown and source cases beyond the basic restore suite.
The sender, preparer and localhost transport are real processes. Receiver
fixtures implement the process contract; they do not qualify physical output.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as peer
import test_session_recovery_process as recovery_peer

FFMPEG = shutil.which("ffmpeg")


class CheckpointProcessTests(unittest.TestCase):
    setUp = peer.SessionProcessTests.setUp
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    held = peer.SessionProcessTests.held
    assert_capture = peer.SessionProcessTests.assert_capture

    def start_saving(self, *, fault=""):
        self.process = subprocess.Popen(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run), "--checkpoint-on-stop"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assertEqual((ready["state"], ready["frame"]), ("paused", 0))

    def complete(self, seq, command, **fields):
        self.send(seq, command, **fields)
        return self.wait_event("completed", seq=seq)

    def stop_saving(self, seq, *, exit_code=0):
        observed = self.complete(seq, "stop")
        self.assertTrue(observed["stop_confirmed"])
        self.assertTrue(self.wait_event("stopped")["stop_confirmed"])
        code = self.process.wait(timeout=5)
        self.assertEqual(code, exit_code, self.process.stderr.read().decode())
        self.assertTrue((self.run / "checkpoint.json").is_file())
        return json.loads((self.run / "checkpoint.json").read_text())

    def restore_saving(self, previous, *, name="restored"):
        self.retire()
        self.run = self.root / name
        self.buffer.clear()
        self.events = []
        self.process = subprocess.Popen(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary),
             "--restore-session", str(previous), "--output-dir", str(self.run),
             "--checkpoint-on-stop"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        ready = self.wait_event("ready")
        self.assertEqual(ready["state"], "paused")
        self.assertFalse((self.run / "attempt-0001").exists())
        return ready

    def test_recovered_failure_history_survives_two_restarts_with_clean_new_exits(self):
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(Path(recovery_peer.__file__).resolve())!r}, "
            "run_name='__session_recovery_peer__')\n")
        self.start_saving()
        self.complete(1, "seek", frame=257)
        self.send(2, "play")
        rejected = self.wait_event("rejected", seq=2)
        self.assertEqual((rejected["reason"], rejected["stop_confirmed"]),
                         ("playback_failed", True))
        failure = self.wait_event("playback_failed")
        self.assertEqual((failure["failure_count"], failure["frame"]), (1, 257))
        self.assertTrue(failure["recoverable"])
        last = {key: failure[key] for key in ("attempt", "failure_kind", "phase")}
        previous = self.run
        state = self.stop_saving(3, exit_code=1)
        self.assertEqual(state["history"],
                         {"failure_count": 1, "last_failure": last, "exit_code": 1})

        for name in ("restored", "restored-again"):
            with self.subTest(name=name):
                ready = self.restore_saving(previous, name=name)
                self.assertEqual(ready["frame"], 257)
                status = self.complete(1, "status")
                self.assertEqual((status["failure_count"], status["last_failure"]), (1, last))
                self.assertEqual(status["attempt"], 0)
                self.assertFalse((self.run / "attempt-0001").exists())
                state = self.stop_saving(2)
                self.assertEqual(state["history"],
                                 {"failure_count": 1, "last_failure": last, "exit_code": 0})
                previous = self.run

    def test_sigterm_persists_acknowledged_cursor_and_restores_with_fresh_authority(self):
        self.start_saving()
        self.complete(1, "play")
        self.held()
        previous = self.run
        identities = {member: json.loads((previous / "attempt-0001" /
                                         f"member-{member}.identity.json").read_text())
                      for member in peer.MEMBERS}
        self.process.terminate()
        stopped = self.wait_event("stopped")
        self.assertEqual((stopped["reason"], stopped["stop_confirmed"]), ("SIGTERM", True))
        self.assertEqual(self.process.wait(timeout=8), 143)
        state = json.loads((previous / "checkpoint.json").read_text())
        self.assertEqual(state["frame"], 256)
        self.assertEqual(state["history"]["exit_code"], 143)
        for member in peer.MEMBERS:
            self.assertTrue((previous / "attempt-0001" / f"member-{member}.stop-received").exists())
        self.source.write_bytes(b"original source changed after shutdown")
        self.catalog.write_bytes(b"original catalog changed after shutdown")

        ready = self.restore_saving(previous)
        self.assertEqual((ready["state"], ready["frame"]), ("paused", 256))
        self.send(1, "resume")
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm[256 * 4:])
        for member, old in identities.items():
            new = json.loads((self.run / "attempt-0001" /
                              f"member-{member}.identity.json").read_text())
            self.assertNotEqual(new["key_sha256"], old["key_sha256"])
            self.assertNotEqual(new["stream_id"], old["stream_id"])
            self.assertNotEqual(new["anchor_ns"], old["anchor_ns"])
        self.stop_saving(2)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for decoded runtime source restoration")
    def test_decoded_runtime_import_restores_only_its_owned_canonical_samples(self):
        encoded = self.root / "new-program.flac"
        conversion = subprocess.run(
            [FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error", "-i", str(self.source),
             "-c:a", "flac", "-threads", "1", str(encoded)],
            capture_output=True, timeout=10)
        self.assertEqual(conversion.returncode, 0, conversion.stderr)
        source_bytes = self.source.stat().st_size + encoded.stat().st_size
        self.start_saving()
        imported = self.complete(1, "import", path=str(encoded), decode=True,
                                 start_frame=101, frames=8001)
        self.assertEqual((imported["imported_track"], imported["affected_entry"]), (1, 2))
        self.complete(2, "select", entry=2)
        self.complete(3, "seek", frame=111)
        previous = self.run
        state = self.stop_saving(4)
        self.assertEqual(state["storage"], {"source_bytes": source_bytes,
                                            "canonical_bytes": 44 + 8001 * 4})
        self.assertEqual(state["tracks"][1]["start_frame"], 0)
        self.assertEqual(state["tracks"][1]["frames"], 8001)
        encoded.write_bytes(b"original encoded media changed after admission")
        self.source.write_bytes(b"original startup media changed after admission")

        ready = self.restore_saving(previous)
        self.assertEqual((ready["track"], ready["entry"], ready["frame"]), (1, 2, 111))
        self.send(1, "resume")
        self.wait_event("queue_ended")
        expected = self.pcm[(101 + 111) * 4:(101 + 8001) * 4]
        self.assert_capture(1, expected)
        restored = self.stop_saving(2)
        self.assertEqual(restored["storage"], state["storage"])


if __name__ == "__main__":
    unittest.main()
