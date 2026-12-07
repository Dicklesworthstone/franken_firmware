"""Empty-owner lifecycles through stdin, a real worker and authenticated UDP.

The peers verify actual PCM and STOP ordering in independent processes. They
implement the receiver contract; they do not qualify Rust or physical audio.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as peer
import test_session_import_process as import_fixture
import test_session_import_cancel_process as cancel_fixture
import test_session_checkpoint_process as checkpoint_fixture


class EmptySessionProcessTests(unittest.TestCase):
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    held = peer.SessionProcessTests.held
    stop = peer.SessionProcessTests.stop
    assert_capture = peer.SessionProcessTests.assert_capture
    new_source = import_fixture.SessionImportProcessTests.new_source
    wait_path = import_fixture.SessionImportProcessTests.wait_path
    assert_decoder_retired = import_fixture.SessionImportProcessTests.assert_decoder_retired
    assert_original_attempt_stopped = import_fixture.SessionImportProcessTests.assert_original_attempt_stopped
    complete = checkpoint_fixture.CheckpointProcessTests.complete
    stop_saving = checkpoint_fixture.CheckpointProcessTests.stop_saving
    assert_retired = cancel_fixture.ImportCancelProcessTests.assert_retired

    def setUp(self):
        peer.SessionProcessTests.setUp(self)
        # The inherited receiver fixture supplies an initial WAV, but an empty
        # owner must neither need nor snapshot that pathname at startup.
        self.source.rename(self.root / "unused-fixture-media.wav")
        self.decoder_release = self.root / "release-empty-decoder"
        self.addCleanup(self.decoder_release.touch)
        # Record actual spawn ownership without relying on /proc enumeration.
        # The production CLI and all real child launches run unchanged.
        self.owner_cli = self.root / "observed-session-owner.py"
        self.owner_cli.write_text(
            "import runpy, subprocess, sys\nfrom pathlib import Path\n"
            "spawn = subprocess.Popen\n"
            "def observed(command, *args, **options):\n"
            "    process = spawn(command, *args, **options)\n"
            "    if isinstance(command, list) and '--worker' in command:\n"
            "        directory = Path(sys.argv[sys.argv.index('--output-dir') + 1])\n"
            "        (directory / 'observed-worker.pid').write_text(str(process.pid))\n"
            "    return process\n"
            "subprocess.Popen = observed\n"
            f"runpy.run_path({str(peer.SESSION)!r}, run_name='__main__')\n", encoding="utf-8")

    def owned_worker(self):
        pid = int((self.run / "observed-worker.pid").read_text())
        self.assertGreater(pid, 0)
        os.kill(pid, 0)
        return pid

    def start_empty(self, *, decoder=None, save=False, fault=""):
        self.assertFalse(self.source.exists())
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(self.owner_cli), "--binary", str(self.binary), "--empty",
             "--room-catalog", str(self.catalog), "--group", "selected",
             "--output-dir", str(self.run),
             *(["--decoder-binary", str(decoder)] if decoder is not None else []),
             *(["--checkpoint-on-stop"] if save else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assert_empty(ready)
        self.assertEqual(ready["tracks"], 0)
        self.assertFalse((self.run / "attempt-0001").exists())
        return self.owned_worker()

    def restore_saving(self, previous):
        self.retire()
        self.run = self.root / "restored"
        self.buffer.clear()
        self.events = []
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(self.owner_cli), "--binary", str(self.binary),
             "--restore-session", str(previous), "--output-dir", str(self.run),
             "--checkpoint-on-stop"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        ready = self.wait_event("ready")
        self.assertFalse((self.run / "attempt-0001").exists())
        return ready

    def assert_empty(self, record):
        self.assertEqual(record["state"], "paused")
        for key in ("track", "entry", "queue_index", "frame", "queue_frame", "program", "program_frame"):
            self.assertIsNone(record[key], key)
        self.assertEqual((record["queue_frames"], record["program_frames"], record["resume_available"]),
                         (0, 0, False))

    def assert_empty_queue(self, seq, *, sources):
        record = self.complete(seq, "queue")
        self.assert_empty(record)
        self.assertEqual(record["sources"], sources)
        self.assertEqual(record["queue"]["entries"], [])
        self.assertIsNone(record["queue"]["current_entry"])
        return record

    def decoder(self):
        executable = self.root / "empty-owner-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import json, os, re, subprocess, sys, time, wave\nfrom pathlib import Path\n"
            f"directory = Path({str(self.root)!r})\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
            "                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,\n"
            "                         stderr=subprocess.DEVNULL)\n"
            "state = {'worker': os.getppid(), 'decoder': os.getpid(), 'descendant': child.pid}\n"
            "(directory / 'empty-decoder.json').write_text(json.dumps(state))\n"
            "while not (directory / 'release-empty-decoder').exists(): time.sleep(0.005)\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def test_empty_start_import_clear_playing_reuse_and_restore_retained_source(self):
        worker = self.start_empty(save=True)
        self.assert_empty_queue(1, sources=0)
        programs = self.complete(2, "programs")["programs"]
        self.assertEqual(programs["programs"], [])
        self.assertIsNone(programs["current_program"])
        cleared = self.complete(3, "clear_queue")
        self.assert_empty(cleared)
        self.assertEqual((cleared["effect"], cleared["queue_changed"], cleared["stop_confirmed"]),
                         ("queue_cleared", False, True))

        source, samples = self.new_source()
        imported = self.complete(4, "import", path=str(source), start_frame=37, frames=513)
        self.assertEqual((imported["state"], imported["frame"], imported["track"], imported["entry"]),
                         ("paused", 0, 0, 1))
        self.assertFalse((self.run / "attempt-0001").exists())
        self.complete(5, "play")
        self.held()
        cleared = self.complete(6, "clear_queue")
        self.assert_empty(cleared)
        self.assertEqual((cleared["effect"], cleared["queue_changed"], cleared["stop_confirmed"]),
                         ("queue_cleared", True, True))
        self.assert_original_attempt_stopped()
        self.assert_empty_queue(7, sources=1)
        source.rename(self.root / "original-import-now-unavailable.wav")

        enqueued = self.complete(8, "enqueue", track=0)
        self.assertEqual((enqueued["entry"], enqueued["track"], enqueued["frame"], enqueued["state"]),
                         (2, 0, 0, "paused"))
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(9, "play")
        self.wait_event("queue_ended")
        self.assert_capture(2, samples[37 * 4:(37 + 513) * 4])
        self.assert_empty(self.complete(10, "clear_queue"))
        previous = self.run
        saved = self.stop_saving(11)
        self.assert_decoder_retired(worker)
        self.assertEqual((len(saved["tracks"]), saved["frame"], saved["queue"]["entries"]), (1, None, []))
        self.assertEqual(saved["programs"], [[0]])

        self.assert_empty(self.restore_saving(previous))
        restored_worker = self.owned_worker()
        self.assert_empty_queue(1, sources=1)
        enqueued = self.complete(2, "enqueue", track=0)
        self.assertEqual((enqueued["entry"], enqueued["track"], enqueued["frame"]), (3, 0, 0))
        self.send(3, "play")
        self.wait_event("queue_ended")
        self.assert_capture(1, samples[37 * 4:(37 + 513) * 4])
        self.stop(4)
        self.assert_decoder_retired(restored_worker)

    def test_failed_and_cancelled_first_import_leave_empty_state_and_preserve_restart_budgets(self):
        worker = self.start_empty(decoder=self.decoder(), save=True, fault="no-hold")
        invalid = self.root / "invalid.wav"
        invalid.write_bytes(b"not a WAV file")
        self.send(1, "import", path=str(invalid), frames=17)
        self.assertEqual(self.wait_event("rejected", seq=1)["reason"], "invalid_wave_source")
        self.assert_empty_queue(2, sources=0)

        source, _ = self.new_source()
        self.send(3, "import", path=str(source), frames=257, decode=True)
        self.wait_event("accepted", seq=3)
        marker = self.root / "empty-decoder.json"
        self.wait_path(marker, nonempty=True)
        children = json.loads(marker.read_text())
        self.assertEqual(children["worker"], worker)
        self.send(4, "cancel_import", import_seq=3)
        cancelled = self.wait_event("completed", seq=4)
        self.assertEqual(cancelled["effect"], "source_import_cancelled")
        self.assert_empty(cancelled)
        rejection = next(row for row in self.events if row["event"] == "rejected" and row.get("seq") == 3)
        self.assertEqual(rejection["reason"], "source_import_cancelled")
        self.assert_retired(children)
        self.assert_empty_queue(5, sources=0)
        self.assertFalse((self.run / "attempt-0001").exists())
        previous = self.run
        saved = self.stop_saving(6)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["tracks"], [])
        self.assertEqual(saved["programs"], [])
        self.assertEqual(saved["queue"]["entries"], [])
        self.assertEqual(saved["storage"], {
            "source_bytes": invalid.stat().st_size + source.stat().st_size,
            "canonical_bytes": 44 + 257 * 4,
        })

        source.rename(self.root / "cancelled-source-now-unavailable.wav")
        self.assert_empty(self.restore_saving(previous))
        restored_worker = self.owned_worker()
        self.assert_empty_queue(1, sources=0)
        fresh, samples = self.new_source(name="first-admitted-source.wav")
        imported = self.complete(2, "import", path=str(fresh), frames=257)
        self.assertEqual((imported["track"], imported["entry"], imported["frame"], imported["state"]),
                         (0, 1, 0, "paused"))
        self.assertFalse((self.run / "attempt-0001").exists())
        self.send(3, "play")
        self.wait_event("queue_ended")
        self.assert_capture(1, samples[:257 * 4])
        restored = self.stop_saving(4)
        self.assertEqual(restored["storage"], {
            "source_bytes": saved["storage"]["source_bytes"] + fresh.stat().st_size,
            "canonical_bytes": saved["storage"]["canonical_bytes"],
        })
        self.assert_decoder_retired(restored_worker)

    def test_unconfirmed_stop_cannot_clear_or_publish_a_checkpoint(self):
        worker = self.start_empty(save=True, fault="unconfirmed")
        source, _ = self.new_source()
        self.complete(1, "import", path=str(source), frames=513)
        self.complete(2, "play")
        self.held()
        self.send(3, "clear_queue")
        failed = self.wait_event("failed")
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 3 for row in self.events))
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse((self.run / "checkpoint.json").exists())
        for pid_file in (self.run / "attempt-0001").glob("*.pid"):
            self.assert_decoder_retired(int(pid_file.read_text()))
        self.assert_decoder_retired(worker)


if __name__ == "__main__":
    unittest.main()
