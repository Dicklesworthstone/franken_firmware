"""Cancel preparation through the real owner, persistent worker and decoder.

The authenticated UDP peers validate captured samples and process lifetime;
they implement the process contract, not a Rust renderer or physical output.
Stopping only the preparation worker at an observed decoder boundary makes
the pending-cancellation and shutdown races deterministic.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_checkpoint_process as checkpoint_fixture
import test_session_import_process as import_fixture
import test_session_process as peer


class ImportCancelProcessTests(unittest.TestCase):
    # Compose the process helpers without discovering their tests again.
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    stop = peer.SessionProcessTests.stop
    assert_capture = peer.SessionProcessTests.assert_capture
    new_source = import_fixture.SessionImportProcessTests.new_source
    wait_path = import_fixture.SessionImportProcessTests.wait_path
    queue = import_fixture.SessionImportProcessTests.queue
    original_queue = import_fixture.SessionImportProcessTests.original_queue
    assert_decoder_retired = import_fixture.SessionImportProcessTests.assert_decoder_retired
    complete = checkpoint_fixture.CheckpointProcessTests.complete
    stop_saving = checkpoint_fixture.CheckpointProcessTests.stop_saving
    restore_saving = checkpoint_fixture.CheckpointProcessTests.restore_saving

    def setUp(self):
        peer.SessionProcessTests.setUp(self)
        self.frozen_worker = None
        self.decoder_count = self.root / "decoder-count"
        # Release test gates before the inherited owner cleanup runs on failure.
        self.addCleanup(self.release_gates)

    def release_gates(self):
        self.thaw_worker()
        if self.run.exists():
            (self.run / "release-capture").touch()
        if self.decoder_count.exists():
            for index in range(2, int(self.decoder_count.read_text()) + 1):
                (self.root / f"release-decoder-{index}").touch()

    def decoder(self):
        executable = self.root / "controlled-cancellable-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import json, os, re, subprocess, sys, time, wave\nfrom pathlib import Path\n"
            f"directory = Path({str(self.root)!r})\n"
            "counter = directory / 'decoder-count'\n"
            "index = int(counter.read_text()) + 1 if counter.exists() else 1\n"
            "counter.write_text(str(index))\n"
            "if index > 1:\n"
            "    child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
            "                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,\n"
            "                             stderr=subprocess.DEVNULL)\n"
            "    state = {'decoder': os.getpid(), 'worker': os.getppid(), 'descendant': child.pid}\n"
            "    (directory / f'decoder-{index}.json').write_text(json.dumps(state))\n"
            "    while not (directory / f'release-decoder-{index}').exists(): time.sleep(0.005)\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n",
            encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def start_cancellable(self, *, gate_capture=False, save=False):
        if gate_capture:
            self.binary.write_text(
                f"#!{sys.executable}\nimport runpy\n"
                f"runpy.run_path({str(Path(import_fixture.__file__).resolve())!r}, "
                "run_name='__session_import_peer__')\n")
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(peer.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), "--decode", "--decoder-binary", str(self.decoder()),
             "--frames", str(peer.FRAMES), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run),
             *(["--checkpoint-on-stop"] if save else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        self.assertEqual(self.wait_event("ready")["state"], "paused")
        self.assertEqual(self.decoder_count.read_text(), "1")

    def decoder_state(self, index):
        path = self.root / f"decoder-{index}.json"
        self.wait_path(path, nonempty=True)
        state = json.loads(path.read_text())
        self.assertEqual(int(self.decoder_count.read_text()), index)
        return state

    def freeze_worker(self, state):
        self.assertIsNone(self.frozen_worker)
        self.frozen_worker = state["worker"]
        os.kill(self.frozen_worker, signal.SIGSTOP)
        # The worker is the decoder's observed parent, never a guessed PID.
        path = Path(f"/proc/{self.frozen_worker}/stat")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if path.read_text().split(") ", 1)[1].split()[0] in {"T", "t"}:
                return
            time.sleep(0.005)
        self.fail("preparation worker did not enter the test gate")

    def thaw_worker(self):
        if self.frozen_worker is not None:
            try:
                os.kill(self.frozen_worker, signal.SIGCONT)
            except ProcessLookupError:
                pass
            self.frozen_worker = None

    def terminal(self, event, seq):
        for record in reversed(self.events):
            if record["event"] == event and record.get("seq") == seq:
                return record
        return self.wait_event(event, seq=seq)

    def assert_retired(self, state):
        self.assert_decoder_retired(state["decoder"])
        path = Path(f"/proc/{state['descendant']}/stat")
        if path.exists():
            # A grandchild may await init's reap, but it must already be dead.
            self.assertEqual(path.read_text().split(") ", 1)[1].split()[0], "Z")
        else:
            with self.assertRaises(ProcessLookupError):
                os.kill(state["descendant"], 0)

    def assert_cancelling(self, seq, *, import_seq, cancel_seq, state="paused"):
        status = self.complete(seq, "status")
        self.assertEqual(status["state"], state)
        self.assertEqual(status["source_import"],
                         {"seq": import_seq, "state": "cancelling", "cancel_seq": cancel_seq})
        return status

    def assert_cancelled(self, import_seq, cancel_seq):
        cancelled = self.terminal("completed", cancel_seq)
        self.assertEqual((cancelled["command"], cancelled["effect"], cancelled["import_seq"]),
                         ("cancel_import", "source_import_cancelled", import_seq))
        rejected = self.terminal("rejected", import_seq)
        self.assertEqual(rejected["reason"], "source_import_cancelled")
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == import_seq
                             for row in self.events))
        return cancelled

    def test_cancel_keeps_current_audio_and_reuses_the_same_worker_for_next_source(self):
        source, samples = self.new_source()
        self.start_cancellable(gate_capture=True)
        self.complete(1, "play")
        for member in peer.MEMBERS:
            self.wait_path(self.run / "attempt-0001" / f"member-{member}.capture-held")
        fields = {"path": str(source), "start_frame": 37, "frames": 513, "decode": True}
        self.send(2, "import", **fields)
        self.wait_event("accepted", seq=2)
        first = self.decoder_state(2)
        self.freeze_worker(first)
        self.send(3, "cancel_import", import_seq=2)
        self.wait_event("accepted", seq=3)
        self.assert_cancelling(4, import_seq=2, cancel_seq=3, state="playing")
        before = self.queue(5)
        self.assertEqual((before["sources"], before["queue"]), (1, self.original_queue()))
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 3
                             for row in self.events))

        self.thaw_worker()
        self.assertEqual(self.assert_cancelled(2, 3)["state"], "playing")
        self.assert_retired(first)
        os.kill(first["worker"], 0)
        self.send(6, "import", **fields)
        self.wait_event("accepted", seq=6)
        second = self.decoder_state(3)
        self.assertEqual(second["worker"], first["worker"])
        (self.root / "release-decoder-3").touch()
        imported = self.wait_event("completed", seq=6)
        self.assertEqual((imported["imported_track"], imported["affected_entry"], imported["state"]),
                         (1, 2, "playing"))
        self.assert_retired(second)
        self.assertFalse((self.run / "attempt-0002").exists())
        for member in peer.MEMBERS:
            self.assertEqual((self.run / "attempt-0001" / f"member-{member}.commands")
                             .read_text().splitlines(), ["KEY", "START"])
        (self.run / "release-capture").touch()
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        self.assert_capture(2, samples[37 * 4:(37 + 513) * 4])
        self.assertEqual([(row["entry"], row["track"]) for row in self.events
                          if row["event"] == "started"], [(1, 0), (2, 1)])
        for member in peer.MEMBERS:
            self.assertEqual((self.run / "attempt-0001" / f"member-{member}.commands")
                             .read_text().splitlines(), ["KEY", "START", "END"])
        self.stop(7)

    def test_retries_and_a_stale_target_cannot_cancel_the_successor_import(self):
        source, _ = self.new_source()
        self.start_cancellable()
        fields = {"path": str(source), "frames": 257, "decode": True}
        self.send(1, "import", **fields)
        accepted_import = self.wait_event("accepted", seq=1)
        first = self.decoder_state(2)
        self.freeze_worker(first)
        self.send(2, "cancel_import", import_seq=1)
        accepted_cancel = self.wait_event("accepted", seq=2)
        self.send(2, "cancel_import", import_seq=1)
        self.assertEqual(self.wait_event("accepted", seq=2), {**accepted_cancel, "replayed": True})
        self.send(1, "import", **fields)
        self.assertEqual(self.wait_event("accepted", seq=1), {**accepted_import, "replayed": True})
        self.assertEqual(self.complete(3, "result", result_seq=2)["result"],
                         {key: value for key, value in accepted_cancel.items() if key != "schema"})
        self.assert_cancelling(4, import_seq=1, cancel_seq=2)
        self.thaw_worker()
        cancelled = self.assert_cancelled(1, 2)
        self.assert_retired(first)

        self.send(5, "import", **fields)
        self.wait_event("accepted", seq=5)
        successor = self.decoder_state(3)
        self.assertEqual(successor["worker"], first["worker"])
        self.freeze_worker(successor)
        self.send(2, "cancel_import", import_seq=1)
        self.assertEqual(self.wait_event("completed", seq=2), {**cancelled, "replayed": True})
        self.send(6, "cancel_import", import_seq=1)
        self.assertEqual(self.wait_event("rejected", seq=6)["reason"], "source_import_not_pending")
        result = self.complete(7, "result", result_seq=1)["result"]
        self.assertEqual((result["event"], result["reason"]), ("rejected", "source_import_cancelled"))
        self.assertEqual(self.complete(8, "status")["source_import"], {"seq": 5, "state": "preparing"})
        os.kill(successor["decoder"], 0)
        (self.root / "release-decoder-3").touch()
        self.thaw_worker()
        imported = self.wait_event("completed", seq=5)
        self.assertEqual((imported["effect"], imported["imported_track"], imported["affected_entry"]),
                         ("source_imported", 1, 2))
        self.assert_retired(successor)
        after = self.queue(9)
        self.assertEqual((after["sources"], after["queue"]["revision"]), (2, 1))
        self.assertEqual(self.decoder_count.read_text(), "3")
        self.stop(10)

    def test_shutdown_during_cancel_checkpoints_charges_without_publishing_the_source(self):
        source, _ = self.new_source()
        self.start_cancellable(save=True)
        self.send(1, "import", path=str(source), frames=257, decode=True)
        self.wait_event("accepted", seq=1)
        pending = self.decoder_state(2)
        self.freeze_worker(pending)
        self.send(2, "cancel_import", import_seq=1)
        self.wait_event("accepted", seq=2)
        self.assert_cancelling(3, import_seq=1, cancel_seq=2)
        self.send(4, "stop")
        self.assertTrue(self.wait_event("completed", seq=4)["stop_confirmed"])
        self.assertTrue(self.wait_event("stopped")["stop_confirmed"])
        for seq in (1, 2):
            rejected = self.terminal("rejected", seq)
            self.assertEqual((rejected["reason"], rejected["stop_confirmed"]), ("session_stopped", True))
        self.assertIsNone(self.process.poll())
        self.assertFalse((self.run / "checkpoint.json").exists())
        self.thaw_worker()
        self.assertEqual(self.process.wait(timeout=5), 0, self.process.stderr.read().decode())
        self.assert_retired(pending)
        with self.assertRaises(ProcessLookupError):
            os.kill(pending["worker"], 0)
        previous = self.run
        state = json.loads((previous / "checkpoint.json").read_text())
        self.assertEqual(state["storage"], {
            "source_bytes": self.source.stat().st_size + source.stat().st_size,
            "canonical_bytes": 44 + peer.FRAMES * 4 + 44 + 257 * 4,
        })
        self.assertEqual(len(state["tracks"]), 1)
        self.assertEqual(state["queue"]["entries"], [{"entry": 1, "track": 0}])
        self.assertEqual(state["programs"], [[0]])
        retained, = (previous / "imports/attempt-0001/sources").glob("*.container")
        self.assertEqual(retained.read_bytes(), source.read_bytes())
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") in {1, 2}
                             for row in self.events))
        self.source.write_bytes(b"original source replaced after checkpoint")
        source.write_bytes(b"cancelled source replaced after checkpoint")

        self.restore_saving(previous)
        self.assertEqual(self.queue(1)["sources"], 1)
        self.send(2, "resume")
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        restored = self.stop_saving(3)
        self.assertEqual(restored["storage"], state["storage"])


if __name__ == "__main__":
    unittest.main()
