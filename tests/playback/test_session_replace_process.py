"""Atomic program replacement through a real owner, worker and UDP peers.

Synthetic decoders expose preparation and cancellation boundaries while still
reading actual WAV samples through the production decoder pipe. Independent
peers authenticate transported PCM; this does not qualify physical receivers.
"""

import json
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as peer
import test_session_empty_process as empty_fixture
import test_session_import_cancel_process as cancel_fixture


def receiver(argv):
    """Gate first-attempt media and acknowledge only an observed actual STOP."""
    options = dict(zip(argv[1::2], argv[2::2]))
    directory = Path(options["--output"]).parent
    member = int(options["--peer-id"])
    gated = (directory.name == "attempt-0001"
             and os.environ.get("FFW_REPLACE_GATE_CAPTURE") == "1")
    original = peer.emit

    def wait_for(name):
        deadline = time.monotonic() + 10
        while not (directory.parent / name).exists():
            if time.monotonic() >= deadline:
                raise AssertionError(f"replacement peer gate deadline: {name}")
            time.sleep(0.005)

    def emit(name, **fields):
        if gated and name == "capture_state":
            (directory / f"member-{member}.capture-path").write_text(options["--output"])
            (directory / f"member-{member}.capture-held").touch()
            # The owner defers stdin commands while its STOP boundary is in
            # progress. Observe its real receiver command pipe instead; END
            # cannot be issued before this withheld capture report.
            deadline = time.monotonic() + 10
            while not (directory.parent / "release-capture").exists():
                if select.select([sys.stdin], [], [], 0.005)[0]:
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError("replacement peer expected STOP")
        if gated and name == "done" and fields.get("finish_permitted") is False:
            (directory / f"member-{member}.stop-held").touch()
            wait_for("release-stop")
        original(name, **fields)
        if gated and name == "started":
            (directory / f"member-{member}.media-held").touch()
            wait_for("release-old-media")

    peer.emit = emit
    try:
        peer.receiver(argv)
    finally:
        peer.emit = original


class ProgramReplacementProcessTests(unittest.TestCase):
    write_wave = staticmethod(empty_fixture.EmptySessionProcessTests.write_wave)
    retire = empty_fixture.EmptySessionProcessTests.retire
    send = empty_fixture.EmptySessionProcessTests.send
    wait_event = empty_fixture.EmptySessionProcessTests.wait_event
    held = empty_fixture.EmptySessionProcessTests.held
    stop = empty_fixture.EmptySessionProcessTests.stop
    assert_capture = empty_fixture.EmptySessionProcessTests.assert_capture
    new_source = empty_fixture.EmptySessionProcessTests.new_source
    wait_path = empty_fixture.EmptySessionProcessTests.wait_path
    assert_decoder_retired = empty_fixture.EmptySessionProcessTests.assert_decoder_retired
    assert_original_attempt_stopped = empty_fixture.EmptySessionProcessTests.assert_original_attempt_stopped
    complete = empty_fixture.EmptySessionProcessTests.complete
    stop_saving = empty_fixture.EmptySessionProcessTests.stop_saving
    restore_saving = empty_fixture.EmptySessionProcessTests.restore_saving
    owned_worker = empty_fixture.EmptySessionProcessTests.owned_worker
    terminal = cancel_fixture.ImportCancelProcessTests.terminal

    def setUp(self):
        empty_fixture.EmptySessionProcessTests.setUp(self)
        self.source = self.root / "unused-fixture-media.wav"
        self.decoder_count = self.root / "decoder-count"
        self.sequence = 0
        self.addCleanup(self.release_gates)
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(Path(__file__).resolve())!r}, "
            "run_name='__session_replace_peer__')\n")

    def release_gates(self):
        if self.run.exists():
            (self.run / "release-old-media").touch()
            (self.run / "release-capture").touch()
            (self.run / "release-stop").touch()
        count = int(self.decoder_count.read_text()) if self.decoder_count.exists() else 1
        for index in range(2, count + 1):
            (self.root / f"release-decoder-{index}").touch()

    def submit(self, command, **fields):
        self.sequence += 1
        self.send(self.sequence, command, **fields)
        return self.sequence

    def command(self, command, **fields):
        return self.wait_event("completed", seq=self.submit(command, **fields))

    def decoder(self):
        executable = self.root / "program-replacement-decoder"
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
            "    state = {'worker': os.getppid(), 'decoder': os.getpid(), 'descendant': child.pid}\n"
            "    (directory / f'decoder-{index}.json').write_text(json.dumps(state))\n"
            "    (directory / f'decoder-{index}.ready').touch()\n"
            "    while not (directory / f'release-decoder-{index}').exists(): time.sleep(0.005)\n"
            "    if (directory / f'fail-decoder-{index}').exists(): raise SystemExit(7)\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())\n"
            "if '-af' in sys.argv:\n"
            "    filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "    trim = re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters)\n"
            "    if trim:\n"
            "        start, end = map(int, trim.groups())\n"
            "        data = data[start * 4:end * 4]\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def start_replacement_owner(self, *, gate_capture=False, fault="no-hold", save=False):
        self.process = subprocess.Popen(
            [sys.executable, "-B", str(self.owner_cli), "--binary", str(self.binary),
             "--input", str(self.source), "--decode", "--decoder-binary", str(self.decoder()),
             "--frames", str(peer.FRAMES), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run),
             *(["--checkpoint-on-stop"] if save else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault,
                 "FFW_REPLACE_GATE_CAPTURE": "1" if gate_capture else "0"})
        ready = self.wait_event("ready")
        self.assertEqual((ready["state"], ready["entry"], ready["frame"]), ("paused", 1, 0))
        self.assertEqual(self.decoder_count.read_text(), "1")
        return self.owned_worker()

    def decoder_state(self, index):
        self.wait_path(self.root / f"decoder-{index}.ready")
        state = json.loads((self.root / f"decoder-{index}.json").read_text())
        self.assertEqual(state["worker"], self.owned_worker())
        return state

    def release_decoder(self, index):
        (self.root / f"release-decoder-{index}").touch()

    def assert_retired(self, state):
        self.assert_decoder_retired(state["decoder"])
        # The decoder sends SIGKILL to its owned process group before waiting
        # for the leader. A grandchild can still be completing that signal in
        # the kernel at receipt time; require observed death within a bound.
        path = Path(f"/proc/{state['descendant']}/stat")
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                if path.read_text().split(") ", 1)[1].split()[0] == "Z":
                    return
            except FileNotFoundError:
                try:
                    os.kill(state["descendant"], 0)
                except ProcessLookupError:
                    return
            time.sleep(0.005)
        self.fail(f"decoder descendant survived group retirement: {state['descendant']}")

    def captured_old_media(self):
        for member in peer.MEMBERS:
            directory = self.run / "attempt-0001"
            self.wait_path(directory / f"member-{member}.capture-held")
            path = Path((directory / f"member-{member}.capture-path").read_text())
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            wire_pcm = b"".join(bytes.fromhex(row["pcm_be16_hex"]) for row in rows)
            expected = b"".join(struct.pack(">h", sample)
                                for (sample,) in struct.iter_unpack("<h", self.pcm))
            self.assertEqual(wire_pcm, expected)
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START"])

    def wait_status(self, predicate):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            status = self.command("status")
            if predicate(status):
                return status
            time.sleep(0.005)
        self.fail(f"replacement status deadline; last status={status}")

    def stopped_old_media_waiting_acknowledgement(self):
        for member in peer.MEMBERS:
            directory = self.run / "attempt-0001"
            self.wait_path(directory / f"member-{member}.stop-held")
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            os.kill(int((directory / f"member-{member}.pid").read_text()), 0)
        self.assertFalse((self.run / "attempt-0002").exists())

    def ended(self, attempt):
        for index, record in enumerate(self.events):
            if record["event"] == "track_completed" and record.get("attempt") == attempt:
                for later in self.events[index + 1:]:
                    if later["event"] == "queue_ended":
                        return later
                return self.wait_event("queue_ended")
        self.wait_event("track_completed", attempt=attempt)
        return self.wait_event("queue_ended")

    def test_full_queue_switches_after_stop_plays_exact_pcm_and_retry_cannot_replace_later_media(self):
        worker = self.start_replacement_owner(gate_capture=True, save=True)
        for _ in range(31):
            self.command("enqueue", track=0)
        before = self.command("queue")["queue"]
        self.assertEqual((before["revision"], len(before["entries"])), (31, 32))
        self.command("play")
        program, samples = self.new_source("replacement.wav", frames=1703)
        request = {"path": str(program), "decode": True, "play": True}
        replacement = self.submit("replace_program", **request)
        prepared = self.decoder_state(2)
        self.assertEqual(self.command("queue")["queue"], before)
        self.assertEqual(self.command("status")["state"], "playing")
        # Actual old PCM continues after preparation has begun and while its
        # decoder is blocked. Only the final receiver report is withheld.
        (self.run / "release-old-media").touch()
        self.captured_old_media()
        self.release_decoder(2)
        self.stopped_old_media_waiting_acknowledgement()
        (self.run / "release-stop").touch()
        completed = self.terminal("completed", replacement)
        self.assertEqual((completed["effect"], completed["state"], completed["entry"],
                          completed["queue_revision"], completed["stop_confirmed"]),
                         ("program_replaced", "playing", 33, 32, True))
        self.assertEqual((completed["imported_tracks"], completed["imported_entries"]), ([1], [33]))
        self.assert_retired(prepared)
        self.assert_original_attempt_stopped()
        self.ended(2)
        self.assert_capture(2, samples)
        sources = self.command("sources")["sources"]
        self.assertEqual(sources["source_revision"], 2)
        self.assertEqual([row["tracks"] for row in sources["source_programs"]], [[0], [1]])

        self.command("clear_queue")
        copied = self.command("enqueue_program", source_program=1)
        self.assertEqual(copied["imported_entries"], [34])
        self.command("play")
        self.send(replacement, "replace_program", **request)
        replay = self.wait_event("completed", seq=replacement)
        self.assertEqual(replay, {**completed, "replayed": True})
        current = self.command("queue")
        self.assertEqual(current["queue"]["entries"], [{"entry": 34, "track": 0}])
        self.assertFalse((self.run / "imports" / "attempt-0002").exists())
        self.ended(3)
        self.assert_capture(3, self.pcm)
        previous = self.run
        saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["programs"], [[0], [1]])
        program.rename(self.root / "replacement-original-unavailable.wav")
        self.source.rename(self.root / "startup-original-unavailable.wav")

        self.restore_saving(previous)
        self.sequence = 0
        restored_worker = self.owned_worker()
        self.assertEqual(self.command("sources")["sources"], sources)
        self.command("clear_queue")
        self.command("enqueue_program", source_program=2)
        self.command("play")
        self.ended(1)
        self.assert_capture(1, samples)
        restored = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(restored_worker)
        self.assertEqual(restored["programs"], saved["programs"])
        self.assertEqual(restored["storage"], saved["storage"])

    def test_failed_cancelled_and_superseded_preparation_preserve_old_queue_and_later_intent(self):
        worker = self.start_replacement_owner(gate_capture=True)
        original = self.command("queue")["queue"]
        self.command("play")
        (self.run / "release-old-media").touch()
        self.captured_old_media()
        program, samples = self.new_source("replacement.wav", frames=1703)

        failed = self.submit("replace_program", path=str(program), decode=True, play=True)
        bad = self.decoder_state(2)
        (self.root / "fail-decoder-2").touch()
        self.release_decoder(2)
        rejection = self.terminal("rejected", failed)
        self.assertEqual(rejection["reason"], "decoder_exit")
        self.assert_retired(bad)
        self.assertEqual(self.command("queue")["queue"], original)
        self.assertEqual(self.command("status")["state"], "playing")

        cancelled = self.submit("replace_program", path=str(program), decode=True, play=True)
        cancelled_state = self.decoder_state(3)
        cancellation = self.command("cancel_import", import_seq=cancelled)
        self.assertEqual(cancellation["effect"], "source_import_cancelled")
        self.assertEqual(self.terminal("rejected", cancelled)["reason"], "source_import_cancelled")
        self.assert_retired(cancelled_state)
        self.assertEqual(self.command("queue")["queue"], original)
        self.assertEqual(self.command("status")["state"], "playing")
        self.captured_old_media()

        request = {"path": str(program), "decode": True, "play": True}
        superseded = self.submit("replace_program", **request)
        superseded_state = self.decoder_state(4)
        halt = self.submit("halt")
        self.wait_event("accepted", seq=halt)
        self.stopped_old_media_waiting_acknowledgement()
        (self.run / "release-stop").touch()
        halted = self.terminal("completed", halt)
        self.assertEqual((halted["state"], halted["frame"], halted["stop_confirmed"]),
                         ("paused", 0, True))
        rejection = self.terminal("rejected", superseded)
        self.assertEqual(rejection["reason"], "source_replacement_superseded")
        self.assert_retired(superseded_state)
        self.assert_original_attempt_stopped()
        self.release_decoder(4)
        self.wait_status(lambda status: status["source_import"] is None)
        self.assertEqual(self.command("queue")["queue"], original)
        self.send(superseded, "replace_program", **request)
        self.assertEqual(self.wait_event("rejected", seq=superseded), {**rejection, "replayed": True})
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertEqual(self.owned_worker(), worker)

        paused = self.command("replace_program", path=str(program))
        self.assertEqual((paused["effect"], paused["state"], paused["entry"], paused["frame"],
                          paused["queue_revision"], paused["stop_confirmed"]),
                         ("program_replaced", "paused", 2, 0, 1, True))
        self.assertFalse((self.run / "attempt-0002").exists())
        self.command("play")
        self.ended(2)
        self.assert_capture(2, samples)
        self.stop(self.sequence + 1)
        self.assert_decoder_retired(worker)

    def test_unconfirmed_old_stop_rejects_replacement_and_refuses_successor_and_checkpoint(self):
        worker = self.start_replacement_owner(fault="unconfirmed", save=True)
        self.command("play")
        self.held()
        program, _ = self.new_source("replacement.wav", frames=1703)
        request = {"path": str(program), "play": True}
        replacement = self.submit("replace_program", **request)
        rejected = self.terminal("rejected", replacement)
        self.assertEqual((rejected["reason"], rejected["stop_confirmed"]), ("stop_unconfirmed", False))
        failed = self.wait_event("failed")
        self.assertEqual((failed["reason"], failed["stop_confirmed"]), ("stop_unconfirmed", False))
        self.assertEqual(self.process.wait(timeout=5), 1, self.process.stderr.read().decode())
        self.assertFalse(any(record["event"] == "completed" and record.get("seq") == replacement
                             for record in self.events))
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse((self.run / "checkpoint.json").exists())
        for pid_file in (self.run / "attempt-0001").glob("*.pid"):
            self.assert_decoder_retired(int(pid_file.read_text()))
        self.assert_decoder_retired(worker)


if __name__ == "__session_replace_peer__":
    receiver(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()

