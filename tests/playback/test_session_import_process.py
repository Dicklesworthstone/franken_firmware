"""Import new local sources through the live session's real command pipe.

The owner and decoder run in subprocesses. Independent authenticated UDP peers
capture the selected PCM and verify its packet timeline; they implement the
process contract, not a Rust renderer or a physical speaker.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import struct
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture
from test_session_group_process import scaled


FFMPEG = shutil.which("ffmpeg")


def receiver(argv):
    """Hold the first complete capture until the test releases queue advance.

    All original samples have already been authenticated and written before
    this gate. Only the final capture report is delayed, keeping the attempt
    active while the owner imports its successor without a timing estimate.
    """
    _mode, *flags = argv
    options = dict(zip(flags[::2], flags[1::2]))
    directory = Path(options["--output"]).parent
    member = int(options["--peer-id"])
    emit = fixture.emit

    def gated_emit(name, **fields):
        if directory.name == "attempt-0001" and name == "capture_state":
            (directory / f"member-{member}.capture-held").touch()
            deadline = time.monotonic() + 10
            while not (directory.parent / "release-capture").exists():
                assert time.monotonic() < deadline, "capture release deadline"
                time.sleep(0.005)
        emit(name, **fields)

    fixture.emit = gated_emit
    try:
        fixture.receiver(argv)
    finally:
        fixture.emit = emit


class SessionImportProcessTests(unittest.TestCase):
    # Method composition shares the independent process harness without making
    # discovery collect its existing test cases a second time.
    setUp = fixture.SessionProcessTests.setUp
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    start = fixture.SessionProcessTests.start
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    held = fixture.SessionProcessTests.held
    stop = fixture.SessionProcessTests.stop
    assert_capture = fixture.SessionProcessTests.assert_capture

    def new_source(self, name="new local source.wav", frames=1703):
        path = self.root / name
        pcm = b"".join(struct.pack("<hh", (index * 977 + 357) % 65536 - 32768,
                                   32767 - (index * 353 + 357) % 65536)
                       for index in range(frames))
        self.write_wave(path, pcm)
        return path, pcm

    def encoded_source(self, frames=1703):
        source, pcm = self.new_source(frames=frames)
        path = self.root / "new local source.flac"
        encoded = subprocess.run(
            [FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
             "-i", str(source), "-c:a", "flac", "-threads", "1", str(path)],
            capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        return path, pcm

    def queue(self, seq):
        self.send(seq, "queue")
        return self.wait_event("completed", seq=seq)

    def original_queue(self):
        return {"revision": 0, "current_entry": 1,
                "entries": [{"entry": 1, "track": 0}]}

    def assert_imported(self, record, *, state="paused", frame=0):
        self.assertEqual((record["command"], record["effect"], record["imported_track"],
                          record["affected_entry"]), ("import", "source_imported", 1, 2))
        self.assertEqual((record["state"], record["entry"], record["track"], record["frame"]),
                         (state, 1, 0, frame))
        self.assertEqual(record["queue_revision"], 1)

    def controlled_decoder(self):
        """A real decoder child that admits startup, then holds imported WAVs."""
        self.decoder_count = self.root / "decoder-count"
        self.decoder_started = self.root / "import-decoder-started"
        self.decoder_release = self.root / "release-decoder"
        binary = self.root / "controlled-decoder"
        binary.write_text(
            f"#!{sys.executable}\n"
            "import os, re, sys, time, wave\nfrom pathlib import Path\n"
            f"counter = Path({str(self.decoder_count)!r})\n"
            "index = int(counter.read_text()) + 1 if counter.exists() else 1\n"
            "counter.write_text(str(index))\n"
            "if index > 1:\n"
            f"    Path({str(self.decoder_started)!r}).write_text(str(os.getpid()))\n"
            f"    while not Path({str(self.decoder_release)!r}).exists(): time.sleep(0.005)\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n",
            encoding="utf-8")
        binary.chmod(0o700)
        return binary

    def start_with_decoder(self, *, fault="", gate_capture=False):
        decoder = self.controlled_decoder()
        if gate_capture:
            self.binary.write_text(
                f"#!{sys.executable}\nimport runpy\n"
                f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__session_import_peer__')\n")
        self.process = subprocess.Popen(
            [sys.executable, str(fixture.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), "--decode", "--decoder-binary", str(decoder),
             "--frames", str(fixture.FRAMES), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        self.assertEqual(self.wait_event("ready")["state"], "paused")
        self.assertEqual(self.decoder_count.read_text(), "1")

    def wait_path(self, path, *, nonempty=False):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if path.exists() and (not nonempty or path.stat().st_size):
                return
            self.assertIsNone(self.process.poll(), "owner exited before the process gate")
            time.sleep(0.005)
        self.fail(f"process gate deadline for {path.name}; events={self.events}")

    def wait_decoder(self):
        self.wait_path(self.decoder_started, nonempty=True)
        self.assertEqual(self.decoder_count.read_text(), "2")
        return int(self.decoder_started.read_text())

    def assert_decoder_retired(self, pid):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.005)
        self.fail("import decoder survived confirmed owner shutdown")

    def assert_original_attempt_stopped(self):
        for member in fixture.MEMBERS:
            directory = self.run / "attempt-0001"
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            with self.assertRaises(ProcessLookupError):
                os.kill(int((directory / f"member-{member}.pid").read_text()), 0)
        self.assertFalse((self.run / "attempt-0001/audio").exists())

    def test_raw_import_keeps_cursor_and_frozen_sources_and_retries_once(self):
        imported_path, imported_pcm = self.new_source()
        self.start(fault="no-hold")
        original_snapshot = self.run / "source-000.wav"
        original_hash = hashlib.sha256(original_snapshot.read_bytes()).hexdigest()
        self.send(1, "seek", frame=777)
        self.assertEqual(self.wait_event("completed", seq=1)["frame"], 777)
        command = {"path": str(imported_path), "start_frame": 37, "frames": 513, "after": 1}
        self.send(2, "import", **command)
        added = self.wait_event("completed", seq=2)
        self.assert_imported(added, frame=777)
        self.send(2, "import", **command)
        self.assertEqual(self.wait_event("completed", seq=2), {**added, "replayed": True})
        current = self.queue(3)
        self.assertEqual(current["sources"], 2)
        self.assertEqual(current["queue"], {
            "revision": 1, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 1}]})
        self.assertEqual(current["frame"], 777)
        self.assertEqual(hashlib.sha256(original_snapshot.read_bytes()).hexdigest(), original_hash)
        self.assertFalse(list(self.run.glob("attempt-*")))

        # Neither replacing an earlier source nor changing the imported path
        # after admission can replace the bytes in the running session.
        self.write_wave(self.source, b"\0" * len(self.pcm))
        self.write_wave(imported_path, b"\0" * len(imported_pcm))
        self.send(4, "play")
        self.wait_event("completed", seq=4)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm[777 * 4:])
        self.assert_capture(2, imported_pcm[37 * 4:(37 + 513) * 4])
        self.assertEqual([(row["entry"], row["track"]) for row in self.events
                          if row["event"] == "started"], [(1, 0), (2, 1)])
        self.assertNotIn(str(imported_path), json.dumps(self.events))
        self.stop(5)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for real FLAC import")
    def test_encoded_import_plays_exact_excerpt_after_original_file_is_replaced(self):
        imported_path, imported_pcm = self.encoded_source()
        self.start(fault="no-hold")
        command = {"path": str(imported_path), "start_frame": 29, "frames": 510,
                   "decode": True}
        self.send(1, "import", **command)
        added = self.wait_event("completed", seq=1)
        self.assert_imported(added)
        imported_path.write_bytes(b"this is no longer a media file")
        # Replay must not reopen the path or invoke a decoder again.
        self.send(1, "import", **command)
        self.assertEqual(self.wait_event("completed", seq=1), {**added, "replayed": True})
        self.send(2, "select", entry=added["affected_entry"])
        self.assertEqual(self.wait_event("completed", seq=2)["track"], 1)
        self.send(3, "play")
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended")
        self.assert_capture(1, imported_pcm[29 * 4:(29 + 510) * 4])
        self.assertEqual(self.queue(4)["sources"], 2)
        self.assertNotIn(str(imported_path), json.dumps(self.events))
        self.stop(5)

    def test_failed_import_preserves_inventory_and_next_import_can_play(self):
        imported_path, imported_pcm = self.new_source()
        self.start(fault="no-hold")
        before = self.queue(1)
        bad = {"path": str(self.root / "missing private source.wav"), "frames": 257}
        self.send(2, "import", **bad)
        rejected = self.wait_event("rejected", seq=2)
        self.assertEqual(rejected["reason"], "source_unavailable")
        self.assertNotIn(str(self.root), json.dumps(rejected))
        self.send(2, "import", **bad)
        self.assertEqual(self.wait_event("rejected", seq=2), {**rejected, "replayed": True})
        after = self.queue(3)
        self.assertEqual((after["sources"], after["queue"], after["entry"], after["frame"]),
                         (before["sources"], before["queue"], before["entry"], before["frame"]))
        self.assertFalse(list(self.run.glob("attempt-*")))

        self.send(4, "import", path=str(imported_path), frames=257)
        added = self.wait_event("completed", seq=4)
        self.assert_imported(added)
        self.assertEqual(self.queue(5)["sources"], 2)
        self.send(6, "select", entry=added["affected_entry"])
        self.wait_event("completed", seq=6)
        self.send(7, "play")
        self.wait_event("completed", seq=7)
        self.wait_event("queue_ended")
        self.assert_capture(1, imported_pcm[:257 * 4])
        self.stop(8)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for real decoder failure")
    def test_short_decoded_source_cannot_publish_partial_inventory(self):
        imported_path, _ = self.encoded_source(frames=200)
        self.start(fault="no-hold")
        self.send(1, "import", path=str(imported_path), frames=201, decode=True)
        rejected = self.wait_event("rejected", seq=1)
        self.assertEqual(rejected["reason"], "output_short")
        self.assertNotIn(str(imported_path), json.dumps(rejected))
        after = self.queue(2)
        self.assertEqual((after["sources"], after["queue"], after["state"], after["frame"]),
                         (1, self.original_queue(), "paused", 0))
        # An incomplete candidate must not poison the already admitted source.
        self.send(3, "play")
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.stop(4)

    def test_ended_import_preserves_current_entry_until_explicit_selection(self):
        imported_path, imported_pcm = self.new_source()
        self.start(fault="no-hold")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.wait_event("queue_ended")
        self.send(2, "import", path=str(imported_path), frames=513, after=1)
        self.assert_imported(self.wait_event("completed", seq=2),
                             state="ended", frame=fixture.FRAMES)
        self.assertFalse((self.run / "attempt-0002").exists())
        current = self.queue(3)
        self.assertEqual((current["sources"], current["state"], current["entry"], current["frame"]),
                         (2, "ended", 1, fixture.FRAMES))
        self.send(4, "next")
        selected = self.wait_event("completed", seq=4)
        self.assertEqual((selected["state"], selected["entry"], selected["frame"]),
                         ("paused", 2, 0))
        self.send(5, "play")
        self.wait_event("completed", seq=5)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        self.assert_capture(2, imported_pcm[:513 * 4])
        self.stop(6)

    def test_active_import_preserves_audio_and_naturally_advances_to_new_source(self):
        imported_path, imported_pcm = self.new_source()
        self.start_with_decoder(fault="no-hold", gate_capture=True)
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        for member in fixture.MEMBERS:
            self.wait_path(self.run / "attempt-0001" / f"member-{member}.capture-held")
        command = {"path": str(imported_path), "start_frame": 37, "frames": 513, "decode": True}
        self.send(2, "import", **command)
        accepted = self.wait_event("accepted", seq=2)
        self.wait_decoder()
        self.send(3, "status")
        status = self.wait_event("completed", seq=3)
        self.assertEqual((status["state"], status["entry"], status["frame"]),
                         ("playing", 1, None))
        self.send(2, "import", **command)
        self.assertEqual(self.wait_event("accepted", seq=2), {**accepted, "replayed": True})
        self.send(4, "import", path=str(self.source), frames=257)
        self.assertEqual(self.wait_event("rejected", seq=4)["reason"], "source_import_busy")
        unchanged = self.queue(5)
        self.assertEqual((unchanged["sources"], unchanged["queue"], unchanged["state"]),
                         (1, self.original_queue(), "playing"))
        self.send(6, "result", result_seq=2)
        pending = self.wait_event("completed", seq=6)["result"]
        self.assertEqual((pending["event"], pending["command"], pending["seq"]),
                         ("accepted", "import", 2))
        self.assertEqual(self.decoder_count.read_text(), "2")
        self.assertFalse((self.run / "attempt-0002").exists())

        # The controlled child starts only after the input snapshot is frozen.
        self.write_wave(imported_path, b"\0" * len(imported_pcm))
        self.decoder_release.touch()
        self.assert_imported(self.wait_event("completed", seq=2), state="playing", frame=None)
        self.assertFalse((self.run / "attempt-0002").exists())
        (self.run / "release-capture").touch()
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm)
        self.assert_capture(2, imported_pcm[37 * 4:(37 + 513) * 4])
        self.assertEqual([(row["entry"], row["track"]) for row in self.events
                          if row["event"] == "started"], [(1, 0), (2, 1)])
        for member in fixture.MEMBERS:
            self.assertEqual((self.run / "attempt-0001" / f"member-{member}.commands")
                             .read_text().splitlines(), ["KEY", "START", "END"])
        self.stop(7)

    def test_pause_and_mix_proceed_while_import_decoder_is_stalled(self):
        imported_path, imported_pcm = self.new_source()
        self.start_with_decoder()
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "import", path=str(imported_path), frames=257, decode=True)
        self.wait_event("accepted", seq=2)
        self.wait_decoder()
        self.send(3, "pause")
        paused = self.wait_event("completed", seq=3)
        self.assertEqual((paused["frame"], paused["stop_confirmed"]), (256, True))
        self.send(4, "mix", ramp_frames=32, master={"gain_percent": 50})
        self.assertEqual(self.wait_event("completed", seq=4)["effect"], "stored_for_next_start")
        self.send(5, "status")
        status = self.wait_event("completed", seq=5)
        self.assertEqual((status["state"], status["frame"], status["mix"]["master"]["gain_percent"]),
                         ("paused", 256, 50))
        self.assertEqual(self.queue(6)["sources"], 1)
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                             for row in self.events))
        self.decoder_release.touch()
        self.assert_imported(self.wait_event("completed", seq=2), frame=256)
        self.send(7, "resume")
        self.wait_event("completed", seq=7)
        self.wait_event("queue_ended")
        self.assert_capture(2, scaled(self.pcm[256 * 4:], master=50))
        self.assert_capture(3, scaled(imported_pcm[:257 * 4], master=50))
        self.assert_original_attempt_stopped()
        self.stop(8)

    def test_removed_insertion_target_rejects_completed_preparation_without_publication(self):
        imported_path, _ = self.new_source()
        self.start_with_decoder(fault="no-hold")
        self.send(1, "enqueue", track=0)
        target = self.wait_event("completed", seq=1)["affected_entry"]
        self.send(2, "import", path=str(imported_path), frames=257, decode=True, after=target)
        self.wait_event("accepted", seq=2)
        self.wait_decoder()
        self.send(3, "remove", entry=target)
        self.wait_event("completed", seq=3)
        self.decoder_release.touch()
        self.assertEqual(self.wait_event("rejected", seq=2)["reason"], "unknown_queue_entry")
        after = self.queue(4)
        self.assertEqual((after["sources"], after["entry"], after["frame"]), (1, 1, 0))
        self.assertEqual(after["queue"], {"revision": 2, "current_entry": 1,
                                          "entries": [{"entry": 1, "track": 0}]})
        self.send(5, "import", path=str(imported_path), frames=257)
        completed = self.wait_event("completed", seq=5)
        self.assertEqual((completed["imported_track"], completed["affected_entry"]), (1, 3))
        self.assertEqual(self.queue(6)["sources"], 2)
        self.stop(7)

    def cancel_pending_import(self, action):
        imported_path, _ = self.new_source()
        self.start_with_decoder()
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "import", path=str(imported_path), frames=257, decode=True)
        self.wait_event("accepted", seq=2)
        decoder_pid = self.wait_decoder()
        if action == "stop":
            self.send(3, "stop")
        elif action == "eof":
            self.process.stdin.close()
        else:
            self.process.send_signal(signal.SIGTERM)
        rejected = self.wait_event("rejected", seq=2)
        self.assertEqual((rejected["reason"], rejected["stop_confirmed"]),
                         ("session_stopped", True))
        if action == "stop":
            self.assertTrue(self.wait_event("completed", seq=3)["stop_confirmed"])
        self.assertTrue(self.wait_event("stopped")["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=10), 143 if action == "signal" else 0)
        self.assert_decoder_retired(decoder_pid)
        self.assert_original_attempt_stopped()
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                             for row in self.events))

    def test_stop_rejects_pending_import_and_reaps_decoder_after_confirmed_stop(self):
        self.cancel_pending_import("stop")

    def test_command_eof_rejects_pending_import_and_reaps_decoder_after_confirmed_stop(self):
        self.cancel_pending_import("eof")

    def test_sigterm_rejects_pending_import_and_reaps_decoder_after_confirmed_stop(self):
        self.cancel_pending_import("signal")


if __name__ == "__session_import_peer__":
    receiver(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
