"""The shipped controller drives a real album owner and independent UDP peers.

These are host process-contract and sample checks. They do not qualify a Rust
renderer, hardware output, or a physical playback clock.
"""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
from session_client import RemoteError, SessionClient
import test_session_process as process_fixture
from test_session_group_process import scaled
import test_wave_group as receiver_fixture


class AlbumServiceProcessTests(unittest.TestCase):
    write_wave = staticmethod(process_fixture.SessionProcessTests.write_wave)
    retire = process_fixture.SessionProcessTests.retire

    def setUp(self):
        process_fixture.SessionProcessTests.setUp(self)
        self.binary.write_text(f"#!{sys.executable}\nimport runpy\n"
                               f"runpy.run_path({str(Path(receiver_fixture.__file__).resolve())!r}, "
                               "run_name='__receiver__')\n")
        self.pcm = self.pcm[:257 * 4]
        self.write_wave(self.source, self.pcm)
        self.manifest = self.root / "album.json"
        self.manifest.write_text(json.dumps({
            "schema": "ffw.program-playlist.v1",
            "tracks": [{"path": self.source.name}] * 40}))
        self.service_stderr = None

    def context(self, message):
        if (self.process is not None and self.process.poll() is not None
                and self.service_stderr is None):
            self.service_stderr = self.process.stderr.read().decode()
        return f"{message}; service_exit={self.process.poll()}; stderr={self.service_stderr or ''}"

    def start_service(self, *, restore=None, checkpoint=False):
        source = (["--album", str(self.manifest), "--room-catalog", str(self.catalog),
                   "--group", "selected"] if restore is None else ["--restore-album", str(restore)])
        self.process = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts/playback/session_server.py"),
             "--binary", str(self.binary), *source,
             "--output-dir", str(self.run), "--lease-seconds", "60",
             *(["--checkpoint-on-stop"] if checkpoint else [])],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        deadline, incoming = time.monotonic() + 15, bytearray()
        while b"\n" not in incoming:
            remaining = deadline - time.monotonic()
            self.assertGreater(remaining, 0, self.context("service readiness deadline"))
            self.assertTrue(select.select([self.process.stdout], [], [], remaining)[0],
                            self.context("service readiness deadline"))
            data = os.read(self.process.stdout.fileno(), 8192)
            self.assertTrue(data, self.context("service ended before readiness"))
            incoming.extend(data)
        line, _, extra = incoming.partition(b"\n")
        self.assertEqual(extra, b"")
        ready = json.loads(line)
        self.assertEqual((ready["schema"], ready["event"]),
                         ("ffw.session-control.v1", "service_ready"))
        self.incarnation, self.socket_path = ready["session"], ready["socket"]

    def controller(self):
        return SessionClient(self.socket_path, expected_session=self.incarnation, timeout=15)

    def ended(self, controller):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            state = controller.state()
            if state["state"] == "ended":
                return state
            self.assertIn(state["state"], {"starting", "playing"}, state)
            time.sleep(0.01)
        self.fail(self.context("album completion deadline"))

    def capture(self, attempt, pcm):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        receipt = json.loads((directory / "session.json").read_bytes())
        self.assertEqual(receipt["frames"], len(pcm) // 4)
        for member in (19, 701):
            expected = scaled(pcm, master=50, muted=member == 701)
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as audio:
                self.assertEqual(audio.getparams()[:4], (2, 2, 48_000, len(pcm) // 4))
                self.assertEqual(audio.readframes(len(pcm) // 4 + 1), expected)
        self.assertFalse((directory.parent / "segment-0001").exists())
        return receipt

    def test_same_owner_navigates_long_inventory_and_replays_pinned_album_samples(self):
        self.start_service()
        with self.controller() as controller:
            initial = controller.state()
            self.assertEqual((initial["mode"], initial["state"], initial["sequence"]),
                             ("album", "paused", 0))
            catalog = controller.catalog()
            self.assertEqual({room["id"] for room in catalog["rooms"]}, {19, 701})
            self.assertEqual(catalog["groups"][0]["id"], "selected")
            self.assertIn("group", initial["capabilities"])
            programs = controller.programs()
            self.assertEqual(programs["mode"], "album")
            self.assertEqual(len(programs["programs"]), 40)
            self.assertEqual(programs["programs"][-1]["queue_end_frame"], 40 * 257)
            following = controller.next_program(queue_revision=programs["queue_revision"])
            self.assertEqual((following["event"], following["program"], following["program_frame"]),
                             ("completed", 2, 0))
            previous = controller.previous_program(queue_revision=following["queue_revision"])
            self.assertEqual(previous["program"], 1)
            selected = controller.select_program(39, queue_revision=previous["queue_revision"])
            self.assertEqual((selected["program"], selected["program_frame"]), (39, 0))
            seek = controller.seek_program(39, 11, queue_revision=selected["queue_revision"])
            self.assertEqual((seek["program"], seek["program_frame"], seek["queue_frame"]),
                             (39, 11, 38 * 257 + 11))
            pause = controller.command({"command": "pause"})
            self.assertTrue(pause["stop_confirmed"])
            self.assertEqual(pause["program_frame"], 11)
            stored = controller.command({"command": "mix", "ramp_frames": 32,
                                         "master": {"gain_percent": 50},
                                         "members": {"701": {"muted": True}}})
            self.assertEqual(stored["effect"], "stored_for_next_start")
            self.assertFalse((self.run / "attempt-0001").exists())

            # All original files are already pinned. Later plays and seeks
            # must use those admitted samples even if the original changes.
            self.write_wave(self.source, bytes(len(self.pcm)))
            played = controller.command({"command": "play"})
            self.assertEqual((played["event"], played["attempt"]), ("completed", 1))
            ended = self.ended(controller)
            self.assertEqual((ended["program"], ended["program_frame"], ended["done"]),
                             (40, 257, False))
            self.capture(1, self.pcm[11 * 4:] + self.pcm)
            halted = controller.halt()
            self.assertEqual((halted["state"], halted["program"], halted["program_frame"]),
                             ("paused", 40, 0))
            self.assertTrue(halted["stop_confirmed"])
            self.assertEqual(controller.state()["mix"]["master"]["gain_percent"], 50)
            resumed = controller.command({"command": "resume"})
            self.assertEqual((resumed["event"], resumed["attempt"]), ("completed", 2))
            self.ended(controller)
            self.capture(2, self.pcm)

        self.assertIsNone(self.process.poll())
        with self.controller() as reconnected:
            original = reconnected.result(seek["seq"])
            self.assertEqual((original["command"], original["program_frame"]), ("seek_program", 11))
            replay = reconnected.seek_program(39, 11, queue_revision=selected["queue_revision"],
                                              seq=seek["seq"])
            self.assertTrue(replay["replayed"])
            self.assertEqual((reconnected.state()["program"], reconnected.state()["attempt"]), (40, 2))
            stopped = reconnected.command({"command": "stop"})
            self.assertEqual(stopped["event"], "completed")
            self.assertTrue(stopped["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 0, self.context("service stop"))
        self.assertFalse((self.run / "attempt-0003").exists())

    def test_restored_service_has_fresh_authority_and_keeps_album_cursor_and_room_intent(self):
        self.start_service(checkpoint=True)
        with self.controller() as controller:
            selected = controller.seek_program(39, 11)
            self.assertEqual(selected["program"], 39)
            controller.command({"command": "mix", "ramp_frames": 32,
                                "master": {"gain_percent": 50},
                                "members": {"701": {"muted": True}}})
            old_state = controller.state()
            old_identity = self.incarnation
            controller.command({"command": "stop"})
        self.assertEqual(self.process.wait(timeout=5), 0, self.context("service checkpoint"))
        self.assertTrue((self.run / "checkpoint.json").is_file())
        self.retire()
        saved, self.run = self.run, self.root / "restored-service"
        self.service_stderr = None
        self.source.rename(self.root / "original-moved.wav")
        self.catalog.rename(self.root / "catalog-moved.json")
        self.manifest.rename(self.root / "manifest-moved.json")
        self.start_service(restore=saved, checkpoint=True)
        self.assertNotEqual(self.incarnation, old_identity)
        stale = SessionClient(self.socket_path, expected_session=old_identity, timeout=3)
        try:
            with self.assertRaisesRegex(ValueError, "session_mismatch"):
                stale.state()
        finally:
            stale.close()
        with self.controller() as restored:
            state = restored.state()
            self.assertEqual((state["mode"], state["state"], state["sequence"], state["attempt"]),
                             ("album", "paused", 0, 0))
            self.assertEqual((state["program"], state["program_frame"]), (39, 11))
            self.assertEqual(state["mix"], old_state["mix"])
            self.assertEqual(state["group"], old_state["group"])
            self.assertEqual(len(restored.programs()["programs"]), 40)
            self.assertFalse((self.run / "attempt-0001").exists())
            with self.assertRaisesRegex(RemoteError, "result_unavailable"):
                restored.result(selected["seq"])
            played = restored.command({"command": "resume"})
            self.assertEqual((played["event"], played["attempt"]), ("completed", 1))
            self.ended(restored)
            self.capture(1, self.pcm[11 * 4:] + self.pcm)
            restored.command({"command": "stop"})
        self.assertEqual(self.process.wait(timeout=5), 0, self.context("restored service stop"))
        self.assertTrue((self.run / "checkpoint.json").is_file())


if __name__ == "__main__":
    unittest.main()
