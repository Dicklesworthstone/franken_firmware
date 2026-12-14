"""Interactive albums stop real independent peers before any replacement.

The inherited peer holds at an authenticated packet boundary and reports its
own stopped prefix. These host tests use real pipes and UDP, with no mocked
scheduler, transport, or renderer result; they do not qualify hardware output.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture


class AlbumProcessTests(unittest.TestCase):
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    stop = fixture.SessionProcessTests.stop

    def setUp(self):
        fixture.SessionProcessTests.setUp(self)
        self.first_frames = 333
        self.first = self.root / "first.wav"
        self.write_wave(self.first, self.pcm[:self.first_frames * 4])
        self.album_pcm = self.pcm[:self.first_frames * 4] + self.pcm
        self.manifest = self.root / "album.json"
        self.manifest.write_text(json.dumps({
            "schema": "ffw.program-playlist.v1",
            "tracks": [{"path": self.first.name}, {"path": self.source.name}]}))

    def start(self, *, fault=""):
        self.process = subprocess.Popen(
            [sys.executable, str(fixture.SESSION), "--binary", str(self.binary),
             "--album", str(self.manifest), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault}, cwd=ROOT)
        ready = self.wait_event("ready")
        self.assertEqual((ready["mode"], ready["state"], ready["queue_frames"]),
                         ("album", "paused", len(self.album_pcm) // 4))
        return ready

    def window(self, attempt):
        return self.run / f"attempt-{attempt:04}" / "segment-0000"

    def held(self):
        markers = [self.window(1) / f"member-{member}.held" for member in fixture.MEMBERS]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not all(path.exists() for path in markers):
            time.sleep(0.005)
        self.assertTrue(all(path.exists() for path in markers), "independent peers did not hold")

    def assert_retired(self):
        directory = self.window(1)
        for member in fixture.MEMBERS:
            self.assertTrue((directory / f"member-{member}.stop-received").exists())
            with self.assertRaises(ProcessLookupError):
                os.kill(int((directory / f"member-{member}.pid").read_text()), 0)

    def assert_capture(self, attempt, expected):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        receipt = json.loads((directory / "session.json").read_bytes())
        self.assertEqual(receipt["frames"], len(expected) // 4)
        self.assertEqual(set(receipt["members"]), {f"member-{member}" for member in fixture.MEMBERS})
        for member in fixture.MEMBERS:
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as audio:
                self.assertEqual(audio.getparams()[:4], (2, 2, 48_000, len(expected) // 4))
                self.assertEqual(audio.readframes(len(expected) // 4 + 1), expected)

    def test_exact_pause_and_resume_keep_the_admitted_cross_song_samples(self):
        self.start()
        self.send(1, "play")
        first = self.wait_event("started", attempt=1)
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "pause")
        paused = self.wait_event("completed", seq=2)
        self.assertEqual((paused["state"], paused["program"], paused["program_frame"],
                          paused["queue_frame"], paused["resume_available"]),
                         ("paused", 1, 256, 256, True))
        self.assertTrue(paused["stop_confirmed"])
        self.assert_retired()
        self.write_wave(self.source, bytes(len(self.pcm)))
        self.write_wave(self.first, bytes(self.first_frames * 4))
        self.catalog.write_text("{}")
        self.send(3, "resume")
        resumed = self.wait_event("started", attempt=2)
        self.assertEqual(resumed["queue_start_frame"], 256)
        self.assertNotEqual(first["stream_id"], resumed["stream_id"])
        self.assertNotEqual(first["anchor_ns"], resumed["anchor_ns"])
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended", attempt=2)
        self.assert_capture(2, self.album_pcm[256 * 4:])
        for member in fixture.MEMBERS:
            before = json.loads((self.window(1) / f"member-{member}.identity.json").read_bytes())
            after = json.loads((self.window(2) / f"member-{member}.identity.json").read_bytes())
            self.assertNotEqual(before["key_sha256"], after["key_sha256"])
        self.assertFalse((self.run / "attempt-0001/audio").exists())
        self.assertFalse((self.run / "attempt-0002/segment-0001").exists())
        self.stop(4)

    def test_divergent_room_positions_require_explicit_song_seek_before_resume(self):
        self.start(fault="divergent")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "pause")
        paused = self.wait_event("completed", seq=2)
        self.assertIsNone(paused["queue_frame"])
        self.assertIsNone(paused["program_frame"])
        self.assertFalse(paused["resume_available"])
        self.assertTrue(paused["stop_confirmed"])
        self.send(3, "resume")
        self.assertEqual(self.wait_event("rejected", seq=3)["reason"], "resume_position_unknown")
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(4, "seek_program", program=2, frame=777)
        selected = self.wait_event("completed", seq=4)
        self.assertEqual((selected["program"], selected["program_frame"], selected["queue_frame"]),
                         (2, 777, self.first_frames + 777))
        self.send(5, "resume")
        started = self.wait_event("started", attempt=2)
        self.assertEqual(started["queue_start_frame"], self.first_frames + 777)
        self.wait_event("queue_ended", attempt=2)
        self.assert_retired()
        self.assert_capture(2, self.pcm[777 * 4:])
        self.stop(6)

    def test_unconfirmed_stop_ends_owner_without_starting_a_successor(self):
        self.start(fault="unconfirmed")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "seek_program", program=2, frame=1000)
        failed = self.wait_event("failed", timeout=12)
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "attempt-0002").exists())
        for pid in (self.run / "attempt-0001").rglob("*.pid"):
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)


if __name__ == "__main__":
    unittest.main()
