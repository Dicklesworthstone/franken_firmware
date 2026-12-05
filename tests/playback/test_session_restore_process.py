"""Resume a verified checkpoint through the shipped owner and independent peers."""
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_checkpoint as checkpoint
from session_client import SessionClient
from session_mix import SessionMix
from session_queue import PlaybackQueue
from mix import SCHEMA as MIX_SCHEMA
from wave_source import read_wave
import test_session_process as peer


class RestoreProcessTests(unittest.TestCase):
    setUp = peer.SessionProcessTests.setUp
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    stop = peer.SessionProcessTests.stop

    def make_checkpoint(self, frame):
        old = self.root / "old-run"
        old.mkdir(mode=0o700)
        old_source, old_catalog = old / "frozen.wav", old / "rooms.json"
        old_source.write_bytes(self.source.read_bytes())
        old_catalog.write_bytes(self.catalog.read_bytes())
        old_source.chmod(0o400)
        old_catalog.chmod(0o400)
        queue = PlaybackQueue(1)
        for edit in ({"command": "enqueue", "track": 0}, {"command": "select", "entry": 2},
                     {"command": "enqueue", "track": 0}, {"command": "remove", "entry": 3}):
            queue.commit(queue.prepare(edit))
        mixer = SessionMix(peer.MEMBERS, {"schema": MIX_SCHEMA})
        mixer.update(mixer.normalize({"ramp_frames": 1, "members": {"701": {"muted": True}}}))
        clips = self.pcm[32 * 4:]
        sha = lambda data: hashlib.sha256(data).hexdigest()
        clip = read_wave(old_source, start_frame=32, frame_count=len(clips) // 4)
        state = {"schema": checkpoint.SCHEMA, "frame": frame,
                 "tracks": [{"path": "frozen.wav", "start_frame": 32, "frames": clip.frames,
                             "source_sha256": sha(old_source.read_bytes()), "pcm_sha256": clip.sha256}],
                 "queue": queue.export_state(), "mix": mixer.export_state(),
                 "selection": {"members": None, "profiles": None, "group_id": "selected",
                               "catalog": {"path": "rooms.json", "sha256": sha(old_catalog.read_bytes())}},
                 "storage": {"source_bytes": old_source.stat().st_size, "canonical_bytes": 0},
                 "history": {"exit_code": 1, "last_failure": {"attempt": 1, "phase": "playback",
                             "failure_kind": "transport_failed"}, "failure_count": 1}}
        checkpoint.save_checkpoint(old, state)
        return old

    def launch(self, old):
        self.process = subprocess.Popen([sys.executable, str(peer.SESSION),
                                        "--binary", str(self.binary), "--restore-session", str(old),
                                        "--output-dir", str(self.run)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})

    def test_restored_group_renders_exact_cursor_and_retained_room_mix(self):
        old = self.make_checkpoint(416)
        self.source.write_bytes(b"original replaced")
        self.catalog.write_bytes(b"original replaced")
        self.launch(old)
        ready = self.wait_event("ready")
        self.assertEqual((ready["state"], ready["frame"], ready["entry"], ready["group_id"]),
                         ("paused", 416, 2, "selected"))
        self.assertFalse((self.run / "attempt-0001").exists())
        self.send(1, "resume")
        self.wait_event("queue_ended")
        expected = self.pcm[(32 + 416) * 4:]
        for member in peer.MEMBERS:
            with wave.open(str(self.run / "attempt-0001/audio" / f"member-{member}.wav"), "rb") as capture:
                self.assertEqual(capture.readframes(peer.FRAMES), expected if member == 19 else bytes(len(expected)))
        self.send(2, "enqueue", track=0)
        self.assertEqual(self.wait_event("completed", seq=2)["affected_entry"], 4)
        self.stop(3)

    def test_unknown_cursor_survives_and_old_receipts_are_unavailable(self):
        self.launch(self.make_checkpoint(None))
        self.assertIsNone(self.wait_event("ready")["frame"])
        self.send(1, "resume")
        self.assertEqual(self.wait_event("rejected", seq=1)["reason"], "resume_position_unknown")
        self.send(2, "result", result_seq=41)
        self.assertEqual(self.wait_event("rejected", seq=2)["reason"], "result_unavailable")
        self.send(3, "status")
        status = self.wait_event("completed", seq=3)
        self.assertEqual(status["failure_count"], 1)
        self.assertEqual(status["attempt"], 0)
        self.stop(4)

    def test_corrupt_source_prevents_process_startup(self):
        old = self.make_checkpoint(0)
        frozen = old / "frozen.wav"
        frozen.chmod(0o600)
        frozen.write_bytes(b"corrupt")
        self.launch(old)
        stdout, stderr = self.process.communicate(timeout=5)
        self.assertEqual(self.process.returncode, 1)
        self.assertEqual(stdout, b"")
        self.assertIn(b"artifact_digest_mismatch", stderr)
        self.assertFalse(self.run.exists())

    def start_saving(self, fault):
        self.process = subprocess.Popen(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run), "--checkpoint-on-stop"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        self.wait_event("ready")

    def test_stop_publishes_imports_and_reopens_without_original_media(self):
        self.start_saving("no-hold")
        self.send(1, "import", path=str(self.source), frames=2048, start_frame=101)
        imported = self.wait_event("completed", seq=1)
        self.send(2, "select", entry=imported["affected_entry"])
        self.wait_event("completed", seq=2)
        self.send(3, "seek", frame=17)
        self.wait_event("completed", seq=3)
        self.stop(4)
        old = self.run
        state = checkpoint.load_checkpoint(old)
        self.assertEqual(len(state["tracks"]), 2)
        self.assertEqual(state["storage"]["source_bytes"], 2 * self.source.stat().st_size)
        self.assertEqual(state["frame"], 17)
        self.retire()
        self.source.write_bytes(b"original replaced")
        self.run = self.root / "restored"
        self.buffer.clear()
        self.launch(old)
        ready = self.wait_event("ready")
        self.assertEqual((ready["track"], ready["frame"]), (1, 17))
        self.send(1, "resume")
        self.wait_event("queue_ended")
        expected = self.pcm[(101 + 17) * 4:(101 + 2048) * 4]
        for member in peer.MEMBERS:
            with wave.open(str(self.run / "attempt-0001/audio" / f"member-{member}.wav"), "rb") as capture:
                self.assertEqual(capture.readframes(2048), expected)
        self.stop(2)

    def test_service_shutdown_and_restore_fence_old_command_authority(self):
        # Some host sandboxes permit loopback UDP and forbid Unix-domain bind.
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                probe.bind(str(self.root / "socket-probe"))
        except PermissionError:
            self.skipTest("host denies Unix-domain socket binding")

        def server(directory, source):
            self.process = subprocess.Popen(
                [sys.executable, str(ROOT / "scripts/playback/session_server.py"),
                 "--binary", str(self.binary), "--output-dir", str(directory), *source],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertTrue(select.select([self.process.stdout], [], [], 8)[0])
            record = self.process.stdout.readline()
            if not record:
                self.fail(f"server failed to start: {self.process.stderr.read().decode()}")
            ready = json.loads(record)
            self.assertEqual(ready["event"], "service_ready")
            return ready

        old = server(self.run, ["--input", str(self.source), "--checkpoint-on-stop"])
        with SessionClient(old["socket"], expected_session=old["session"]) as client:
            client.command({"command": "seek", "frame": 89})
            self.assertTrue(client.command({"command": "stop"})["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 0)
        self.retire()
        new = server(self.root / "restored", ["--restore-session", str(self.run)])
        self.assertNotEqual(new["session"], old["session"])
        with SessionClient(new["socket"], expected_session=new["session"]) as client:
            status = client.status()
            self.assertEqual(status["sequence"], 0)
            self.assertEqual((status["state"], status["frame"]), ("paused", 89))
            self.assertTrue(client.command({"command": "stop"})["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 0)

    def test_unconfirmed_receiver_stop_never_publishes_checkpoint(self):
        self.start_saving("unconfirmed")
        self.send(1, "play")
        self.wait_event("started")
        peer.SessionProcessTests.held(self)
        self.send(2, "stop")
        self.assertFalse(self.wait_event("failed")["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / checkpoint.CHECKPOINT_NAME).exists())


if __name__ == "__main__":
    unittest.main()
