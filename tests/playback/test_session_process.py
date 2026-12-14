"""Exercise the session CLI with real pipes and independent authenticated UDP peers.

These peers implement the process contract, not the Rust renderer. The first
attempt holds at an exact packet boundary so pause/restart assertions never
depend on estimating a cursor from elapsed wall time.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
SESSION = ROOT / "scripts/playback/session.py"
MEMBERS = (19, 701)
FRAMES = 12_345


def emit(name, **fields):
    print(json.dumps({"event": name, **fields}), flush=True)


def receiver(argv):
    sys.path.insert(0, str(ROOT / "tests/n01"))
    from reference_frames import decode

    mode, *flags = argv
    assert mode == "--source-loopback-receive"
    options = dict(zip(flags[::2], flags[1::2]))
    output = Path(options["--output"])
    directory = output.parent
    member = int(options["--peer-id"])
    (directory / f"member-{member}.pid").write_text(str(os.getpid()))
    attempt_directory = next((path for path in (directory, *directory.parents)
                              if path.name.startswith("attempt-")), directory)
    first_attempt = attempt_directory.name == "attempt-0001"
    fault = os.environ.get("FFW_SESSION_PROCESS_FAULT", "")
    hold = first_attempt and fault != "no-hold"
    hold_blocks = 2 if fault == "divergent" and member == 701 else 1
    command_buffer = bytearray()

    def command():
        while b"\n" not in command_buffer:
            data = os.read(sys.stdin.fileno(), 256)
            assert data, "owner ended the command pipe"
            command_buffer.extend(data)
        line, _, tail = command_buffer.partition(b"\n")
        command_buffer[:] = tail
        text = line.decode("ascii")
        with (directory / f"member-{member}.commands").open("a") as file:
            file.write(text.split()[0] + "\n")
        return text

    verb, encoded = command().split()
    assert verb == "KEY"
    key = bytes.fromhex(encoded)
    stream, epoch = int(options["--stream-id"]), int(options["--epoch"])
    if not first_attempt:
        previous = attempt_directory.parent / "attempt-0001"
        # A fresh receiver must not coexist with its cancelled predecessor.
        for pid_file in previous.rglob("*.pid"):
            try:
                os.kill(int(pid_file.read_text()), 0)
            except ProcessLookupError:
                pass
            else:
                raise AssertionError("successor started before old process retirement")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as media, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as feedback:
        media.bind(("127.0.0.1", 0))
        feedback.bind(("127.0.0.1", 0))
        emit("ready", peer_id=member, media=f"127.0.0.1:{media.getsockname()[1]}",
             control=f"127.0.0.1:{feedback.getsockname()[1]}")
        verb, target, anchor, frames = command().split()
        assert verb == "START"
        anchor, frames = int(anchor), int(frames)
        host, port = target.split(":")
        assert host == "127.0.0.1"
        identity = {"stream_id": stream, "epoch": epoch, "anchor_ns": anchor,
                    "key_sha256": hashlib.sha256(key).hexdigest()}
        (directory / f"member-{member}.identity.json").write_text(json.dumps(identity))
        emit("started", expected_frames=frames, anchor_ns=anchor,
             host_ns=time.time_ns(), uncertainty_ns=1_000_000)
        position = sequence = 0
        rows = []

        def stopped():
            (directory / f"member-{member}.stop-received").touch()
            if first_attempt and fault == "unconfirmed" and member == 701:
                time.sleep(20)
                raise SystemExit(9)
            emit("done", peer_id=member, finish_permitted=False, expected_frames=frames,
                 captured_frames=position, real_blocks=sequence, muted_blocks=0,
                 concealed_blocks=0, playout_rejected=0)

        while position < frames:
            if hold and sequence >= hold_blocks:
                (directory / f"member-{member}.held").touch()
                assert command() == "STOP"
                stopped()
                return
            readable = [sys.stdin] if b"\n" in command_buffer else \
                select.select([sys.stdin, media], [], [], 10)[0]
            assert readable, "fixture input deadline"
            if sys.stdin in readable:
                assert command() == "STOP"
                stopped()
                return
            packet, address = media.recvfrom(1200)
            assert address[0] == "127.0.0.1"
            status, block = decode(packet, key)
            assert status == "ACCEPT", status
            assert (block["stream_id"], block["epoch"], block["seq"], block["start_frame"]) == \
                (stream, epoch, sequence, position)
            count = min(256, frames - position)
            assert len(block["payload"]) == count * 4
            stamp = anchor + position * 10**9 // 48_000
            assert block["presentation_time_ns"] == stamp
            rows.append({"start_frame": position, "presentation_ns": stamp, "frames": count,
                         "pcm_be16_hex": block["payload"].hex()})
            position += count
            sequence += 1
            body = b"FFWR\x01" + member.to_bytes(3, "big") + struct.pack(">QQQ", stream, epoch, sequence)
            feedback.sendto(body + hmac.digest(key, b"FFWR-v1-auth" + body, "sha256")[:16],
                            (host, int(port)))
        with output.open("x") as file:
            for row in rows:
                file.write(json.dumps(row, separators=(",", ":")) + "\n")
        counts = {"expected_frames": frames, "captured_frames": position,
                  "real_blocks": sequence, "muted_blocks": 0, "concealed_blocks": 0}
        emit("capture_state", decided_blocks=sequence, **counts)
        final = command()
        if final == "STOP":
            stopped()
            return
        assert final == f"END {frames}"
        emit("done", peer_id=member, finish_permitted=True, playout_rejected=0, **counts)


class SessionProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / "independent-session-peer"
        self.binary.write_text(f"#!{sys.executable}\nimport runpy\n"
                               f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__session_peer__')\n")
        self.binary.chmod(0o700)
        self.source = self.root / "source.wav"
        self.pcm = b"".join(struct.pack("<hh", (frame * 17 % 65536) - 32768,
                                        32767 - (frame * 29 % 65536)) for frame in range(FRAMES))
        self.write_wave(self.source, self.pcm)
        self.catalog = self.root / "rooms.json"
        self.catalog.write_text(json.dumps({"schema": "ffw.room-catalog.v1", "rooms": [
            {"id": member, "label": f"Room {index}", "profile": "prepared"}
            for index, member in enumerate(MEMBERS)], "groups": [
                {"id": "selected", "label": "Selected", "rooms": list(MEMBERS)}]}))
        self.run = self.root / "run"
        self.process = None
        self.buffer = bytearray()
        self.events = []
        self.addCleanup(self.retire)

    @staticmethod
    def write_wave(path, pcm):
        with wave.open(str(path), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(pcm)

    def retire(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=9)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=3)
            for handle in (self.process.stdin, self.process.stdout, self.process.stderr):
                if handle is not None and not handle.closed:
                    handle.close()

    def start(self, *, fault="", playlist=None):
        source = ["--input", str(self.source)] if playlist is None else ["--playlist", str(playlist)]
        self.process = subprocess.Popen(
            [sys.executable, str(SESSION), "--binary", str(self.binary), *source,
             "--room-catalog", str(self.catalog), "--group", "selected",
             "--output-dir", str(self.run)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assertEqual(ready["state"], "paused")
        return ready

    def send(self, seq, command, **fields):
        self.process.stdin.write((json.dumps({"seq": seq, "command": command, **fields}) + "\n").encode())
        self.process.stdin.flush()

    def wait_event(self, name, *, seq=None, attempt=None, timeout=12):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if b"\n" in self.buffer:
                line, _, tail = self.buffer.partition(b"\n")
                self.buffer[:] = tail
                row = json.loads(line)
                self.assertEqual(row["schema"], "ffw.playback-session.v1")
                self.events.append(row)
                if (row["event"] == name and (seq is None or row.get("seq") == seq)
                        and (attempt is None or row.get("attempt") == attempt)):
                    return row
                continue
            if select.select([self.process.stdout], [], [], max(0, deadline - time.monotonic()))[0]:
                data = os.read(self.process.stdout.fileno(), 8192)
                if not data:
                    self.process.wait(timeout=3)
                    self.fail(f"session exited {self.process.returncode}: {self.process.stderr.read().decode()} "
                              f"while waiting for {name}; events={self.events}")
                self.buffer.extend(data)
        self.fail(f"event deadline for {name}; events={self.events}")

    def held(self):
        deadline = time.monotonic() + 5
        paths = [self.run / "attempt-0001" / f"member-{member}.held" for member in MEMBERS]
        while time.monotonic() < deadline and not all(path.exists() for path in paths):
            time.sleep(0.005)
        self.assertTrue(all(path.exists() for path in paths))

    def stop(self, seq):
        self.send(seq, "stop")
        result = self.wait_event("completed", seq=seq)
        self.assertTrue(result["stop_confirmed"])
        self.wait_event("stopped")
        self.assertEqual(self.process.wait(timeout=5), 0)

    def assert_capture(self, attempt, expected):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        result = json.loads((directory / "session.json").read_text())
        self.assertEqual(result["frames"], len(expected) // 4)
        self.assertEqual(set(result["members"]), {f"member-{member}" for member in MEMBERS})
        for member in MEMBERS:
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as capture:
                self.assertEqual(capture.readframes(FRAMES), expected)

    def test_pause_resume_uses_agreed_cursor_and_immutable_source_with_fresh_identity(self):
        self.start()
        self.send(1, "play")
        first = self.wait_event("started", seq=1)
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "pause")
        paused = self.wait_event("completed", seq=2)
        self.assertEqual((paused["state"], paused["frame"], paused["resume_available"]),
                         ("paused", 256, True))
        self.assertTrue(paused["stop_confirmed"])
        # Changes to external files cannot swap the paused session's admitted input.
        self.write_wave(self.source, b"\0" * len(self.pcm))
        self.catalog.write_text("{}")
        self.send(3, "resume")
        second = self.wait_event("started", seq=3)
        self.assertEqual(second["source_frame"], 256)
        self.assertNotEqual(first["stream_id"], second["stream_id"])
        self.assertNotEqual(first["anchor_ns"], second["anchor_ns"])
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[256 * 4:])
        for member in MEMBERS:
            before = json.loads((self.run / "attempt-0001" / f"member-{member}.identity.json").read_text())
            after = json.loads((self.run / "attempt-0002" / f"member-{member}.identity.json").read_text())
            self.assertNotEqual(before["key_sha256"], after["key_sha256"])
        self.assertFalse((self.run / "attempt-0001/audio").exists())
        self.stop(4)

    def test_live_absolute_seek_stops_every_old_member_before_exact_replacement(self):
        self.start()
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "seek", frame=4097)
        started = self.wait_event("started", seq=2)
        self.assertEqual(started["source_frame"], 4097)
        self.assertEqual(started["frames"], FRAMES - 4097)
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[4097 * 4:])
        for member in MEMBERS:
            self.assertTrue((self.run / "attempt-0001" / f"member-{member}.stop-received").exists())
        self.stop(3)

    def test_divergent_pause_refuses_resume_until_an_explicit_seek(self):
        self.start(fault="divergent")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "pause")
        paused = self.wait_event("completed", seq=2)
        self.assertIsNone(paused["frame"])
        self.assertFalse(paused["resume_available"])
        self.send(3, "resume")
        self.assertEqual(self.wait_event("rejected", seq=3)["reason"], "resume_position_unknown")
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(4, "seek", frame=777)
        self.assertEqual(self.wait_event("completed", seq=4)["frame"], 777)
        self.send(5, "resume")
        self.assertEqual(self.wait_event("started", seq=5)["source_frame"], 777)
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[777 * 4:])
        self.stop(6)

    def test_unconfirmed_stop_prevents_successor_and_fails_session(self):
        self.start(fault="unconfirmed")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "seek", frame=1000)
        failed = self.wait_event("failed", timeout=12)
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "attempt-0002").exists())
        for pid in (self.run / "attempt-0001").glob("*.pid"):
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)

    def test_absolute_seek_crosses_entry_after_observed_stop_and_renders_exact_suffix(self):
        playlist = self.root / "playlist.json"
        playlist.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": "source.wav", "frames": 2000},
            {"path": "source.wav", "start_frame": 4500, "frames": 777}]}))
        self.start(playlist=playlist)
        self.send(1, "play")
        self.wait_event("started")
        self.held()
        self.send(2, "seek_queue", frame=2257, queue_revision=0)
        result = self.wait_event("completed", seq=2)
        self.assertEqual((result["target_queue_frame"], result["target_frame"], result["entry"]),
                         (2257, 257, 2))
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm[(4500 + 257) * 4:(4500 + 777) * 4])
        self.send(3, "status")
        status = self.wait_event("completed", seq=3)
        self.assertEqual((status["queue_frame"], status["queue_frames"]), (2777, 2777))
        self.stop(4)

    def test_natural_queue_advance_preserves_exact_excerpts_and_reconciles_retries(self):
        queue = self.root / "playlist.json"
        queue.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": "source.wav", "start_frame": 31, "frames": 257},
            {"path": "source.wav", "start_frame": 999, "frames": 513}]}))
        self.start(fault="no-hold", playlist=queue)
        self.send(1, "play")
        played = self.wait_event("completed", seq=1)
        self.wait_event("queue_ended")
        self.assert_capture(1, self.pcm[31 * 4:(31 + 257) * 4])
        self.assert_capture(2, self.pcm[999 * 4:(999 + 513) * 4])
        self.assertEqual(len([row for row in self.events if row["event"] == "track_completed"]), 2)
        # Cached identical requests replay their original terminal result. A
        # different command cannot reuse that identity, even after the queue
        # has ended, and a conflict must not overwrite the saved result.
        self.send(1, "play")
        self.assertEqual(self.wait_event("completed", seq=1), {**played, "replayed": True})
        self.send(1, "next")
        self.assertEqual(self.wait_event("rejected", seq=1)["reason"], "sequence_conflict")
        self.send(2, "status")
        position = self.wait_event("completed", seq=2)
        self.assertEqual((position["state"], position["track"], position["frame"], position["attempt"]),
                         ("ended", 1, 513, 2))
        self.send(3, "result", result_seq=1)
        saved = self.wait_event("completed", seq=3)["result"]
        self.assertEqual((saved["command"], saved["event"], saved["seq"]), ("play", "completed", 1))
        self.assertEqual(len([row for row in self.events if row["event"] == "started"]), 2)
        self.assertEqual(sorted(path.name for path in self.run.glob("attempt-*")),
                         ["attempt-0001", "attempt-0002"])
        self.stop(4)


if __name__ == "__session_peer__":
    receiver(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
