"""Explicit group cancellation through real signals and independent peers.

The peers authenticate actual PCM datagrams and implement the public process
stop contract. Protected summaries are scripted ownership observations, not
tests of a real driver, amplifier or hardware mute.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
GROUP = ROOT / "scripts/playback/group.py"
SOURCE = ROOT / "crates/franken-codec/tests/vectors/vorbis_48000.ogg"
BOUNDARY = "host-process/synthetic-board/retained-HAL-model"
FRAMES = 100_000


def emit(name, **fields):
    print(json.dumps({"event": name, **fields}), flush=True)


class Commands:
    """Read line commands without text read-ahead hidden from select()."""

    def __init__(self, path):
        self.path = path
        self.buffer = bytearray()

    def pending(self):
        return b"\n" in self.buffer

    def read(self):
        while not self.pending():
            data = os.read(sys.stdin.fileno(), 256)
            assert data, "controller command stream ended"
            self.buffer.extend(data)
        line, _, tail = self.buffer.partition(b"\n")
        self.buffer = bytearray(tail)
        text = line.decode("ascii")
        # Never retain KEY material or any other command argument.
        with self.path.open("a", encoding="ascii") as out:
            out.write(text.split()[0] + "\n")
        return text


def receiver_fixture(options):
    sys.path.insert(0, str(ROOT / "tests/n01"))
    from reference_frames import decode

    peer = int(options["--peer-id"])
    profile = options.get("--board", "prepared")
    name = f"member-{peer}"
    directory = Path(options["--output"]).parent
    (directory / f"{name}.pid").write_text(str(os.getpid()), encoding="ascii")
    commands = Commands(directory / f"{name}.commands")
    verb, raw_key = commands.read().split()
    assert verb == "KEY"
    key = bytes.fromhex(raw_key)
    stream, epoch = int(options["--stream-id"]), int(options["--epoch"])
    fault = os.environ.get("FFW_CANCEL_TEST_FAULT", "")
    if peer != int(os.environ.get("FFW_CANCEL_TEST_FAULT_PEER", "1")):
        fault = ""
    protected = profile != "prepared"
    channels = {"prepared": 2, "play1": 2, "play5": 5}[profile]
    extra = {"boundary": BOUNDARY} if protected else {}
    position = sequence = 0
    permitted = False

    def stop():
        (directory / f"{name}.stop-received").touch()
        if fault == "blocked":
            # Cleanup must remain bounded even when a recipient provides no
            # terminal response. The fixture itself also has a finite lifetime.
            time.sleep(20)
            raise SystemExit(9)
        if fault == "delay-stop":
            deadline = time.monotonic() + 3
            while not (directory / "release-stop").exists() and time.monotonic() < deadline:
                time.sleep(0.005)
        if fault == "duplicate-json":
            # A later valid terminal must not erase this member's malformed
            # diagnostic, or prevent the other member's stop being observed.
            print('{"event":"done","peer_id":1,"peer_id":1}', flush=True)
        if fault == "nested-json":
            # Below the line-size limit, with one unmatched nested array. The
            # decoder may report a value or recursion error depending on its
            # implementation; either failure belongs only to this producer.
            print('{"event":"error","detail":' + "[" * 1500 + "0" + "]" * 1499 + "}", flush=True)
        if protected:
            render = {"state": "stopped", "stop_acknowledged": fault != "bad-stop",
                      "in_flight": 0, "pending_buffers": int(fault == "owned-buffer"),
                      "use_after_free": 0, "modified_while_owned": 0,
                      "board": profile, "expected_frames": frames,
                      "hardware_channels": channels, "output_block_frames": 256,
                      "natural_complete": False, "real_frames": position,
                      "ingress": {}}
            emit("stopped", peer_id=peer, finish_permitted=permitted, boundary=BOUNDARY,
                 render=render)
        else:
            emit("done", peer_id=peer, finish_permitted=permitted, expected_frames=frames,
                 captured_frames=position, real_blocks=sequence, muted_blocks=0,
                 concealed_blocks=0, playout_rejected=0)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as media, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        media.bind(("127.0.0.1", 0))
        control.bind(("127.0.0.1", 0))
        emit("ready", peer_id=peer, media=f"127.0.0.1:{media.getsockname()[1]}",
             control=f"127.0.0.1:{control.getsockname()[1]}", **extra)
        verb, endpoint, raw_anchor, raw_frames = commands.read().split()
        assert verb == "START"
        anchor, frames = int(raw_anchor), int(raw_frames)
        host, raw_port = endpoint.split(":")
        assert host == "127.0.0.1"
        feedback = host, int(raw_port)
        (directory / f"{name}.start-received").touch()
        if fault == "hold-started":
            (directory / f"{name}.start-held").touch()
            assert commands.read() == "STOP"
            stop()
            return
        if protected:
            extra["hardware_channels"] = channels
        emit("started", expected_frames=frames, anchor_ns=anchor,
             host_ns=time.time_ns(), uncertainty_ns=1_000_000, **extra)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            ready = [sys.stdin] if commands.pending() else select.select([sys.stdin, media], [], [], 1)[0]
            if sys.stdin in ready:
                command = commands.read()
                if command == "STOP":
                    stop()
                    return
                assert command == f"END {frames}"
                assert position == frames
                permitted = True
                (directory / f"{name}.end-received").touch()
                # A delayed protected completion gives the caller a deterministic
                # window to cancel after END has granted finite completion.
                assert fault == "hold-end", "program finished before cancellation"
                continue
            if media not in ready:
                continue
            packet, address = media.recvfrom(1200)
            assert address[0] == "127.0.0.1"
            status, block = decode(packet, key)
            assert status == "ACCEPT", status
            assert (block["stream_id"], block["epoch"], block["seq"],
                    block["start_frame"], block["kind"]) == (stream, epoch, sequence, position, "media")
            assert block["presentation_time_ns"] == anchor + position * 10**9 // 48000
            frames_here = min(256, frames - position)
            assert len(block["payload"]) == frames_here * 4
            position += frames_here
            sequence += 1
            body = b"FFWR\x01" + peer.to_bytes(3, "big") + struct.pack(">QQQ", stream, epoch, sequence)
            control.sendto(body + hmac.digest(key, b"FFWR-v1-auth" + body, "sha256")[:16], feedback)
            if sequence == 1:
                (directory / f"{name}.first-media").write_text(
                    hashlib.sha256(block["payload"]).hexdigest(), encoding="ascii")
        raise AssertionError("cancel receiver reached its fixture deadline")


def sender_fixture(options):
    directory = Path(options["--input"]).parent
    (directory / "sender.pid").write_text(str(os.getpid()), encoding="ascii")
    commands = Commands(directory / "sender.commands")
    verb, key = commands.read().split()
    assert verb == "KEY" and len(bytes.fromhex(key)) == 32
    assert options["--codec"] == "ogg-vorbis"
    assert Path(options["--input"]).read_bytes() == SOURCE.read_bytes()
    peers = [int(row.split("@")[0]) for row in options["--peers"].split(",")]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        control.bind(("127.0.0.1", 0))
        emit("ready", control=f"127.0.0.1:{control.getsockname()[1]}", peer_ids=peers)
        verb, anchor = commands.read().split()
        assert verb == "GO" and int(anchor) > 0
        (directory / "sender.go-received").touch()
        assert commands.read() == "STOP"
        (directory / "sender.stop-received").touch()
        emit("stopped", published_frames=0)


def fixture_main(argv):
    mode, *flags = argv
    options = dict(zip(flags[::2], flags[1::2]))
    if mode == "--source-loopback-send":
        sender_fixture(options)
    else:
        assert mode in {"--source-loopback-receive", "--source-loopback-render"}
        receiver_fixture(options)


class CancellationGroupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.binary = self.directory / "independent-cancel-peer"
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__cancel_peer__')\n",
            encoding="utf-8")
        self.binary.chmod(0o700)
        self.source = self.directory / "program.wav"
        self.pcm = b"".join(struct.pack("<hh", i % 32768, -(i % 32768)) for i in range(FRAMES))
        with wave.open(str(self.source), "wb") as output:
            output.setparams((2, 2, 48000, 0, "NONE", ""))
            output.writeframes(self.pcm)
        self.decoder = self.directory / "hanging-owned-decoder"
        self.decoder_pid = self.directory / "decoder.pid"
        self.decoder.write_text(
            f"#!{sys.executable}\n" + r'''
import os
from pathlib import Path
import re
import sys
import time
import wave

Path(os.environ["FFW_CANCEL_DECODER_PID"]).write_text(str(os.getpid()), encoding="ascii")
with wave.open(sys.stdin.buffer, "rb") as source:
    pcm = source.readframes(source.getnframes())
filters = sys.argv[sys.argv.index("-af") + 1]
start, end = map(int, re.search(r"atrim=start_sample=(\d+):end_sample=(\d+)", filters).groups())
sys.stdout.buffer.write(pcm[start * 4:end * 4])
sys.stdout.buffer.flush()
time.sleep(20)
''', encoding="utf-8")
        self.decoder.chmod(0o700)

    def wait_for(self, marker, process, timeout=10):
        deadline = time.monotonic() + timeout
        while not marker.exists() and time.monotonic() < deadline:
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                self.fail(f"group exited before {marker.name}: {process.returncode}\n{stdout}\n{stderr}")
            time.sleep(0.005)
        self.assertTrue(marker.exists(), f"missing observation {marker.name}")

    def cancel(self, name, *, signum=signal.SIGINT, profiles="prepared,prepared",
               trigger="member-1.first-media", fault="", options=(), source=None,
               repeated=False, playlist=None):
        output = self.directory / name
        input_args = ["--playlist", str(playlist)] if playlist is not None else ["--input", str(source or self.source)]
        command = [sys.executable, str(GROUP), "--binary", str(self.binary), *input_args,
                   "--profiles", profiles, "--output-dir", str(output), *options]
        process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            env={**os.environ, "FFW_CANCEL_TEST_FAULT": fault,
                 "FFW_CANCEL_DECODER_PID": str(self.decoder_pid)}, start_new_session=True)
        try:
            for name in (trigger if isinstance(trigger, tuple) else (trigger,)):
                marker = self.decoder_pid if name == "decoder" else output / name
                self.wait_for(marker, process)
            process.send_signal(signum)
            if repeated:
                self.wait_for(output / "member-1.stop-received", process)
                self.wait_for(output / "member-2.stop-received", process)
                for next_signal in (signal.SIGTERM, signal.SIGINT, signal.SIGTERM):
                    self.assertIsNone(process.poll(), "first cancellation did not wait for owned stop")
                    process.send_signal(next_signal)
                    time.sleep(0.01)
                (output / "release-stop").touch()
            stdout, stderr = process.communicate(timeout=13)
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate(timeout=3)
            process.stdout.close()
            process.stderr.close()
        self.assertEqual(process.returncode, 128 + signum, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertFalse((output / "audio").exists())
        self.assertFalse(list(output.glob("partial/*.wav")))
        self.assertFalse(list(output.glob("preparing/*.wav")))
        report = json.loads((output / "cancellation.json").read_text())
        self.assertEqual(report["schema"], "ffw.host-group-cancellation.v1")
        self.assertEqual(report["signal"], signal.Signals(signum).name)
        self.assertIn(report["phase"], {"preparing", "provisioning", "playback", "finishing", "exporting"})
        self.assertFalse(stdout.strip(), "cancellation printed a successful session")
        for path in output.glob("*.pid"):
            with self.subTest(owned_process=path.name), self.assertRaises(ProcessLookupError):
                os.kill(int(path.read_text()), 0)
        return output, report

    def assert_stop(self, output, member, *, after_end=False):
        commands = (output / f"member-{member}.commands").read_text().splitlines()
        self.assertEqual(commands, ["KEY", "START", "END", "STOP"] if after_end else ["KEY", "START", "STOP"])

    def test_sigint_stops_active_prepared_members_before_publication(self):
        output, report = self.cancel("interrupt")
        self.assertEqual(report["started_members"], [1, 2])
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertEqual(report["completed_members"], [])
        self.assertEqual(report["unstarted_members"], [])
        self.assertEqual(report["member_errors"], {})
        self.assertIs(report["stop_confirmed"], True)
        self.assertEqual(report["frames"], FRAMES)
        self.assertGreater(report["anchor_ns"], 0)
        self.assert_stop(output, 1)
        self.assert_stop(output, 2)

    def test_sigterm_requires_protected_buffer_release_as_well_as_prepared_stop(self):
        output, report = self.cancel("terminate", signum=signal.SIGTERM, profiles="prepared,play5")
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertIs(report["stop_confirmed"], True)
        self.assert_stop(output, 1)
        self.assert_stop(output, 2)
        event = json.loads((output / "member-2.events.json").read_text())[-1]
        self.assertIs(event["render"]["stop_acknowledged"], True)
        self.assertEqual((event["render"]["in_flight"], event["render"]["pending_buffers"]), (0, 0))

    def test_repeated_signals_keep_the_first_request_and_complete_stop_once(self):
        output, report = self.cancel("repeated", fault="delay-stop", repeated=True)
        self.assertIs(report["stop_confirmed"], True)
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assert_stop(output, 1)
        self.assert_stop(output, 2)

    def test_unresponsive_first_member_does_not_hide_a_healthy_stop(self):
        output, report = self.cancel("blocked", fault="blocked")
        self.assertIs(report["stop_confirmed"], False)
        self.assertEqual(report["stopped_members"], [2])
        self.assertEqual(set(report["member_errors"]), {"1"})
        self.assert_stop(output, 1)
        self.assert_stop(output, 2)

    def test_malformed_stop_diagnostics_cannot_hide_a_healthy_member_acknowledgment(self):
        for fault in ("duplicate-json", "nested-json"):
            with self.subTest(fault=fault):
                output, report = self.cancel(fault, fault=fault)
                self.assertIs(report["stop_confirmed"], False)
                self.assertEqual(report["stopped_members"], [2])
                self.assertEqual(set(report["member_errors"]), {"1"})
                self.assert_stop(output, 1)
                self.assert_stop(output, 2)
                # The bad member really supplied a valid terminal afterwards;
                # its earlier failure still prevents a successful stop verdict.
                raw = (output / "member-1.stdout.txt").read_text().splitlines()
                terminal = json.loads(raw[-1])
                self.assertEqual((terminal["event"], terminal["peer_id"]), ("done", 1))
                self.assertIs(terminal["finish_permitted"], False)

    def test_protected_acknowledgment_and_buffer_custody_are_both_required(self):
        for fault in ("bad-stop", "owned-buffer"):
            with self.subTest(fault=fault):
                output, report = self.cancel(fault, profiles="play5,prepared", fault=fault)
                self.assertIs(report["stop_confirmed"], False)
                self.assertEqual(report["stopped_members"], [2])
                self.assertEqual(set(report["member_errors"]), {"1"})
                self.assert_stop(output, 1)
                self.assert_stop(output, 2)

    def test_cancellation_reaps_owned_decoder_and_leaves_unrelated_process_alive(self):
        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                              start_new_session=True) as sentinel:
            try:
                output, report = self.cancel(
                    "managed-decoder", options=("--decode-frames", str(FRAMES),
                                                "--decoder-binary", str(self.decoder)))
                self.assertIs(report["stop_confirmed"], True)
                self.assertIsNone(sentinel.poll())
                self.assertTrue(self.decoder_pid.exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(int(self.decoder_pid.read_text()), 0)
                self.assert_stop(output, 1)
                self.assert_stop(output, 2)
            finally:
                sentinel.kill()
                sentinel.wait(timeout=3)

    def test_native_compressed_sender_receives_stop_and_confirms_its_exit(self):
        output, report = self.cancel("native-sender", source=SOURCE, trigger="sender.go-received")
        self.assertEqual((output / "sender.commands").read_text().splitlines(), ["KEY", "GO", "STOP"])
        self.assertEqual(report["sender"]["state"], "stopped")
        self.assertEqual(report["sender"]["published_frames"], 0)
        self.assertIs(report["stop_confirmed"], True)
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assert_stop(output, 1)
        self.assert_stop(output, 2)

    def test_start_sent_without_started_response_still_requires_stop(self):
        output, report = self.cancel("start-race", fault="hold-started",
                                     trigger=("member-1.start-held", "member-2.start-received"))
        self.assertEqual(report["started_members"], [1, 2])
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertIs(report["stop_confirmed"], True)
        events = json.loads((output / "member-1.events.json").read_text())
        self.assertNotIn("started", [event["event"] for event in events])
        self.assert_stop(output, 1)
        self.assert_stop(output, 2)

    def test_cancel_after_end_retains_protected_stop_custody_without_export(self):
        output, report = self.cancel("end-race", profiles="play5", fault="hold-end",
                                     trigger="member-1.end-received", options=("--wav-frames", "257"))
        self.assertEqual(report["stopped_members"], [1])
        self.assertIs(report["stop_confirmed"], True)
        self.assertEqual(report["frames"], 257)
        self.assert_stop(output, 1, after_end=True)
        terminal = json.loads((output / "member-1.events.json").read_text())[-1]
        self.assertIs(terminal["finish_permitted"], True)
        self.assertIs(terminal["render"]["stop_acknowledged"], True)

    def test_playlist_preparation_cancellation_starts_no_receivers_and_reaps_decoder(self):
        manifest = self.directory / "playlist.json"
        manifest.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": self.source.name, "start_frame": 0, "frames": FRAMES}]}), encoding="utf-8")
        output, report = self.cancel("preparing", playlist=manifest, trigger="decoder",
                                     options=("--decoder-binary", str(self.decoder)))
        self.assertEqual(report["phase"], "preparing")
        self.assertEqual(report["started_members"], [])
        self.assertEqual(report["stopped_members"], [])
        self.assertFalse(list(output.glob("member-*.commands")))
        with self.assertRaises(ProcessLookupError):
            os.kill(int(self.decoder_pid.read_text()), 0)


if __name__ == "__cancel_peer__":
    fixture_main(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
