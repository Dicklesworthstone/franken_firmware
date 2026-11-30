"""Exercise the WAV group CLI with independent UDP receiver processes on localhost."""
import hashlib
import hmac
import json
import os
import select
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/n01"))
from reference_frames import decode


def event(name, **data):
    print(json.dumps({"event": name, **data}), flush=True)


def report(key, peer, stream, epoch, consumed):
    body = (b"FFWR\x01" + peer.to_bytes(3, "big") +
            struct.pack(">QQQ", stream, epoch, consumed))
    return body + hmac.digest(key, b"FFWR-v1-auth" + body, "sha256")[:16]


def finish_protected(rows, output, profile, peer, frames):
    """Script driver channels and stop custody. This is a protocol fixture, not DSP."""
    sys.path.insert(0, str(ROOT / "tests/source_runtime"))
    import test_protected_oracle
    done = test_protected_oracle.ProtectedOracleTests.completion()
    channels = {"play1": 2, "play5": 5}[profile]
    assert frames == 257  # The shared successful stop fixture has two submissions.
    # Keep a separately recognizable tail. A final-block truncation or zero fill
    # by the WAV exporter must be distinguishable from this captured history.
    with open(output, "x", encoding="ascii") as capture:
        for row in rows:
            data = bytearray()
            pairs = list(struct.iter_unpack(">hh", bytes.fromhex(row["pcm_be16_hex"])))
            for i in range(256):
                if i < len(pairs):
                    left, right = pairs[i]
                else:
                    left, right = 1000 + i, -2000 - i
                driver = (right, left) if channels == 2 else (right, left, 313, -317, 523)
                data.extend(struct.pack(">" + "h" * channels, *driver))
            capture.write(json.dumps({**row, "frames": 256, "channels": channels,
                                      "pcm_be16_hex": data.hex()}) + "\n")
    done.update(peer_id=peer, finish_permitted=True)
    done["render"].update(board=profile, hardware_channels=channels)
    if peer == 3:
        failure = os.environ.get("FFW_TEST_PROTECTED_FAILURE")
        if failure == "unacknowledged":
            done["render"]["stop_acknowledged"] = False
        if failure == "refused":
            done["render"]["ingress"]["refused"] = 1
    print(json.dumps(done), flush=True)


def receive(args):
    mode, *flags = args
    assert mode in ("--source-loopback-receive", "--source-loopback-render")
    options = dict(zip(flags[::2], flags[1::2]))
    profile = options.get("--board")
    protected = mode == "--source-loopback-render"
    assert protected == (profile in {"play1", "play5"})
    boundary = {"boundary": "host-process/synthetic-board/retained-HAL-model"} if protected else {}
    peer = int(options["--peer-id"])
    stream = int(options["--stream-id"])
    epoch = int(options["--epoch"])
    cmd, secret = input().split()
    assert cmd == "KEY"
    key = bytes.fromhex(secret)
    poisoned = os.environ.get("FFW_TEST_WAVE_CORRUPT_CAPTURE") == "1"
    stalled = os.environ.get("FFW_TEST_WAVE_STALL_PEER") == str(peer)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as media, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ctrl:
        media.bind(("127.0.0.1", 0))
        media.settimeout(8)
        ctrl.bind(("127.0.0.1", 0))
        event("ready", peer_id=peer, media="127.0.0.1:%d" % media.getsockname()[1],
              control="127.0.0.1:%d" % ctrl.getsockname()[1], **boundary)
        cmd, control_endpoint, text_anchor, text_frames = input().split()
        assert cmd == "START"
        host, port = control_endpoint.rsplit(":", 1)
        assert host == "127.0.0.1"
        sender_control = (host, int(port))
        anchor, frames = int(text_anchor), int(text_frames)
        if protected:
            boundary["hardware_channels"] = {"play1": 2, "play5": 5}[profile]
        event("started", expected_frames=frames, anchor_ns=anchor,
              uncertainty_ns=1_000_000, host_ns=time.time_ns(), **boundary)
        position = sequence = 0
        rows = []
        while position < frames:
            if not protected:  # The actual prepared receiver accepts STOP during ingress.
                ready, _, _ = select.select([sys.stdin, media], [], [], 8)
                assert ready, "no media or controller command"
                if sys.stdin in ready:
                    assert input() == "STOP"
                    event("done", peer_id=peer, finish_permitted=False, expected_frames=frames,
                          captured_frames=position, real_blocks=sequence,
                          muted_blocks=0, concealed_blocks=0, playout_rejected=0)
                    return
            packet, address = media.recvfrom(1200)
            assert address[0] == "127.0.0.1"
            status, block = decode(packet, key)
            assert status == "ACCEPT", status
            assert (block["stream_id"], block["epoch"], block["seq"],
                    block["kind"], block["start_frame"]) == (stream, epoch, sequence, "media", position)
            presentation = anchor + position * 10**9 // 48000
            assert block["presentation_time_ns"] == presentation
            payload = block["payload"]
            length = min(256, frames - position)
            assert len(payload) == length * 4
            if (str(peer) == os.environ.get("FFW_TEST_WAVE_SIGNAL_PEER", "1") and sequence == 0
                    and os.environ.get("FFW_TEST_WAVE_SIGNAL_FIRST") == "1"):
                marker = Path(options["--output"]).parent / "first-datagram.sha256"
                marker.write_text(hashlib.sha256(payload).hexdigest(), encoding="ascii")
            if poisoned and not sequence:
                # Both trusted test receivers corrupt the same first sample after MAC validation.
                payload = bytes([payload[0] ^ 1]) + payload[1:]
            row = {"start_frame": position, "presentation_ns": presentation,
                   "frames": length, "pcm_be16_hex": payload.hex()}
            rows.append(row)
            position += length
            sequence += 1
            # The stalled receiver drains the 16-packet initial window but
            # never replenishes it. Its next input must be the controller's STOP.
            if not stalled:
                ctrl.sendto(report(key, peer, stream, epoch, sequence), sender_control)
        if protected:
            # Unlike a prepared receiver, the renderer emits no capture_state
            # before END; export and the final stop event both follow it.
            assert input() == f"END {frames}"
            finish_protected(rows, options["--output"], profile, peer, frames)
            return
        with open(options["--output"], "x", encoding="ascii") as capture:
            for row in rows:
                capture.write(json.dumps(row, separators=(",", ":")) + "\n")
        common = dict(expected_frames=frames, captured_frames=position, real_blocks=sequence,
                      muted_blocks=0, concealed_blocks=0)
        event("capture_state", decided_blocks=sequence, first_non_real=None, **common)
        assert input() == f"END {frames}"
        event("done", peer_id=peer, finish_permitted=True, playout_rejected=0, **common)


class WaveGroupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.receiver = self.directory / "independent-wave-receiver"
        self.receiver.write_text(f"#!{sys.executable}\nimport runpy\n"
                                 f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__receiver__')\n")
        self.receiver.chmod(0o700)
        self.source = self.directory / "program.wav"

    def make_program(self, n):
        # Channel ordering, byte order and skipping the excerpt offset all change the digest.
        pcm = b"".join(struct.pack("<hh", (i * 7237 % 65536) - 32768,
                                  32767 - (i * 5743 % 65536)) for i in range(n))
        with wave.open(str(self.source), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(pcm)
        return pcm

    def run_group(self, out, count, *options, poisoned=False, protected_failure="", stall_peer=None):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/playback/group.py"), "--binary", str(self.receiver),
             "--input", str(self.source), "--members", str(count), "--output-dir", str(out), *options],
            env={**os.environ, "FFW_TEST_WAVE_CORRUPT_CAPTURE": str(int(poisoned)),
                 "FFW_TEST_PROTECTED_FAILURE": protected_failure,
                 "FFW_TEST_WAVE_STALL_PEER": str(stall_peer)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=20)

    def test_excerpt_crosses_credit_window_at_partial_final_block(self):
        n, start, length = 5509, 37, 17 * 256 + 133
        expected = self.make_program(n)[start * 4:(start + length) * 4]
        out = self.directory / "excerpt"
        cmd = self.run_group(out, 3, "--wav-start-frame", str(start), "--wav-frames", str(length))
        self.assertEqual(cmd.returncode, 0, cmd.stderr)
        result = json.loads(cmd.stdout)
        self.assertEqual(json.loads((out / "audio/session.json").read_text()), result)
        self.assertEqual(result["codec"], "pcm-s16le")
        self.assertEqual(result["source_start_frame"], start)
        self.assertEqual(result["source_frames"], n)
        self.assertEqual(result["frames"], length)
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(set(result["members"]), {"member-1", "member-2", "member-3"})
        for member in result["members"].values():
            with wave.open(str(out / "audio" / member["file"]), "rb") as rendered:
                self.assertEqual(rendered.getparams()[:4], (2, 2, 48000, length))
                self.assertEqual(rendered.readframes(length), expected)

    def test_credit_stall_preserves_only_the_finally_acknowledged_room(self):
        frames = 20 * 256 + 13
        pcm = self.make_program(frames)
        out = self.directory / "isolated-stall"
        result = self.run_group(out, 2, stall_peer=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((out / "audio").exists())
        observations = json.loads((out / "transport-failure.json").read_text())["peers"]
        self.assertEqual(set(observations), {"1", "2"})
        healthy, stalled = observations["1"], observations["2"]
        self.assertEqual((healthy["sent_packets"], healthy["consumed_next"], healthy["sent_frames"]),
                         (21, 21, frames))
        self.assertGreater(healthy["accepted_reports"], 0)
        self.assertIsNone(healthy["failure"])
        self.assertEqual((stalled["sent_packets"], stalled["consumed_next"], stalled["accepted_reports"]),
                         (16, 0, 0))
        self.assertEqual(stalled["failure"], "send_deadline")
        healthy_done = json.loads((out / "member-1.events.json").read_text())[-1]
        self.assertEqual(healthy_done["event"], "done")
        self.assertIs(healthy_done["finish_permitted"], True)
        self.assertEqual(healthy_done["captured_frames"], frames)
        stalled_done = json.loads((out / "member-2.events.json").read_text())[-1]
        self.assertEqual(stalled_done["event"], "done")
        self.assertIs(stalled_done["finish_permitted"], False)
        self.assertEqual(stalled_done["captured_frames"], 16 * 256)
        with wave.open(str(out / "partial/member-1.wav"), "rb") as wav:
            self.assertEqual(wav.getparams()[:4], (2, 2, 48000, frames))
            self.assertEqual(wav.readframes(frames), pcm)
        self.assertFalse((out / "partial/member-2.wav").exists())

    def test_prepared_and_scripted_driver_outputs_share_one_program(self):
        original = self.make_program(257)
        out = self.directory / "mixed"
        cmd = self.run_group(out, 3, "--profiles", "prepared,play1,play5")
        self.assertEqual(cmd.returncode, 0, cmd.stderr)
        result = json.loads(cmd.stdout)
        self.assertEqual(json.loads((out / "audio/session.json").read_text()), result)
        pairs = list(struct.iter_unpack("<hh", original))
        for i, profile in enumerate(("prepared", "play1", "play5"), 1):
            name = f"member-{i}"
            row = result["members"][name]
            self.assertEqual(row["profile"], profile)
            events = json.loads((out / f"{name}.events.json").read_text())
            if profile == "prepared":
                nch, count, expected = 2, 257, original
                self.assertIn("capture_state", [e["event"] for e in events])
            else:
                self.assertEqual([e["event"] for e in events], ["ready", "started", "done"])
                self.assertIs(events[-1]["render"]["stop_acknowledged"], True)
                nch, count = (2 if profile == "play1" else 5), 512
                self.assertEqual((row["source_frames"], row["padding_frames"]), (257, 255))
                expected = bytearray()
                # The scripted fixture deliberately routes R before L on both
                # boards and synthesizes three distinct additional Play:5 lanes.
                for j in range(count):
                    left, right = pairs[j] if j < 257 else (1000 + j - 256, -2000 - j + 256)
                    expected.extend(struct.pack("<hh", right, left))
                    if profile == "play5":
                        expected.extend(struct.pack("<hhh", 313, -317, 523))
            with wave.open(str(out / "audio" / row["file"]), "rb") as rendered:
                self.assertEqual(rendered.getparams()[:4], (nch, 2, 48000, count))
                self.assertEqual(rendered.readframes(count), expected)
            self.assertEqual(row["pcm_sha256"], hashlib.sha256(expected).hexdigest())

    def test_failed_driver_stop_or_refused_ingress_blocks_mixed_group_publication(self):
        self.make_program(257)
        for fault, message in (("unacknowledged", "acknowledged stop"),
                               ("refused", "input was rejected")):
            with self.subTest(fault=fault):
                out = self.directory / fault
                cmd = self.run_group(out, 3, "--profiles", "prepared,play1,play5",
                                     protected_failure=fault)
                self.assertNotEqual(cmd.returncode, 0)
                self.assertIn(message, cmd.stderr)
                self.assertFalse((out / "audio").exists())
                # All peers received END; refusal concerns final renderer evidence.
                for peer in range(1, 4):
                    logs = json.loads((out / f"member-{peer}.events.json").read_text())
                    self.assertIs(logs[-1]["finish_permitted"], True)

    def pipe_command(self, out, frames):
        return [sys.executable, str(ROOT / "scripts/playback/group.py"),
                "--binary", str(self.receiver), "--pcm-stdin", "--pcm-frames", str(frames),
                "--members", "2", "--output-dir", str(out)]

    def test_pipe_publishes_before_last_input_and_finishes_without_eof(self):
        frames = 6 * 256 + 19
        pcm = self.make_program(frames)
        prefix = 2 * 256 * 4
        out = self.directory / "streamed"
        marker = out / "first-datagram.sha256"
        with subprocess.Popen(self.pipe_command(out, frames), stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env={**os.environ, "FFW_TEST_WAVE_SIGNAL_FIRST": "1"}) as proc:
            try:
                proc.stdin.write(pcm[:prefix])
                proc.stdin.flush()
                deadline = time.monotonic() + 9
                while not marker.exists() and proc.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.005)
                if proc.poll() is not None:
                    self.fail(proc.stderr.read().decode())
                self.assertTrue(marker.exists(), "first authenticated datagram waited for later input")
                # Only now can any process receive the rest of the declared program.
                proc.stdin.write(pcm[prefix:])
                proc.stdin.flush()
                proc.wait(timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr.read().decode())
                result = json.loads(proc.stdout.read())
            finally:
                # On failure, deliver EOF so the coordinator can retire its own
                # children. The success path has already returned with stdin open.
                try:
                    proc.stdin.close()
                except BrokenPipeError:
                    pass
                if proc.poll() is None:
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
        first_be = b"".join(struct.pack(">hh", *pair) for pair in struct.iter_unpack("<hh", pcm[:256 * 4]))
        self.assertEqual(marker.read_text(), hashlib.sha256(first_be).hexdigest())
        self.assertEqual(result, json.loads((out / "audio/session.json").read_text()))
        self.assertEqual(result["frames"], frames)
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        self.assertEqual(set(result["members"]), {"member-1", "member-2"})
        for item in result["members"].values():
            with wave.open(str(out / "audio" / item["file"]), "rb") as wav:
                self.assertEqual(wav.getparams()[:4], (2, 2, 48000, frames))
                self.assertEqual(wav.readframes(frames), pcm)

    def test_short_pcm_pipe_cannot_publish_a_partial_group(self):
        out = self.directory / "short-pipe"
        # Only the final sample of the second stereo frame block is missing.
        pcm = self.make_program(257)[:-2]
        cmd = subprocess.run(self.pipe_command(out, 257), input=pcm, capture_output=True,
                             env={**os.environ, "FFW_TEST_WAVE_SIGNAL_FIRST": "1"}, timeout=15)
        self.assertNotEqual(cmd.returncode, 0)
        self.assertIn(b"ended before the declared frame count", cmd.stderr)
        failure = json.loads((out / "transport-failure.json").read_text())
        self.assertEqual(set(failure["peers"]), {"1", "2"})
        self.assertTrue(all(peer["failure"] == "source_eof" for peer in failure["peers"].values()))
        self.assertFalse((out / "audio").exists())
        self.assertFalse((out / "preparing").exists())

    def test_matching_corruption_on_all_receivers_fails_source_comparison(self):
        self.make_program(259)
        out = self.directory / "mismatch"
        cmd = self.run_group(out, 2, poisoned=True)
        self.assertNotEqual(cmd.returncode, 0)
        self.assertIn("receiver samples differ from the source PCM", cmd.stderr)
        self.assertFalse((out / "audio").exists())
        # Both peers received authenticated media, sent their actual final
        # credits and completed END. Failure must be downstream of transfer.
        for i in (1, 2):
            records = json.loads((out / f"member-{i}.events.json").read_text())
            terminal = next(record for record in records if record["event"] == "done")
            self.assertIs(terminal["finish_permitted"], True)
            self.assertEqual(terminal["captured_frames"], 259)


if __name__ == "__receiver__":
    receive(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
