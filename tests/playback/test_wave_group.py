"""Exercise the WAV group CLI with independent UDP receiver processes on localhost."""
import hashlib
import hmac
import json
import os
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


def receive(args):
    mode, *flags = args
    assert mode == "--source-loopback-receive"
    options = dict(zip(flags[::2], flags[1::2]))
    peer = int(options["--peer-id"])
    stream = int(options["--stream-id"])
    epoch = int(options["--epoch"])
    cmd, secret = input().split()
    assert cmd == "KEY"
    key = bytes.fromhex(secret)
    poisoned = os.environ.get("FFW_TEST_WAVE_CORRUPT_CAPTURE") == "1"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as media, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ctrl:
        media.bind(("127.0.0.1", 0))
        media.settimeout(8)
        ctrl.bind(("127.0.0.1", 0))
        event("ready", peer_id=peer, media="127.0.0.1:%d" % media.getsockname()[1],
              control="127.0.0.1:%d" % ctrl.getsockname()[1])
        cmd, control_endpoint, text_anchor, text_frames = input().split()
        assert cmd == "START"
        host, port = control_endpoint.rsplit(":", 1)
        assert host == "127.0.0.1"
        sender_control = (host, int(port))
        anchor, frames = int(text_anchor), int(text_frames)
        event("started", expected_frames=frames, anchor_ns=anchor,
              uncertainty_ns=1_000_000, host_ns=time.time_ns())
        position = sequence = 0
        with open(options["--output"], "x", encoding="ascii") as capture:
            while position < frames:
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
                if poisoned and not sequence:
                    # Both trusted test receivers corrupt the same first sample after MAC validation.
                    payload = bytes([payload[0] ^ 1]) + payload[1:]
                row = {"start_frame": position, "presentation_ns": presentation,
                       "frames": length, "pcm_be16_hex": payload.hex()}
                capture.write(json.dumps(row, separators=(",", ":")) + "\n")
                position += length
                sequence += 1
                ctrl.sendto(report(key, peer, stream, epoch, sequence), sender_control)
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

    def run_group(self, out, count, *options, poisoned=False):
        return subprocess.run(
            [sys.executable, str(ROOT / "scripts/playback/group.py"), "--binary", str(self.receiver),
             "--input", str(self.source), "--members", str(count), "--output-dir", str(out), *options],
            env={**os.environ, "FFW_TEST_WAVE_CORRUPT_CAPTURE": str(int(poisoned))},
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
