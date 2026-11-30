"""Managed host decoding through real pipes and independent localhost receivers.

The receivers exercise the public process/transport contract; they are not Rust
speaker or retained-HAL qualification. FFmpeg positives use generated samples.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import wave
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group

GROUP = ROOT / "scripts/playback/group.py"
FFMPEG = shutil.which("ffmpeg")


class DecodedGroupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "local source.wav"
        self.receiver = self.directory / "independent-decoded-receiver"
        receiver_source = ROOT / "tests/playback/test_wave_group.py"
        self.receiver.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(receiver_source)!r}, run_name='__receiver__')\n",
            encoding="utf-8")
        self.receiver.chmod(0o700)
        self.decoder = self.directory / "scripted-decoder"
        # Exercise real process ownership and byte accounting, while deliberately
        # injecting decoder faults unavailable from normal lossless input.
        self.decoder.write_text(
            f"#!{sys.executable}\n" + r'''
import os
from pathlib import Path
import sys
import time
import wave

mode = os.environ["FFW_TEST_DECODER_MODE"]
Path(os.environ["FFW_TEST_DECODER_PID"]).write_text(str(os.getpid()), encoding="ascii")
if mode == "stderr-flood":
    os.write(2, b"private decoder diagnostic\n" * 8192)
    time.sleep(60)
else:
    with wave.open(sys.stdin.buffer, "rb") as source:
        data = source.readframes(source.getnframes())
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    marker = Path(os.environ["FFW_TEST_DECODER_FIRST_PACKET"])
    if mode == "transport-and-exit":
        # Require all healthy-member samples, independent of OS pipe capacity
        # or scheduling between the first and last media packets.
        marker = marker.parent / "member-1.jsonl"
    deadline = time.monotonic() + 6
    while not marker.exists() and time.monotonic() < deadline:
        time.sleep(0.005)
    if not marker.exists():
        sys.exit(8)
    if mode == "transport-and-exit":
        # The source cannot exit until the good receiver has every frame.
        # Delay beyond the stalled sibling's remaining send window so the
        # controller's partial-source attestation, rather than service(), fails.
        time.sleep(0.5)
        sys.exit(7)
    if mode == "full-then-exit":
        time.sleep(0.05)
        sys.exit(7)
    if mode == "full-then-hang":
        time.sleep(60)
    if mode == "surplus":
        sys.stdout.buffer.write(b"excess")
        sys.stdout.buffer.flush()
''', encoding="utf-8")
        self.decoder.chmod(0o700)

    def program(self, frames):
        pcm = b"".join(struct.pack("<hh", (i * 7297 % 65536) - 32768,
                                  32767 - (i * 3253 % 65536)) for i in range(frames))
        with wave.open(str(self.source), "wb") as out:
            out.setparams((2, 2, 48000, 0, "NONE", ""))
            out.writeframes(pcm)
        return pcm

    def command(self, output, frames, *options, source=None, env=None):
        return subprocess.run(
            [sys.executable, str(GROUP), "--binary", str(self.receiver),
             "--input", str(source or self.source), "--members", "2",
             "--output-dir", str(output), "--decode-frames", str(frames), *options],
            env={**os.environ, **(env or {})}, capture_output=True, text=True, timeout=25)

    def decoded(self, path, expected):
        with wave.open(str(path), "rb") as out:
            self.assertEqual(out.getparams()[:4], (2, 2, 48000, len(expected) // 4))
            self.assertEqual(out.readframes(len(expected) // 4 + 1), expected)

    @unittest.skipUnless(FFMPEG, "FFmpeg is required for actual decoder integration")
    def test_lossless_flac_excerpt_uses_one_authenticated_group_timeline(self):
        count, start, frames = 5509, 37, 17 * 256 + 133
        original = self.program(count)
        flac = self.directory / "decoded local source.flac"
        encode = subprocess.run(
            [FFMPEG, "-nostdin", "-hide_banner", "-loglevel", "error", "-i", str(self.source),
             "-c:a", "flac", str(flac)], capture_output=True, timeout=10)
        self.assertEqual(encode.returncode, 0, encode.stderr.decode())
        output = self.directory / "flac-group"
        result = self.command(output, frames, "--decode-start-frame", str(start),
                              "--decoder-binary", FFMPEG, source=flac)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        expected = original[start * 4:(start + frames) * 4]
        self.assertEqual(report, json.loads((output / "audio/session.json").read_text()))
        self.assertEqual((report["frames"], report["codec"]), (frames, "pcm-s16le"))
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(report["source_sha256"], hashlib.sha256(flac.read_bytes()).hexdigest())
        self.assertEqual(set(report["members"]), {"member-1", "member-2"})
        self.assertEqual((report["decoder"]["start_frame"], report["decoder"]["frames"],
                          report["decoder"]["bytes_read"], report["decoder"]["returncode"],
                          report["decoder"]["complete"]), (start, frames, frames * 4, 0, True))
        for member in report["members"].values():
            self.decoded(output / "audio" / member["file"], expected)

    @unittest.skipUnless(FFMPEG, "FFmpeg is required for actual decoder integration")
    def test_healthy_member_survives_transport_failure_after_decoder_attestation(self):
        frames = 20 * 256 + 13
        expected = self.program(frames)
        output = self.directory / "decoded-stall"
        result = self.command(output, frames, "--decoder-binary", FFMPEG,
                              env={"FFW_TEST_WAVE_STALL_PEER": "2"})
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((output / "audio").exists())
        report = json.loads((output / "transport-failure.json").read_text())
        self.assertEqual(set(report["settled_members"]), {"1"})
        self.assertIs(report["decoder"]["complete"], True)
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.decoded(output / "partial/member-1.wav", expected)
        self.assertFalse((output / "partial/member-2.wav").exists())

    def test_invalid_decode_options_do_not_start_children_or_create_run_artifacts(self):
        self.program(257)
        cases = (
            {"decode_start_frame": 0},
            {"decoder_binary": self.decoder},
            {"decode_frames": 0},
            {"decode_frames": True},
            {"decode_frames": 1_000_001},
            {"decode_frames": 257, "decode_start_frame": -1},
            {"decode_frames": 257, "decode_start_frame": (1 << 63) - 1},
            {"decode_frames": 257, "wav_frames": 257},
            {"decode_frames": 257, "wav_start_frame": 0},
            {"decode_frames": 257, "pcm_frames": 257},
            {"decode_frames": 257, "pcm_copies": 2, "profiles": ("prepared", "play5")},
        )
        with mock.patch.object(group, "Children", side_effect=AssertionError("children started")):
            for number, options in enumerate(cases):
                with self.subTest(options=options):
                    output = self.directory / f"invalid-{number}"
                    with self.assertRaises(ValueError):
                        group.play(self.receiver, self.source, 2, output, **options)
                    self.assertFalse(output.exists())
            output = self.directory / "stdin-decode-conflict"
            with self.assertRaises(ValueError):
                group.play(self.receiver, None, 2, output, pcm_input=object(), pcm_frames=257,
                           decode_frames=257)
            self.assertFalse(output.exists())

    def run_fault(self, mode, frames=257, *, stall=False):
        self.program(frames)
        output = self.directory / mode
        pid = self.directory / f"{mode}.pid"
        env = {"FFW_TEST_DECODER_MODE": mode, "FFW_TEST_DECODER_PID": str(pid),
               "FFW_TEST_DECODER_FIRST_PACKET": str(output / "first-datagram.sha256"),
               "FFW_TEST_WAVE_SIGNAL_FIRST": "1"}
        if stall:
            env["FFW_TEST_WAVE_STALL_PEER"] = "2"
        result = self.command(output, frames, "--decoder-binary", str(self.decoder), env=env)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse((output / "audio").exists())
        self.assertFalse(list(output.glob("partial/*.wav")))
        self.assertTrue(pid.exists(), "the managed source process never started")
        with self.assertRaises(ProcessLookupError):
            os.kill(int(pid.read_text()), 0)
        return output, result

    def test_all_bytes_and_final_credit_do_not_override_nonzero_decoder_exit(self):
        output, result = self.run_fault("full-then-exit")
        self.assertTrue((output / "first-datagram.sha256").exists())
        self.assertIn("decoder", result.stderr.lower())

    def test_unterminated_decoder_is_cancelled_after_exact_samples(self):
        output, result = self.run_fault("full-then-hang")
        self.assertTrue((output / "first-datagram.sha256").exists())
        self.assertIn("decoder", result.stderr.lower())

    def test_surplus_pcm_invalidates_an_otherwise_complete_group(self):
        output, result = self.run_fault("surplus")
        self.assertTrue((output / "first-datagram.sha256").exists())
        self.assertIn("decoder", result.stderr.lower())

    def test_stderr_flood_is_bounded_and_cannot_enter_publication(self):
        _, result = self.run_fault("stderr-flood")
        self.assertLess(len(result.stdout) + len(result.stderr), 4096)
        self.assertNotIn("private decoder diagnostic", result.stderr)

    def test_bad_source_cannot_publish_a_healthy_partial_after_peer_stall(self):
        output, result = self.run_fault("transport-and-exit", 20 * 256 + 13, stall=True)
        report = json.loads((output / "transport-failure.json").read_text())
        self.assertEqual(report["settled_members"], {})
        self.assertIsNone(report["source_pcm_sha256"])
        self.assertIn("decoder", str(report).lower())
        # The source check happens even when a sibling supplied valid final credit.
        self.assertEqual(report["peers"]["1"]["sent_frames"], 20 * 256 + 13)
        self.assertEqual(report["peers"]["1"]["consumed_next"], 21)
        self.assertEqual(report["peers"]["2"]["failure"], "send_deadline")
        self.assertIn("failed", result.stderr)


if __name__ == "__main__":
    unittest.main()
