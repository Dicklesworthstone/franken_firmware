"""Synthetic RTP wire records and independent localhost receiver PCM checks."""
import hashlib
import json
import shutil
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import wave

from test_wave_group import ROOT
import test_wave_group

sys.path.insert(0, str(ROOT / "scripts/playback"))
from rtp_source import MAX_PACKETS, read_l16, stage_rate_conversion
from decoder import DecodedSource, DecoderError


def packet(seq, stamp, pcm, *, ssrc=13, pt=97, flags=0x80, extra=b"", padding=b""):
    return struct.pack(">BBHII", flags, pt, seq, stamp, ssrc) + extra + pcm + padding


def dump(*packets):
    # rtpdump records store packet size, original wire size and arrival offset.
    return (b"#!rtpplay1.0 0.0.0.0/0\n" + bytes(16)
            + b"".join(struct.pack(">HHI", len(p) + 8, len(p), i) + p for i, p in enumerate(packets)))


def report(stamp, ntp, *, source=13):
    return struct.pack(">BBHIQIII", 0x80, 200, 6, source, ntp, stamp, 2, 8)


def control(record):
    return struct.pack(">HHI", 8 + len(record), 0, 1) + record


class RtpSourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "input.rtpdump"

    def read(self, wire, **options):
        self.path.write_bytes(wire)
        return read_l16(self.path, **{"payload_type": 97, "rate": 48000, **options})

    def test_wrap_reorder_padding_extensions_and_duplicate(self):
        a = packet(65535, 0xffffffff, b"\x01\x02\xff\x00")
        # One CSRC, one extension word and a two-byte RTP pad, marker set.
        b = packet(0, 0, b"\x00\x03\x00\x04", flags=0xb1, pt=225,
                   extra=bytes(4) + struct.pack(">HHI", 123, 1, 45), padding=b"\x00\x02")
        clip, clock = self.read(dump(b, a, b))
        self.assertEqual(clip.pcm, b"\x02\x01\x00\xff\x03\x00\x04\x00")
        self.assertEqual(clock["first_sequence"], 65535)
        self.assertEqual(clock["first_timestamp"], 0xffffffff)
        self.assertEqual(clock["reordered_packets"], 1)
        self.assertEqual(clock["duplicate_packets"], 1)
        self.assertEqual(clock["unique_packets"], 2)

    def test_incomplete_or_mixed_timeline_fails(self):
        a = packet(1, 10, bytes(4))
        for wire, error in [
                (dump(), "empty"), (dump(a)[:-1], "complete RTP"),
                (dump(a, packet(3, 11, bytes(4))), "sequence"),
                (dump(a, packet(2, 12, bytes(4))), "timestamp"),
                (dump(a, packet(1, 10, b'abcd')), "conflicting"),
                (dump(a, packet(2, 11, bytes(4), ssrc=12)), "source changed"),
                (dump(packet(1, 0, bytes(4), pt=98)), "payload type"),
                (dump(packet(1, 0, bytes(4), flags=0xa0)), "padding"),
                (dump(packet(1, 0, bytes(2), flags=0x90)), "extension"),
                (dump(a, packet(19, 29, bytes(4)), packet(2, 11, bytes(4))), "reorder window")]:
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                self.read(wire)
        with self.assertRaisesRegex(ValueError, "packet count"):
            self.read(dump(*([a] * (MAX_PACKETS + 1))))
        with self.assertRaisesRegex(ValueError, "payload type"):
            self.read(dump(a), payload_type=10)

    def test_sender_clock_interpolation_crosses_both_counter_wraps(self):
        stamp = 0xfffffff0
        tick = 1 << 32
        ntp = (1 << 64) - 3 * tick // 4
        first = report((stamp - 24_000) & 0xffffffff, ntp)
        last = report((stamp + 24_000) & 0xffffffff, tick // 4)
        rr = struct.pack(">BBHI", 0x80, 201, 1, 25)
        wire = dump(packet(12, stamp, bytes(8))) + control(last + rr) + control(first) + control(first)
        clip, meta = self.read(wire)
        self.assertEqual(clip.frames, 2)
        clock = meta["sender_clock"]
        self.assertEqual(clock["basis"], "observed_sender_rate")
        self.assertEqual(clock["unique_anchors"], 2)
        self.assertEqual(clock["reference_frame"], -24_000)
        self.assertEqual(clock["span_frames"], 48_000)
        self.assertEqual(clock["span_ntp_ticks"], str(1 << 32))
        self.assertEqual(clock["first_frame_ntp64"], "ffffffffc0000000")

    def test_absent_unrelated_and_invalid_sender_reports(self):
        wire = dump(packet(12, 99, bytes(4)))
        _, meta = self.read(wire + control(report(99, 0)) + control(report(99, 2, source=99)))
        self.assertNotIn("sender_clock", meta)
        for body, reason in [
                (report(99, 1) + report(99, 2), "conflicting"),
                (report(99, 1000) + report(104, 900), "discontinuous"),
                (report(4_000_000, 1), "horizon"),
                (report(99, 42)[:-4], "compound member"),
                (struct.pack(">BBH", 0x81, 200, 0), "sender report length"),
                (struct.pack(">BBHI", 0xa0, 201, 1, 7), "padding")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.read(wire + control(body))

    def cli(self, out, rate, pt):
        peer = self.root / "receiver"
        if not peer.exists():
            # Independent peer from the WAV end-to-end suite, consuming signed packets.
            peer.write_text(f"#!{sys.executable}\nimport runpy\n"
                            f"runpy.run_path({test_wave_group.__file__!r}, run_name='__receiver__')\n")
            peer.chmod(0o700)
        return [sys.executable, str(ROOT / "scripts/playback/group.py"), "--binary", str(peer),
                "--rtp-l16", str(self.path), "--rtp-rate", str(rate), "--rtp-payload-type", str(pt),
                "--members", "2", "--output-dir", str(out)]

    def test_converter_binds_the_snapshot_of_the_admitted_packets(self):
        clip, _ = self.read(dump(packet(41, 0, b"abcd", pt=10)), rate=44100, payload_type=10)
        staged = self.root / "capture.wav"
        digest = stage_rate_conversion(staged, clip, 44100)
        self.assertEqual(hashlib.sha256(staged.read_bytes()).hexdigest(), digest)
        self.assertEqual(staged.stat().st_mode & 0o777, 0o400)
        data = bytearray(staged.read_bytes())
        data[-1] ^= 1
        # Simulate tampering by the file owner despite the frozen staging mode.
        staged.chmod(0o600)
        staged.write_bytes(data)
        with patch("subprocess.Popen") as spawn:
            with self.assertRaisesRegex(DecoderError, "admitted_source_mismatch"):
                DecodedSource(staged, frames=2, expected_sha256=digest)
            spawn.assert_not_called()

    @unittest.skipUnless(shutil.which("ffmpeg"), "host FFmpeg required")
    def test_44100_clock_uses_one_attested_converter_for_both_rooms(self):
        for frames, pt in ((1, 10), (4411, 100)):
            with self.subTest(frames=frames, pt=pt):
                samples = [(100 + i, 4000 - i) for i in range(frames)]
                native = b"".join(struct.pack(">hh", *lr) for lr in samples)
                self.path.write_bytes(dump(packet(41, 123, native, pt=pt)) + control(report(123, 1 << 42)))
                out = self.root / str(frames)
                result = subprocess.run(self.cli(out, 44100, pt), capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, result.stderr)
                row = json.loads(result.stdout)
                wanted = (frames * 160 + 146) // 147
                # Independent raw BE input and unrestricted output, trimmed by this
                # oracle at the end of the actual source interval.
                oracle = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error",
                                         "-f", "s16be", "-ar", "44100", "-ac", "2", "-i", "pipe:0",
                                         "-ar", "48000", "-f", "s16le", "pipe:1"], check=True,
                                        input=native + bytes(256), capture_output=True, timeout=5)
                canonical = oracle.stdout[:wanted * 4]
                self.assertEqual(len(canonical), wanted * 4)
                self.assertTrue(any(canonical))
                self.assertEqual(row["frames"], wanted)
                self.assertEqual(row["rtp"]["source_frames"], frames)
                self.assertEqual(row["rtp"]["clock_rate_hz"], 44100)
                self.assertEqual(row["rtp"]["native_pcm_sha256"], hashlib.sha256(
                    b"".join(struct.pack("<hh", *lr) for lr in samples)).hexdigest())
                self.assertEqual(row["source_pcm_sha256"], hashlib.sha256(canonical).hexdigest())
                self.assertTrue(row["decoder"]["complete"])
                self.assertEqual(row["decoder"]["frames"], wanted)
                self.assertEqual(len(row["members"]), 2)
                for member in row["members"].values():
                    with wave.open(str(out / "audio" / member["file"]), "rb") as audio:
                        self.assertEqual(audio.getframerate(), 48000)
                        self.assertEqual(audio.readframes(wanted + 1), canonical)

    def test_group_cli_publishes_timestamp_ordered_samples_for_every_room(self):
        blocks = []
        little = bytearray()
        frames = 0
        for seq, n in enumerate((141, 263, 21), 22):
            samples = [(frame - 300, 700 - frame) for frame in range(frames, frames + n)]
            blocks.append(packet(seq, 135 + frames, b"".join(struct.pack(">hh", *lr) for lr in samples)))
            little.extend(b"".join(struct.pack("<hh", *lr) for lr in samples))
            frames += n
        self.path.write_bytes(dump(blocks[1], blocks[0], blocks[2]) + control(report(135, 1 << 40)))
        out = self.root / "group"
        args = self.cli(out, 48000, 97)
        result = subprocess.run(args, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        info = json.loads(result.stdout)
        self.assertEqual(info["frames"], frames)
        self.assertEqual(info["source_pcm_sha256"], hashlib.sha256(little).hexdigest())
        self.assertEqual(info["rtp"]["first_timestamp"], 135)
        self.assertEqual(info["rtp"]["sender_clock"]["first_frame_ntp64"], "0000010000000000")
        self.assertEqual(info["rtp"]["sender_clock"]["basis"], "single_report_nominal_rate")
        self.assertGreater(info["anchor_ns"], 256_000_000_000)
        self.assertEqual(set(info["members"]), {"member-1", "member-2"})
        for row in info["members"].values():
            with wave.open(str(out / "audio" / row["file"]), "rb") as audio:
                self.assertEqual(audio.readframes(frames + 1), little)
        self.path.write_bytes(dump(blocks[0], blocks[2]))
        args[-1] = str(self.root / "invalid-group")
        result = subprocess.run(args, capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"sequence", result.stderr)
        self.assertFalse(Path(args[-1]).exists())
