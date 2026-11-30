"""Board-profile group output contract checks using synthetic HAL events and bytes."""
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import protected
# Reuse the independently defined successful retained-HAL event fixture.
import test_protected_oracle

ANCHOR = 1_700_000_000_123_456_789


class ProtectedGroupOutputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.capture = Path(tmp.name) / "capture.jsonl"
        self.wav = self.capture.with_suffix(".wav")

    def rows(self, channels, counts):
        start, result = 0, []
        le = bytearray()
        for n in counts:
            be = bytearray()
            for i in range(start, start + n):
                for j in range(channels):
                    value = ((i * 2801 + j * 20137) % 65536) - 32768
                    be.extend(struct.pack(">h", value))
                    le.extend(struct.pack("<h", value))
            result.append({"start_frame": start, "frames": n, "channels": channels,
                           "presentation_ns": ANCHOR + start * 10**9 // 48000,
                           "pcm_be16_hex": be.hex()})
            start += n
        return result, le

    def write(self, rows):
        self.capture.write_text("".join(json.dumps(row) + "\n" for row in rows))

    def export(self, board, frames=257):
        return protected.export_capture(self.capture, self.wav, board=board, frames=frames, anchor_ns=ANCHOR)

    def test_every_driver_sample_and_nonzero_tail_of_both_layouts(self):
        for channels, board in ((2, "play1"), (5, "play5")):
            with self.subTest(channels=channels):
                self.wav = self.capture.with_name(board + ".wav")
                rows, pcm = self.rows(channels, [192, 64, 256])
                self.write(rows)
                result = self.export(board)
                self.assertEqual(result["source_frames"], 257)
                self.assertEqual(result["padding_frames"], 255)
                self.assertEqual(result["frames"], 512)
                self.assertEqual(result["submissions"], 3)
                self.assertEqual(result["pcm_sha256"], hashlib.sha256(pcm).hexdigest())
                with wave.open(str(self.wav), "rb") as src:
                    self.assertEqual(src.getparams()[:4], (channels, 2, 48000, 512))
                    self.assertEqual(src.readframes(512), pcm)
                with self.assertRaises(FileExistsError):
                    self.export(board)

    def test_wrong_profile_late_fragments_missing_or_extra_padding_refused(self):
        rows, _ = self.rows(5, [256, 256])
        for change in ("channels", "clock", "position", "no_tail", "extra", "too_many", "bad_hex"):
            with self.subTest(change=change):
                bad = copy.deepcopy(rows)
                if change == "clock":
                    bad[-1]["presentation_ns"] += 1
                elif change == "position":
                    bad[-1]["start_frame"] -= 1
                elif change == "channels":
                    bad[-1]["channels"] = 2
                elif change == "bad_hex":
                    bad[-1]["pcm_be16_hex"] = "zz" + bad[-1]["pcm_be16_hex"][2:]
                elif change == "no_tail":
                    bad.pop()
                elif change == "too_many":
                    bad, _ = self.rows(5, [128, 128, 128, 127, 1])
                else:
                    bad.append(bad[-1])
                self.write(bad)
                with self.assertRaises(ValueError):
                    self.export("play5")
                self.assertFalse(self.wav.exists())

    def test_special_capture_and_invalid_range_refused(self):
        os.mkfifo(self.capture)
        for board, frames in (("play5", 1), ("play3", 1), ("play1", 0), ("play1", 1_000_001)):
            with self.subTest(board=board, frames=frames), self.assertRaises(ValueError):
                self.export(board, frames)
        self.assertFalse(self.wav.exists())

    def test_cancelled_board_must_release_buffers_without_final_permission(self):
        stopped = test_protected_oracle.ProtectedOracleTests.completion()
        stopped.update(event="stopped", peer_id=2, finish_permitted=False)
        stopped["render"]["natural_complete"] = False
        protected.validate_stop(stopped, board="play5", peer=2, frames=257)
        for key, value in (("stop_acknowledged", False), ("pending_buffers", 1), ("in_flight", 1)):
            bad = copy.deepcopy(stopped)
            bad["render"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                protected.validate_stop(bad, board="play5", peer=2, frames=257)

    def test_natural_end_requires_all_packets_exact_frames_and_release_of_driver_buffers(self):
        good = test_protected_oracle.ProtectedOracleTests.completion()
        good.update(peer_id=2, finish_permitted=True)
        protected.validate_done(good, board="play5", peer=2, frames=257)
        cases = [("event", "stopped"), ("peer_id", True), ("finish_permitted", False),
                 ("render.state", "draining"), ("render.stop_acknowledged", False),
                 ("render.natural_complete", False), ("render.pending_buffers", 1),
                 ("render.in_flight", 1), ("render.concealed_frames", 1),
                 ("render.timeline_silence_frames", 1), ("render.submitted_frames", 257),
                 ("render.render.frames_generated", 511), ("render.first_timing_fault", {}),
                 ("render.ingress.by_code.admitted", 1), ("render.ingress.credit_refused", False)]
        for path, value in cases:
            with self.subTest(path=path):
                bad = copy.deepcopy(good)
                obj = bad
                *parents, leaf = path.split(".")
                for key in parents:
                    obj = obj[key]
                obj[leaf] = value
                with self.assertRaises(ValueError):
                    protected.validate_done(bad, board="play5", peer=2, frames=257)


if __name__ == "__main__":
    unittest.main()
