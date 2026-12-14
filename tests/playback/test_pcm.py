import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import pcm


ANCHOR = 1_700_000_000_123_456_789


def capture_rows(count):
    """Same stereo sample pattern as Rust's finite_capture_prevents_* test."""
    rows = []
    for start in range(0, count, 256):
        frames = min(256, count - start)
        rows.append({"start_frame": start, "presentation_ns": ANCHOR + start * 10**9 // 48000,
                     "frames": frames,
                     "pcm_be16_hex": "".join(f"{n % 65536:04x}1234" for n in range(start, start + frames))})
    return rows


def encode(rows):
    return b"".join(json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n" for row in rows)


class CaptureTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.source = self.directory / "receiver.jsonl"
        self.target = self.directory / "room.wav"

    def export(self, frames):
        return pcm.export_capture(self.source, self.target, frames=frames, anchor_ns=ANCHOR)

    def test_interrupted_batch_never_publishes_or_bypasses_later_validation(self):
        frames = pcm.EXPORT_BATCH_BLOCKS * 256 * 2 + 1
        rows = capture_rows(frames)
        self.source.write_bytes(encode(rows))
        stop = Mock(side_effect=InterruptedError("stopped during export"))
        with self.assertRaises(InterruptedError):
            pcm.export_capture(self.source, self.target, frames=frames, anchor_ns=ANCHOR, checkpoint=stop)
        stop.assert_called_once_with()
        self.assertFalse(self.target.exists())
        rows[-1]["presentation_ns"] += 1
        self.source.write_bytes(encode(rows))
        checkpoint = Mock()
        with self.assertRaisesRegex(ValueError, "presentation_ns"):
            pcm.export_capture(self.source, self.target, frames=frames, anchor_ns=ANCHOR,
                               checkpoint=checkpoint)
        self.assertEqual(checkpoint.call_count, 2)
        self.assertFalse(self.target.exists())

    def test_rust_serializer_layout_and_complete_stereo_wav(self):
        frames = 600
        rows = capture_rows(frames)
        rows[0]["pcm_be16_hex"] = "80007fff" + rows[0]["pcm_be16_hex"][8:]
        data = encode(rows)
        self.source.write_bytes(data)
        self.assertEqual(pcm.validate_horizon(frames, ANCHOR), len(data))
        result = self.export(frames)
        expected = struct.pack("<hh", -32768, 32767) + b"".join(
            struct.pack("<hH", n, 0x1234) for n in range(1, frames))
        self.assertEqual(result, {"frames": 600, "blocks": 3,
                                  "pcm_sha256": hashlib.sha256(expected).hexdigest(),
                                  "capture_sha256": hashlib.sha256(data).hexdigest()})
        with wave.open(str(self.target), "rb") as reader:
            self.assertEqual((reader.getsampwidth(), reader.getnchannels(), reader.getframerate(),
                              reader.getnframes()), (2, 2, 48000, 600))
            self.assertEqual(reader.readframes(601), expected)

    def test_cli_preserves_entire_long_vector_and_refuses_overwrite(self):
        reference = (ROOT / "tests/source_runtime/vectors/mp3_48000_long.ref.s16").read_bytes()
        frames = len(reference) // 4
        with self.source.open("wb") as writer:
            for start in range(0, frames, 256):
                block = reference[start * 4:(start + 256) * 4]
                samples = struct.unpack(f"<{len(block) // 2}h", block)
                big = struct.pack(f">{len(samples)}h", *samples)
                writer.write(encode([{"start_frame": start, "presentation_ns": ANCHOR + start * 10**9 // 48000,
                                      "frames": len(block) // 4, "pcm_be16_hex": big.hex()}]))
        command = [sys.executable, str(ROOT / "scripts/playback/pcm.py"), str(self.source),
                   str(self.target), "--frames", str(frames), "--anchor-ns", str(ANCHOR)]
        report = json.loads(subprocess.run(command, check=True, capture_output=True).stdout)
        self.assertEqual(report["pcm_sha256"], hashlib.sha256(reference).hexdigest())
        with wave.open(str(self.target), "rb") as output:
            self.assertEqual(output.readframes(frames), reference)
        self.assertEqual(subprocess.run(command, capture_output=True).returncode, 2)

    def test_exact_final_block_required_and_timeline_preserved(self):
        rows = capture_rows(513)
        for data in (encode(rows[:-1]), encode(rows) + encode(rows[-1:]),
                     encode([rows[0], rows[2], rows[1]]), encode([rows[0], rows[0], rows[2]]),
                     encode([rows[0], dict(rows[1], frames=255), rows[2]]),
                     encode([rows[0], dict(rows[1], presentation_ns=rows[1]["presentation_ns"]+1), rows[2]])):
            self.source.write_bytes(data)
            with self.assertRaises(ValueError):
                self.export(513)
            self.assertFalse(self.target.exists())

    def test_reject_bad_json_types_hex_and_line_bounds(self):
        row = capture_rows(1)[0]
        data = encode([row])
        refusals = [data[:-1], data + b"\n", b"{}\n", b"[1]\n", b"\xff\n",
                    b" " * 10000 + data,
                    data.replace(b'"frames":1', b'"frames":1,"frames":1'),
                    encode([dict(row, frames=True)]), encode([dict(row, start_frame=0.)]),
                    encode([dict(row, pcm_be16_hex="00  0000")]),
                    encode([dict(row, pcm_be16_hex="ff")]), encode([dict(row, unexpected=1)])]
        for index, value in enumerate(refusals):
            with self.subTest(index=index):
                self.source.write_bytes(value)
                with self.assertRaises(ValueError):
                    self.export(1)
                self.assertFalse(self.target.exists())

    def test_cannot_replace_an_existing_file_or_symlink(self):
        self.source.write_bytes(encode(capture_rows(1)))
        self.target.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            self.export(1)
        self.assertEqual(self.target.read_bytes(), b"existing")
        destination = self.directory / "link"
        destination.symlink_to(self.target)
        with self.assertRaises(FileExistsError):
            pcm.export_capture(self.source, destination, frames=1, anchor_ns=ANCHOR)
        self.assertEqual(self.target.read_bytes(), b"existing")

    def test_fifo_is_rejected_without_waiting_for_a_writer(self):
        os.mkfifo(self.source)
        with self.assertRaises(ValueError):
            self.export(1)
        self.assertFalse(self.target.exists())

    def test_failure_before_publication(self):
        self.source.write_bytes(encode(capture_rows(1)))
        with patch.object(pcm.os, "fsync", side_effect=OSError("file sync failed")):
            with self.assertRaises(OSError):
                self.export(1)
        self.assertEqual(list(self.directory.iterdir()), [self.source])

    def test_concurrent_writers_only_publish_once(self):
        self.source.write_bytes(encode(capture_rows(257)))
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            writers = [pool.submit(self.export, 257) for _ in range(2)]
        self.assertEqual(sum(w.exception() is None for w in writers), 1)
        self.assertEqual(sum(isinstance(w.exception(), FileExistsError) for w in writers), 1)
        with wave.open(str(self.target), "rb") as reader:
            self.assertEqual(reader.getnframes(), 257)

    def test_horizon_admission_checks_representable_capture_size(self):
        for n in (1, 255, 256, 257, 4096):
            self.assertEqual(pcm.validate_horizon(n, ANCHOR), len(encode(capture_rows(n))))
        self.assertLess(pcm.validate_horizon(490000, ANCHOR), 4 << 20)
        for n, anchor in ((0, ANCHOR), (525000, ANCHOR), (1_000_001, ANCHOR),
                          (True, ANCHOR), (1, -1), (2, 1 << 62)):
            with self.assertRaises(ValueError):
                pcm.validate_horizon(n, anchor)


if __name__ == "__main__":
    unittest.main()
