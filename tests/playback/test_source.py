import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import source

VECTORS = ROOT / "crates/franken-codec/tests/vectors"
LONG = ROOT / "tests/source_runtime/vectors"


class SourceAdmissionTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "user-selected-file.bin"

    def inspect(self, data):
        self.path.write_bytes(data)
        return source.inspect_source(self.path)

    def test_source_frame_horizons_against_codec_reference_files(self):
        # Native horizons come from PCM independently produced by the S02
        # reference decoders. 44.1 kHz wire counts include bridge flush.
        expected = {"vorbis_48000": 24000, "vorbis_44100": 24103,
                    "mp3_48000": 24000, "mp3_44100": 24070, "mp3_48000_long": 72000}
        for folder, manifest in ((VECTORS, "s02_vectors.json"), (LONG, "long_vectors.json")):
            for row in json.loads((folder / manifest).read_text())["tracks"]:
                if row["id"] not in expected:
                    continue
                with self.subTest(row["id"]):
                    data = (folder / row["file"]).read_bytes()
                    info = self.inspect(data)
                    self.assertEqual(info.frames, expected.pop(row["id"]))
                    self.assertEqual(info.native_frames * row["channels"] * 2,
                                     (folder / row["reference"]["file"]).stat().st_size)
                    self.assertEqual((info.size, info.sha256), (len(data), hashlib.sha256(data).hexdigest()))
                    self.assertEqual((info.rate, info.channels), (row["rate_hz"], row["channels"]))
        self.assertFalse(expected)

    def test_ogg_checks_structure_and_crc(self):
        data = (VECTORS / "vorbis_48000.ogg").read_bytes()
        last = data.rindex(b"OggS")
        for damaged in (data[:-1], data[:last], data[:-1] + bytes([data[-1] ^ 1]),
                        data + data, data[:28], data + b"extra"):
            with self.assertRaises(ValueError):
                self.inspect(damaged)

    def test_ogg_rejects_checksum_valid_impossible_end_position(self):
        data = bytearray((VECTORS / "vorbis_48000.ogg").read_bytes())
        last = data.rindex(b"OggS")
        struct.pack_into("<q", data, last + 6, 999999)
        struct.pack_into("<I", data, last + 22, 0)
        struct.pack_into("<I", data, last + 22, source._ogg_crc(bytes(data[last:])))
        with self.assertRaisesRegex(ValueError, "overlap"):
            self.inspect(data)

    def test_mp3_checks_gapless_header_and_each_physical_frame(self):
        data = (VECTORS / "mp3_48000.mp3").read_bytes()
        at = data.index(b"Info")
        for damaged in (data[:-1], data + b"tail", data[:45], data.replace(b"Info", b"lost", 1),
                        data[:at + 8] + bytes(4) + data[at + 12:],
                        data[:at + 12] + bytes(4) + data[at + 16:],
                        data.replace(b"Lavc", b"None", 1)):
            with self.assertRaises(ValueError):
                self.inspect(damaged)
        self.assertEqual(self.inspect(data + b"TAG" + bytes(125)).frames, 24000)
        self.assertEqual(self.inspect(data.replace(b"Info", b"Xing", 1)).frames, 24000)

    def test_chained_or_mutating_formats_are_outside_the_profile(self):
        for name in ("chain_mp3_44100_48000.mp3", "chain_vorbis_44100_48000.ogg"):
            with self.assertRaises(ValueError):
                self.inspect((VECTORS / name).read_bytes())

    def test_bounds_and_nonregular_inputs(self):
        with self.assertRaises(ValueError):
            self.inspect(b"")
        with self.path.open("wb") as f:
            f.truncate(source.MAX_SOURCE_BYTES + 1)
        with self.assertRaises(ValueError):
            source.inspect_source(self.path)
        fifo = self.path.with_name("fifo")
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            source.inspect_source(fifo)

    def test_receiver_horizon_applies_to_post_bridge_length(self):
        from unittest.mock import patch
        data = (VECTORS / "mp3_44100.mp3").read_bytes()
        with patch.object(source, "MAX_FRAMES", 24069), self.assertRaisesRegex(ValueError, "horizon"):
            self.inspect(data)


if __name__ == "__main__":
    unittest.main()
