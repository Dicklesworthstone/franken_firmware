"""Verify captured samples, independent segment timing, and all-room publication."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import random
import sys
import tempfile
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from program_output import assemble
from session import Track


ANCHOR = 1_700_000_000_123_456_789
MEMBERS = (7, 13)


class ProgramOutputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.run = Path(temporary.name)
        self.tracks = ()
        self.samples = b""
        # A multi-chunk segment and two one-frame segments exercise both the
        # streaming loop and timestamp rounding across non-packet boundaries.
        for index, frames in enumerate((16_385, 1, 1, 257)):
            folder = self.run / f"segment-{index:04}/audio"
            folder.mkdir(parents=True)
            pcm = random.Random(91 + index).randbytes(frames * 4)
            digest = hashlib.sha256(pcm).hexdigest()
            path = self.run / f"source-{index:03}.wav"
            with wave.open(str(path), "wb") as writer:
                writer.setparams((2, 2, 48000, frames, "NONE", ""))
                writer.writeframes(pcm)
            wav = path.read_bytes()
            self.tracks += (Track(path, 0, frames, hashlib.sha256(wav).hexdigest(), digest),)
            anchor = ANCHOR + (len(self.samples) // 4) * 10**9 // 48000
            self.samples += pcm
            blocks = (frames + 255) // 256
            result = {"schema": "ffw.host-group.v1", "codec": "pcm-s16le",
                      "source_pcm_sha256": digest, "anchor_ns": anchor, "frames": frames,
                      "source_start_frame": 0, "source_frames": frames,
                      "members": {}, "transport": {}}
            for member in MEMBERS:
                name = f"member-{member}"
                (folder / f"{name}.wav").write_bytes(wav)
                result["members"][name] = {"profile": "prepared", "file": f"{name}.wav",
                                            "pcm_sha256": digest, "frames": frames, "blocks": blocks}
                result["transport"][str(member)] = {"sent_packets": blocks, "consumed_next": blocks,
                                                    "sent_frames": frames, "failure": None,
                                                    "accepted_reports": 1}
            (folder / "session.json").write_text(json.dumps(result))

    def assemble(self, **options):
        return assemble(self.run, self.tracks, MEMBERS, ANCHOR, **options)

    def test_order_and_samples_for_every_room_and_no_republication(self):
        result = self.assemble()
        audio = self.run / "audio"
        self.assertEqual(json.loads((audio / "session.json").read_text()), result)
        self.assertEqual(result["frames"], len(self.samples) // 4)
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(self.samples).hexdigest())
        self.assertEqual([row["start_frame"] for row in result["segments"]], [0, 16385, 16386, 16387])
        self.assertEqual(result["segments"][2]["anchor_ns"], ANCHOR + 341_375_000)
        for member in MEMBERS:
            with wave.open(str(audio / f"member-{member}.wav"), "rb") as reader:
                self.assertEqual(reader.getparams()[:4], (2, 2, 48000, len(self.samples) // 4))
                self.assertEqual(reader.readframes(result["frames"] + 1), self.samples)
        with self.assertRaises(FileExistsError):
            self.assemble()

    def test_late_receiver_pcm_corruption_does_not_publish_any_room(self):
        path = self.run / "segment-0003/audio/member-13.wav"
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "samples differ"):
            self.assemble()
        self.assertFalse((self.run / "audio").exists())

    def test_only_complete_canonical_wavs_are_admitted(self):
        path = self.run / "segment-0003/audio/member-7.wav"
        path.write_bytes(path.read_bytes() + b"extra")
        with self.assertRaises(ValueError):
            self.assemble()
        self.assertFalse((self.run / "audio").exists())

    def test_canonical_source_identity_is_checked_separately_from_sample_identity(self):
        self.tracks = (replace(self.tracks[0], source_sha256="0" * 64), *self.tracks[1:])
        with self.assertRaisesRegex(ValueError, "samples differ"):
            self.assemble()
        self.assertFalse((self.run / "audio").exists())

    def test_refuses_corrupt_segment_receipts(self):
        # Each failure leaves private preparations in the run for diagnosis.
        for index, mutate in enumerate((
                lambda row: row.update(schema="other"),
                lambda row: row.update(anchor_ns=row["anchor_ns"] + 1),
                lambda row: row.update(source_pcm_sha256="a" * 64),
                lambda row: row.update(frames=True),
                lambda row: row["members"].pop("member-13"),
                lambda row: row["members"].update(extra={}),
                lambda row: row["members"]["member-7"].update(profile="play5"),
                lambda row: row["members"]["member-7"].update(file="../other.wav"),
                lambda row: row["transport"]["7"].update(consumed_next=0),
                lambda row: row["transport"]["13"].pop("failure"))):
            with self.subTest(case=index):
                run = self.run / f"refusal-{index}"
                folder = run / "segment-0000/audio"
                folder.mkdir(parents=True)
                row = json.loads((self.run / "segment-0001/audio/session.json").read_text())
                row["anchor_ns"] = ANCHOR
                mutate(row)
                (folder / "session.json").write_text(json.dumps(row))
                for member in MEMBERS:
                    (folder / f"member-{member}.wav").write_bytes(self.tracks[1].path.read_bytes())
                with self.assertRaises(ValueError):
                    assemble(run, (self.tracks[1],), MEMBERS, ANCHOR)
                self.assertFalse((run / "audio").exists())

    def test_interruption_between_chunks_does_not_publish(self):
        def cancel():
            path = self.run / "preparing/member-7.wav"
            if path.exists() and path.stat().st_size >= 65536:
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.assemble(checkpoint=cancel)
        self.assertFalse((self.run / "audio").exists())

    def test_refuses_even_empty_destination_created_during_preparation(self):
        def compete():
            if (self.run / "preparing/session.json").exists():
                (self.run / "audio").mkdir()

        with self.assertRaises(FileExistsError):
            self.assemble(checkpoint=compete)
        self.assertEqual(list((self.run / "audio").iterdir()), [])

    def test_absent_or_invalid_members_fail_before_staging(self):
        for members in ((), (1, 1), (True,), (0,), tuple(range(1, 10))):
            with self.assertRaises(ValueError):
                assemble(self.run, self.tracks, members, ANCHOR)
        self.assertFalse(os.path.lexists(self.run / "preparing"))


if __name__ == "__main__":
    unittest.main()
