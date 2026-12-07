"""Offline RTP sources join the same immutable, bounded session inventory."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import rtp_source
import session_imports
from session_imports import LocalSourceImporter, SourceImportError, validate_import
from wave_source import read_wave

FFMPEG = shutil.which("ffmpeg")


def packet(sequence, timestamp, pcm, *, payload_type=97):
    return struct.pack(">BBHII", 0x80, payload_type, sequence & 65535, timestamp & 0xffffffff, 13) + pcm


def capture(*packets):
    return (b"#!rtpplay1.0 0.0.0.0/0\n" + bytes(16)
            + b"".join(struct.pack(">HHI", len(part) + 8, len(part), index) + part
                       for index, part in enumerate(packets)))


def sender_report(timestamp, ntp):
    report = struct.pack(">BBHIQIII", 0x80, 200, 6, 13, ntp, timestamp & 0xffffffff, 2, 8)
    return struct.pack(">HHI", len(report) + 8, 0, 0) + report


def samples(frames):
    stereo = [((index * 113) % 16000 - 8000, 8000 - (index * 67) % 16000)
              for index in range(frames)]
    return (b"".join(struct.pack(">hh", *pair) for pair in stereo),
            b"".join(struct.pack("<hh", *pair) for pair in stereo))


class RtpImportTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "private source.rtpdump"
        self.output = self.directory / "session"
        self.output.mkdir(mode=0o700)
        self.profiles = {19: "prepared", 701: "prepared"}
        self.big, self.little = samples(425)
        self.source.write_bytes(capture(packet(65535, 0xffffff01, self.big)))

    def command(self, **fields):
        return {"command": "import_rtp", "seq": 7, "path": str(self.source),
                "rate": 48000, "payload_type": 97, **fields}

    def importer(self, **options):
        return LocalSourceImporter(self.output, **options)

    def frozen(self, prepared):
        return read_wave(prepared.path, start_frame=prepared.start_frame,
                         frame_count=prepared.frames, expected_sha256=prepared.source_sha256)

    def test_profile_validation_is_memory_only_and_requires_complete_capture(self):
        command = self.command(after=19)
        with mock.patch.object(os, "open", side_effect=AssertionError("file opened")), \
                mock.patch.object(os, "stat", side_effect=AssertionError("file stat")):
            validated = validate_import(command)
        self.assertEqual(validated, command)
        self.assertIsNot(validated, command)
        self.assertEqual(validate_import(self.command(rate=44100, payload_type=10))["rate"], 44100)
        for changed in ({"frames": 4}, {"start_frame": 1}, {"decode": False}, {"rate": True},
                        {"rate": 96000}, {"payload_type": True}, {"payload_type": 10},
                        {"payload_type": 128}, {"payload_type": -1}, {"after": False},
                        {"path": "https://example.invalid/capture"}):
            with self.subTest(changed=changed), self.assertRaises(SourceImportError):
                validate_import(self.command(**changed))
        for field in ("rate", "payload_type", "path"):
            invalid = self.command()
            del invalid[field]
            with self.subTest(missing=field), self.assertRaises(SourceImportError):
                validate_import(invalid)

    def test_reordered_capture_is_frozen_exactly_with_sender_provenance_and_no_decoder(self):
        first = packet(65535, 0xffffff01, self.big[:300 * 4])
        last = packet(0, 0x2d, self.big[300 * 4:])
        original = capture(last, first, last) + sender_report(0xffffff01, 1 << 42)
        self.source.write_bytes(original)
        importer = self.importer(source_bytes=99, canonical_bytes=13)
        with mock.patch.object(session_imports, "DecodedSource", side_effect=AssertionError("unneeded decoder")):
            prepared = importer.prepare(self.command(), self.profiles)
        self.assertEqual(prepared.frames, 425)
        self.assertEqual(prepared.start_frame, 0)
        self.assertEqual(self.frozen(prepared).pcm, self.little)
        metadata = prepared.rtp
        self.assertEqual(metadata["capture_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(metadata["capture_bytes"], len(original))
        self.assertEqual(metadata["native_pcm_sha256"], prepared.pcm_sha256)
        self.assertEqual(metadata["canonical_pcm_sha256"], prepared.pcm_sha256)
        self.assertEqual(metadata["canonical_frames"], prepared.frames)
        self.assertEqual(metadata["first_sequence"], 65535)
        self.assertEqual(metadata["first_timestamp"], 0xffffff01)
        self.assertEqual(metadata["sender_clock"]["first_frame_ntp64"], "0000040000000000")
        self.assertEqual((metadata["unique_packets"], metadata["duplicate_packets"], metadata["reordered_packets"]),
                         (2, 1, 1))
        self.assertNotIn("conversion", metadata)
        self.assertEqual((importer.source_bytes, importer.canonical_bytes), (99, 13 + 44 + 425 * 4))
        self.assertEqual(stat.S_IMODE(prepared.path.stat().st_mode), 0o400)
        self.source.write_bytes(b"original replaced after admission")
        self.assertEqual(self.frozen(prepared).pcm, self.little)
        self.assertNotIn(str(self.source), json.dumps(prepared.metadata()))
        self.assertNotIn("ssrc", json.dumps(prepared.metadata()))
        projected = prepared.metadata()
        projected["rtp"]["sender_clock"]["reference_frame"] = 123
        self.assertEqual(prepared.rtp["sender_clock"]["reference_frame"], 0)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for 44.1 kHz conversion")
    def test_native_clock_is_preserved_while_one_converter_supplies_canonical_samples(self):
        self.source.write_bytes(capture(packet(17, 101, self.big, payload_type=10))
                                + sender_report(101 - 22050, (1 << 42) - (1 << 31))
                                + sender_report(101 + 22050, (1 << 42) + (1 << 31)))
        importer = self.importer(decoder_binary=FFMPEG)
        with mock.patch.object(session_imports, "DecodedSource", wraps=session_imports.DecodedSource) as decoder:
            prepared = importer.prepare(self.command(rate=44100, payload_type=10), self.profiles)
        self.assertEqual(decoder.call_count, 1)
        frames = (425 * 48000 + 44099) // 44100
        oracle = subprocess.run([FFMPEG, "-hide_banner", "-loglevel", "error", "-f", "s16be",
                                 "-ar", "44100", "-ac", "2", "-i", "pipe:0", "-ar", "48000",
                                 "-f", "s16le", "pipe:1"], input=self.big + bytes(64 * 4),
                                capture_output=True, check=True, timeout=5)
        self.assertEqual(self.frozen(prepared).pcm, oracle.stdout[:frames * 4])
        self.assertEqual(prepared.frames, frames)
        self.assertEqual(prepared.rtp["source_frames"], 425)
        self.assertEqual(prepared.rtp["clock_rate_hz"], 44100)
        self.assertEqual(prepared.rtp["sender_clock"]["first_frame_ntp64"], "0000040000000000")
        self.assertEqual(prepared.rtp["sender_clock"]["span_frames"], 44100)
        self.assertEqual(prepared.rtp["native_pcm_sha256"], hashlib.sha256(self.little).hexdigest())
        converter = prepared.rtp["conversion"]
        self.assertTrue(converter["decoder"]["complete"])
        self.assertEqual(converter["decoder"]["returncode"], 0)
        self.assertEqual(converter["decoder"]["bytes_read"], frames * 4)
        native = prepared.path.parent / "rtp-native.wav"
        self.assertEqual(converter["input_sha256"], hashlib.sha256(native.read_bytes()).hexdigest())
        self.assertEqual(native.stat().st_size, 44 + (425 + 64) * 4)
        self.assertEqual(importer.source_bytes, native.stat().st_size)
        self.assertEqual(importer.canonical_bytes, 44 + frames * 4)
        self.assertEqual(rtp_source.validate_rtp_metadata(prepared.rtp), prepared.rtp)

    def test_gap_and_source_errors_publish_nothing_then_valid_capture_is_admitted(self):
        importer = self.importer()
        bad = capture(packet(1, 0, self.big), packet(3, 425, self.big))
        for content in (bad, b"not RTP", capture(packet(1, 0, self.big))[:-1]):
            self.source.write_bytes(content)
            with self.assertRaisesRegex(SourceImportError, "invalid_rtp_source"):
                importer.prepare(self.command(), self.profiles)
        self.assertEqual(importer.attempts, 0)
        self.assertEqual(list((self.output / "imports").iterdir()), [])
        self.source.write_bytes(capture(packet(1, 0, self.big)))
        prepared = importer.prepare(self.command(), self.profiles)
        self.assertEqual(self.frozen(prepared).pcm, self.little)

    def test_admitted_group_limit_is_checked_before_retaining_a_capture_prefix(self):
        frames = 600_000
        packets = [packet(index, start, bytes(min(1200, frames - start) * 4))
                   for index, start in enumerate(range(0, frames, 1200))]
        self.source.write_bytes(capture(*packets))
        importer = self.importer()
        with self.assertRaisesRegex(SourceImportError, "receiver_frame_limit"):
            importer.prepare(self.command(), self.profiles)
        self.assertEqual(importer.attempts, 0)
        self.assertEqual(list((self.output / "imports").iterdir()), [])
        # The protected profile admits this entire finite range. Selection, not
        # truncation to one prepared receiver's cap, determines the outcome.
        prepared = importer.prepare(self.command(), {19: "play1"})
        self.assertEqual(prepared.frames, frames)
        self.assertEqual(self.frozen(prepared).pcm, bytes(frames * 4))

    def test_storage_is_reserved_before_conversion_and_failed_attempts_stay_charged(self):
        self.source.write_bytes(capture(packet(1, 0, self.big, payload_type=10)))
        frames = (425 * 48000 + 44099) // 44100
        native_cost, canonical_cost = 44 + (425 + 64) * 4, 44 + frames * 4
        importer = self.importer(decoder_binary="/missing-converter")
        stage = rtp_source.stage_rate_conversion

        def observe(*args, **kwargs):
            self.assertEqual((importer.source_bytes, importer.canonical_bytes), (native_cost, canonical_cost))
            return stage(*args, **kwargs)

        with mock.patch.object(rtp_source, "stage_rate_conversion", side_effect=observe):
            with self.assertRaisesRegex(SourceImportError, "source_or_decoder_unavailable"):
                importer.prepare(self.command(rate=44100, payload_type=10), self.profiles)
        self.assertEqual((importer.source_bytes, importer.canonical_bytes), (native_cost, canonical_cost))
        self.assertFalse((self.output / "imports/attempt-0001/source.wav").exists())
        with mock.patch.object(session_imports, "MAX_SOURCE_BYTES", native_cost), \
                mock.patch.object(rtp_source, "stage_rate_conversion", side_effect=AssertionError("unreserved write")):
            with self.assertRaisesRegex(SourceImportError, "snapshot_byte_limit"):
                importer.prepare(self.command(rate=44100, payload_type=10), self.profiles)
        self.source.write_bytes(capture(packet(1, 0, self.big)))
        self.assertEqual(self.frozen(importer.prepare(self.command(), self.profiles)).pcm, self.little)
        self.assertEqual(importer.attempts, 2)

    def test_edited_converter_input_is_rejected_before_a_process_starts(self):
        self.source.write_bytes(capture(packet(1, 0, self.big, payload_type=10)))
        importer = self.importer()
        stage = rtp_source.stage_rate_conversion

        def change(path, *args, **kwargs):
            digest = stage(path, *args, **kwargs)
            path.chmod(0o600)
            with path.open("r+b") as output:
                output.seek(44)
                output.write(b"changed")
            return digest

        with mock.patch.object(rtp_source, "stage_rate_conversion", side_effect=change), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError("unbound input decoded")):
            with self.assertRaisesRegex(SourceImportError, "admitted_source_mismatch"):
                importer.prepare(self.command(rate=44100, payload_type=10), self.profiles)
        self.assertEqual(importer.attempts, 1)
        self.assertFalse((self.output / "imports/attempt-0001/source.wav").exists())

    def test_snapshot_cancellation_is_observed_before_any_retained_output(self):
        class Cancelled(BaseException):
            pass

        calls = 0

        def checkpoint():
            nonlocal calls
            calls += 1
            if calls == 2:
                raise Cancelled()

        importer = self.importer()
        with self.assertRaises(Cancelled):
            importer.prepare(self.command(), self.profiles, checkpoint=checkpoint)
        self.assertEqual(importer.attempts, 0)
        self.assertEqual(list((self.output / "imports").iterdir()), [])
        self.assertEqual(self.frozen(importer.prepare(self.command(), self.profiles)).pcm, self.little)

    def test_metadata_is_bounded_detached_and_rejects_unbound_hashes_clocks_and_fields(self):
        self.source.write_bytes(self.source.read_bytes() + sender_report(0xffffff01, 1 << 42))
        prepared = self.importer().prepare(self.command(), self.profiles)
        value = rtp_source.validate_rtp_metadata(prepared.rtp)
        value["sender_clock"]["reference_frame"] = 1
        self.assertEqual(prepared.rtp["sender_clock"]["reference_frame"], 0)
        changes = [lambda row: row.update(canonical_frames=True),
                   lambda row: row.update(canonical_frames=424),
                   lambda row: row.update(canonical_pcm_sha256="0" * 64),
                   lambda row: row.update(source_frames=424),
                   lambda row: row.update(capture_bytes=1),
                   lambda row: row.update(capture_sha256="bad"),
                   lambda row: row.update(unique_packets=0),
                   lambda row: row.update(reordered_packets=1),
                   lambda row: row.update(ssrc=13),
                   lambda row: row.update(conversion={}),
                   lambda row: row["sender_clock"].update(reference_ntp64="0" * 16),
                   lambda row: row["sender_clock"].update(first_frame_ntp64="0" * 16),
                   lambda row: row["sender_clock"].update(unique_anchors=2),
                   lambda row: row["sender_clock"].update(span_frames=1)]
        for mutate in changes:
            invalid = deepcopy(prepared.rtp)
            mutate(invalid)
            with self.subTest(metadata=invalid), self.assertRaises(ValueError):
                rtp_source.validate_rtp_metadata(invalid)
