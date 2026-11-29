"""Planted corruption checks for the protected process oracle; no Rust runs."""

import copy
import json
import struct
import tempfile
import unittest
from pathlib import Path

from run_loopback import OracleError, track_spec
from run_protected import (
    BLOCK, BOUNDARY, FIXTURE_KEY, FIXTURE_STREAM, INCOMPLETE_CASES, MAX_FRAMES,
    compare_capture, fixture_pcm, incomplete_datagrams, n01_reference,
    require_incomplete_source, require_settled, scalar_protection,
)


CHANNELS = {"play1": 2, "play5": 5}


class ProtectedOracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.track = track_spec("vorbis_48000")
        cls.long_track = track_spec("mp3_48000_long")
        cls.anchor = 1_000_000_000
        cls.references = {
            board: scalar_protection(cls.track["_reference_bytes"],
                                     cls.track["expected_frames"], board)
            for board in CHANNELS
        }
        cls.long_reference = scalar_protection(
            cls.long_track["_reference_bytes"], cls.long_track["expected_frames"], "play5")

    def setUp(self):
        # Retain these small fixtures on failure, like the real process driver.
        self.directory = Path(tempfile.mkdtemp(prefix="ffw-protected-oracle-"))

    def rows(self, board, pcm=None):
        pcm = self.references[board] if pcm is None else pcm
        stride = CHANNELS[board] * 2
        return [
            {"start_frame": frame,
             "presentation_ns": self.anchor + frame * 1_000_000_000 // 48000,
             "frames": BLOCK, "channels": CHANNELS[board],
             "pcm_be16_hex": pcm[frame * stride:(frame + BLOCK) * stride].hex()}
            for frame in range(0, len(pcm) // stride, BLOCK)
        ]

    def write(self, board, rows):
        path = self.directory / f"{board}.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return path

    def test_full_two_and_five_channel_references_preserve_every_tail_frame(self):
        cases = [(self.track, board, self.references[board]) for board in CHANNELS]
        cases.append((self.long_track, "play5", self.long_reference))
        for track, board, pcm in cases:
            with self.subTest(track=track["id"], board=board):
                path = self.write(board, self.rows(board, pcm))
                report = compare_capture(path, track, board, self.anchor)
                source_frames = track["expected_frames"]
                total = (source_frames + BLOCK - 1) // BLOCK * BLOCK
                self.assertEqual(report["source_frames"], source_frames)
                self.assertEqual(report["submitted_frames"], total)
                self.assertEqual(report["hardware_channels"], CHANNELS[board])
                self.assertEqual(report["samples"], total * CHANNELS[board])
                self.assertEqual((report["peak_lsb"], report["rms_lsb"]), (0, 0.0))
                self.assertGreater(total, source_frames)
                self.assertTrue(any(pcm[source_frames * CHANNELS[board] * 2:]),
                                "the padded block must retain the protection filter tail")

    def test_silence_and_stereo_passthrough_are_not_protected_output(self):
        passthrough = b"".join(struct.pack(">h", sample) for (sample,) in
                               struct.iter_unpack("<h", self.track["_reference_bytes"]))
        passthrough += bytes(len(self.references["play1"]) - len(passthrough))
        for name, pcm in (("silence", bytes(len(passthrough))), ("passthrough", passthrough)):
            with self.subTest(mutation=name):
                path = self.write("play1", self.rows("play1", pcm))
                with self.assertRaisesRegex(OracleError, "protected PCM differs"):
                    compare_capture(path, self.track, "play1", self.anchor)

    def test_tail_order_timestamps_channels_and_boolean_geometry_are_rejected(self):
        for mutation in ("tail", "order", "timestamp", "channels", "boolean"):
            rows = self.rows("play5")
            if mutation == "tail":
                rows.pop()
            elif mutation == "order":
                rows[3], rows[4] = rows[4], rows[3]
            elif mutation == "timestamp":
                rows[4]["presentation_ns"] += 1
            elif mutation == "channels":
                rows[4]["channels"] = 2
            else:
                rows[0]["start_frame"] = False
            with self.subTest(mutation=mutation):
                path = self.write("play5", rows)
                with self.assertRaises(OracleError):
                    compare_capture(path, self.track, "play5", self.anchor)

    def test_one_corrupted_driver_sample_is_not_averaged_away(self):
        rows = self.rows("play5")
        pcm = bytearray.fromhex(rows[10]["pcm_be16_hex"])
        sample = struct.unpack_from(">h", pcm, 6)[0]
        struct.pack_into(">h", pcm, 6, sample + 100)
        rows[10]["pcm_be16_hex"] = pcm.hex()
        path = self.write("play5", rows)
        with self.assertRaisesRegex(OracleError, "protected PCM differs"):
            compare_capture(path, self.track, "play5", self.anchor)

    def test_oracle_refuses_invalid_lengths_and_active_nonlinear_domain(self):
        invalid = [(b"", 0), (b"\x00", 1), (bytes(4), True),
                   (bytes(4), MAX_FRAMES + 1), (struct.pack("<hh", 20000, -20000), 1)]
        for data, frames in invalid:
            with self.subTest(frames=frames, length=len(data)), self.assertRaises(OracleError):
                scalar_protection(data, frames, "play5")
        with self.assertRaises(OracleError):
            scalar_protection(self.track["_reference_bytes"], self.track["expected_frames"],
                              "unknown")
        # A settled DC offset followed by a sign reversal exceeds the scalar
        # output domain even though every source sample passes its input bound.
        reversal = struct.pack("<hh", 11999, 11999) * 10_000 + struct.pack("<hh", -11999, -11999)
        with self.assertRaisesRegex(OracleError, "unmodeled nonlinear branch"):
            scalar_protection(reversal, 10_001, "play5")

    @staticmethod
    def completion():
        counters = dict.fromkeys((
            "ingress_loss_blocks", "decode_delay_blocks", "cpu_miss_blocks",
            "capacity_rejected_blocks", "short_write_blocks", "reserve_breaches",
            "driver_underruns", "underruns_explained", "frames_dropped_late",
            "frames_dropped_capacity", "frames_discarded_short", "silence_frames_ingress",
            "silence_frames_decode", "events_lost_critical"), 0)
        counters.update(frames_generated=512, frames_submitted=512)
        return {"event": "done", "boundary": BOUNDARY, "render": {
            "board": "play5", "expected_frames": 257, "hardware_channels": 5,
            "output_block_frames": BLOCK, "in_flight": 0, "pending_buffers": 0,
            "use_after_free": 0, "modified_while_owned": 0, "stop_acknowledged": True,
            "state": "stopped", "natural_complete": True, "real_frames": 257,
            "concealed_frames": 0, "timeline_silence_frames": 0,
            "submitted_frames": 512, "final_padding_frames": 2,
            "ingress": {"refused": 0, "backpressure": 0, "credit_refused": 0,
                        "by_code": {"admitted": 2}}, "render": counters}}

    def test_stop_custody_and_nonreal_output_cannot_claim_completion(self):
        valid = self.completion()
        require_settled(valid, 257, "play5")
        mutations = (("stop_acknowledged", False), ("state", "draining"),
                     ("in_flight", 1), ("pending_buffers", 1), ("use_after_free", 1),
                     ("modified_while_owned", 1), ("board", "play1"),
                     ("concealed_frames", 1), ("timeline_silence_frames", 1),
                     ("real_frames", 256), ("natural_complete", False),
                     ("submitted_frames", 768), ("final_padding_frames", 3))
        for field, value in mutations:
            changed = copy.deepcopy(valid)
            changed["render"][field] = value
            with self.subTest(field=field), self.assertRaises(OracleError):
                require_settled(changed, 257, "play5")
        for field in ("cpu_miss_blocks", "short_write_blocks", "frames_generated"):
            changed = copy.deepcopy(valid)
            changed["render"]["render"][field] += 1
            with self.subTest(counter=field), self.assertRaises(OracleError):
                require_settled(changed, 257, "play5")
        changed = copy.deepcopy(valid)
        changed["render"]["ingress"]["by_code"]["late"] = 1
        with self.assertRaises(OracleError):
            require_settled(changed, 257, "play5")
        for field in ("ingress", "render"):
            changed = copy.deepcopy(valid)
            changed["render"][field] = None
            with self.subTest(malformed=field), self.assertRaises(OracleError):
                require_settled(changed, 257, "play5")

    def test_wrong_key_requires_observed_rejection_and_zero_output(self):
        valid = self.completion()
        valid["event"] = "summary"
        valid["render"].update(natural_complete=False, real_frames=0, submitted_frames=0,
                              final_padding_frames=0)
        valid["render"]["ingress"].update(refused=2, by_code={})
        valid["render"]["render"].update(frames_generated=0, frames_submitted=0)
        require_settled(valid, 257, "play5", wrong_key=True)
        for mutation in ("output", "consumed", "not_observed", "admitted", "completed"):
            changed = copy.deepcopy(valid)
            if mutation == "output":
                changed["render"]["submitted_frames"] = 256
            elif mutation == "consumed":
                changed["render"]["real_frames"] = 1
            elif mutation == "not_observed":
                changed["render"]["ingress"]["refused"] = 0
            elif mutation == "admitted":
                changed["render"]["ingress"]["by_code"]["admitted"] = 1
            else:
                changed["render"]["natural_complete"] = True
            with self.subTest(mutation=mutation), self.assertRaises(OracleError):
                require_settled(changed, 257, "play5", wrong_key=True)

    def test_incomplete_fixtures_authenticate_exact_short_and_lost_packet_timelines(self):
        reference = n01_reference()
        expected = {"short-block": ((0, 0, 128), (1, 256, 256)),
                    "missing-middle": ((0, 0, 256), (2, 512, 256))}
        for name, case in INCOMPLETE_CASES.items():
            packets = incomplete_datagrams(case, self.anchor)
            self.assertEqual(len(packets), 2)
            for packet, (sequence, start, frames) in zip(packets, expected[name], strict=True):
                with self.subTest(case=name, sequence=sequence):
                    status, decoded = reference.decode(packet, FIXTURE_KEY)
                    self.assertEqual(status, "ACCEPT")
                    self.assertEqual((decoded["stream_id"], decoded["epoch"], decoded["seq"]),
                                     (FIXTURE_STREAM, 1, sequence))
                    self.assertEqual(decoded["kind"], "media")
                    self.assertEqual(decoded["start_frame"], start)
                    self.assertEqual(decoded["presentation_time_ns"],
                                     self.anchor + start * 1_000_000_000 // 48000)
                    self.assertEqual(decoded["consume_by_ns"],
                                     decoded["presentation_time_ns"] - 5_333_333)
                    self.assertEqual(len(decoded["payload"]), frames * 4)
                    self.assertEqual(decoded["payload"], fixture_pcm(start, frames))
                    self.assertTrue(any(decoded["payload"]))
                    self.assertEqual(reference.decode(packet, bytes.fromhex("08" * 32))[0],
                                     "AUTH_FAILED")
            complete = scalar_protection(fixture_pcm(0, case["frames"], "<"),
                                         case["frames"], case["board"])
            self.assertEqual(len(complete), case["frames"] * CHANNELS[case["board"]] * 2)
            self.assertTrue(any(complete))

    @classmethod
    def incomplete_completion(cls, name):
        case = INCOMPLETE_CASES[name]
        valid = cls.completion()
        valid.update(event="summary", finish_permitted=True)
        valid["render"].update(board=case["board"], expected_frames=case["frames"],
                               hardware_channels=CHANNELS[case["board"]],
                               real_frames=case["real_frames"],
                               concealed_frames=case["concealed_frames"],
                               timeline_silence_frames=case["timeline_silence_frames"],
                               submitted_frames=case["frames"])
        valid["render"]["render"].update(frames_generated=case["frames"],
                                         frames_submitted=case["frames"])
        return valid

    def test_incomplete_source_requires_natural_eof_exact_deficit_and_settled_custody(self):
        for name, case in INCOMPLETE_CASES.items():
            valid = self.incomplete_completion(name)
            require_incomplete_source(valid, case)
            with self.subTest(case=name), self.assertRaises(OracleError):
                require_settled(valid, case["frames"], case["board"])
            mutations = (("natural_complete", False), ("stop_acknowledged", False),
                         ("state", "draining"), ("in_flight", 1), ("pending_buffers", 1),
                         ("use_after_free", 1), ("modified_while_owned", 1),
                         ("real_frames", case["frames"]),
                         ("concealed_frames", case["concealed_frames"] + 1),
                         ("timeline_silence_frames", case["timeline_silence_frames"] + 1),
                         ("submitted_frames", case["frames"] - 1),
                         ("final_padding_frames", 3), ("final_padding_frames", True))
            for field, value in mutations:
                changed = copy.deepcopy(valid)
                changed["render"][field] = value
                with self.subTest(case=name, field=field), self.assertRaises(OracleError):
                    require_incomplete_source(changed, case)
            for field, value in (("event", "done"), ("event", "stopped"),
                                 ("finish_permitted", False), ("boundary", "other")):
                changed = copy.deepcopy(valid)
                changed[field] = value
                with self.subTest(case=name, terminal=field), self.assertRaises(OracleError):
                    require_incomplete_source(changed, case)

    def test_incomplete_source_cannot_pass_by_early_admission_or_renderer_failure(self):
        for name, case in INCOMPLETE_CASES.items():
            valid = self.incomplete_completion(name)
            for field, value in (("refused", 1), ("backpressure", 1), ("credit_refused", 1),
                                 ("refused", False), ("by_code", {"admitted": 1}),
                                 ("by_code", {"admitted": 3}),
                                 ("by_code", {"admitted": 2, "late": 1}), ("by_code", None)):
                changed = copy.deepcopy(valid)
                changed["render"]["ingress"][field] = value
                with self.subTest(case=name, ingress=field), self.assertRaises(OracleError):
                    require_incomplete_source(changed, case)
            for field, value in (("frames_generated", case["frames"] - 1),
                                 ("frames_submitted", case["frames"] - 1),
                                 ("cpu_miss_blocks", 1), ("short_write_blocks", 1),
                                 ("events_lost_critical", 1), ("cpu_miss_blocks", False)):
                changed = copy.deepcopy(valid)
                changed["render"]["render"][field] = value
                with self.subTest(case=name, counter=field), self.assertRaises(OracleError):
                    require_incomplete_source(changed, case)


if __name__ == "__main__":
    unittest.main()
