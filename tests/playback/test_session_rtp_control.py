"""RTP preparation publishes once without replacing the current output owner."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from session_imports import PreparedImport
import test_session_import_async as fixture


def metadata(frames=257):
    return {"schema": "ffw.host-rtp-source.v1", "capture_sha256": "c" * 64,
            "capture_bytes": frames * 4 + 128, "native_pcm_sha256": "b" * 64,
            "canonical_pcm_sha256": "b" * 64, "clock_rate_hz": 48000,
            "canonical_rate_hz": 48000, "source_frames": frames, "canonical_frames": frames,
            "first_timestamp": 0xffffffff, "first_sequence": 65535, "unique_packets": 2,
            "reordered_packets": 1, "duplicate_packets": 0, "payload_type": 97,
            "sender_clock": {"basis": "single_report_nominal_rate", "unique_anchors": 1,
                             "reference_frame": 0, "reference_ntp64": "0000000100000000",
                             "first_frame_ntp64": "0000000100000000", "span_frames": 0,
                             "span_ntp_ticks": "0"}}


class Importer(fixture.ControlledImporter):
    def __init__(self, directory):
        super().__init__()
        self.source = PreparedImport(directory / "imports/attempt-0001/source.wav", 0,
                                     257, "a" * 64, "b" * 64, rtp=metadata())

    def prepared(self):
        return self.source


class RtpPublicationTests(unittest.TestCase):
    setUp = fixture.AsyncSourcePublicationTests.setUp
    receipt = fixture.AsyncSourcePublicationTests.receipt
    inventory = fixture.AsyncSourcePublicationTests.inventory

    def make_owner(self):
        fixture.AsyncSourcePublicationTests.make_owner(self, group_id="prepared", mix=True)
        self.importer = Importer(self.directory)
        self.owner.importer = self.importer

    def send(self, kind="import_rtp", *, active=False, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind == "import_rtp":
            command = {"path": "/private/capture.rtpdump", "rate": 48000,
                       "payload_type": 97, **command}
        self.input.rows.append(command)
        self.owner.poll(active=active)
        return command, self.output.rows[-1]

    def test_delayed_capture_preserves_playback_and_has_one_replayable_publication(self):
        self.owner.state = "playing"
        command, accepted = self.send(active=True)
        self.assertEqual(accepted, {"event": "accepted", "seq": 1, "command": "import_rtp"})
        before = self.inventory()
        mix = self.owner.mixer.metadata()
        _, status = self.send("status", active=True)
        self.assertEqual((status["state"], status["source_import"]["state"]), ("playing", "preparing"))
        self.assertEqual(self.inventory(), before)
        self.input.rows.append(command)
        self.owner.poll(active=True)
        self.assertEqual(self.output.rows[-1], {**accepted, "replayed": True})
        self.assertEqual(len(self.importer.submissions), 1)
        self.importer.finish()
        self.owner.poll(active=True)
        complete = self.receipt(1)
        self.assertEqual((complete["event"], complete["imported_frames"], complete["affected_entry"]),
                         ("completed", 257, 2))
        self.assertEqual((self.owner.frame, self.owner.queue.current_id, self.owner.state), (19, 1, "playing"))
        self.assertEqual(self.owner.groups.frames, (1000, 257))
        self.assertEqual(self.owner.mixer.metadata(), mix)
        self.assertEqual(complete["rtp"], metadata())
        self.assertEqual(self.owner.tracks[1].rtp, metadata())
        self.assertIsNot(complete["rtp"], self.owner.tracks[1].rtp)
        self.importer.source.rtp["sender_clock"]["reference_ntp64"] = "f" * 16
        self.assertEqual(self.owner.tracks[1].rtp, metadata())
        self.input.rows.append(command)
        self.owner.poll(active=True)
        self.assertEqual(self.output.rows[-1], {**complete, "replayed": True})
        self.assertEqual(len(self.owner.tracks), 2)
        self.assertNotIn("/private", json.dumps(self.output.rows))

    def test_removed_insertion_target_refuses_capture_without_consuming_an_entry(self):
        self.send("enqueue", track=0)
        command, _ = self.send(after=2)
        self.send("remove", entry=2)
        before = self.inventory()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(command["seq"])["reason"], "unknown_queue_entry")
        self.assertEqual(self.inventory(), before)
        retry, _ = self.send()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(retry["seq"])["affected_entry"], 3)

    def test_actual_receiver_horizon_is_rechecked_before_publication(self):
        command, _ = self.send()
        self.importer.source = replace(self.importer.source, frames=1_000_000,
                                       rtp=metadata(1_000_000))
        before = self.inventory()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(command["seq"])["reason"], "receiver_frame_limit")
        self.assertEqual(self.inventory(), before)

    def test_mismatched_provenance_never_enters_source_inventory(self):
        for field, value in (("clock_rate_hz", 44100), ("canonical_frames", 258),
                             ("canonical_pcm_sha256", "d" * 64), ("payload_type", 98)):
            with self.subTest(field=field):
                self.make_owner()
                command, _ = self.send()
                broken = deepcopy(self.importer.source.rtp)
                broken[field] = value
                self.importer.source = replace(self.importer.source, rtp=broken)
                before = self.inventory()
                self.importer.finish()
                self.owner.poll()
                self.assertEqual(self.receipt(command["seq"])["reason"], "invalid_prepared_import")
                self.assertEqual(self.inventory(), before)

    def test_stopped_owner_never_publishes_late_capture(self):
        command, _ = self.send()
        self.send("stop")
        stopped = self.receipt(command["seq"])
        self.assertEqual(stopped["reason"], "session_stopped")
        self.importer.finish()
        self.owner.service_import()
        self.assertEqual(len(self.owner.tracks), 1)
        self.assertEqual(self.receipt(command["seq"]), stopped)

    def test_capture_is_a_complete_program_for_navigation_and_queue_edits(self):
        self.send()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.owner.programs.export_state(), [[0], [1]])
        _, programs = self.send("programs")
        capture = programs["programs"]["programs"][1]
        self.assertEqual((capture["program"], capture["source_program"], capture["frames"]),
                         (2, 2, 257))
        self.assertEqual(capture["entries"], [2])
        _, selected = self.send("next_program")
        self.assertEqual((selected["entry"], selected["program"], self.owner.frame), (2, 2, 0))
        _, selected = self.send("seek_program", program=2, frame=123)
        self.assertEqual((selected["program_frame"], self.owner.frame), (123, 123))
        _, repeated = self.send("enqueue_program", source_program=2, after_program=1)
        self.assertEqual((repeated["enqueued_program"], repeated["affected_entries"]), (3, [3]))
        self.send("move_program", program=3, before_program=1)
        self.assertEqual([entry.entry for entry in self.owner.queue.entries], [3, 1, 2])
        self.send("remove_program", program=3)
        self.assertEqual([entry.entry for entry in self.owner.queue.entries], [1, 2])
        self.assertEqual(self.owner.tracks[1].rtp, metadata())
        self.assertEqual(len(self.importer.submissions), 1)

    def test_reconciliation_preserves_a_detached_validated_capture_receipt(self):
        imported, _ = self.send()
        self.importer.finish()
        self.owner.poll()
        query, reconciled = self.send("result", result_seq=imported["seq"])
        receipt = reconciled["result"]
        self.assertEqual((receipt["command"], receipt["event"], receipt["rtp"]),
                         ("import_rtp", "completed", metadata()))
        self.assertIsNot(receipt["rtp"], self.receipt(imported["seq"])["rtp"])
        receipt["rtp"]["sender_clock"]["reference_ntp64"] = "f" * 16
        self.assertEqual(self.owner._result(imported["seq"])["rtp"], metadata())
        self.assertEqual(self.owner.tracks[1].rtp, metadata())
        _, nested = self.send("result", result_seq=query["seq"])
        self.assertNotIn("result", nested["result"])
        self.assertNotIn("rtp", nested["result"])
        self.receipt(imported["seq"])["rtp"]["canonical_frames"] += 1
        with self.assertRaises(ValueError):
            self.owner._result(imported["seq"])


if __name__ == "__main__":
    unittest.main()
