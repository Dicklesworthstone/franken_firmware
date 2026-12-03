"""Observe real child admission before acknowledging an interactive start."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group


class GroupStartedTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source.wav"
        with wave.open(str(self.source), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(struct.pack("<hh", 731, -457) * 257)

    def peer(self, name, fixture, run_name):
        path = self.root / name
        script = ROOT / "tests/playback" / fixture
        path.write_text(f"#!{sys.executable}\nimport runpy\n"
                        f"runpy.run_path({str(script)!r}, run_name={run_name!r})\n",
                        encoding="utf-8")
        path.chmod(0o700)
        return path

    def test_start_acknowledges_all_stable_rooms_with_a_fresh_identity(self):
        binary = self.peer("udp-peer", "test_wave_group.py", "__receiver__")
        catalog = self.root / "rooms.json"
        catalog.write_text(json.dumps({"schema": "ffw.room-catalog.v1", "rooms": [
            {"id": 19, "label": "Room A", "profile": "prepared"},
            {"id": 701, "label": "Room B", "profile": "prepared"}],
            "groups": [{"id": "rooms", "label": "Rooms", "rooms": [19, 701]}]}))
        records = []
        for attempt in range(2):
            directory = self.root / f"attempt-{attempt}"

            def started(record):
                self.assertFalse((directory / "audio").exists())
                self.assertGreater(record["anchor_ns"], time.time_ns())
                records.append(record)

            result = group.play(binary, self.source, None, directory,
                                room_catalog=catalog, group_id="rooms", on_started=started)
            self.assertEqual(result["anchor_ns"], records[-1]["anchor_ns"])
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(record["schema"], "ffw.host-group-started.v1")
            self.assertEqual(record["event"], "started")
            self.assertEqual(record["frames"], 257)
            self.assertEqual(record["epoch"], 1)
            self.assertEqual(record["members"], [{"id": 19, "profile": "prepared"},
                                                  {"id": 701, "profile": "prepared"}])
            self.assertGreater(record["stream_id"], 0)
        self.assertNotEqual(records[0]["stream_id"], records[1]["stream_id"])
        self.assertNotIn(str(self.root), json.dumps(records))

    def test_rejected_member_start_never_notifies_observer(self):
        binary = self.peer("failure-peer", "test_failure_stop.py", "__failure_peer__")
        records = []
        directory = self.root / "bad-start"
        with mock.patch.dict(os.environ, {"FFW_FAILURE_STOP_TEST_FAULT": "bad-start"}):
            with self.assertRaisesRegex(ValueError, "did not admit"):
                group.play(binary, self.source, 2, directory, on_started=records.append)
        self.assertEqual(records, [])
        report = json.loads((directory / "failure-stop.json").read_text())
        self.assertTrue(report["stop_confirmed"])
        self.assertFalse((directory / "audio").exists())

    def test_observer_failure_stops_admitted_receivers(self):
        binary = self.peer("udp-peer", "test_wave_group.py", "__receiver__")
        directory = self.root / "observer-failure"

        def unavailable(_record):
            raise OSError("controller event destination closed")

        with self.assertRaisesRegex(OSError, "destination closed"):
            group.play(binary, self.source, 2, directory, on_started=unavailable)
        report = json.loads((directory / "failure-stop.json").read_text())
        self.assertEqual(report["started_members"], [1, 2])
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertTrue(report["stop_confirmed"])
        self.assertFalse((directory / "audio").exists())

    def test_invalid_observer_fails_before_creating_an_attempt(self):
        directory = self.root / "uncreated"
        with self.assertRaisesRegex(ValueError, "must be callable"):
            group.play(self.root / "unused", self.source, 2, directory, on_started=42)
        self.assertFalse(directory.exists())


if __name__ == "__main__":
    unittest.main()
