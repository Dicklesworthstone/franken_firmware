"""Continuous album room handoffs through real owners and local UDP peers.

The peers implement the host process contract and hold an exact PCM prefix.
These checks cover software STOP custody, fresh member identities and samples;
they do not qualify hardware output or a physical playback clock.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture
from test_session_group_process import scaled


class AlbumGroupProcessTests(unittest.TestCase):
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    stop = fixture.SessionProcessTests.stop

    def setUp(self):
        fixture.SessionProcessTests.setUp(self)
        self.manifest = self.root / "album.json"
        self.manifest.write_text(json.dumps({
            "schema": "ffw.program-playlist.v1",
            "tracks": [{"path": self.source.name}, {"path": self.source.name}]}))
        self.album_pcm = self.pcm + self.pcm
        self.catalog.write_text(json.dumps({
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": member, "label": f"Room {member}", "profile": "prepared"}
                      for member in (19, 701, 900)] +
                     [{"id": 83, "label": "Protected room", "profile": "play5"}],
            "groups": [{"id": "old", "label": "Old rooms", "rooms": [19, 701]},
                       {"id": "new", "label": "New rooms", "rooms": [701, 900]},
                       {"id": "protected", "label": "Protected", "rooms": [83]}]}))

    def start(self, *, fault=""):
        self.process = subprocess.Popen(
            [sys.executable, str(fixture.SESSION), "--binary", str(self.binary),
             "--album", str(self.manifest), "--room-catalog", str(self.catalog),
             "--group", "old", "--output-dir", str(self.run)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assertEqual((ready["mode"], ready["state"], ready["group_id"]),
                         ("album", "paused", "old"))
        self.assertIn("group", ready["capabilities"])
        return ready

    def segment(self, attempt):
        return self.run / f"attempt-{attempt:04}" / "segment-0000"

    def held(self):
        paths = [self.segment(1) / f"member-{member}.held" for member in (19, 701)]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not all(path.exists() for path in paths):
            time.sleep(0.005)
        self.assertTrue(all(path.exists() for path in paths), "old receivers did not reach held prefix")

    def assert_no_handoff(self):
        self.assertFalse((self.run / "attempt-0002").exists())
        for member in (19, 701):
            self.assertEqual((self.segment(1) / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START"])
            self.assertFalse((self.segment(1) / f"member-{member}.stop-received").exists())

    def assert_old_children_retired(self):
        # Process retirement and sending STOP are checked independently of the
        # cancellation report's evidence that output actually stopped.
        self.assertFalse((self.run / "attempt-0001" / "audio").exists())
        for member in (19, 701):
            self.assertTrue((self.segment(1) / f"member-{member}.stop-received").exists())
            self.assertEqual((self.segment(1) / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            with self.assertRaises(ProcessLookupError):
                os.kill(int((self.segment(1) / f"member-{member}.pid").read_text()), 0)

    def assert_captures(self, attempt, expected):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        report = json.loads((directory / "session.json").read_text())
        self.assertEqual(set(report["members"]), {f"member-{member}" for member in expected})
        frames = len(next(iter(expected.values()))) // 4
        self.assertEqual(report["frames"], frames)
        for member, samples in expected.items():
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as capture:
                self.assertEqual(capture.getparams()[:4], (2, 2, 48_000, frames))
                self.assertEqual(capture.readframes(frames + 1), samples)
                self.assertEqual(capture.readframes(1), b"")
        return report

    def test_custom_handoff_preserves_exact_suffix_and_room_mix_by_identity(self):
        self.start()
        self.send(1, "mix", ramp_frames=32, master={"gain_percent": 50},
                  members={"19": {"gain_percent": 40}, "701": {"muted": True}})
        self.assertEqual(self.wait_event("completed", seq=1)["effect"], "stored_for_next_start")
        self.send(2, "play")
        original = self.wait_event("started", attempt=1)
        self.wait_event("completed", seq=2)
        self.held()

        for sequence, selection, reason in (
                (3, {"group_id": "missing"}, "group_unavailable"),
                (4, {"group_id": "new", "rooms": [19, 999]}, "invalid_group_rooms"),
                (5, {"group_id": "protected"}, "continuous_album_requires_prepared")):
            self.send(sequence, "group", **selection)
            self.assertEqual(self.wait_event("rejected", seq=sequence)["reason"], reason)
            self.assert_no_handoff()
        self.send(6, "group", group_id="old", rooms=[701, 19])
        unchanged = self.wait_event("completed", seq=6)
        self.assertEqual((unchanged["effect"], unchanged["group_id"]), ("group_unchanged", "old"))
        self.assert_no_handoff()

        # Neither preset contains this pair. The custom selection must survive
        # admission, commit, receiver startup and final capture publication.
        self.send(7, "group", group_id="new", rooms=[900, 19])
        started = self.wait_event("started", attempt=2)
        selected = self.wait_event("completed", seq=7)
        self.assertEqual((started["queue_start_frame"], started["frames"]),
                         (256, 2 * fixture.FRAMES - 256))
        self.assertEqual(started["members"], [
            {"id": 19, "profile": "prepared"}, {"id": 900, "profile": "prepared"}])
        self.assertNotEqual(started["stream_id"], original["stream_id"])
        self.assertNotEqual(started["anchor_ns"], original["anchor_ns"])
        self.assertEqual((selected["effect"], selected["state"], selected["group_id"]),
                         ("group_selected", "playing", "new"))
        self.assertTrue(selected["stop_confirmed"])
        self.wait_event("queue_ended", attempt=2)
        self.assert_old_children_retired()
        cancellation = json.loads((self.segment(1) / "cancellation.json").read_text())
        self.assertTrue(cancellation["stop_confirmed"])
        self.assertEqual(cancellation["started_members"], [19, 701])
        self.assertEqual(cancellation["resume_position"]["source_frame"], 256)
        suffix = self.album_pcm[256 * 4:]
        receipt = self.assert_captures(2, {
            19: scaled(suffix, master=50, room=40), 900: scaled(suffix, master=50)})
        self.assertEqual(receipt["playlist"]["first_song_offset_frames"], 256)
        self.assertFalse((self.segment(2) / "member-701.pid").exists())
        before = json.loads((self.segment(1) / "member-19.identity.json").read_text())
        after = json.loads((self.segment(2) / "member-19.identity.json").read_text())
        self.assertNotEqual(before["key_sha256"], after["key_sha256"])

        self.send(7, "group", group_id="new", rooms=[900, 19])
        self.assertEqual(self.wait_event("completed", seq=7), {**selected, "replayed": True})
        self.send(8, "status")
        status = self.wait_event("completed", seq=8)
        self.assertEqual((status["group_id"], status["attempt"]), ("new", 2))
        self.assertEqual(set(status["mix"]["members"]), {"19", "900"})
        self.assertFalse((self.run / "attempt-0003").exists())

        self.send(9, "group", group_id="old")
        returned = self.wait_event("completed", seq=9)
        self.assertEqual((returned["effect"], returned["group_id"]), ("group_selected", "old"))
        self.assertTrue(returned["stop_confirmed"])
        self.send(10, "status")
        mix = self.wait_event("completed", seq=10)["mix"]
        self.assertEqual(set(mix["members"]), {"19", "701"})
        self.assertEqual(mix["master"]["gain_percent"], 50)
        self.assertEqual(mix["members"]["19"]["gain_percent"], 40)
        self.assertTrue(mix["members"]["701"]["muted"])
        self.assertFalse((self.run / "attempt-0003").exists())

        self.send(11, "seek_queue", frame=fixture.FRAMES + 11)
        self.wait_event("completed", seq=11)
        self.send(12, "play")
        self.wait_event("completed", seq=12)
        self.wait_event("queue_ended", attempt=3)
        self.assert_captures(3, {19: scaled(self.pcm[11 * 4:], master=50, room=40),
                                 701: scaled(self.pcm[11 * 4:], master=50, muted=True)})
        self.assertFalse((self.segment(3) / "member-900.pid").exists())
        self.stop(13)

    def test_unknown_old_cursor_switches_members_but_requires_explicit_seek(self):
        self.start(fault="divergent")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "group", group_id="new", rooms=[19, 900])
        selected = self.wait_event("completed", seq=2)
        self.assertEqual((selected["state"], selected["group_id"], selected["outcome"]),
                         ("paused", "new", "position_unknown"))
        self.assertTrue(selected["stop_confirmed"])
        self.assertIsNone(selected["queue_frame"])
        self.assertFalse(selected["resume_available"])
        self.assert_old_children_retired()
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(3, "resume")
        self.assertEqual(self.wait_event("rejected", seq=3)["reason"], "resume_position_unknown")
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(4, "seek_queue", frame=fixture.FRAMES + 777)
        position = self.wait_event("completed", seq=4)
        self.assertEqual((position["program"], position["program_frame"]), (2, 777))
        self.send(5, "play")
        started = self.wait_event("started", attempt=2)
        self.assertEqual(started["queue_start_frame"], fixture.FRAMES + 777)
        self.assertEqual([member["id"] for member in started["members"]], [19, 900])
        self.wait_event("completed", seq=5)
        self.wait_event("queue_ended", attempt=2)
        self.assert_captures(2, {19: self.pcm[777 * 4:], 900: self.pcm[777 * 4:]})
        self.stop(6)

    def test_unconfirmed_removed_room_prevents_every_new_group_receiver(self):
        self.start(fault="unconfirmed")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        # Even though 701 is absent from the new group, its old output remains
        # in the STOP denominator. Neither retained 19 nor newcomer 900 may start.
        self.send(2, "group", group_id="new", rooms=[19, 900])
        self.wait_event("accepted", seq=2)
        rejected = self.wait_event("rejected", seq=2)
        self.assertEqual(rejected["reason"], "stop_unconfirmed")
        self.assertFalse(rejected["stop_confirmed"])
        failed = self.wait_event("failed")
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                             for row in self.events))
        self.assertEqual(len([row for row in self.events if row["event"] == "started"]), 1)
        cancellation = json.loads((self.segment(1) / "cancellation.json").read_text())
        self.assertFalse(cancellation["stop_confirmed"])
        self.assertEqual(cancellation["started_members"], [19, 701])
        self.assert_old_children_retired()


if __name__ == "__main__":
    unittest.main()
