"""Switch admitted groups through observed STOP and independently decoded PCM.

These tests run the real session CLI with local process-contract peers. They
prove software group handoffs and sample transformations, not physical output.
The former group's complete membership remains accountable for STOP, including
rooms that the new group excludes.
"""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture


def scaled(pcm, *, master=100, room=100, muted=False):
    """Independent fixed-point oracle with exact half-away-from-zero rounding."""
    if muted:
        return b"\0" * len(pcm)
    gain = (master * room * 65536 + 5000) // 10000

    def sample(value):
        magnitude = (abs(value * gain) + 32768) // 65536
        return -magnitude if value < 0 else magnitude

    return b"".join(struct.pack("<hh", sample(left), sample(right))
                    for left, right in struct.iter_unpack("<hh", pcm))


class SessionGroupProcessTests(unittest.TestCase):
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    held = fixture.SessionProcessTests.held
    stop = fixture.SessionProcessTests.stop

    def setUp(self):
        fixture.SessionProcessTests.setUp(self)
        self.catalog.write_text(json.dumps({
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": member, "label": f"Room {index}", "profile": "prepared"}
                      for index, member in enumerate((19, 701, 900))],
            "groups": [
                {"id": "downstairs", "label": "Downstairs", "rooms": [19, 701]},
                {"id": "upstairs", "label": "Upstairs", "rooms": [701, 900]},
                {"id": "solo19", "label": "Solo", "rooms": [19]}]}))

    def start(self, *, fault="", checkpoint=False):
        self.process = subprocess.Popen(
            [sys.executable, str(fixture.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), "--room-catalog", str(self.catalog),
             "--group", "downstairs", "--output-dir", str(self.run),
             *(["--checkpoint-on-stop"] if checkpoint else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": fault})
        ready = self.wait_event("ready")
        self.assertEqual((ready["state"], ready["group_id"]), ("paused", "downstairs"))
        return ready

    def assert_no_handoff(self):
        self.assertFalse((self.run / "attempt-0002").exists())
        for member in (19, 701):
            self.assertEqual((self.run / "attempt-0001" / f"member-{member}.commands")
                             .read_text().splitlines(), ["KEY", "START"])

    def assert_old_group_stopped(self):
        directory = self.run / "attempt-0001"
        self.assertFalse((directory / "audio").exists())
        for member in (19, 701):
            self.assertTrue((directory / f"member-{member}.stop-received").exists())
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            with self.assertRaises(ProcessLookupError):
                os.kill(int((directory / f"member-{member}.pid").read_text()), 0)

    def assert_captures(self, attempt, expected):
        directory = self.run / f"attempt-{attempt:04}" / "audio"
        report = json.loads((directory / "session.json").read_text())
        self.assertEqual(set(report["members"]), {f"member-{member}" for member in expected})
        frames = len(next(iter(expected.values()))) // 4
        self.assertEqual(report["frames"], frames)
        for member, samples in expected.items():
            with wave.open(str(directory / f"member-{member}.wav"), "rb") as capture:
                self.assertEqual(capture.getparams()[:4], (2, 2, 48_000, frames))
                self.assertEqual(capture.readframes(frames), samples)
                self.assertEqual(capture.readframes(1), b"")

    def test_switch_uses_exact_suffix_new_members_and_idempotent_commands(self):
        self.start()
        self.send(1, "play")
        original = self.wait_event("started", seq=1)
        self.wait_event("completed", seq=1)
        self.held()

        self.send(2, "group", group_id="missing")
        self.assertEqual(self.wait_event("rejected", seq=2)["reason"], "group_unavailable")
        self.send(3, "group", group_id="downstairs")
        unchanged = self.wait_event("completed", seq=3)
        self.assertEqual((unchanged["effect"], unchanged["group_id"]),
                         ("group_unchanged", "downstairs"))
        self.assert_no_handoff()

        self.send(4, "group", group_id="upstairs")
        started = self.wait_event("started", seq=4)
        selected = self.wait_event("completed", seq=4)
        self.assertEqual((started["group_id"], started["source_frame"], started["frames"]),
                         ("upstairs", 256, fixture.FRAMES - 256))
        self.assertEqual(started["members"], [
            {"id": 701, "profile": "prepared"}, {"id": 900, "profile": "prepared"}])
        self.assertNotEqual(started["stream_id"], original["stream_id"])
        self.assertNotEqual(started["anchor_ns"], original["anchor_ns"])
        self.assertEqual((selected["effect"], selected["state"], selected["group_id"]),
                         ("group_selected", "playing", "upstairs"))
        self.assertTrue(selected["stop_confirmed"])
        self.wait_event("queue_ended")
        self.assert_old_group_stopped()
        self.assert_captures(2, {701: self.pcm[256 * 4:], 900: self.pcm[256 * 4:]})
        self.assertFalse((self.run / "attempt-0002/member-19.pid").exists())
        before = json.loads((self.run / "attempt-0001/member-701.identity.json").read_text())
        after = json.loads((self.run / "attempt-0002/member-701.identity.json").read_text())
        self.assertNotEqual(before["key_sha256"], after["key_sha256"])

        self.send(4, "group", group_id="upstairs")
        self.assertEqual(self.wait_event("completed", seq=4), {**selected, "replayed": True})
        self.send(5, "status")
        status = self.wait_event("completed", seq=5)
        self.assertEqual((status["group_id"], status["attempt"]), ("upstairs", 2))
        self.assertEqual(status["group"]["members"], started["members"])
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop(6)

    def test_pick_rooms_during_play_and_restore_exact_membership(self):
        self.start(checkpoint=True)
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "group", group_id="downstairs", rooms=[19, 999])
        self.assertEqual(self.wait_event("rejected", seq=2)["reason"], "invalid_group_rooms")
        self.assert_no_handoff()

        # Neither saved preset contains this pair. Keep the group identity.
        self.send(3, "group", group_id="downstairs", rooms=[900, 19])
        started = self.wait_event("started", seq=3)
        self.assertEqual([room["id"] for room in started["members"]], [19, 900])
        self.assertEqual((started["group_id"], started["source_frame"]), ("downstairs", 256))
        self.assertTrue(self.wait_event("completed", seq=3)["stop_confirmed"])
        self.wait_event("queue_ended")
        self.assert_old_group_stopped()
        self.assert_captures(2, {room: self.pcm[256 * 4:] for room in (19, 900)})
        self.send(4, "group", group_id="downstairs", rooms=[19, 900])
        self.assertEqual(self.wait_event("completed", seq=4)["effect"], "group_unchanged")
        self.stop(5)

        old = self.run
        self.retire()
        self.run = self.root / "restored"
        self.process = subprocess.Popen(
            [sys.executable, str(fixture.SESSION), "--binary", str(self.binary),
             "--restore-session", str(old), "--output-dir", str(self.run)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.wait_event("ready")
        self.send(1, "status")
        restored = self.wait_event("completed", seq=1)
        self.assertEqual(restored["group"]["members"], started["members"])
        self.assertEqual(set(restored["mix"]["members"]), {"19", "900"})
        self.assertEqual(restored["state"], "paused")
        self.send(2, "group", group_id="downstairs")
        self.assertEqual(self.wait_event("completed", seq=2)["effect"], "group_selected")
        self.send(3, "status")
        self.assertEqual([r["id"] for r in self.wait_event("completed", seq=3)["group"]["members"]],
                         [19, 701])
        self.stop(4)

    def test_divergent_old_positions_require_seek_before_new_group_starts(self):
        self.start(fault="divergent")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "group", group_id="upstairs")
        selected = self.wait_event("completed", seq=2)
        self.assertEqual((selected["state"], selected["group_id"], selected["outcome"]),
                         ("paused", "upstairs", "position_unknown"))
        self.assertIsNone(selected["frame"])
        self.assertFalse(selected["resume_available"])
        self.assertTrue(selected["stop_confirmed"])
        self.assert_old_group_stopped()
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(3, "resume")
        self.assertEqual(self.wait_event("rejected", seq=3)["reason"], "resume_position_unknown")
        self.assertFalse((self.run / "attempt-0002").exists())
        self.send(4, "seek", frame=777)
        self.assertEqual(self.wait_event("completed", seq=4)["frame"], 777)
        self.send(5, "play")
        started = self.wait_event("started", seq=5)
        self.assertEqual((started["group_id"], started["source_frame"]), ("upstairs", 777))
        self.wait_event("queue_ended")
        self.assert_captures(2, {701: self.pcm[777 * 4:], 900: self.pcm[777 * 4:]})
        self.stop(6)

    def test_room_gain_and_mute_survive_leaving_and_rejoining(self):
        self.start()
        self.send(1, "mix", ramp_frames=32, master={"gain_percent": 50},
                  members={"19": {"gain_percent": 40, "muted": True},
                           "701": {"gain_percent": 80}})
        self.assertEqual(self.wait_event("completed", seq=1)["effect"], "stored_for_next_start")
        self.send(2, "play")
        self.wait_event("completed", seq=2)
        self.held()
        self.send(3, "group", group_id="upstairs")
        self.wait_event("completed", seq=3)
        self.wait_event("queue_ended")
        suffix = self.pcm[256 * 4:]
        self.assert_captures(2, {
            701: scaled(suffix, master=50, room=80),
            900: scaled(suffix, master=50)})
        self.assert_old_group_stopped()

        self.send(4, "group", group_id="downstairs")
        self.assertEqual(self.wait_event("completed", seq=4)["group_id"], "downstairs")
        self.send(5, "status")
        status = self.wait_event("completed", seq=5)
        mix = status["mix"]
        self.assertEqual(set(mix["members"]), {"19", "701"})
        self.assertEqual(mix["master"]["gain_percent"], 50)
        self.assertEqual(mix["members"]["19"]["gain_percent"], 40)
        self.assertTrue(mix["members"]["19"]["muted"])
        self.assertEqual(mix["members"]["701"]["gain_percent"], 80)
        self.assertFalse(mix["members"]["701"]["muted"])
        self.assertFalse((self.run / "attempt-0003").exists())

        # Unmuting a returned room changes only its mute state; the former gain
        # is still applied to every sample when a new attempt is admitted.
        self.send(6, "mix", ramp_frames=32, members={"19": {"muted": False}})
        self.wait_event("completed", seq=6)
        self.send(7, "seek", frame=777)
        self.wait_event("completed", seq=7)
        self.send(8, "play")
        started = self.wait_event("started", seq=8)
        self.assertEqual(started["members"], [
            {"id": 19, "profile": "prepared"}, {"id": 701, "profile": "prepared"}])
        self.wait_event("queue_ended")
        self.assert_captures(3, {
            19: scaled(self.pcm[777 * 4:], master=50, room=40),
            701: scaled(self.pcm[777 * 4:], master=50, room=80)})
        self.assertEqual([row["group_id"] for row in self.events if row["event"] == "started"],
                         ["downstairs", "upstairs", "downstairs"])
        self.stop(9)

    def test_unconfirmed_removed_room_prevents_every_new_group_receiver(self):
        self.start(fault="unconfirmed")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        # Room 701 is excluded from solo19, but its old output authority must
        # still be retired before even the retained room 19 can start again.
        self.send(2, "group", group_id="solo19")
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
        self.assertEqual([row["group_id"] for row in self.events if row["event"] == "started"],
                         ["downstairs"])
        self.assert_old_group_stopped()


if __name__ == "__main__":
    unittest.main()

