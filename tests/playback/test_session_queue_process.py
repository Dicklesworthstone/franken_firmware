"""Editable queue behavior through the real session CLI and authenticated peers.

The independent localhost peers decode transport packets and verify the common
timeline. They implement the process contract, not the Rust or physical renderer.
The first attempt holds after one packet, making every replacement STOP and
resume cursor observable without inferring playback from elapsed wall time.
"""
import json
import os
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as fixture


class SessionQueueProcessTests(unittest.TestCase):
    # Reuse the process harness, not its TestCase inheritance: each underlying
    # fixture test is collected once by unittest discovery.
    setUp = fixture.SessionProcessTests.setUp
    write_wave = staticmethod(fixture.SessionProcessTests.write_wave)
    retire = fixture.SessionProcessTests.retire
    start = fixture.SessionProcessTests.start
    send = fixture.SessionProcessTests.send
    wait_event = fixture.SessionProcessTests.wait_event
    held = fixture.SessionProcessTests.held
    stop = fixture.SessionProcessTests.stop
    assert_capture = fixture.SessionProcessTests.assert_capture

    def playlist(self, ranges):
        path = self.root / "playlist.json"
        path.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": "source.wav", "start_frame": start, "frames": frames}
            for start, frames in ranges]}))
        return path

    def queue(self, seq):
        self.send(seq, "queue")
        return self.wait_event("completed", seq=seq)["queue"]

    def assert_first_attempt_stopped(self):
        directory = self.run / "attempt-0001"
        self.assertFalse((directory / "audio").exists())
        for member in fixture.MEMBERS:
            self.assertTrue((directory / f"member-{member}.stop-received").exists())
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            with self.assertRaises(ProcessLookupError):
                os.kill(int((directory / f"member-{member}.pid").read_text()), 0)

    def test_live_queue_edits_preserve_current_suffix_and_repeat_admitted_samples(self):
        self.start(playlist=self.playlist(((31, 1000), (2000, 700), (4000, 517))))
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        # New queue entries must reuse frozen source identities, not reopen a
        # caller's now-replaced input or introduce another decoder invocation.
        self.write_wave(self.source, b"\0" * len(self.pcm))
        self.send(2, "enqueue", track=0, after=1)
        added = self.wait_event("completed", seq=2)
        self.assertEqual((added["affected_entry"], added["entry"], added["queue_revision"]),
                         (4, 1, 1))
        self.send(2, "enqueue", track=0, after=1)
        self.assertEqual(self.wait_event("completed", seq=2), {**added, "replayed": True})
        self.send(3, "move", entry=3, before=2)
        self.assertEqual(self.wait_event("completed", seq=3)["queue_revision"], 2)
        self.send(4, "remove", entry=2)
        self.assertEqual(self.wait_event("completed", seq=4)["queue_revision"], 3)
        self.assertEqual(self.queue(5), {
            "revision": 3, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 4, "track": 0},
                        {"entry": 3, "track": 2}]})
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertEqual(len(list(self.run.glob("source-*.wav"))), 3)
        for member in fixture.MEMBERS:
            self.assertEqual((self.run / "attempt-0001" / f"member-{member}.commands")
                             .read_text().splitlines(), ["KEY", "START"])

        self.send(6, "pause")
        paused = self.wait_event("completed", seq=6)
        self.assertEqual((paused["state"], paused["entry"], paused["frame"],
                          paused["queue_revision"]), ("paused", 1, 256, 3))
        self.assertTrue(paused["stop_confirmed"])
        self.send(7, "resume")
        resumed = self.wait_event("started", seq=7)
        self.assertEqual((resumed["source_frame"], resumed["entry"], resumed["track"]),
                         (256, 1, 0))
        ended = self.wait_event("queue_ended")
        self.assertEqual((ended["entry"], ended["track"], ended["queue_revision"]), (3, 2, 5))
        self.assert_capture(2, self.pcm[(31 + 256) * 4:(31 + 1000) * 4])
        self.assert_capture(3, self.pcm[31 * 4:(31 + 1000) * 4])
        self.assert_capture(4, self.pcm[4000 * 4:(4000 + 517) * 4])
        self.assertEqual([(row["entry"], row["track"]) for row in self.events
                          if row["event"] == "started"], [(1, 0), (1, 0), (4, 0), (3, 2)])
        self.assertEqual(len({row["stream_id"] for row in self.events
                              if row["event"] == "started"}), 4)
        self.assert_first_attempt_stopped()
        self.stop(8)

    def test_active_selection_stops_every_prior_member_before_target_samples(self):
        self.start(playlist=self.playlist(((37, 1000), (999, 513), (2500, 257))))
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "select", entry=3)
        selected = self.wait_event("completed", seq=2)
        self.assertEqual((selected["entry"], selected["track"], selected["queue_index"],
                          selected["queue_revision"]), (3, 2, 2, 1))
        self.wait_event("queue_ended")
        self.assert_first_attempt_stopped()
        self.assert_capture(2, self.pcm[2500 * 4:(2500 + 257) * 4])
        self.send(2, "select", entry=3)
        self.assertEqual(self.wait_event("completed", seq=2), {**selected, "replayed": True})
        self.assertEqual(self.queue(3), {
            "revision": 1, "current_entry": 3,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 1},
                        {"entry": 3, "track": 2}]})
        self.assertEqual([(row["entry"], row["track"], row["source_frame"])
                          for row in self.events if row["event"] == "started"],
                         [(1, 0, 0), (3, 2, 0)])
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop(4)

    def test_removing_current_entry_stops_then_plays_its_successor_once(self):
        self.start(playlist=self.playlist(((37, 1000), (999, 513))))
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        self.send(2, "remove", entry=1)
        removed = self.wait_event("completed", seq=2)
        self.assertEqual((removed["affected_entry"], removed["entry"], removed["track"],
                          removed["queue_revision"]), (1, 2, 1, 1))
        self.wait_event("queue_ended")
        self.assert_first_attempt_stopped()
        self.assert_capture(2, self.pcm[999 * 4:(999 + 513) * 4])
        self.send(2, "remove", entry=1)
        self.assertEqual(self.wait_event("completed", seq=2), {**removed, "replayed": True})
        self.assertEqual(self.queue(3), {
            "revision": 1, "current_entry": 2, "entries": [{"entry": 2, "track": 1}]})
        self.assertEqual([(row["entry"], row["track"]) for row in self.events
                          if row["event"] == "started"], [(1, 0), (2, 1)])
        self.assertFalse((self.run / "attempt-0003").exists())
        self.stop(4)

    def test_unconfirmed_stop_rejects_current_removal_without_a_successor(self):
        self.start(fault="unconfirmed", playlist=self.playlist(((37, 1000), (999, 513))))
        self.assertEqual(self.queue(1), {
            "revision": 0, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 1}]})
        self.send(2, "play")
        self.wait_event("completed", seq=2)
        self.held()
        self.send(3, "remove", entry=1)
        self.wait_event("accepted", seq=3)
        rejected = self.wait_event("rejected", seq=3)
        self.assertEqual(rejected["reason"], "stop_unconfirmed")
        self.assertFalse(rejected["stop_confirmed"])
        failed = self.wait_event("failed")
        self.assertEqual(failed["reason"], "stop_unconfirmed")
        self.assertFalse(failed["stop_confirmed"])
        self.assertEqual(self.process.wait(timeout=5), 1)
        self.assertFalse((self.run / "attempt-0002").exists())
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 3
                             for row in self.events))
        self.assertEqual([(row["entry"], row["track"], row["queue_revision"])
                          for row in self.events if row["event"] == "started"], [(1, 0, 0)])
        self.assert_first_attempt_stopped()


if __name__ == "__main__":
    unittest.main()

