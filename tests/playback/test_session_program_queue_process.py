"""Whole-program queue edits through real owner, preparer and UDP peer processes.

The independent peers validate stream framing, process retirement and exact PCM.
These are host process checks; they do not qualify a physical speaker.
"""
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as peer
import test_session_program_import_process as fixture

SEGMENT_FRAMES = fixture.SEGMENT_FRAMES
TAIL_FRAMES = fixture.TAIL_FRAMES


class ProgramQueueProcessTests(unittest.TestCase):
    setUp = fixture.ProgramImportProcessTests.setUp
    write_wave = staticmethod(fixture.ProgramImportProcessTests.write_wave)
    retire = fixture.ProgramImportProcessTests.retire
    send = fixture.ProgramImportProcessTests.send
    wait_event = fixture.ProgramImportProcessTests.wait_event
    assert_capture = fixture.ProgramImportProcessTests.assert_capture
    complete = fixture.ProgramImportProcessTests.complete
    stop_saving = fixture.ProgramImportProcessTests.stop_saving
    restore_saving = fixture.ProgramImportProcessTests.restore_saving
    start_saving = fixture.ProgramImportProcessTests.start_saving
    assert_imported = fixture.ProgramImportProcessTests.assert_imported
    assert_segments = fixture.ProgramImportProcessTests.assert_segments

    def test_copy_move_remove_seek_and_restore_preserve_exact_tail_and_identity(self):
        self.start_saving()
        self.assert_imported(self.complete(1, "import_program", path=str(self.program)))
        copied = self.complete(2, "enqueue_program", source_program=2, queue_revision=1)
        self.assertEqual((copied["effect"], copied["enqueued_program"], copied["imported_entries"]),
                         ("program_enqueued", 4, [4, 5]))
        self.assertEqual(copied["queue_revision"], 2)
        replayed = self.complete(2, "enqueue_program", source_program=2, queue_revision=1)
        self.assertEqual(replayed, {**copied, "replayed": True})
        self.assertFalse((self.run / "imports/attempt-0002").exists())

        moved = self.complete(3, "move_program", program=4, before_program=1, queue_revision=2)
        self.assertEqual((moved["queue_revision"], moved["entry"], moved["state"]), (3, 1, "paused"))
        removed = self.complete(4, "remove_program", program=2, queue_revision=3)
        self.assertEqual((removed["queue_revision"], removed["entry"]), (4, 1))
        sought = self.complete(5, "seek_program", program=4,
                              frame=SEGMENT_FRAMES + 17, queue_revision=4)
        self.assertEqual((sought["program"], sought["entry"], sought["track"], sought["frame"],
                          sought["program_frame"]), (4, 5, 2, 17, SEGMENT_FRAMES + 17))
        kept = self.complete(6, "remove_program", program=1, queue_revision=5)
        self.assertEqual((kept["program"], kept["entry"], kept["frame"], kept["queue_revision"]),
                         (4, 5, 17, 6))
        logical = self.complete(7, "programs")["programs"]
        self.assertEqual(logical["current_program"], 4)
        self.assertEqual([(row["program"], row["source_program"], row["entries"], row["frames"])
                          for row in logical["programs"]],
                         [(4, 2, [4, 5], SEGMENT_FRAMES + TAIL_FRAMES)])
        queue = self.complete(8, "queue")
        self.assertEqual(queue["sources"], 3)
        self.assertEqual(queue["queue"]["entries"],
                         [{"entry": 4, "track": 1}, {"entry": 5, "track": 2}])
        self.assertFalse((self.run / "attempt-0001").exists())

        previous = self.run
        state = self.stop_saving(9)
        self.assertEqual(state["programs"], [[0], [1, 2]])
        self.assertEqual((state["queue"]["current_entry"], state["queue"]["next_entry"]), (5, 6))
        self.assert_segments(state, previous)
        self.program.write_bytes(b"original program replaced after queue admission")
        self.source.write_bytes(b"original startup media replaced after queue admission")
        self.catalog.write_bytes(b"original catalog replaced after queue admission")

        ready = self.restore_saving(previous)
        self.assertEqual((ready["state"], ready["program"], ready["entry"], ready["track"],
                          ready["frame"], ready["program_frame"]),
                         ("paused", 4, 5, 2, 17, SEGMENT_FRAMES + 17))
        self.send(1, "resume")
        ended = self.wait_event("queue_ended")
        self.assertEqual((ended["program"], ended["program_frame"]),
                         (4, SEGMENT_FRAMES + TAIL_FRAMES))
        expected = self.program_pcm[(SEGMENT_FRAMES + 17) * 4:]
        self.assertEqual(len(expected) // 4, 240)
        self.assert_capture(1, expected)
        self.assertFalse((self.run / "attempt-0002").exists())
        restored = self.stop_saving(2)
        self.assertEqual(restored["programs"], state["programs"])
        self.assertEqual(restored["queue"]["next_entry"], 6)
        self.assertEqual(restored["storage"], state["storage"])

    def test_active_move_keeps_receivers_and_remove_stops_before_full_successor(self):
        self.start_saving()
        self.assert_imported(self.complete(1, "import_program", path=str(self.program)))
        self.complete(2, "select_program", program=2, queue_revision=1)
        self.send(3, "play")
        started = self.wait_event("started", seq=3)
        self.assertEqual((started["attempt"], started["track"], started["entry"],
                          started["source_frame"], started["frames"]),
                         (1, 1, 2, 0, SEGMENT_FRAMES))
        self.wait_event("completed", seq=3)

        moved = self.complete(4, "move_program", program=2, before_program=1, queue_revision=2)
        self.assertEqual((moved["effect"], moved["state"], moved["entry"], moved["program"]),
                         ("program_moved", "playing", 2, 2))
        status = self.complete(5, "status")
        self.assertEqual((status["attempt"], status["state"], status["queue_revision"]), (1, "playing", 3))
        self.assertFalse((self.run / "attempt-0002").exists())
        for member in peer.MEMBERS:
            self.assertFalse((self.run / "attempt-0001" / f"member-{member}.stop-received").exists())

        removed = self.complete(6, "remove_program", program=2, queue_revision=3)
        self.assertEqual((removed["effect"], removed["state"], removed["entry"], removed["program"]),
                         ("program_removed", "playing", 1, 1))
        starts = [event for event in self.events if event["event"] == "started"]
        self.assertEqual([(event["attempt"], event["track"], event["source_frame"], event["frames"])
                          for event in starts],
                         [(1, 1, 0, SEGMENT_FRAMES), (2, 0, 0, peer.FRAMES)])
        self.assertNotEqual(starts[0]["stream_id"], starts[1]["stream_id"])
        for member in peer.MEMBERS:
            old = self.run / "attempt-0001"
            self.assertTrue((old / f"member-{member}.stop-received").exists())
            self.assertEqual((old / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
            # Each independent successor also rejects a still-live old PID
            # before it opens its UDP sockets or acknowledges START.
            old_identity = json.loads((old / f"member-{member}.identity.json").read_text())
            new_identity = json.loads((self.run / "attempt-0002" /
                                       f"member-{member}.identity.json").read_text())
            self.assertNotEqual(old_identity["key_sha256"], new_identity["key_sha256"])
        self.wait_event("queue_ended")
        self.assert_capture(2, self.pcm)
        self.assertFalse((self.run / "attempt-0001/audio").exists())
        self.assertFalse((self.run / "attempt-0003").exists())
        state = self.stop_saving(7)
        self.assertEqual(state["queue"]["entries"], [{"entry": 1, "track": 0}])
        self.assertEqual(state["programs"], [[0], [1, 2]])


if __name__ == "__main__":
    unittest.main()
