"""Whole-program queue edits through the owner and observed STOP boundary."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
import test_session as fixture
from test_session_results import DelayedStart, terminal

command = fixture.command


class WaitingInput(fixture.Input):
    def read(self):
        return self.rows.popleft() if self.rows else None


class ProgramEditControlTests(unittest.TestCase):
    def owner(self, rows=(), stops=(), *, count=5, groups=None, play=None):
        lengths = (1000, 600, 400, 300, 200)
        tracks = tuple(session.Track(Path(f"source-{index}.wav"), 10 * index,
                                     lengths[index] if index < len(lengths) else 100)
                       for index in range(count))
        groups = ([[0, 1], [2, 3], [4]] if groups is None else groups)
        self.input, self.output = WaitingInput(rows), fixture.Output()
        self.playback = fixture.Playback(stops) if play is None else play
        self.session = session.Session(
            Path("speaker"), Path("attempts"), tracks, {"_programs": groups},
            self.input, self.output, fixture.Signals(), play=self.playback)
        return self.session

    def send(self, sequence, kind, **fields):
        self.input.rows.append(command(sequence, kind, **fields))
        self.session.poll()
        return self.output.rows[-1]

    def entries(self):
        return [(entry.entry, entry.track) for entry in self.session.queue.entries]

    def test_enqueue_after_program_uses_its_last_segment_and_one_revision(self):
        owner = self.owner()
        owner.frame = 137
        result = self.send(1, "enqueue_program", source_program=1, after_program=3,
                           queue_revision=0)
        self.assertEqual(result["event"], "completed")
        self.assertEqual((result["effect"], result["enqueued_program"], result["source_program"]),
                         ("program_enqueued", 6, 1))
        self.assertEqual(result["affected_entries"], [6, 7])
        self.assertEqual(result["imported_entries"], [6, 7])
        self.assertEqual(self.entries(), [(1, 0), (2, 1), (3, 2), (4, 3),
                                          (6, 0), (7, 1), (5, 4)])
        self.assertEqual((owner.queue.revision, owner.queue.current_id, owner.frame), (1, 1, 137))
        self.assertEqual(len(owner.tracks), 5)
        self.assertEqual(owner.programs.export_state(), [[0, 1], [2, 3], [4]])
        rows = owner.program_page()["programs"]
        self.assertEqual([row["program"] for row in rows], [1, 3, 6, 5])
        self.assertEqual([row["source_program"] for row in rows], [1, 3, 1, 5])
        self.assertEqual(rows[2]["entries"], [6, 7])
        self.assertFalse(self.playback.calls)

    def test_active_move_enqueue_and_other_program_removal_preserve_receiver(self):
        owner = self.owner([
            command(1, "play"),
            command(2, "move_program", program=1, before_program=5),
            command(3, "remove_program", program=3),
            command(4, "enqueue_program", source_program=3, after_program=1),
            command(5, "status"), command(6, "stop")], [257])
        self.assertEqual(owner.run(), 0)
        self.assertEqual(self.playback.order, ["start", "observed_stop"])
        self.assertEqual(len(self.playback.calls), 1)
        self.assertEqual(self.entries(), [(1, 0), (2, 1), (6, 2), (7, 3), (5, 4)])
        self.assertEqual((owner.queue.revision, owner.queue.current_id), (3, 1))
        for sequence in (2, 3, 4, 5):
            observed = terminal(self.output.rows, sequence)[-1]
            self.assertEqual(observed["state"], "playing")
            self.assertIsNone(observed["frame"])

    def test_current_occurrence_removal_waits_for_stop_then_plays_following_program(self):
        owner = self.owner([
            command(1, "seek_program", program=1, frame=1257),
            command(2, "play"), command(3, "remove_program", program=1),
            command(4, "stop")], ["unknown", 17])
        self.assertEqual(owner.run(), 0)
        self.assertEqual(self.playback.order, ["start", "observed_stop"] * 2)
        self.assertEqual([(path.name, start, frames)
                          for path, start, frames, _ in self.playback.calls],
                         [("source-1.wav", 267, 343), ("source-2.wav", 20, 400)])
        self.assertEqual(self.entries(), [(3, 2), (4, 3), (5, 4)])
        removed = terminal(self.output.rows, 3)[-1]
        self.assertEqual((removed["event"], removed["entry"], removed["program"]),
                         ("completed", 3, 3))
        self.assertEqual(owner.queue.revision, 2)

    def test_unconfirmed_stop_keeps_every_segment_and_never_launches_replacement(self):
        for stop in ("missing", "unconfirmed"):
            with self.subTest(stop=stop):
                owner = self.owner([
                    command(1, "play"), command(2, "remove_program", program=1),
                    command(3, "play")], [stop])
                before = owner.queue.export_state()
                self.assertEqual(owner.run(), 1)
                self.assertEqual(owner.queue.export_state(), before)
                self.assertEqual(len(self.playback.calls), 1)
                refused = terminal(self.output.rows, 2)[-1]
                self.assertEqual(refused["reason"], "stop_unconfirmed")
                self.assertFalse(refused["stop_confirmed"])
                self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 2
                                     for row in self.output.rows))

    def test_replays_and_result_queries_never_repeat_batch_or_reuse_retired_ids(self):
        owner = self.owner()
        first = self.send(1, "enqueue_program", source_program=1, after_program=3)
        replay = self.send(1, "enqueue_program", source_program=1, after_program=3)
        self.assertEqual(replay, {**first, "replayed": True})
        removed = self.send(2, "remove_program", program=6)
        self.assertEqual(self.send(2, "remove_program", program=6),
                         {**removed, "replayed": True})
        result = self.send(3, "result", result_seq=1)["result"]
        self.assertEqual((result["command"], result["event"], result["queue_revision"]),
                         ("enqueue_program", "completed", 1))
        self.assertEqual((result["enqueued_program"], result["source_program"]), (6, 1))
        self.assertEqual(result["affected_entries"], [6, 7])
        self.assertEqual(result["imported_entries"], [6, 7])
        self.assertEqual((removed["affected_program"], removed["affected_entries"]), (6, [6, 7]))
        self.assertEqual(owner.queue.revision, 2)
        self.assertEqual(len(owner.queue.entries), 5)
        self.send(4, "enqueue_program", source_program=1)
        self.assertEqual(self.entries()[-2:], [(8, 0), (9, 1)])
        self.assertEqual(owner.queue.revision, 3)
        self.assertFalse(self.playback.calls)

    def test_capacity_refusal_is_atomic_and_capacity_can_be_reused_by_new_command(self):
        owner = self.owner(count=31, groups=[[0, 1], *[[index] for index in range(2, 31)]])
        before = owner.queue.export_state()
        refused = self.send(1, "enqueue_program", source_program=1)
        self.assertEqual((refused["event"], refused["reason"]), ("rejected", "queue_full"))
        self.assertEqual(owner.queue.export_state(), before)
        self.send(2, "remove_program", program=31)
        admitted = self.send(3, "enqueue_program", source_program=1)
        self.assertEqual(admitted["event"], "completed")
        self.assertEqual(len(owner.queue.entries), 32)
        self.assertEqual(self.entries()[-2:], [(32, 0), (33, 1)])
        self.assertEqual((owner.queue.revision, owner.queue.track_count), (2, 31))
        self.assertFalse(self.playback.calls)

    def test_stale_revision_and_invalid_identity_never_change_queue_or_cursor(self):
        owner = self.owner()
        owner.frame = 137
        self.send(1, "enqueue_program", source_program=1)
        before = owner.queue.export_state()
        requests = [
            ("enqueue_program", {"source_program": 1, "queue_revision": 0}),
            ("move_program", {"program": 1, "before_program": 5, "queue_revision": 0}),
            ("remove_program", {"program": 1, "queue_revision": 0}),
            ("enqueue_program", {"source_program": 2}),
            ("enqueue_program", {"source_program": True}),
            ("move_program", {"program": 1, "before_program": True}),
            ("remove_program", {"program": 2}),
        ]
        for sequence, (kind, fields) in enumerate(requests, 2):
            with self.subTest(kind=kind, fields=fields):
                refused = self.send(sequence, kind, **fields)
                self.assertEqual(refused["event"], "rejected")
                if "queue_revision" in fields:
                    self.assertEqual(refused["reason"], "queue_revision_mismatch")
                self.assertEqual(owner.queue.export_state(), before)
                self.assertEqual(owner.frame, 137)
        self.assertFalse(self.playback.calls)

    def test_removing_only_program_empties_queue_and_preserves_reusable_sources(self):
        owner = self.owner(count=2, groups=[[0, 1]])
        owner.frame = 137
        before_tracks, before_programs = owner.tracks, owner.programs.export_state()
        removed = self.send(1, "remove_program", program=1)
        self.assertEqual((removed["event"], removed["effect"], removed["affected_entries"]),
                         ("completed", "program_removed", [1, 2]))
        self.assertTrue(removed["stop_confirmed"])
        self.assertEqual((owner.queue.entries, owner.queue.current_id, owner.queue.revision), ((), None, 1))
        self.assertEqual((owner.frame, owner.want_play, owner.state), (None, False, "paused"))
        self.assertIs(owner.tracks, before_tracks)
        self.assertEqual(owner.programs.export_state(), before_programs)
        enqueued = self.send(2, "enqueue_program", source_program=1)
        self.assertEqual(enqueued["imported_entries"], [3, 4])
        self.assertEqual((owner.queue.current_id, owner.frame, owner.want_play), (3, 0, False))
        self.assertEqual(self.send(1, "remove_program", program=1), {**removed, "replayed": True})
        self.assertEqual(self.entries(), [(3, 0), (4, 1)])
        self.assertFalse(self.playback.calls)

    def test_segment_edit_splits_occurrences_but_reenqueue_uses_original_program(self):
        owner = self.owner()
        self.send(1, "move", entry=2, before=5)
        self.assertEqual(self.entries(), [(1, 0), (3, 2), (4, 3), (2, 1), (5, 4)])
        self.send(2, "remove_program", program=1)
        self.assertEqual(self.entries(), [(3, 2), (4, 3), (2, 1), (5, 4)])
        self.send(3, "enqueue_program", source_program=1, after_program=2)
        self.assertEqual(self.entries(), [(3, 2), (4, 3), (2, 1), (6, 0), (7, 1), (5, 4)])
        self.assertEqual(owner.queue.revision, 3)
        self.assertEqual(owner.programs.export_state(), [[0, 1], [2, 3], [4]])
        self.assertFalse(self.playback.calls)

    def test_tail_removal_selects_first_segment_of_previous_program(self):
        owner = self.owner()
        self.send(1, "select_program", program=5)
        self.send(2, "seek", frame=113)
        removed = self.send(3, "remove_program", program=5)
        self.assertEqual((removed["event"], removed["entry"], removed["track"],
                          removed["program"], removed["frame"], removed["state"]),
                         ("completed", 3, 2, 3, 0, "paused"))
        self.assertEqual(self.entries(), [(1, 0), (2, 1), (3, 2), (4, 3)])
        self.assertFalse(self.playback.calls)

    def test_pending_start_allows_harmless_batch_edits_but_refuses_current_removal(self):
        playback = DelayedStart(before_start=3)
        owner = self.owner([
            command(1, "play"), command(2, "remove_program", program=1),
            command(3, "enqueue_program", source_program=3),
            command(4, "move_program", program=1, before_program=5),
            command(5, "stop")], play=playback)
        self.assertEqual(owner.run(), 0)
        self.assertEqual(playback.calls, 1)
        self.assertEqual(terminal(self.output.rows, 2)[-1]["reason"], "start_pending")
        self.assertEqual(terminal(self.output.rows, 3)[-1]["event"], "completed")
        self.assertEqual(terminal(self.output.rows, 4)[-1]["event"], "completed")
        self.assertEqual((owner.queue.current_id, owner.queue.revision), (1, 2))


if __name__ == "__main__":
    unittest.main()

