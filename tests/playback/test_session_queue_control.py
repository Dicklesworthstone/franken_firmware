"""Queue commands through the session owner and its observed output fences."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import test_session as fixtures
from test_session_results import DelayedStart, terminal


command = fixtures.command


class QueueControlTests(unittest.TestCase):
    def run_owner(self, rows, stops=(), *, play=None, count=3):
        tracks = tuple(session.Track(Path(f"source-{i}.wav"), 10 * i, 1000 - 100 * i)
                       for i in range(count))
        output = fixtures.Output()
        playback = fixtures.Playback(stops) if play is None else play
        owner = session.Session(Path("speaker"), Path("attempts"), tracks, {},
                                fixtures.Input(rows), output, fixtures.Signals(), play=playback)
        return owner.run(), output.rows, playback, owner

    def test_edit_paused_queue_preserves_source_identity_cursor_and_current_entry(self):
        code, rows, play, owner = self.run_owner([
            command(1, "seek", frame=137),
            command(2, "enqueue", track=1, after=1),
            command(3, "move", entry=3, before=1),
            command(4, "remove", entry=2), command(5, "queue"), command(6, "stop")])
        self.assertEqual(code, 0)
        self.assertFalse(play.calls)
        result = terminal(rows, 5)[-1]
        self.assertEqual(result["queue"], {"revision": 3, "current_entry": 1,
                                          "entries": [{"entry": 3, "track": 2},
                                                      {"entry": 1, "track": 0},
                                                      {"entry": 4, "track": 1}]})
        self.assertEqual((result["track"], result["entry"], result["queue_index"], result["frame"]),
                         (0, 1, 1, 137))
        self.assertEqual(terminal(rows, 2)[-1]["affected_entry"], 4)
        self.assertEqual(owner.tracks[1].path, Path("source-1.wav"))

    def test_absolute_queue_seek_counts_repeated_sources_and_fences_stale_views(self):
        code, rows, play, owner = self.run_owner([
            command(1, "enqueue", track=0, after=2),  # 1, 2, 4, 3
            command(2, "seek_queue", frame=1900, queue_revision=1),
            command(3, "seek_queue", frame=3700), command(4, "seek_queue", frame=3701),
            command(5, "seek_queue", frame=True),
            command(6, "seek_queue", frame=0, queue_revision=1),
            command(7, "result", result_seq=2), command(8, "stop")])
        self.assertEqual(code, 0)
        self.assertFalse(play.calls)
        boundary = terminal(rows, 2)[-1]
        self.assertEqual((boundary["entry"], boundary["frame"], boundary["queue_frame"],
                          boundary["queue_frames"]), (4, 0, 1900, 3700))
        end = terminal(rows, 3)[-1]
        self.assertEqual((end["entry"], end["frame"], end["queue_frame"]), (3, 800, 3700))
        self.assertEqual(terminal(rows, 4)[-1]["reason"], "invalid_seek_frame")
        self.assertEqual(terminal(rows, 5)[-1]["reason"], "invalid_seek_frame")
        self.assertEqual(terminal(rows, 6)[-1]["reason"], "queue_revision_mismatch")
        receipt = terminal(rows, 7)[-1]["result"]
        self.assertEqual((receipt["target_frame"], receipt["target_queue_frame"]), (0, 1900))

    def test_active_queue_seek_stops_old_output_even_within_same_entry(self):
        code, rows, play, owner = self.run_owner([
            command(1, "play"), command(2, "seek_queue", frame=1050),
            command(3, "seek_queue", frame=1070), command(4, "stop")], ["unknown", 5, 6])
        self.assertEqual(code, 0)
        self.assertEqual(play.order, ["start", "observed_stop"] * 3)
        self.assertEqual([(p[0].name, p[1], p[2]) for p in play.calls],
                         [("source-0.wav", 0, 1000), ("source-1.wav", 60, 850), ("source-1.wav", 80, 830)])
        for seq in (2, 3):
            result = terminal(rows, seq)[-1]
            self.assertEqual(result["entry"], 2)
            self.assertIsNone(result["queue_frame"])
        self.assertEqual(terminal(rows, 4)[-1]["queue_frame"], 1076)

    def test_unconfirmed_prior_stop_leaves_absolute_seek_uncommitted(self):
        code, rows, play, owner = self.run_owner([
            command(1, "play"), command(2, "seek_queue", frame=1937)], ["unconfirmed"])
        self.assertEqual(code, 1)
        self.assertEqual(len(play.calls), 1)
        self.assertEqual(owner.queue.current_id, 1)
        self.assertIsNone(owner.position()["queue_frame"])
        self.assertEqual(terminal(rows, 2)[-1]["reason"], "stop_unconfirmed")

    def test_harmless_active_edits_and_same_entry_selection_do_not_stop_or_restart(self):
        code, rows, play, owner = self.run_owner([
            command(1, "play"), command(2, "enqueue", track=0),
            command(3, "move", entry=1), command(4, "remove", entry=2),
            command(5, "select", entry=1), command(6, "queue"), command(7, "stop")], [257])
        self.assertEqual(code, 0)
        self.assertEqual(play.order, ["start", "observed_stop"])
        self.assertEqual(len(play.calls), 1)
        for seq in range(2, 7):
            result = terminal(rows, seq)[-1]
            self.assertEqual(result["state"], "playing")
            self.assertIsNone(result["frame"])
        self.assertEqual(owner.queue.current_id, 1)
        self.assertFalse(terminal(rows, 5)[-1]["queue_changed"])

    def test_selection_resets_the_selected_excerpt_only_after_confirmed_stop(self):
        code, rows, play, owner = self.run_owner([
            command(1, "play"), command(2, "select", entry=3),
            command(3, "stop")], ["unknown", 100])
        self.assertEqual(code, 0)
        self.assertEqual(play.order, ["start", "observed_stop"] * 2)
        self.assertEqual([(call[0].name, call[1], call[2]) for call in play.calls],
                         [("source-0.wav", 0, 1000), ("source-2.wav", 20, 800)])
        selected = terminal(rows, 2)[-1]
        self.assertEqual((selected["state"], selected["track"], selected["entry"]),
                         ("playing", 2, 3))
        self.assertEqual(owner.queue.current_id, 3)

    def test_active_remove_selects_successor_only_after_confirmed_stop(self):
        code, rows, play, owner = self.run_owner([
            command(1, "play"), command(2, "remove", entry=1), command(3, "stop")], ["unknown", 0])
        self.assertEqual(code, 0)
        self.assertEqual(play.order, ["start", "observed_stop"] * 2)
        self.assertEqual([call[0].name for call in play.calls], ["source-0.wav", "source-1.wav"])
        result = terminal(rows, 2)[-1]
        self.assertEqual((result["affected_entry"], result["entry"], result["track"]), (1, 2, 1))
        self.assertEqual([entry["entry"] for entry in owner.queue.metadata()["entries"]], [2, 3])

    def test_unconfirmed_stop_leaves_queue_transaction_uncommitted(self):
        for kind in ("select", "remove"):
            for stop in ("unconfirmed", "missing"):
                with self.subTest(kind=kind, stop=stop):
                    code, rows, play, owner = self.run_owner([
                        command(1, "play"), command(2, kind, entry=3 if kind == "select" else 1)], [stop])
                    self.assertEqual(code, 1)
                    self.assertEqual(len(play.calls), 1)
                    self.assertEqual(owner.queue.metadata(), {
                        "revision": 0, "current_entry": 1,
                        "entries": [{"entry": i + 1, "track": i} for i in range(3)]})
                    self.assertEqual(terminal(rows, 2)[-1]["reason"], "stop_unconfirmed")

    def test_next_previous_follow_edited_order_instead_of_original_source_indexes(self):
        code, rows, play, _ = self.run_owner([
            command(1, "move", entry=3, before=2), command(2, "play"),
            command(3, "next"), command(4, "next"), command(5, "previous"),
            command(6, "stop")], [0, 0, 0, 0])
        self.assertEqual(code, 0)
        self.assertEqual([call[0].name for call in play.calls],
                         ["source-0.wav", "source-2.wav", "source-1.wav", "source-2.wav"])
        self.assertEqual(play.order, ["start", "observed_stop"] * 4)

    def test_natural_completion_follows_edits_and_repeated_sources(self):
        code, rows, play, _ = self.run_owner([
            command(1, "enqueue", track=0), command(2, "move", entry=3, before=2),
            command(3, "remove", entry=2), command(4, "play"), command(5, "stop")],
            ["complete"] * 3)
        self.assertEqual(code, 0)
        self.assertEqual([call[0].name for call in play.calls],
                         ["source-0.wav", "source-2.wav", "source-0.wav"])
        self.assertEqual([row["entry"] for row in rows if row["event"] == "track_completed"], [1, 3, 4])
        self.assertEqual(sum(row["event"] == "queue_ended" for row in rows), 1)

    def test_retry_and_result_reconciliation_do_not_duplicate_queue_effects(self):
        code, rows, play, owner = self.run_owner([
            command(1, "enqueue", track=1), command(1, "enqueue", track=1),
            command(1, "enqueue", track=2), command(2, "result", result_seq=1),
            command(3, "remove", entry=4), command(3, "remove", entry=4),
            command(4, "stop")])
        self.assertEqual(code, 0)
        self.assertFalse(play.calls)
        original, replay, conflict = terminal(rows, 1)
        self.assertEqual({key: value for key, value in replay.items() if key != "replayed"}, original)
        self.assertEqual(conflict["reason"], "sequence_conflict")
        result = terminal(rows, 2)[-1]["result"]
        self.assertEqual((result["affected_entry"], result["queue_revision"]), (4, 1))
        self.assertEqual(owner.queue.revision, 2)
        self.assertEqual(len(owner.queue.metadata()["entries"]), 3)

    def test_invalid_edit_never_interrupts_current_audio(self):
        invalid = [command(2, "select", entry=True), command(3, "remove", entry=99),
                   command(4, "enqueue", track=3), command(5, "move", entry=2, before=99),
                   command(6, "play", entry=2), command(7, "remove"),
                   command(8, "enqueue", track=0, after=None)]
        code, rows, play, owner = self.run_owner([command(1, "play"), *invalid, command(9, "stop")], [0])
        self.assertEqual(code, 0)
        self.assertEqual(play.order, ["start", "observed_stop"])
        self.assertEqual(owner.queue.revision, 0)
        for seq in range(2, 9):
            self.assertEqual(terminal(rows, seq)[-1]["event"], "rejected")

    def test_current_replacement_is_refused_while_start_is_pending(self):
        play = DelayedStart(before_start=2)
        code, rows, _, owner = self.run_owner([
            command(1, "play"), command(2, "remove", entry=1),
            command(3, "enqueue", track=0), command(4, "stop")], play=play)
        self.assertEqual(code, 0)
        self.assertEqual(play.calls, 1)
        self.assertEqual(terminal(rows, 2)[-1]["reason"], "start_pending")
        self.assertEqual(terminal(rows, 3)[-1]["event"], "completed")
        self.assertEqual(owner.queue.current_id, 1)

    def test_paused_remove_tail_selects_previous_at_zero_and_never_starts(self):
        code, rows, play, _ = self.run_owner([
            command(1, "select", entry=3), command(2, "seek", frame=137),
            command(3, "remove", entry=3), command(4, "stop")])
        self.assertEqual(code, 0)
        self.assertFalse(play.calls)
        result = terminal(rows, 3)[-1]
        self.assertEqual((result["entry"], result["track"], result["frame"], result["state"]),
                         (2, 1, 0, "paused"))

    def test_interrupted_replacement_keeps_newer_edits_and_returns_terminal_selection(self):
        first = fixtures.Playback([0])
        second = DelayedStart(before_start=2)

        def play(*args, **kwargs):
            return first(*args, **kwargs) if not first.calls else second(*args, **kwargs)

        code, rows, _, owner = self.run_owner([
            command(1, "play"), command(2, "select", entry=2),
            command(3, "move", entry=2), command(4, "pause"),
            command(5, "result", result_seq=2), command(6, "stop")], play=play)
        self.assertEqual(code, 0)
        self.assertEqual((len(first.calls), second.calls), (1, 1))
        result = terminal(rows, 2)[-1]
        self.assertEqual((result["outcome"], result["entry"], result["queue_revision"]),
                         ("interrupted", 2, 2))
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual(owner.queue.current_id, 2)
        self.assertEqual(owner.queue.current_index, 2)
        self.assertEqual(terminal(rows, 5)[-1]["result"]["outcome"], "interrupted")


if __name__ == "__main__":
    unittest.main()
