"""Retry reconciliation and terminal command results for the session owner.

These tests drive the public JSON command protocol. Synthetic group observations
come from the existing owner tests; real subprocess coverage stays in
test_session_process.py.
"""
from pathlib import Path
import signal
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import test_session as fixtures
from cancellation import PlaybackCancelled


def command(seq, kind, **fields):
    return fixtures.command(seq, kind, **fields)


def terminal(rows, seq):
    return [row for row in rows if row.get("seq") == seq
            and row.get("event") in {"completed", "rejected"}]


class DelayedStart:
    """Permit protocol work while a start is pending, then observe its admission."""
    def __init__(self, before_start=0, *, interrupt=False):
        self.before_start = before_start
        self.interrupt = interrupt
        self.calls = 0
        self.stopped = False

    def __call__(self, binary, source, members, directory, **options):
        self.calls += 1
        control = options["cancellation"]
        try:
            for _ in range(self.before_start):
                control.check()
            if self.interrupt:
                raise PlaybackCancelled(signal.SIGINT)
            options["on_started"]({
                "event": "started", "stream_id": self.calls, "epoch": 1,
                "frames": options["wav_frames"], "anchor_ns": 123456789,
                "members": [{"id": 19, "profile": "prepared"}]})
            for _ in range(100):
                control.check()
            raise AssertionError("test never supplied a terminal transition")
        except PlaybackCancelled as error:
            control.suspend()
            self.stopped = True
            error.report = {"stop_confirmed": True, "resume_position": {
                "status": "exact", "source_frame": 0,
                "reason": "clean_prepared_prefix"}}
            raise


class SessionResultTests(unittest.TestCase):
    def run_owner(self, commands, stops=(), *, playback=None, output=None, signals=None):
        playback = fixtures.Playback(stops) if playback is None else playback
        output = fixtures.Output() if output is None else output
        owner = session.Session(
            Path("speaker"), Path("attempts"),
            (session.Track(Path("source.wav"), 37, 1000),), {},
            fixtures.Input(commands), output, fixtures.Signals() if signals is None else signals, play=playback)
        code = owner.run()
        return code, output.rows, playback, owner

    def test_repeated_completed_pause_returns_same_cursor_without_a_second_stop(self):
        code, rows, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "pause"), command(2, "pause"),
             command(3, "resume"), command(4, "stop")], [257, 100])
        self.assertEqual(code, 0)
        self.assertEqual(playback.order, ["start", "observed_stop", "start", "observed_stop"])
        self.assertEqual([call[1:3] for call in playback.calls], [(37, 1000), (294, 743)])
        original, replay = terminal(rows, 2)
        self.assertEqual(original["frame"], 257)
        self.assertTrue(replay["replayed"])
        self.assertEqual({key: value for key, value in replay.items() if key != "replayed"}, original)

    def test_replayed_live_seek_does_not_create_a_third_attempt(self):
        code, rows, playback, _ = self.run_owner(
            [command(1, "play"), command(2, "seek", frame=800),
             command(2, "seek", frame=800), command(3, "stop")], [100, 20])
        self.assertEqual(code, 0)
        self.assertEqual([call[1:3] for call in playback.calls], [(37, 1000), (837, 200)])
        results = terminal(rows, 2)
        self.assertEqual([row["event"] for row in results], ["completed", "completed"])
        self.assertTrue(results[-1]["replayed"])
        self.assertEqual(playback.order, ["start", "observed_stop"] * 2)

    def test_pending_play_retry_and_result_lookup_preserve_the_original_start(self):
        playback = DelayedStart(before_start=2)
        code, rows, _, _ = self.run_owner(
            [command(1, "play"), command(1, "play"),
             command(2, "result", result_seq=1), command(3, "result", result_seq=1),
             command(4, "stop")], playback=playback)
        self.assertEqual(code, 0)
        self.assertEqual(playback.calls, 1)
        accepted = [row for row in rows if row.get("seq") == 1 and row["event"] == "accepted"]
        self.assertEqual(len(accepted), 2)
        self.assertTrue(accepted[-1]["replayed"])
        before = terminal(rows, 2)[-1]["result"]
        after = terminal(rows, 3)[-1]["result"]
        self.assertEqual((before["seq"], before["command"], before["event"]), (1, "play", "accepted"))
        self.assertEqual((after["seq"], after["command"], after["event"]), (1, "play", "completed"))
        self.assertEqual(after["state"], "playing")

    def test_conflicting_reuse_cannot_replace_the_original_command_or_its_result(self):
        code, rows, playback, _ = self.run_owner(
            [command(1, "seek", frame=200), command(1, "seek", frame=900),
             command(2, "result", result_seq=1), command(3, "play"), command(4, "stop")], [0])
        self.assertEqual(code, 0)
        self.assertIn({"event": "rejected", "seq": 1, "reason": "sequence_conflict"}, rows)
        result = terminal(rows, 2)[-1]["result"]
        self.assertEqual((result["event"], result["command"], result["frame"]), ("completed", "seek", 200))
        self.assertEqual(playback.calls[0][1:3], (237, 800))

    def test_semantic_rejection_is_replayable_and_reconcilable_without_revalidation(self):
        code, rows, playback, _ = self.run_owner(
            [command(1, "seek", frame=1001), command(1, "seek", frame=1001),
             command(2, "result", result_seq=1), command(3, "stop")])
        self.assertEqual(code, 0)
        self.assertFalse(playback.calls)
        original, replay = terminal(rows, 1)
        self.assertEqual(original["reason"], "invalid_seek_frame")
        self.assertTrue(replay["replayed"])
        result = terminal(rows, 2)[-1]["result"]
        self.assertEqual((result["event"], result["command"], result["reason"]),
                         ("rejected", "seek", "invalid_seek_frame"))

    def test_result_of_result_projects_one_level_without_recursive_history(self):
        code, rows, _, _ = self.run_owner(
            [command(1, "status"), command(2, "result", result_seq=1),
             command(3, "result", result_seq=2), command(4, "stop")])
        self.assertEqual(code, 0)
        result = terminal(rows, 3)[-1]["result"]
        self.assertEqual((result["seq"], result["command"], result["event"]), (2, "result", "completed"))
        self.assertNotIn("result", result)
        self.assertNotIn("replayed", result)

    def test_evicted_results_cannot_be_reexecuted_as_fresh_commands(self):
        commands = [command(seq, "status") for seq in range(1, 7)]
        commands += [command(1, "status"), command(6, "status"),
                     command(7, "result", result_seq=1), command(8, "stop")]
        with mock.patch.object(session, "MAX_RESULTS", 4):
            code, rows, playback, _ = self.run_owner(commands)
        self.assertEqual(code, 0)
        self.assertFalse(playback.calls)
        self.assertIn({"event": "rejected", "seq": 1, "reason": "stale_sequence"}, rows)
        self.assertTrue(terminal(rows, 6)[-1]["replayed"])
        self.assertEqual(terminal(rows, 7)[-1]["reason"], "result_unavailable")

    def test_pending_result_remains_pinned_and_completion_refreshes_cache_recency(self):
        # Seven completed status queries exceed this tiny cache while the first
        # command is still waiting for all receiver START acknowledgments.
        commands = [command(1, "play")]
        commands += [command(seq, "status") for seq in range(2, 9)]
        commands += [command(9, "result", result_seq=1),
                     command(10, "result", result_seq=1), command(11, "stop")]
        playback = DelayedStart(before_start=8)
        with mock.patch.object(session, "MAX_RESULTS", 4):
            code, rows, _, _ = self.run_owner(commands, playback=playback)
        self.assertEqual(code, 0)
        self.assertEqual(playback.calls, 1)
        self.assertEqual(terminal(rows, 9)[-1]["result"]["event"], "accepted")
        self.assertEqual(terminal(rows, 10)[-1]["result"]["event"], "completed")

    def test_result_query_requires_a_real_prior_positive_integer_sequence(self):
        commands = [
            command(1, "result", result_seq=True),
            command(2, "result", result_seq=0),
            command(3, "result", result_seq=-1),
            command(4, "result", result_seq=4),
            command(5, "result", result_seq=99),
            command(6, "result"),
            command(7, "seek", frame=0, result_seq=1),
            command(8, "stop"),
        ]
        code, rows, playback, _ = self.run_owner(commands)
        self.assertEqual(code, 0)
        self.assertFalse(playback.calls)
        for seq in range(1, 8):
            with self.subTest(seq=seq):
                self.assertEqual(terminal(rows, seq)[-1]["event"], "rejected")

    def test_pending_seek_gets_a_terminal_failure_when_old_stop_is_unconfirmed(self):
        for outcome in ("missing", "unconfirmed"):
            with self.subTest(outcome=outcome):
                code, rows, playback, _ = self.run_owner(
                    [command(1, "play"), command(2, "seek", frame=800)], [outcome])
                self.assertEqual(code, 1)
                self.assertEqual(len(playback.calls), 1)
                result = terminal(rows, 2)[-1]
                self.assertEqual((result["event"], result["reason"], result["stop_confirmed"]),
                                 ("rejected", "stop_unconfirmed", False))
                self.assertTrue(any(row["event"] == "accepted" and row["seq"] == 2 for row in rows))

    def test_failure_before_start_acknowledgment_terminates_the_accepted_play(self):
        def failed_start(*args, **kwargs):
            error = ValueError("fixture start failed after STOP observation")
            error.failure_report = {"stop_confirmed": True}
            raise error

        code, rows, _, _ = self.run_owner([command(1, "play")], playback=failed_start)
        self.assertEqual(code, 1)
        result = terminal(rows, 1)[-1]
        self.assertEqual((result["event"], result["reason"], result["stop_confirmed"]),
                         ("rejected", "playback_failed", True))
        self.assertFalse(any(row["event"] == "started" for row in rows))

    def test_signal_during_pending_start_has_a_terminal_result_after_observed_stop(self):
        playback = DelayedStart(interrupt=True)
        code, rows, _, _ = self.run_owner([command(1, "play")], playback=playback)
        self.assertEqual(code, 128 + signal.SIGINT)
        self.assertTrue(playback.stopped)
        result = terminal(rows, 1)[-1]
        self.assertEqual((result["event"], result["outcome"], result["stop_confirmed"]),
                         ("completed", "interrupted", True))
        self.assertFalse(any(row["event"] == "started" for row in rows))

    def test_eof_during_pending_start_does_not_leave_an_accepted_command_unresolved(self):
        playback = DelayedStart(before_start=1)
        code, rows, _, _ = self.run_owner([command(1, "play")], playback=playback)
        self.assertEqual(code, 0)
        self.assertTrue(playback.stopped)
        result = terminal(rows, 1)[-1]
        self.assertEqual((result["event"], result["outcome"], result["stop_confirmed"]),
                         ("completed", "interrupted", True))
        self.assertFalse(any(row["event"] == "started" for row in rows))

    def test_query_can_return_the_oldest_result_without_evicting_it_before_lookup(self):
        commands = [command(seq, "status") for seq in range(1, 5)]
        commands += [command(5, "result", result_seq=1), command(6, "stop")]
        with mock.patch.object(session, "MAX_RESULTS", 4):
            code, rows, _, _ = self.run_owner(commands)
        self.assertEqual(code, 0)
        result = terminal(rows, 5)[-1]["result"]
        self.assertEqual((result["seq"], result["command"], result["event"]),
                         (1, "status", "completed"))

    def test_signal_before_an_attempt_starts_rejects_its_pending_command(self):
        class Interrupted:
            def __init__(self):
                self.checks = 0

            def check(self):
                self.checks += 1
                if self.checks == 2:
                    raise PlaybackCancelled(signal.SIGINT)

        code, rows, playback, _ = self.run_owner([command(1, "play")], signals=Interrupted())
        self.assertEqual(code, 128 + signal.SIGINT)
        self.assertFalse(playback.calls)
        result = terminal(rows, 1)[-1]
        self.assertEqual((result["event"], result["reason"], result["stop_confirmed"]),
                         ("rejected", "session_stopped", True))

    def test_saturated_command_count_keeps_pending_start_and_observed_stop_usable(self):
        playback = DelayedStart(before_start=2)
        with mock.patch.object(session, "MAX_COMMAND_COUNT", 2):
            code, rows, _, owner = self.run_owner(
                [command(1, "play"), command(1, "play"), command(1, "play"),
                 command(2, "result", result_seq=1), command(3, "stop")], playback=playback)
        self.assertEqual(code, 0)
        self.assertEqual(owner.command_count, 2)
        self.assertEqual(playback.calls, 1)
        self.assertTrue(playback.stopped)
        result = terminal(rows, 1)[-1]
        self.assertEqual((result["event"], result["state"]), ("completed", "playing"))
        self.assertEqual(terminal(rows, 2)[-1]["result"], owner._result(1))
        self.assertTrue(terminal(rows, 3)[-1]["stop_confirmed"])


if __name__ == "__main__":
    unittest.main()
