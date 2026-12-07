"""A bounded control owner stays usable after sustained command traffic.

The output consumer retains only a short tail, so long command histories do not
become an unbounded test oracle. Receiver START/STOP facts are injected by the
existing owner fixture; no receiver or preparation subprocess is started.
"""
from collections import Counter, deque
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
import test_session_results as result_fixture


class Input:
    def __init__(self):
        self.rows = deque()
        self.reads = 0

    def read(self):
        self.reads += 1
        row = self.rows.popleft() if self.rows else None
        if isinstance(row, session.SessionError):
            raise row
        return row

    def wait(self):
        pass


class Output:
    def __init__(self):
        self.rows = deque(maxlen=16)
        self.counts = Counter()
        self.services = self.maximum_bytes = 0

    def emit(self, row):
        self.maximum_bytes = max(self.maximum_bytes, len(json.dumps(row).encode()))
        self.counts[row["event"]] += 1
        self.rows.append(row)

    def service(self):
        self.services += 1


class Signals:
    def __init__(self):
        self.checks = 0

    def check(self):
        self.checks += 1


class CommandLifetimeTests(unittest.TestCase):
    def setUp(self):
        self.input, self.output, self.signals = Input(), Output(), Signals()
        self.owner = session.Session(
            Path("speaker"), Path("attempts"),
            (session.Track(Path("one.wav"), 7, 1000), session.Track(Path("two.wav"), 9, 1200)),
            {}, self.input, self.output, self.signals)

    def send(self, row):
        self.input.rows.append(row)
        self.owner.poll()
        return self.output.rows[-1]

    def test_sustained_status_result_and_replay_traffic_keeps_late_edits_usable(self):
        original = {"seq": 1, "command": "seek", "frame": 123}
        self.send(original)
        queue = self.owner.queue.export_state()
        sequence = 1
        # Each operation class individually exceeds the former lifetime limit.
        for _ in range(1152):
            status_seq, sequence = sequence + 1, sequence + 2
            self.assertEqual(self.send({"seq": status_seq, "command": "status"})["frame"], 123)
            query = {"seq": sequence, "command": "result", "result_seq": status_seq}
            receipt = self.send(query)
            self.assertEqual((receipt["result"]["command"], receipt["result"]["seq"]),
                             ("status", status_seq))
            self.assertEqual(self.send(query), {**receipt, "replayed": True})
            self.assertLessEqual(len(self.owner.results), session.MAX_RESULTS)
        self.assertEqual(self.owner.queue.export_state(), queue)
        self.assertEqual((self.owner.state, self.owner.frame, self.owner.attempt), ("paused", 123, 0))
        self.assertFalse(self.owner.done)
        self.assertEqual(self.owner.command_count, 1 + 3 * 1152)
        self.assertLess(self.output.maximum_bytes, 4096)
        self.assertEqual(len(self.output.rows), 16)
        self.assertIsNone(self.owner._result(1))

        appended = {"seq": sequence + 1, "command": "enqueue", "track": 1}
        receipt = self.send(appended)
        self.assertEqual((receipt["event"], receipt["affected_entry"]), ("completed", 3))
        self.assertEqual(self.send(appended), {**receipt, "replayed": True})
        self.assertEqual(self.send({**appended, "track": 0})["reason"], "sequence_conflict")
        self.assertEqual(len(self.owner.queue.entries), 3)
        moved = self.send({"seq": sequence + 2, "command": "seek", "frame": 345})
        self.assertEqual((moved["event"], self.owner.frame), ("completed", 345))
        self.assertEqual(self.send(original)["reason"], "stale_sequence")
        self.assertEqual(self.owner.frame, 345)

    def test_long_malformed_and_unknown_traffic_does_not_consume_sequence_or_end_owner(self):
        invalid = (
            session.SessionError("invalid_json"), session.SessionError("oversized_command"),
            {"seq": True, "command": "status"}, {"seq": 1, "command": "unknown"},
        )
        queue = self.owner.queue.export_state()
        for index in range(1200):
            receipt = self.send(invalid[index % len(invalid)])
            self.assertEqual(receipt["event"], "rejected")
        self.assertEqual((self.owner.sequence, self.owner.command_count, self.owner.attempt), (0, 1200, 0))
        self.assertEqual(self.owner.results, {})
        self.assertEqual(self.owner.queue.export_state(), queue)
        self.assertFalse(self.owner.done)
        self.assertEqual(self.send({"seq": 1, "command": "seek", "frame": 77})["frame"], 77)
        invalid_seek = {"seq": 2, "command": "seek", "frame": True}
        refusal = self.send(invalid_seek)
        self.assertEqual(refusal["reason"], "invalid_seek_frame")
        self.assertEqual(self.send(invalid_seek), {**refusal, "replayed": True})
        self.assertEqual((self.owner.sequence, self.owner.frame), (2, 77))

    def test_pending_start_makes_progress_between_more_than_a_thousand_control_polls(self):
        rounds = 1200
        playback = result_fixture.DelayedStart(before_start=rounds)
        self.owner.play = playback
        self.input.rows.append({"seq": 1, "command": "play"})
        self.input.rows.extend({"seq": seq, "command": "status"} for seq in range(2, rounds + 2))
        self.input.rows.extend((
            {"seq": rounds + 2, "command": "result", "result_seq": 1},
            {"seq": rounds + 3, "command": "stop"},
        ))
        self.assertEqual(self.owner.run(), 0)
        self.assertEqual((playback.calls, self.owner.attempt, self.input.reads), (1, 1, rounds + 3))
        self.assertTrue(playback.stopped)
        self.assertGreaterEqual(self.signals.checks, rounds)
        self.assertGreaterEqual(self.output.services, rounds)
        self.assertEqual(self.output.counts["started"], 1)
        reconciled = next(row for row in self.output.rows
                          if row.get("seq") == rounds + 2 and row["event"] == "completed")
        self.assertEqual((reconciled["result"]["command"], reconciled["result"]["event"]),
                         ("play", "completed"))
        self.assertEqual(self.owner._result(1)["event"], "completed")
        self.assertEqual(len(self.owner.results), session.MAX_RESULTS)
        self.assertEqual(self.output.rows[-1]["event"], "stopped")
        self.assertTrue(self.output.rows[-1]["stop_confirmed"])

    def test_one_poll_never_drains_an_admitted_command_backlog(self):
        self.input.rows.extend({"seq": seq, "command": "status"} for seq in range(1, 33))
        self.owner.state = "playing"
        control = session._AttemptControl(self.owner)
        for count in range(1, 33):
            control.check()
            self.assertEqual((self.input.reads, self.owner.sequence, len(self.input.rows)),
                             (count, count, 32 - count))
            self.assertEqual(self.output.counts["completed"], count)
            self.assertEqual(self.signals.checks, count)
        self.assertEqual(self.owner.state, "playing")
        self.assertIsNone(self.owner.transition)

    def test_lifetime_counter_saturates_without_saturating_sequence_or_mutations(self):
        self.owner.command_count = session.MAX_COMMAND_COUNT - 1
        self.owner.poll()
        self.assertEqual(self.owner.command_count, session.MAX_COMMAND_COUNT - 1)
        self.send(session.SessionError("invalid_json"))
        self.assertEqual(self.owner.command_count, session.MAX_COMMAND_COUNT)
        self.assertEqual(self.send({"seq": 1, "command": "seek", "frame": 321})["frame"], 321)
        self.assertEqual(self.send({"seq": 2, "command": "unknown"})["reason"], "invalid_command")
        self.assertEqual(self.send({"seq": 2, "command": "stop"})["event"], "stopped")
        self.assertEqual((self.owner.sequence, self.owner.command_count), (2, session.MAX_COMMAND_COUNT))

    def test_slow_output_remains_bounded_after_the_old_command_threshold(self):
        self.owner.command_count = 2048
        with mock.patch.object(session.os, "get_blocking", return_value=True), \
                mock.patch.object(session.os, "set_blocking"), \
                mock.patch.object(session.os, "write", side_effect=BlockingIOError):
            output = session.Events(-1)
            self.owner.events = output
            for _ in range(128):
                self.input.rows.append({"seq": 1, "command": "unknown"})
                self.owner.poll()
            self.input.rows.append({"seq": 1, "command": "unknown"})
            with self.assertRaisesRegex(session.SessionError, "event_consumer_stalled"):
                self.owner.poll()
        self.assertEqual(len(output.queue), 128)
        self.assertLessEqual(output.bytes, 64 * 1024)
        self.assertEqual(self.owner.results, {})
        self.assertEqual(self.owner.command_count, 2048 + 129)


if __name__ == "__main__":
    unittest.main()
