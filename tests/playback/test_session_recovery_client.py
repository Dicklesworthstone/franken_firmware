"""Shipped recovery events pass through the real socket encoder and client.

The finite owner, retry budget, event encoder and client decoder are real. The
clock and group STOP observations are injected; this is not a receiver test.
"""
from collections import deque
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
from session_client import ProtocolError, SessionClient
from session_socket import SocketControl
from test_session import Signals, command
from test_session_auto_recovery import Clock, Commands, Events
from test_session_recovery import Playback, proof


class RecoveryClientTests(unittest.TestCase):
    def stream(self):
        # emit() has no OS socket dependency. Retain exactly the wire frames
        # that SocketControl would deliver to an actual subscriber.
        control = object.__new__(SocketControl)
        control.incarnation = "recovery_owner"
        control._closed = False
        control._cursor = control._history_bytes = 0
        control._history = deque()
        client = SessionClient("/unused/control.sock", expected_session=control.incarnation)
        self.addCleanup(client.close)
        client._event_cursor = 0
        return control, client

    def run_owner(self, *, cancel=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        clock = Clock()
        commands = Commands(clock, [command(1, "play")])
        events = Events()
        playback = Playback([{"error": ValueError("transport failed"), "report": proof(1000)}, {}])
        owner = session.Session(
            Path("unused-speaker"), Path(temporary.name),
            (session.Track(Path("unused-source.wav"), 0, 1000),),
            {"_recover_attempts": 1}, commands, events, Signals(), play=playback, clock=clock)

        def react(row):
            if cancel and row["event"] == "recovery_scheduled":
                commands.rows.extend([command(2, "pause"), command(3, "stop")])
            elif row["event"] == "queue_ended":
                commands.rows.append(command(2, "stop"))

        events.hook = react
        self.assertEqual(owner.run(), 1)
        control, client = self.stream()
        for row in events.rows:
            control.emit(row)
        decoded = []
        for cursor, wire in control._history:
            envelope = json.loads(wire)
            client._dispatch(envelope)
            self.assertEqual(client.cursor, cursor)
            decoded.append(envelope["record"])
        self.assertEqual(len(client._history), len(events.rows))
        return owner, playback, decoded

    def test_actual_owner_retry_events_preserve_subscription_and_failure_history(self):
        owner, playback, rows = self.run_owner()
        recovery = [row for row in rows if row["event"].startswith("recovery_")]
        self.assertEqual([row["event"] for row in recovery], ["recovery_scheduled", "recovery_retry"])
        self.assertTrue(all(row.get("seq") is None for row in recovery))
        self.assertEqual((owner.failure_count, owner.exit_code, len(playback.calls)), (1, 1, 2))
        self.assertEqual(sum(row["event"] == "completed" and row.get("seq") == 1 for row in rows), 1)

    def test_actual_owner_cancellation_event_preserves_command_sequence(self):
        owner, playback, rows = self.run_owner(cancel=True)
        cancelled = next(row for row in rows if row["event"] == "recovery_cancelled")
        self.assertEqual((cancelled["seq"], cancelled["reason"]), (2, "playback_command"))
        self.assertEqual((owner.recovery.attempts, len(playback.calls)), (0, 1))
        self.assertFalse(any(row["event"] == "recovery_retry" for row in rows))

    def test_album_notifications_allow_absent_or_null_sequence_without_completing_command(self):
        control, client = self.stream()
        client._active = {"sent": True, "seq": 8, "retry": False}
        for row in ({"event": "recovery_scheduled", "retry": 1, "delay_ms": 250},
                    {"event": "recovery_retry", "retry": 1, "seq": None},
                    {"event": "recovery_cancelled", "retry": 1, "seq": 8,
                     "reason": "playback_command"}):
            control.emit({"mode": "album", **row})
        for _, wire in control._history:
            client._dispatch(json.loads(wire))
        self.assertEqual(client.cursor, 3)
        self.assertNotIn("terminal", client._active)

    def test_existing_event_fences_remain_strict(self):
        control, _ = self.stream()
        control.emit({"event": "recovery_retry", "retry": 1})
        valid = json.loads(control._history[0][1])
        cases = [({"session": "old_owner"}, {}, "session_mismatch"),
                 ({"cursor": 2}, {}, "invalid_session_event"),
                 ({}, {"event": "recovery_unknown"}, "invalid_session_event"),
                 ({}, {"seq": True}, "invalid_session_event"),
                 ({}, {"seq": 0}, "invalid_session_event"),
                 ({}, {"reason": "private child diagnostics"}, "invalid_session_event")]
        for envelope, record, reason in cases:
            with self.subTest(envelope=envelope, record=record):
                _, client = self.stream()
                row = deepcopy(valid)
                row.update(envelope)
                row["record"].update(record)
                with self.assertRaisesRegex(ProtocolError, reason):
                    client._dispatch(row)
                self.assertEqual(client.cursor, 0)


if __name__ == "__main__":
    unittest.main()
