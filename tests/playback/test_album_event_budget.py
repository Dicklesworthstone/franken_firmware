"""Maximum valid group labels remain usable through the session event stream.

Only album metadata is synthetic. The owner admission/reply path, socket event
encoder and shipped client's event validation are the actual implementations.
No receiver or operating-system socket is needed for this serialization check.
"""
from collections import deque
from copy import deepcopy
from pathlib import Path
import json
import sys
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from album_session import AlbumSession, MAX_ATTEMPTS, MAX_SEQUENCE
from mix import SCHEMA as MIX_SCHEMA
from program_output import ProgramGroup
from rooms import select_group
from session_client import SessionClient
from session_mix import SessionMix
from session_socket import MAX_RECORD_BYTES, SocketControl, _encode


class AlbumMetadata:
    frames = 345_600_000
    song_count = 128

    @property
    def playlist(self):
        return {"programs": [
            *({"start_frame": index, "frames": 1} for index in range(127)),
            {"start_frame": 127, "frames": self.frames - 127},
        ]}

    def song_at(self, frame):
        return (frame + 1, 0) if frame < 127 else (128, frame - 127)


class AlbumEventBudgetTests(unittest.TestCase):
    def test_unicode_group_ready_status_and_result_replay_fit_actual_event_limit(self):
        members = tuple(range(0xffffff - 7, 0xffffff + 1))
        label, group_id = "\U0001f600" * 80, "g" * 48
        catalog = {
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": member, "label": label, "profile": "prepared"} for member in members],
            "groups": [{"id": group_id, "label": label, "rooms": list(members)}],
        }
        # Parse the real catalog rules: all these worst-case labels and IDs
        # are valid input, not oversized data injected past admission.
        selection = select_group(catalog, group_id)
        group = ProgramGroup(Path("/unused/rooms.json"), "a" * 64, selection)
        capture_metadata = deepcopy(selection.metadata())
        self.assertGreater(len(_encode({"group": capture_metadata})), MAX_RECORD_BYTES)
        mixer = SessionMix(members, {"schema": MIX_SCHEMA, "active_rooms": list(members)})

        # emit() deliberately has no socket I/O. Initialize its retained
        # event state without creating an OS listener.
        control = object.__new__(SocketControl)
        control.incarnation = "budget_owner"
        control._closed = False
        control._cursor = control._history_bytes = 0
        control._history = deque()
        commands = deque()
        incoming = SimpleNamespace(read=lambda: commands.popleft() if commands else None)
        album = AlbumMetadata()
        owner = AlbumSession("unused", "unused", album, members, group, mixer,
                             incoming, control, None, start_frame=album.frames)
        owner.sequence = MAX_SEQUENCE - 2
        owner.revision = MAX_SEQUENCE
        owner.attempt = owner.failure_count = MAX_ATTEMPTS
        owner.exit_code = 143
        owner.last_failure = {"reason": "a" * 96, "attempt": MAX_ATTEMPTS}
        owner._emit("ready", **owner.snapshot())

        # Exercise the larger active status including full transport-credit
        # counters. No receiver thread is started by this metadata fixture.
        owner.state, owner.cursor = "playing", 0
        owner.job = SimpleNamespace(start=0)
        owner.credit = owner.verified = album.frames
        status = {"seq": MAX_SEQUENCE - 1, "command": "status"}
        result = {"seq": MAX_SEQUENCE, "command": "result", "result_seq": status["seq"]}
        for command in (status, result, result):
            commands.append(dict(command))
            owner.poll()

        expected_group = {"id": group_id, "label": label,
                          "members": [{"id": member, "profile": "prepared"} for member in members]}
        controller = SessionClient("/unused/control.sock", expected_session=control.incarnation)
        self.addCleanup(controller.close)
        controller._event_cursor = 0
        records = []
        for cursor, wire in control._history:
            envelope = json.loads(wire)
            self.assertEqual(envelope["cursor"], cursor)
            self.assertLessEqual(len(_encode(envelope["record"])), MAX_RECORD_BYTES)
            controller._dispatch(envelope)
            records.append(envelope["record"])

        self.assertEqual([record["event"] for record in records],
                         ["ready", "completed", "completed", "completed"])
        self.assertEqual(controller.cursor, 4)
        self.assertEqual(records[0]["group"], expected_group)
        self.assertEqual(records[1]["group"], expected_group)
        self.assertEqual(records[2]["result"]["group"], expected_group)
        self.assertEqual(records[3]["result"]["group"], expected_group)
        self.assertEqual(records[2]["result"]["seq"], status["seq"])
        self.assertTrue(records[3]["replayed"])
        self.assertEqual(owner.sequence, MAX_SEQUENCE)
        # Full room labels still belong to capture receipts. Control views
        # cannot mutate or replace that separately retained group identity.
        self.assertEqual(group.selection.metadata(), capture_metadata)
        self.assertEqual(set(capture_metadata["rooms"]), {str(member) for member in members})


if __name__ == "__main__":
    unittest.main()
