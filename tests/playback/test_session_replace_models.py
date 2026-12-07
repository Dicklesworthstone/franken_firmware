"""A replacement prepares a new queue while retaining old sources and selection."""
import base64
from dataclasses import replace
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))

from session_import_worker import _worker_command
from session_imports import SourceImportError, validate_import
from session_queue import (MAX_ENTRIES, MAX_ENTRY_ID, MAX_REVISION, MAX_SEQUENCE,
                           PlaybackQueue, QueueEntry, QueueError)


class ReplacementQueueTests(unittest.TestCase):
    def refuse(self, queue, operation, code):
        before = queue.export_state()
        with self.assertRaises(QueueError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(queue.export_state(), before)

    def test_full_queue_replacement_retains_old_selection_until_one_atomic_commit(self):
        queue = PlaybackQueue(1)
        for _ in range(MAX_ENTRIES - 1):
            queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        queue.commit(queue.prepare({"command": "select", "entry": MAX_ENTRIES}))
        before = queue.export_state()
        command = {"command": "replace_program", "seq": 9}
        plan = queue.prepare_imports(command, 2)
        self.assertEqual(queue.export_state(), before)
        self.assertTrue(plan.changes_current)
        self.assertEqual((plan.before_id, plan.after_id, plan.target_track), (32, 33, 1))
        self.assertEqual(plan.imported_tracks, (1, 2))
        self.assertEqual(plan.imported_entries, (33, 34))
        command["command"] = "import_program"
        plan.details["imported_entries"].clear()
        # The caller may leave the prepared plan unpublished while receiver STOP
        # is pending, or abandon it after failure, without clearing usable audio.
        self.assertEqual(queue.entries, tuple(QueueEntry(index, 0) for index in range(1, 33)))
        published = queue.commit_imports(plan)
        self.assertEqual(published["entries"], [{"entry": 33, "track": 1}, {"entry": 34, "track": 2}])
        self.assertEqual((queue.current_id, queue.current_index, queue.current_track), (33, 0, 1))
        self.assertEqual((queue.revision, queue.track_count), (before["revision"] + 1, 3))
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        self.assertEqual(queue.entries[-1], QueueEntry(35, 0))

    def test_empty_and_retained_inventories_select_new_first_and_survive_restore(self):
        for count in (0, 3):
            with self.subTest(retained=count):
                queue = PlaybackQueue(count)
                queue.commit(queue.prepare({"command": "clear_queue"}))
                before = queue.export_state()
                plan = queue.prepare_imports({"command": "replace_program"}, 2)
                self.assertEqual(queue.export_state(), before)
                queue.commit_imports(plan)
                restored = PlaybackQueue.restore_state(queue.export_state(), track_count=count + 2)
                self.assertEqual((restored.current_id, restored.current_track), (count + 1, count))
                restored.commit_imports(restored.prepare_imports({"command": "replace_program"}, 1))
                self.assertEqual(restored.entries, (QueueEntry(count + 3, count + 2),))
                self.assertEqual(restored.track_count, count + 3)

    def test_replacement_does_not_refund_retained_inventory_or_reuse_identifiers(self):
        queue = PlaybackQueue(1)
        plan = queue.prepare_imports({"command": "replace_program"}, 31)
        queue.commit_imports(plan)
        self.assertEqual((queue.track_count, len(queue.entries)), (32, 31))
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.refuse(queue, lambda: queue.prepare_imports({"command": "replace_program"}, 1),
                    "queue_source_limit")
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        self.assertEqual(queue.entries, (QueueEntry(33, 0),))
        empty = PlaybackQueue(0)
        empty.commit_imports(empty.prepare_imports({"command": "replace_program"}, MAX_ENTRIES))
        self.assertEqual((empty.track_count, len(empty.entries), empty.current_id), (32, 32, 1))

    def test_queue_and_inventory_changes_invalidate_pending_replacement(self):
        for operation in ("select", "enqueue", "clear_queue", "import", "import_program", "replace_program"):
            with self.subTest(operation=operation):
                queue = PlaybackQueue(2)
                pending = queue.prepare_imports({"command": "replace_program"}, 2)
                if operation == "import":
                    queue.commit_import(queue.prepare_import({"command": operation}))
                elif operation in {"import_program", "replace_program"}:
                    queue.commit_imports(queue.prepare_imports({"command": operation}, 1))
                else:
                    fields = ({"entry": 2} if operation == "select"
                              else {"track": 0} if operation == "enqueue" else {})
                    queue.commit(queue.prepare({"command": operation, **fields}))
                self.refuse(queue, lambda: queue.commit_imports(pending), "stale_queue_plan")

    def test_forged_replacements_cannot_drop_inventory_retain_old_queue_or_change_mode(self):
        queue = PlaybackQueue(2)
        plan = queue.prepare_imports({"command": "replace_program"}, 2)
        variants = (
            PlaybackQueue(2).prepare_imports({"command": "replace_program"}, 2),
            replace(plan, entries=queue.entries + plan.entries),
            replace(plan, entries=(QueueEntry(1, 2), QueueEntry(2, 3))),
            replace(plan, imported_tracks=(0, 1), track_count=2),
            replace(plan, after_id=1, target_track=0),
            replace(plan, next_id=3),
            replace(plan, _command=(("command", "import_program"),)),
            replace(plan, _command=(("command", "replace_program"), ("after", 1))),
        )
        for forged in variants:
            with self.subTest(forged=forged):
                self.refuse(queue, lambda: queue.commit_imports(forged), "invalid_queue_plan")
        queue.commit_imports(plan)
        self.refuse(queue, lambda: queue.commit_imports(plan), "stale_queue_plan")

    def test_replacement_limits_and_command_fields_are_checked_before_mutation(self):
        queue = PlaybackQueue(1)
        for extra in ({"after": 1}, {"path": "/audio.wav"}, {"play": True}, {"decode": False},
                      {"frames": 1}, {"start_frame": 0}, {"seq": True}, {"seq": MAX_SEQUENCE + 1}):
            with self.subTest(extra=extra):
                self.refuse(queue, lambda: queue.prepare_imports({"command": "replace_program", **extra}, 1),
                            "invalid_queue_command")
        for count in (True, 0, -1, 33, "2"):
            self.refuse(queue, lambda: queue.prepare_imports({"command": "replace_program"}, count),
                        "invalid_import_count")
        state = queue.export_state()
        state["next_entry"] = MAX_ENTRY_ID
        queue = PlaybackQueue.restore_state(state, track_count=1)
        self.refuse(queue, lambda: queue.prepare_imports({"command": "replace_program"}, 2),
                    "queue_entry_id_limit")
        queue.commit_imports(queue.prepare_imports({"command": "replace_program"}, 1))
        self.assertEqual(queue.entries, (QueueEntry(MAX_ENTRY_ID, 1),))
        self.refuse(queue, lambda: queue.prepare_imports({"command": "replace_program"}, 1),
                    "queue_entry_id_limit")
        state = PlaybackQueue(1).export_state()
        state["revision"] = MAX_REVISION
        queue = PlaybackQueue.restore_state(state, track_count=1)
        self.refuse(queue, lambda: queue.prepare_imports({"command": "replace_program"}, 1),
                    "queue_revision_limit")


class ReplacementCommandTests(unittest.TestCase):
    @staticmethod
    def command(**fields):
        return {"command": "replace_program", "seq": 7, "path": "/private/media.wav", **fields}

    def test_only_replacements_accept_explicit_play_and_normalize_both_flags(self):
        command = self.command()
        self.assertEqual(validate_import(command), {**command, "decode": False, "play": False})
        normalized = validate_import(self.command(play=True, decode=True))
        self.assertEqual(normalized, self.command(play=True, decode=True))
        for field, code in (("play", "invalid_import_play"), ("decode", "invalid_import_decode")):
            for value in (None, 0, 1, "true", []):
                with self.subTest(field=field, value=value), self.assertRaisesRegex(SourceImportError, code):
                    validate_import(self.command(**{field: value}))
        for kind, fields in (("import", {"frames": 3}), ("import_program", {}),
                             ("import_rtp", {"rate": 48000, "payload_type": 96})):
            for play in (True, False):
                with self.subTest(kind=kind, play=play), self.assertRaisesRegex(
                        SourceImportError, "invalid_import_command"):
                    validate_import(self.command(command=kind, play=play, **fields))

    def test_replacement_refuses_ranges_positions_and_nonlocal_paths(self):
        for extra in ({"after": 1}, {"frames": 3}, {"start_frame": 0},
                      {"rate": 48000}, {"seq": True}, {"seq": 0}):
            with self.subTest(extra=extra), self.assertRaisesRegex(SourceImportError, "invalid_import_command"):
                validate_import(self.command(**extra))
        for path in ("relative.wav", "https://example.invalid/audio", "", "/bad\x00name"):
            with self.subTest(path=path), self.assertRaisesRegex(SourceImportError, "invalid_import_path"):
                validate_import(self.command(path=path))

    def test_worker_wire_requires_exact_replacement_opcode_and_bounded_capacity(self):
        wire = {key: value for key, value in self.command().items() if key != "path"}
        wire["path_b64"] = base64.b64encode(self.command()["path"].encode()).decode()
        request = {"op": "replace_program", "command": wire,
                   "profiles": [[19, "prepared"]], "max_tracks": 2}
        normalized, profiles, capacity = _worker_command(request)
        self.assertEqual(normalized, self.command(decode=False, play=False))
        self.assertEqual((profiles, capacity), ({19: "prepared"}, 2))
        for changes in ({"max_tracks": True}, {"max_tracks": 0}, {"max_tracks": 33},
                        {"op": "import_program"}, {"op": []}):
            with self.subTest(changes=changes), self.assertRaisesRegex(
                    SourceImportError, "source_import_protocol_failed"):
                _worker_command({**request, **changes})
        with self.assertRaisesRegex(SourceImportError, "source_import_protocol_failed"):
            _worker_command({key: value for key, value in request.items() if key != "max_tracks"})


if __name__ == "__main__":
    unittest.main()
