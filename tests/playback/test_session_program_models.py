"""Whole-program imports reserve and publish bounded segment batches atomically."""
from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from pcm import MAX_FRAMES
from session_groups import SessionGroupError, SessionGroups
from session_queue import MAX_ENTRY_ID, MAX_REVISION, PlaybackQueue, QueueEntry, QueueError
from test_session_groups import catalog


class ProgramQueueTests(unittest.TestCase):
    def reject(self, queue, operation, code):
        before = queue.export_state()
        with self.assertRaises(QueueError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(queue.export_state(), before)

    def test_all_segments_publish_in_order_with_one_revision_and_unchanged_current(self):
        queue = PlaybackQueue(3)
        queue.commit(queue.prepare({"command": "select", "entry": 3}))
        before = queue.export_state()
        command = {"command": "import_program", "seq": 8, "after": 1}
        plan = queue.prepare_imports(command, 3)
        self.assertEqual(queue.export_state(), before)
        self.assertFalse(plan.changes_current)
        self.assertEqual(plan.details, {
            "queue_revision": 2, "imported_tracks": [3, 4, 5], "imported_entries": [4, 5, 6],
            "target_entry": 3, "target_track": 2, "queue_changed": True, "track_count": 6})
        command["after"] = 2
        receipt = plan.details
        receipt["imported_tracks"].clear()
        receipt["imported_entries"].append(99)
        with self.assertRaises(FrozenInstanceError):
            plan.imported_tracks = (99,)
        published = queue.commit_imports(plan)
        self.assertEqual(published["entries"], [
            {"entry": 1, "track": 0}, {"entry": 4, "track": 3}, {"entry": 5, "track": 4},
            {"entry": 6, "track": 5}, {"entry": 2, "track": 1}, {"entry": 3, "track": 2}])
        self.assertEqual((queue.current_id, queue.current_track, queue.current_index,
                          queue.track_count, queue.revision), (3, 2, 5, 6, 2))
        published["entries"].clear()
        self.assertEqual(len(queue.entries), 6)

    def test_append_keeps_removed_identity_high_water_and_survives_restore(self):
        queue = PlaybackQueue(2)
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        queue.commit(queue.prepare({"command": "remove", "entry": 3}))
        plan = queue.prepare_imports({"command": "import_program"}, 2)
        self.assertEqual(plan.details["imported_entries"], [4, 5])
        queue.commit_imports(plan)
        self.assertEqual([entry.entry for entry in queue.entries], [1, 2, 4, 5])
        restored = PlaybackQueue.restore_state(queue.export_state(), track_count=4)
        restored.commit(restored.prepare({"command": "enqueue", "track": 2}))
        self.assertEqual(restored.entries[-1], QueueEntry(6, 2))
        self.assertEqual(restored.current_id, 1)

    def test_batch_reserves_exact_remaining_source_and_entry_capacity(self):
        queue = PlaybackQueue(1)
        plan = queue.prepare_imports({"command": "import_program"}, 31)
        self.assertEqual(plan.imported_tracks, tuple(range(1, 32)))
        self.assertEqual(plan.imported_entries, tuple(range(2, 33)))
        queue.commit_imports(plan)
        self.assertEqual((queue.track_count, len(queue.entries), queue.revision), (32, 32, 1))
        self.reject(queue, lambda: queue.prepare_imports({"command": "import_program"}, 1),
                    "queue_source_limit")
        full_entries = PlaybackQueue(1)
        for _ in range(30):
            full_entries.commit(full_entries.prepare({"command": "enqueue", "track": 0}))
        self.reject(full_entries, lambda: full_entries.prepare_imports({"command": "import_program"}, 2),
                    "queue_full")
        full_sources = PlaybackQueue(32)
        for identity in range(2, 33):
            full_sources.commit(full_sources.prepare({"command": "remove", "entry": identity}))
        self.reject(full_sources, lambda: full_sources.prepare_imports({"command": "import_program"}, 1),
                    "queue_source_limit")

    def test_entire_identity_range_and_one_revision_must_fit(self):
        state = PlaybackQueue(1).export_state()
        state["next_entry"] = MAX_ENTRY_ID
        queue = PlaybackQueue.restore_state(state, track_count=1)
        self.reject(queue, lambda: queue.prepare_imports({"command": "import_program"}, 2),
                    "queue_entry_id_limit")
        plan = queue.prepare_imports({"command": "import_program"}, 1)
        queue.commit_imports(plan)
        self.assertEqual(plan.imported_entries, (MAX_ENTRY_ID,))
        self.assertEqual(queue.export_state()["next_entry"], MAX_ENTRY_ID + 1)
        self.reject(queue, lambda: queue.prepare_imports({"command": "import_program"}, 1),
                    "queue_entry_id_limit")
        state = PlaybackQueue(1).export_state()
        state["revision"] = MAX_REVISION
        exhausted = PlaybackQueue.restore_state(state, track_count=1)
        self.reject(exhausted, lambda: exhausted.prepare_imports({"command": "import_program"}, 1),
                    "queue_revision_limit")

    def test_bad_commands_counts_and_destinations_cannot_partially_admit(self):
        queue = PlaybackQueue(2)
        for count in (0, -1, 33, True, False, 1.0, "1", None):
            with self.subTest(count=count):
                self.reject(queue, lambda: queue.prepare_imports({"command": "import_program"}, count),
                            "invalid_import_count")
        for row in (None, [], {}, {"command": "import"}, {"command": ["import_program"]},
                    {"command": "import_program", "seq": True},
                    {"command": "import_program", "seq": 0},
                    {"command": "import_program", "path": "/private/media"},
                    {"command": "import_program", "count": 2}):
            with self.subTest(command=row):
                self.reject(queue, lambda: queue.prepare_imports(row, 2), "invalid_queue_command")
        for after in (True, False, 0, [], "1", None):
            with self.subTest(after=after):
                self.reject(queue, lambda: queue.prepare_imports(
                    {"command": "import_program", "after": after}, 2), "invalid_queue_entry")
        self.reject(queue, lambda: queue.prepare_imports(
            {"command": "import_program", "after": 999}, 2), "unknown_queue_entry")

    def test_queue_edits_single_imports_and_batch_imports_invalidate_prepared_batch(self):
        for operation in ("select", "enqueue", "single", "batch"):
            with self.subTest(operation=operation):
                queue = PlaybackQueue(2)
                pending = queue.prepare_imports({"command": "import_program"}, 2)
                if operation == "single":
                    queue.commit_import(queue.prepare_import({"command": "import"}))
                elif operation == "batch":
                    queue.commit_imports(queue.prepare_imports({"command": "import_program"}, 1))
                else:
                    command = ({"command": "select", "entry": 2} if operation == "select"
                               else {"command": "enqueue", "track": 0})
                    queue.commit(queue.prepare(command))
                self.reject(queue, lambda: queue.commit_imports(pending), "stale_queue_plan")

    def test_foreign_forged_boolean_and_single_import_plans_are_rejected(self):
        queue = PlaybackQueue(2)
        plan = queue.prepare_imports({"command": "import_program", "after": 1}, 2)
        foreign = PlaybackQueue(2).prepare_imports({"command": "import_program", "after": 1}, 2)
        variants = [None, foreign, queue.prepare_import({"command": "import"}),
                    replace(plan, imported_tracks=(2, 99)),
                    replace(plan, imported_entries=(3, 99)),
                    replace(plan, imported_tracks=(True, 3)),
                    replace(plan, imported_entries=(True, 4)),
                    replace(plan, imported_tracks=[2, 3]),
                    replace(plan, imported_entries=()),
                    replace(plan, changed=1),
                    replace(plan, _command=(("command", "import_program"), ("after", True))),
                    replace(plan, _command=[("command", "import_program")]),
                    replace(plan, entries=(QueueEntry(True, 0),) + plan.entries[1:]),
                    replace(plan, entries=(QueueEntry(1, False),) + plan.entries[1:]),
                    replace(plan, _before_entries=(QueueEntry(True, 0),) + plan._before_entries[1:])]
        for field in ("base_revision", "before_id", "after_id", "entry", "target_track",
                      "next_id", "_before_next_id", "_before_track_count", "track_count"):
            variants.append(replace(plan, **{field: True}))
        for forged in variants:
            with self.subTest(forged=forged):
                self.reject(queue, lambda: queue.commit_imports(forged), "invalid_queue_plan")
        queue.commit_imports(plan)
        self.reject(queue, lambda: queue.commit_imports(plan), "stale_queue_plan")


class ProgramGroupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "rooms.json"
        self.path.write_text(json.dumps(catalog()))

    def reject(self, groups, operation, code):
        before = groups.frames, groups.current, groups._revision
        with self.assertRaises(SessionGroupError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual((groups.frames, groups.current, groups._revision), before)

    def test_complete_batch_preserves_custom_membership_and_catalog_without_io(self):
        groups = SessionGroups(self.path, (256,))
        groups.commit(groups.prepare("pair", [83]))
        current, page, revision = groups.current, groups.catalog_page(0), groups._revision
        before = groups.frames
        with mock.patch("session_groups._read_catalog", side_effect=AssertionError("catalog I/O")):
            plan = groups.prepare_sources((MAX_FRAMES, 1024, 1))
            self.assertEqual(groups.frames, before)
            self.assertEqual(plan.frames, (MAX_FRAMES, 1024, 1))
            self.assertEqual(plan.horizons, (256, MAX_FRAMES, 1024, 1))
            with self.assertRaises(FrozenInstanceError):
                plan.frames = (1,)
            groups.commit_sources(plan)
            self.assertIs(groups.current, current)
            self.assertEqual(groups.room_override, (83,))
            self.assertEqual(groups.catalog_page(0), page)
            self.assertEqual(groups._revision, revision + 1)
            self.assertEqual(groups.frames, (256, MAX_FRAMES, 1024, 1))
            self.reject(groups, lambda: groups.prepare("pair"), "receiver_frame_limit")

    def test_incompatible_last_segment_leaves_inventory_and_pending_selection_usable(self):
        groups = SessionGroups(self.path, (256,))
        groups.commit(groups.prepare("pair"))
        pending = groups.prepare("mixed")
        self.reject(groups, lambda: groups.prepare_sources((512, MAX_FRAMES)),
                    "receiver_frame_limit")
        groups.commit(pending)
        self.assertEqual(groups.metadata()["id"], "mixed")
        self.assertEqual(groups.frames, (256,))

    def test_horizon_types_geometry_and_total_inventory_are_bounded(self):
        groups = SessionGroups(self.path, (256,))
        groups.commit(groups.prepare("protected"))
        for frames in ((), [], [256], (True,), (False,), (0,), (-1,), (MAX_FRAMES + 1,),
                       (1.0,), ("1",), (None,), (256,) * 33, None, 256):
            with self.subTest(frames=frames):
                self.reject(groups, lambda: groups.prepare_sources(frames),
                            "invalid_group_track_horizons")
        self.reject(groups, lambda: groups.prepare_sources((256,) * 32), "group_source_limit")
        groups.commit_sources(groups.prepare_sources((256,) * 31))
        self.assertEqual(len(groups.frames), 32)
        self.reject(groups, lambda: groups.prepare_sources((256,)), "group_source_limit")

    def test_unselected_catalog_admits_batch_then_checks_every_horizon_on_selection(self):
        groups = SessionGroups(self.path, (256,))
        groups.commit_sources(groups.prepare_sources((512, MAX_FRAMES)))
        self.assertIsNone(groups.current)
        self.assertEqual(groups.frames, (256, 512, MAX_FRAMES))
        self.reject(groups, lambda: groups.prepare("mixed"), "receiver_frame_limit")
        groups.commit(groups.prepare("protected"))
        self.assertEqual(groups.metadata()["id"], "protected")

    def test_group_handoffs_and_all_source_publications_invalidate_batch_plans(self):
        for operation in ("group", "single", "batch"):
            with self.subTest(operation=operation):
                groups = SessionGroups(self.path, (256,))
                groups.commit(groups.prepare("pair"))
                pending = groups.prepare_sources((512, 1024))
                if operation == "group":
                    groups.commit(groups.prepare("mixed"))
                elif operation == "single":
                    groups.commit_source(groups.prepare_source(128))
                else:
                    groups.commit_sources(groups.prepare_sources((128,)))
                self.reject(groups, lambda: groups.commit_sources(pending), "stale_group_source_plan")

    def test_batch_invalidates_old_group_and_single_source_proposals(self):
        groups = SessionGroups(self.path, (256,))
        groups.commit(groups.prepare("pair"))
        selection, source = groups.prepare("mixed"), groups.prepare_source(512)
        groups.commit_sources(groups.prepare_sources((1024, 1)))
        self.reject(groups, lambda: groups.commit(selection), "stale_group_selection")
        self.reject(groups, lambda: groups.commit_source(source), "stale_group_source_plan")

    def test_foreign_forged_and_boolean_batch_horizons_are_rejected_before_mutation(self):
        groups = SessionGroups(self.path, (256,))
        groups.commit(groups.prepare("pair"))
        plan = groups.prepare_sources((512, 1024))
        foreign = SessionGroups(self.path, (256,)).prepare_sources((512, 1024))
        for forged in (None, foreign, groups.prepare_source(512), groups.prepare("mixed"),
                       replace(plan, _revision=True), replace(plan, _before_frames=(True,)),
                       replace(plan, frames=(True, 1024)), replace(plan, frames=[512, 1024]),
                       replace(plan, frames=(512,)), replace(plan, horizons=(256, 512, True)),
                       replace(plan, horizons=(256, 512)), replace(plan, horizons=())):
            with self.subTest(forged=forged):
                self.reject(groups, lambda: groups.commit_sources(forged), "invalid_group_source_plan")
        groups.commit_sources(plan)
        self.assertEqual(groups.frames, (256, 512, 1024))
        self.reject(groups, lambda: groups.commit_sources(plan), "stale_group_source_plan")


if __name__ == "__main__":
    unittest.main()
