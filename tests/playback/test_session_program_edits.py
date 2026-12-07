"""Atomic program queue edits preserve entry identities and unchanged sources."""
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "playback"))

from session_programs import ProgramCatalog
from session_queue import (MAX_ENTRIES, MAX_ENTRY_ID, MAX_REVISION, PlaybackQueue,
                           QueueBatchPlan, QueueEntry, QueueError)


class ProgramQueueEditTests(unittest.TestCase):
    def select(self, queue, entry):
        queue.commit(queue.prepare({"command": "select", "entry": entry}))

    def assert_refused(self, queue, command, code):
        before = queue.export_state()
        with self.assertRaises(QueueError) as caught:
            queue.prepare_batch(command)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(queue.export_state(), before)

    def assert_plan_refused(self, queue, plan, code="invalid_queue_plan"):
        before = queue.export_state()
        with self.assertRaises(QueueError) as caught:
            queue.commit_batch(plan)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(queue.export_state(), before)

    def test_enqueue_publishes_every_segment_in_one_revision(self):
        queue = PlaybackQueue(4)
        before = queue.export_state()
        plan = queue.prepare_batch({"command": "enqueue", "tracks": (0, 1, 2),
                                    "after": 1, "seq": 7})
        self.assertIs(type(plan), QueueBatchPlan)
        self.assertEqual(queue.export_state(), before)
        self.assertEqual(plan.affected_entries, (5, 6, 7))
        self.assertEqual(plan.imported_entries, (5, 6, 7))
        self.assertEqual(plan.details, {"queue_revision": 1, "affected_entries": [5, 6, 7],
                                       "imported_entries": [5, 6, 7], "target_entry": 1,
                                       "target_track": 0, "queue_changed": True})
        self.assertFalse(plan.changes_current)
        queue.commit_batch(plan)
        self.assertEqual([(entry.entry, entry.track) for entry in queue.entries],
                         [(1, 0), (5, 0), (6, 1), (7, 2), (2, 1), (3, 2), (4, 3)])
        self.assertEqual((queue.revision, queue.track_count, queue.current_id), (1, 4, 1))
        self.assertEqual(queue.export_state()["next_entry"], 8)

    def test_reenqueue_original_program_restores_segments_removed_from_queue(self):
        catalog = ProgramCatalog((10, 20, 30, 40), ((0, 1, 2), (3,)))
        queue = PlaybackQueue(4)
        queue.commit(queue.prepare({"command": "remove", "entry": 2}))
        plan = queue.prepare_batch({"command": "enqueue", "tracks": tuple(catalog.export_state()[0])})
        queue.commit_batch(plan)
        self.assertEqual(plan.imported_entries, (5, 6, 7))
        row = catalog.metadata(queue)["programs"][-1]
        self.assertEqual((row["program"], row["source_program"], row["entries"], row["frames"]),
                         (5, 1, [5, 6, 7], 60))
        self.assertEqual(catalog.locate(queue, 5, 10), (6, 0))
        self.assertEqual(queue.track_count, 4)

    def test_removing_copied_program_does_not_reuse_its_entry_ids(self):
        queue = PlaybackQueue(2)
        queue.commit_batch(queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)}))
        queue.commit_batch(queue.prepare_batch({"command": "remove", "entries": (3, 4)}))
        fresh = queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)})
        self.assertEqual(fresh.imported_entries, (5, 6))
        queue.commit_batch(fresh)
        restored = PlaybackQueue.restore_state(queue.export_state(), track_count=2)
        self.assertEqual(restored.export_state(), queue.export_state())

    def test_move_preserves_exact_entries_current_source_and_watermark(self):
        queue = PlaybackQueue(6)
        self.select(queue, 2)
        before = queue.export_state()
        plan = queue.prepare_batch({"command": "move", "entries": (1, 2), "before": 5})
        self.assertFalse(plan.changes_current)
        self.assertEqual((plan.target_entry, plan.target_track), (2, 1))
        queue.commit_batch(plan)
        self.assertEqual([entry.entry for entry in queue.entries], [3, 4, 1, 2, 5, 6])
        self.assertEqual(queue.current_id, 2)
        self.assertEqual(queue.revision, before["revision"] + 1)
        self.assertEqual(queue.export_state()["next_entry"], before["next_entry"])
        self.assertEqual(sorted(queue.entries, key=lambda entry: entry.entry),
                         [QueueEntry(entry, entry - 1) for entry in range(1, 7)])

    def test_move_to_tail_and_front_keeps_each_program_contiguous(self):
        queue = PlaybackQueue(6)
        catalog = ProgramCatalog((10,) * 6, ((0, 1), (2, 3), (4, 5)))
        queue.commit_batch(queue.prepare_batch({"command": "move", "entries": (1, 2)}))
        self.assertEqual([row["entries"] for row in catalog.metadata(queue)["programs"]],
                         [[3, 4], [5, 6], [1, 2]])
        queue.commit_batch(queue.prepare_batch({"command": "move", "entries": (1, 2), "before": 3}))
        self.assertEqual([row["entries"] for row in catalog.metadata(queue)["programs"]],
                         [[1, 2], [3, 4], [5, 6]])
        self.assertEqual(queue.revision, 2)

    def test_move_before_itself_or_adjacent_position_is_noop(self):
        for command in ({"command": "move", "entries": (2, 3), "before": 2},
                        {"command": "move", "entries": (2, 3), "before": 3},
                        {"command": "move", "entries": (2, 3), "before": 4},
                        {"command": "move", "entries": (3, 4)},
                        {"command": "move", "entries": (1, 2, 3, 4)}):
            with self.subTest(command=command):
                queue = PlaybackQueue(4)
                before = queue.export_state()
                plan = queue.prepare_batch(command)
                self.assertFalse(plan.changed)
                queue.commit_batch(plan)
                self.assertEqual(queue.export_state(), before)

    def test_noncurrent_remove_keeps_selection_and_source_inventory(self):
        queue = PlaybackQueue(6)
        self.select(queue, 6)
        before_revision = queue.revision
        plan = queue.prepare_batch({"command": "remove", "entries": (2, 3, 4)})
        self.assertFalse(plan.changes_current)
        queue.commit_batch(plan)
        self.assertEqual([entry.entry for entry in queue.entries], [1, 5, 6])
        self.assertEqual((queue.current_id, queue.current_track, queue.track_count), (6, 5, 6))
        self.assertEqual(queue.revision, before_revision + 1)
        self.assertNotIn("imported_entries", plan.details)

    def test_current_remove_selects_following_or_previous_tail(self):
        for selected, removed, target in ((1, (1, 2), 3), (3, (2, 3, 4), 5),
                                          (4, (2, 3, 4), 5), (6, (5, 6), 4)):
            with self.subTest(selected=selected, removed=removed):
                queue = PlaybackQueue(6)
                self.select(queue, selected)
                plan = queue.prepare_batch({"command": "remove", "entries": removed})
                self.assertTrue(plan.changes_current)
                self.assertEqual((plan.target_entry, plan.target_track), (target, target - 1))
                self.assertEqual(queue.current_id, selected)
                queue.commit_batch(plan)
                self.assertEqual(queue.current_id, target)
                self.assertEqual(queue.track_count, 6)

    def test_current_tail_remove_can_select_previous_whole_program_start(self):
        queue = PlaybackQueue(6)
        catalog = ProgramCatalog((10,) * 6, ((0, 1), (2, 3), (4, 5)))
        self.select(queue, 6)
        plan = queue.prepare_batch({"command": "remove", "entries": (5, 6), "target": 3})
        self.assertEqual((plan.target_entry, plan.target_track), (3, 2))
        queue.commit_batch(plan)
        self.assertEqual(queue.current_id, 3)
        self.assertEqual(catalog.current(queue)["entries"], [3, 4])

    def test_explicit_removal_target_must_survive_and_current_must_be_removed(self):
        queue = PlaybackQueue(4)
        self.assert_refused(queue, {"command": "remove", "entries": (2, 3), "target": 4},
                            "invalid_queue_target")
        self.assert_refused(queue, {"command": "remove", "entries": (1, 2), "target": 2},
                            "invalid_queue_target")
        self.assert_refused(queue, {"command": "remove", "entries": (1, 2), "target": 9},
                            "unknown_queue_entry")
        for value in (True, False, 0, -1, 3.0, "3", None):
            with self.subTest(value=value):
                self.assert_refused(queue, {"command": "remove", "entries": (1, 2), "target": value},
                                    "invalid_queue_entry")

    def test_noncontiguous_spans_refused_and_full_removal_empties_one_revision(self):
        queue = PlaybackQueue(4)
        for kind in ("remove", "move"):
            for entries in ((1, 3), (2, 1), (3, 4, 2)):
                with self.subTest(kind=kind, entries=entries):
                    self.assert_refused(queue, {"command": kind, "entries": entries},
                                        "noncontiguous_queue_entries")
            self.assert_refused(queue, {"command": kind, "entries": (1, 9)},
                                "unknown_queue_entry")
        plan = queue.prepare_batch({"command": "remove", "entries": (1, 2, 3, 4)})
        self.assertEqual(len(queue.entries), 4)
        self.assertTrue(plan.changes_current)
        self.assertEqual(plan.details, {"queue_revision": 1, "affected_entries": [1, 2, 3, 4],
                                       "target_entry": None, "target_track": None,
                                       "queue_changed": True})
        self.assertEqual(queue.commit_batch(plan), {"revision": 1, "current_entry": None,
                                                   "entries": []})
        self.assertEqual((queue.track_count, queue.export_state()["next_entry"]), (4, 5))
        added = queue.prepare_batch({"command": "enqueue", "tracks": (2, 3)})
        queue.commit_batch(added)
        self.assertEqual((queue.current_id, queue.current_track, queue.revision), (5, 2, 2))
        self.assertEqual(added.imported_entries, (5, 6))

    def test_capacity_rejects_entire_enqueue_without_consuming_an_identity(self):
        queue = PlaybackQueue(MAX_ENTRIES - 1)
        self.assert_refused(queue, {"command": "enqueue", "tracks": (0, 1)}, "queue_full")
        plan = queue.prepare_batch({"command": "enqueue", "tracks": (0,)})
        self.assertEqual(plan.imported_entries, (MAX_ENTRIES,))
        queue.commit_batch(plan)
        self.assertEqual(len(queue.entries), MAX_ENTRIES)
        self.assert_refused(queue, {"command": "enqueue", "tracks": (0,)}, "queue_full")

    def test_entry_id_exhaustion_rejects_entire_batch_and_admits_exact_boundary(self):
        state = PlaybackQueue(2).export_state()
        state["next_entry"] = MAX_ENTRY_ID - 1
        queue = PlaybackQueue.restore_state(state, track_count=2)
        self.assert_refused(queue, {"command": "enqueue", "tracks": (0, 1, 0)},
                            "queue_entry_id_limit")
        plan = queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)})
        self.assertEqual(plan.imported_entries, (MAX_ENTRY_ID - 1, MAX_ENTRY_ID))
        queue.commit_batch(plan)
        self.assertEqual(queue.export_state()["next_entry"], MAX_ENTRY_ID + 1)
        self.assert_refused(queue, {"command": "enqueue", "tracks": (0,)}, "queue_entry_id_limit")

    def test_revision_exhaustion_still_permits_noop_and_never_mutates(self):
        state = PlaybackQueue(4).export_state()
        state["revision"] = MAX_REVISION
        queue = PlaybackQueue.restore_state(state, track_count=4)
        for command in ({"command": "enqueue", "tracks": (0,)},
                        {"command": "move", "entries": (1, 2)},
                        {"command": "remove", "entries": (2, 3)}):
            self.assert_refused(queue, command, "queue_revision_limit")
        before = queue.export_state()
        plan = queue.prepare_batch({"command": "move", "entries": (1, 2), "before": 3})
        queue.commit_batch(plan)
        self.assertEqual(queue.export_state(), before)

    def test_invalid_payload_types_fields_and_sequences_preserve_queue(self):
        queue = PlaybackQueue(3)
        commands = (None, [], {}, {"command": True}, {"command": "select", "entries": (1,)},
                    {"command": "remove"}, {"command": "enqueue"},
                    {"command": "remove", "entries": (1,), "after": 2},
                    {"command": "move", "entries": (1,), "target": 2},
                    {"command": "enqueue", "tracks": (0,), "seq": True},
                    {"command": "enqueue", "tracks": (0,), "seq": 0},
                    {"command": "enqueue", "tracks": (0,), "seq": 1 << 53})
        for command in commands:
            with self.subTest(command=command):
                self.assert_refused(queue, command, "invalid_queue_command")
        for entries in (None, [], [1], (), (True,), (1.0,), ("1",), (0,), (1, 1),
                        (1,) * (MAX_ENTRIES + 1)):
            with self.subTest(entries=entries):
                self.assert_refused(queue, {"command": "remove", "entries": entries},
                                    "invalid_queue_entries")
        for tracks in (None, [], [0], (), (True,), (0.0,), ("0",), (-1,), (3,),
                       (0,) * (MAX_ENTRIES + 1)):
            with self.subTest(tracks=tracks):
                self.assert_refused(queue, {"command": "enqueue", "tracks": tracks},
                                    "invalid_queue_track")

    def test_mutating_request_and_details_cannot_mutate_prepared_batch(self):
        queue = PlaybackQueue(4)
        command = {"command": "enqueue", "tracks": (0, 1), "after": 1}
        plan = queue.prepare_batch(command)
        command["tracks"], command["after"] = (3,), 4
        details = plan.details
        details["affected_entries"].clear()
        details["imported_entries"].append(99)
        with self.assertRaises(FrozenInstanceError):
            plan.affected_entries = (99,)
        queue.commit_batch(plan)
        self.assertEqual([entry.entry for entry in queue.entries], [1, 5, 6, 2, 3, 4])

    def test_changed_queue_source_inventory_and_owner_fence_saved_plans(self):
        for change in ("single", "batch", "source", "selection"):
            with self.subTest(change=change):
                queue = PlaybackQueue(4)
                plan = queue.prepare_batch({"command": "move", "entries": (1, 2)})
                if change == "single":
                    queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
                elif change == "batch":
                    queue.commit_batch(queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)}))
                elif change == "source":
                    queue.commit_import(queue.prepare_import({"command": "import"}))
                else:
                    self.select(queue, 4)
                self.assert_plan_refused(queue, plan, "stale_queue_plan")
        queue = PlaybackQueue(4)
        plan = queue.prepare_batch({"command": "move", "entries": (1, 2)})
        restored = PlaybackQueue.restore_state(queue.export_state(), track_count=4)
        self.assert_plan_refused(restored, plan)
        queue.commit_batch(plan)
        self.assert_plan_refused(queue, plan, "stale_queue_plan")

    def test_forged_plan_fields_and_bool_integer_aliases_cannot_publish(self):
        queue = PlaybackQueue(4)
        plan = queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)})
        scalar_fields = ("base_revision", "before_id", "after_id", "entry", "target_track",
                         "next_id", "_before_next_id", "_before_track_count")
        for name in scalar_fields:
            with self.subTest(field=name):
                self.assert_plan_refused(queue, replace(plan, **{name: True}))
                self.assert_plan_refused(queue, replace(plan, **{name: 1.0}))
        altered = (
            replace(plan, changed=1),
            replace(plan, affected_entries=(5, True)),
            replace(plan, affected_entries=[5, 6]),
            replace(plan, imported_entries=(5, 99)),
            replace(plan, imported_entries=[5, 6]),
            replace(plan, entries=plan.entries[:-1]),
            replace(plan, entries=list(plan.entries)),
            replace(plan, entries=(QueueEntry(True, 0),) + plan.entries[1:]),
            replace(plan, entries=(QueueEntry(1, False),) + plan.entries[1:]),
            replace(plan, _command=(("command", "enqueue"), ("tracks", (True, 1)))),
            replace(plan, _command=(("command", "enqueue"), ("tracks", [0, 1]))),
            replace(plan, _command=(("command", "enqueue"), ("tracks", (0, 1)), ("tracks", (0, 1)))),
            replace(plan, _command=(("command", "enqueue"), ("tracks", (0, 1)), ("extra", 7))),
        )
        for forged in altered:
            with self.subTest(forged=forged):
                self.assert_plan_refused(queue, forged)
        self.assert_plan_refused(queue, queue.prepare({"command": "enqueue", "track": 0}))

    def test_forged_removal_target_is_independently_reconstructed(self):
        queue = PlaybackQueue(6)
        self.select(queue, 6)
        plan = queue.prepare_batch({"command": "remove", "entries": (5, 6), "target": 3})
        forged = replace(plan, _command=(("command", "remove"), ("entries", (5, 6)), ("target", 2)))
        self.assert_plan_refused(queue, forged)
        forged = replace(plan, _command=(("command", "remove"), ("entries", (5, 6)), ("target", 99)))
        self.assert_plan_refused(queue, forged)
        queue.commit_batch(plan)
        self.assertEqual(queue.current_id, 3)

    def test_duplicate_source_entries_are_distinct_atomic_move_targets(self):
        queue = PlaybackQueue(2)
        catalog = ProgramCatalog((10, 20), ((0, 1),))
        queue.commit_batch(queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)}))
        self.select(queue, 4)
        queue.commit_batch(queue.prepare_batch({"command": "move", "entries": (3, 4), "before": 1}))
        self.assertEqual([row["program"] for row in catalog.metadata(queue)["programs"]], [3, 1])
        self.assertEqual(queue.current_id, 4)
        queue.commit_batch(queue.prepare_batch({"command": "remove", "entries": (1, 2)}))
        self.assertEqual([entry.entry for entry in queue.entries], [3, 4])
        self.assertEqual(queue.current_id, 4)


if __name__ == "__main__":
    unittest.main()

