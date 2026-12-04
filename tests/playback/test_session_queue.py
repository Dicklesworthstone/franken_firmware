"""Queue identity, preflight, bounded transactions and stable current-entry tests."""
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_queue
from session_queue import PlaybackQueue, QueueError


def command(kind, **fields):
    return {"command": kind, **fields}


class SessionQueueTests(unittest.TestCase):
    def assert_rejected(self, queue, row, code):
        before = queue.metadata()
        with self.assertRaises(QueueError) as caught:
            queue.prepare(row)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(queue.metadata(), before)

    def test_initial_inventory_has_distinct_entry_and_source_coordinates(self):
        queue = PlaybackQueue(3)
        self.assertEqual(queue.metadata(), {
            "revision": 0, "current_entry": 1,
            "entries": [{"entry": 1, "track": 0}, {"entry": 2, "track": 1},
                        {"entry": 3, "track": 2}]})
        self.assertEqual((queue.current_id, queue.current_track, queue.current_index), (1, 0, 0))
        self.assertEqual(len(PlaybackQueue(32).metadata()["entries"]), 32)
        for count in (True, False, 0, -1, 33, 2.0, "2", None):
            with self.subTest(count=count), self.assertRaises(QueueError) as caught:
                PlaybackQueue(count)
            self.assertEqual(caught.exception.code, "invalid_track_count")

    def test_enqueue_supports_repeat_sources_without_reusing_entry_identity(self):
        queue = PlaybackQueue(2)
        plan = queue.prepare(command("enqueue", track=0, after=1, seq=7))
        self.assertEqual(queue.metadata()["entries"], [{"entry": 1, "track": 0}, {"entry": 2, "track": 1}])
        self.assertEqual((plan.before_id, plan.after_id, plan.target_entry, plan.target_track), (1, 1, 1, 0))
        self.assertFalse(plan.changes_current)
        self.assertTrue(plan.changed)
        self.assertEqual(plan.details, {"queue_revision": 1, "affected_entry": 3, "target_entry": 1,
                                        "target_track": 0, "queue_changed": True})
        self.assertEqual(queue.commit(plan)["entries"], [
            {"entry": 1, "track": 0}, {"entry": 3, "track": 0}, {"entry": 2, "track": 1}])
        queue.commit(queue.prepare(command("remove", entry=3)))
        added = queue.prepare(command("enqueue", track=0))
        self.assertEqual(added.details["affected_entry"], 4)
        queue.commit(added)
        self.assertEqual(queue.metadata()["entries"][-1], {"entry": 4, "track": 0})

    def test_preparation_and_observer_mutation_cannot_change_a_queue(self):
        queue = PlaybackQueue(3)
        original = queue.metadata()
        row = command("enqueue", track=2)
        plan = queue.prepare(row)
        row["track"] = 0
        row["after"] = 1
        view = queue.metadata()
        view["entries"][0]["track"] = 99
        view["current_entry"] = 99
        details = plan.details
        details["affected_entry"] = 999
        self.assertEqual(queue.metadata(), original)
        with self.assertRaises(FrozenInstanceError):
            plan.after_id = 99
        with self.assertRaises(FrozenInstanceError):
            plan.entries[0].track = 99
        queue.commit(plan)
        self.assertEqual(queue.metadata()["entries"][-1], {"entry": 4, "track": 2})

    def test_select_uses_entry_identity_and_noop_keeps_the_revision(self):
        queue = PlaybackQueue(2)
        queue.commit(queue.prepare(command("enqueue", track=0)))
        plan = queue.prepare(command("select", entry=3))
        self.assertTrue(plan.changes_current)
        self.assertEqual((plan.before_id, plan.after_id, plan.target_track), (1, 3, 0))
        queue.commit(plan)
        self.assertEqual((queue.current_id, queue.current_track, queue.current_index), (3, 0, 2))
        before = queue.metadata()
        same = queue.prepare(command("select", entry=3))
        self.assertFalse(same.changed)
        self.assertFalse(same.changes_current)
        self.assertEqual(queue.commit(same), before)

    def test_every_removal_keeps_current_identity_or_selects_the_defined_neighbor(self):
        for selected in range(1, 4):
            for removed in range(1, 4):
                with self.subTest(selected=selected, removed=removed):
                    queue = PlaybackQueue(3)
                    queue.commit(queue.prepare(command("select", entry=selected)))
                    plan = queue.prepare(command("remove", entry=removed))
                    expected_entries = [entry for entry in (1, 2, 3) if entry != removed]
                    expected_current = (expected_entries[min(removed - 1, 1)]
                                        if selected == removed else selected)
                    self.assertEqual(plan.changes_current, selected == removed)
                    self.assertEqual((plan.before_id, plan.after_id), (selected, expected_current))
                    queue.commit(plan)
                    self.assertEqual(queue.current_id, expected_current)
                    self.assertEqual(queue.current_track, expected_current - 1)
                    self.assertEqual([entry["entry"] for entry in queue.metadata()["entries"]], expected_entries)
        self.assert_rejected(PlaybackQueue(1), command("remove", entry=1), "cannot_remove_last_entry")

    def test_move_all_positions_never_changes_current_entry(self):
        for selected in range(1, 4):
            for moved in range(1, 4):
                for before in (None, 1, 2, 3):
                    with self.subTest(selected=selected, moved=moved, before=before):
                        queue = PlaybackQueue(3)
                        queue.commit(queue.prepare(command("select", entry=selected)))
                        revision = queue.revision
                        row = command("move", entry=moved)
                        if before is not None:
                            row["before"] = before
                        expected = [1, 2, 3]
                        if before != moved:
                            expected.remove(moved)
                            expected.insert(len(expected) if before is None else expected.index(before), moved)
                        plan = queue.prepare(row)
                        self.assertFalse(plan.changes_current)
                        self.assertEqual(plan.changed, expected != [1, 2, 3])
                        queue.commit(plan)
                        self.assertEqual(queue.current_id, selected)
                        self.assertEqual(queue.current_track, selected - 1)
                        self.assertEqual(queue.current_index, expected.index(selected))
                        self.assertEqual(queue.revision, revision + int(expected != [1, 2, 3]))
                        self.assertEqual([entry["entry"] for entry in queue.metadata()["entries"]], expected)

    def test_neighbors_follow_mutable_order_even_when_sources_repeat(self):
        queue = PlaybackQueue(3)
        queue.commit(queue.prepare(command("enqueue", track=0, after=1)))
        self.assertEqual(queue.neighbor("next"), 4)
        queue.commit(queue.prepare(command("select", entry=queue.neighbor("next"))))
        self.assertEqual((queue.current_id, queue.current_track), (4, 0))
        self.assertEqual((queue.neighbor("previous"), queue.neighbor("next")), (1, 2))
        queue.commit(queue.prepare(command("move", entry=1)))
        with self.assertRaises(QueueError) as caught:
            queue.neighbor("previous")
        self.assertEqual(caught.exception.code, "no_previous_track")
        queue.commit(queue.prepare(command("select", entry=1)))
        with self.assertRaises(QueueError) as caught:
            queue.neighbor("next")
        self.assertEqual(caught.exception.code, "no_next_track")
        for value in (None, [], 1, "up"):
            with self.subTest(value=value), self.assertRaises(QueueError) as caught:
                queue.neighbor(value)
            self.assertEqual(caught.exception.code, "invalid_queue_direction")

    def test_capacity_rejection_is_atomic_and_removed_capacity_can_be_reused(self):
        queue = PlaybackQueue(32)
        self.assert_rejected(queue, command("enqueue", track=0), "queue_full")
        queue.commit(queue.prepare(command("remove", entry=32)))
        added = queue.prepare(command("enqueue", track=31))
        self.assertEqual(added.details["affected_entry"], 33)
        queue.commit(added)
        self.assertEqual(len(queue.metadata()["entries"]), 32)
        self.assertEqual(queue.metadata()["entries"][-1], {"entry": 33, "track": 31})

    def test_entry_id_exhaustion_never_wraps_or_reuses_a_removed_id(self):
        queue = PlaybackQueue(2)
        with mock.patch.object(session_queue, "MAX_ENTRY_ID", 3):
            queue.commit(queue.prepare(command("enqueue", track=0)))
            queue.commit(queue.prepare(command("remove", entry=3)))
            self.assert_rejected(queue, command("enqueue", track=1), "queue_entry_id_limit")
            queue.commit(queue.prepare(command("select", entry=2)))
            self.assertEqual(queue.current_id, 2)

    def test_revision_exhaustion_refuses_mutation_but_allows_noops(self):
        queue = PlaybackQueue(2)
        with mock.patch.object(session_queue, "MAX_REVISION", 1):
            queue.commit(queue.prepare(command("select", entry=2)))
            self.assertEqual(queue.revision, 1)
            before = queue.metadata()
            self.assertEqual(queue.commit(queue.prepare(command("select", entry=2))), before)
            self.assertEqual(queue.commit(queue.prepare(command("move", entry=2))), before)
            self.assert_rejected(queue, command("select", entry=1), "queue_revision_limit")
            self.assert_rejected(queue, command("enqueue", track=0), "queue_revision_limit")

    def test_stale_cross_owner_and_changed_plans_never_partially_commit(self):
        queue = PlaybackQueue(3)
        selected = queue.prepare(command("select", entry=2))
        enqueue = queue.prepare(command("enqueue", track=0))
        queue.commit(selected)
        before = queue.metadata()
        for plan, code in ((selected, "stale_queue_plan"), (enqueue, "stale_queue_plan"),
                           (PlaybackQueue(3).prepare(command("select", entry=2)), "invalid_queue_plan"),
                           (None, "invalid_queue_plan")):
            with self.subTest(code=code), self.assertRaises(QueueError) as caught:
                queue.commit(plan)
            self.assertEqual(caught.exception.code, code)
            self.assertEqual(queue.metadata(), before)
        valid = queue.prepare(command("move", entry=3, before=1))
        for plan in (replace(valid, after_id=3), replace(valid, entries=()),
                     replace(valid, next_id=1), replace(valid, changed=False),
                     replace(valid, _command=(("command", "select"), ("entry", 3)))):
            with self.subTest(plan=plan), self.assertRaises(QueueError) as caught:
                queue.commit(plan)
            self.assertEqual(caught.exception.code, "invalid_queue_plan")
            self.assertEqual(queue.metadata(), before)
        queue.commit(valid)
        self.assertEqual([entry["entry"] for entry in queue.metadata()["entries"]], [3, 1, 2])

    def test_stale_noop_plan_is_not_rebased_after_a_real_edit(self):
        queue = PlaybackQueue(2)
        noop = queue.prepare(command("select", entry=1))
        queue.commit(queue.prepare(command("move", entry=2, before=1)))
        before = queue.metadata()
        with self.assertRaises(QueueError) as caught:
            queue.commit(noop)
        self.assertEqual(caught.exception.code, "stale_queue_plan")
        self.assertEqual(queue.metadata(), before)

    def test_invalid_shapes_and_non_exact_integers_are_rejected_without_effects(self):
        queue = PlaybackQueue(2)
        bad_commands = [None, [], {}, {"command": 1}, command("queue"), command("next"),
                        command("enqueue"), command("remove"), command("move"), command("select"),
                        command("select", entry=1, before=2), command("remove", entry=1, frame=0),
                        command("enqueue", track=0, before=1), command("move", entry=1, track=0),
                        command("select", entry=1, seq=True), command("select", entry=1, seq=0),
                        command("select", entry=1, seq=(1 << 53)), command("select", entry=1, seq=1.0)]
        for row in bad_commands:
            with self.subTest(command=row):
                self.assert_rejected(queue, row, "invalid_queue_command")
        for value in (True, False, None, "1", 1.0, -1, 2, 1 << 53):
            with self.subTest(track=value):
                self.assert_rejected(queue, command("enqueue", track=value), "invalid_queue_track")
        for value in (True, False, None, "1", 1.0, -1, 0, 1 << 53):
            for kind, fields in (("select", {"entry": value}), ("remove", {"entry": value}),
                                 ("move", {"entry": 1, "before": value}),
                                 ("enqueue", {"track": 0, "after": value})):
                with self.subTest(kind=kind, value=value):
                    self.assert_rejected(queue, command(kind, **fields), "invalid_queue_entry")
        for row in (command("select", entry=3), command("remove", entry=3),
                    command("move", entry=1, before=3), command("enqueue", track=0, after=3)):
            with self.subTest(command=row):
                self.assert_rejected(queue, row, "unknown_queue_entry")
        queue.commit(queue.prepare(command("select", entry=2, seq=(1 << 53) - 1)))
        self.assertEqual(queue.current_id, 2)


if __name__ == "__main__":
    unittest.main()
