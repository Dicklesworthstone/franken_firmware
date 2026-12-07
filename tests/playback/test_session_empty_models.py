"""Empty owners retain bounded, transactional queue and source identities."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))

from pcm import MAX_FRAMES
from session_groups import SessionGroupError, SessionGroups
from session_programs import ProgramCatalog, ProgramError
from session_queue import MAX_ENTRY_ID, MAX_REVISION, PlaybackQueue, QueueError
from test_session_groups import catalog


class EmptyQueueTests(unittest.TestCase):
    def assert_empty(self, queue):
        self.assertEqual(queue.entries, ())
        self.assertIsNone(queue.current_id)
        self.assertIsNone(queue.current_index)
        self.assertIsNone(queue.current_track)
        self.assertEqual(queue.metadata(), {"revision": queue.revision,
                                            "current_entry": None, "entries": []})

    def refuse(self, queue, code, operation):
        before = queue.export_state()
        with self.assertRaises(QueueError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(queue.export_state(), before)

    def test_zero_inventory_has_no_selection_and_noop_clear_preserves_identity(self):
        queue = PlaybackQueue(0)
        self.assert_empty(queue)
        self.assertEqual((queue.track_count, queue.revision), (0, 0))
        state = queue.export_state()
        self.assertEqual(state, {"schema": "ffw.playback-queue-state.v1", "track_count": 0,
                                "revision": 0, "current_entry": None,
                                "next_entry": 1, "entries": []})
        plan = queue.prepare({"command": "clear_queue", "seq": 7})
        self.assertFalse(plan.changed)
        self.assertFalse(plan.changes_current)
        self.assertEqual(plan.details, {"queue_revision": 0, "affected_entry": None,
                                       "target_entry": None, "target_track": None,
                                       "queue_changed": False})
        queue.commit(plan)
        self.assertEqual(queue.export_state(), state)
        restored = PlaybackQueue.restore_state(json.loads(json.dumps(state)), track_count=0)
        self.assertEqual(restored.export_state(), state)
        self.assert_empty(restored)

    def test_first_import_remove_enqueue_clear_and_program_import_select_real_entries(self):
        queue = PlaybackQueue(0)
        imported = queue.prepare_import({"command": "import"})
        self.assert_empty(queue)
        self.assertTrue(imported.changes_current)
        self.assertEqual((imported.before_id, imported.after_id, imported.target_track),
                         (None, 1, 0))
        queue.commit_import(imported)
        self.assertEqual((queue.current_id, queue.current_index, queue.current_track,
                          queue.track_count, queue.revision), (1, 0, 0, 1, 1))
        queue.commit(queue.prepare({"command": "remove", "entry": 1}))
        self.assert_empty(queue)
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        self.assertEqual((queue.current_id, queue.current_track, queue.revision), (2, 0, 3))
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.assert_empty(queue)
        program = queue.prepare_imports({"command": "import_program"}, 2)
        self.assertEqual(program.details, {"queue_revision": 5, "imported_tracks": [1, 2],
                                          "imported_entries": [3, 4], "target_entry": 3,
                                          "target_track": 1, "queue_changed": True,
                                          "track_count": 3})
        queue.commit_imports(program)
        self.assertEqual((queue.current_id, queue.current_index, queue.current_track), (3, 0, 1))
        queue.commit(queue.prepare({"command": "select", "entry": 4}))
        queue.commit_import(queue.prepare_import({"command": "import"}))
        self.assertEqual((queue.current_id, queue.current_track, queue.track_count), (4, 2, 4))
        self.assertEqual(queue.export_state()["next_entry"], 6)

    def test_first_whole_program_admits_one_revision_and_batch_edits_can_empty_it(self):
        queue = PlaybackQueue(0)
        plan = queue.prepare_imports({"command": "import_program"}, 3)
        self.assertEqual(plan.imported_tracks, (0, 1, 2))
        self.assertEqual(plan.imported_entries, (1, 2, 3))
        queue.commit_imports(plan)
        self.assertEqual((queue.current_id, queue.current_track, queue.revision), (1, 0, 1))
        plan = queue.prepare_batch({"command": "remove", "entries": (1, 2, 3)})
        self.assertEqual((plan.after_id, plan.target_track), (None, None))
        queue.commit_batch(plan)
        self.assert_empty(queue)
        self.assertEqual((queue.track_count, queue.revision), (3, 2))
        plan = queue.prepare_batch({"command": "enqueue", "tracks": (2, 0, 2)})
        self.assertEqual(plan.imported_entries, (4, 5, 6))
        queue.commit_batch(plan)
        self.assertEqual((queue.current_id, queue.current_track, queue.revision), (4, 2, 3))

    def test_clear_is_atomic_and_fences_old_edits_imports_and_foreign_owners(self):
        queue = PlaybackQueue(2)
        stale_edit = queue.prepare({"command": "enqueue", "track": 0})
        stale_import = queue.prepare_import({"command": "import"})
        stale_program = queue.prepare_imports({"command": "import_program"}, 2)
        clearing = queue.prepare({"command": "clear_queue"})
        before = queue.export_state()
        self.assertEqual(clearing.entry, 1)
        self.assertTrue(clearing.changes_current)
        self.assertEqual(queue.export_state(), before)
        queue.commit(clearing)
        self.assert_empty(queue)
        self.assertEqual((queue.track_count, queue.export_state()["next_entry"]), (2, 3))
        for commit, plan in ((queue.commit, stale_edit), (queue.commit_import, stale_import),
                             (queue.commit_imports, stale_program), (queue.commit, clearing)):
            with self.subTest(plan=type(plan).__name__):
                self.refuse(queue, "stale_queue_plan", lambda: commit(plan))
        restored = PlaybackQueue.restore_state(queue.export_state(), track_count=2)
        self.refuse(restored, "invalid_queue_plan",
                    lambda: restored.commit(queue.prepare({"command": "clear_queue"})))
        idle_clear = queue.prepare({"command": "clear_queue"})
        queue.commit(queue.prepare({"command": "enqueue", "track": 1}))
        self.refuse(queue, "stale_queue_plan", lambda: queue.commit(idle_clear))
        self.assertEqual((queue.current_id, queue.current_track), (3, 1))

    def test_empty_navigation_and_clear_command_shape_fail_without_mutation(self):
        queue = PlaybackQueue(0)
        for direction in ("next", "previous"):
            self.refuse(queue, "queue_empty", lambda: queue.neighbor(direction))
        self.refuse(queue, "invalid_queue_direction", lambda: queue.neighbor(None))
        for kind in ("select", "remove", "move"):
            self.refuse(queue, "unknown_queue_entry",
                        lambda: queue.prepare({"command": kind, "entry": 1}))
        self.refuse(queue, "invalid_queue_track",
                    lambda: queue.prepare({"command": "enqueue", "track": 0}))
        for extra in ({"entry": 1}, {"track": 0}, {"after": 1}, {"before": 1},
                      {"seq": True}, {"seq": False}, {"seq": None}, {"seq": 0},
                      {"seq": 1.0}, {"seq": MAX_ENTRY_ID + 1}):
            with self.subTest(extra=extra):
                self.refuse(queue, "invalid_queue_command",
                            lambda: queue.prepare({"command": "clear_queue", **extra}))

    def test_restored_empty_queue_retains_removed_ids_and_rejects_dangling_selection(self):
        queue = PlaybackQueue(3)
        queue.commit(queue.prepare({"command": "enqueue", "track": 2}))
        queue.commit(queue.prepare({"command": "clear_queue"}))
        saved = queue.export_state()
        restored = PlaybackQueue.restore_state(saved, track_count=3)
        self.assert_empty(restored)
        saved["entries"].append({"entry": 4, "track": 2})
        self.assert_empty(restored)
        restored.commit(restored.prepare({"command": "enqueue", "track": 1}))
        self.assertEqual((restored.current_id, restored.current_track, restored.revision), (5, 1, 3))
        for changes in ({"current_entry": 1}, {"current_entry": True},
                        {"entries": [{"entry": 1, "track": 0}]}, {"entries": ()},
                        {"next_entry": 3}, {"next_entry": True},
                        {"revision": False}, {"track_count": 0}):
            with self.subTest(changes=changes), self.assertRaisesRegex(QueueError, "invalid_queue_state"):
                PlaybackQueue.restore_state({**queue.export_state(), **changes}, track_count=3)
        zero = PlaybackQueue(0).export_state()
        for changes in ({"current_entry": 1}, {"next_entry": 0},
                        {"entries": [{"entry": 1, "track": 0}], "next_entry": 2}):
            with self.subTest(changes=changes), self.assertRaisesRegex(QueueError, "invalid_queue_state"):
                PlaybackQueue.restore_state({**zero, **changes}, track_count=0)
        with self.assertRaisesRegex(QueueError, "invalid_queue_state"):
            PlaybackQueue.restore_state(PlaybackQueue(1).export_state(), track_count=0)

    def test_empty_queue_does_not_refund_source_identity_or_revision_limits(self):
        queue = PlaybackQueue(32)
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.refuse(queue, "queue_source_limit", lambda: queue.prepare_import({"command": "import"}))
        self.refuse(queue, "queue_source_limit",
                    lambda: queue.prepare_imports({"command": "import_program"}, 1))
        queue.commit(queue.prepare({"command": "enqueue", "track": 31}))
        self.assertEqual((queue.current_id, queue.current_track), (33, 31))
        queue.commit(queue.prepare({"command": "clear_queue"}))
        state = queue.export_state()
        state["next_entry"] = MAX_ENTRY_ID + 1
        queue = PlaybackQueue.restore_state(state, track_count=32)
        self.refuse(queue, "queue_entry_id_limit",
                    lambda: queue.prepare({"command": "enqueue", "track": 0}))
        state["next_entry"], state["revision"] = 34, MAX_REVISION
        queue = PlaybackQueue.restore_state(state, track_count=32)
        self.assertFalse(queue.prepare({"command": "clear_queue"}).changed)
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.refuse(queue, "queue_revision_limit",
                    lambda: queue.prepare({"command": "enqueue", "track": 0}))

    def test_first_import_plans_stay_strict_and_prepared_competitors_become_stale(self):
        for batch in (False, True):
            with self.subTest(batch=batch):
                queue = PlaybackQueue(0)
                prepare = (lambda: queue.prepare_imports({"command": "import_program"}, 2)
                           if batch else queue.prepare_import({"command": "import"}))
                commit = queue.commit_imports if batch else queue.commit_import
                plan = prepare()
                for changes in ({"before_id": True}, {"after_id": True}, {"after_id": None},
                                {"target_track": False}, {"target_track": None},
                                {"entries": ()}, {"changed": 1}, {"track_count": True}):
                    with self.subTest(changes=changes):
                        self.refuse(queue, "invalid_queue_plan",
                                    lambda: commit(replace(plan, **changes)))
                competing = prepare()
                commit(plan)
                self.refuse(queue, "stale_queue_plan", lambda: commit(competing))


class EmptyProgramTests(unittest.TestCase):
    def test_empty_catalog_has_no_occurrence_and_navigation_refuses_boundedly(self):
        queue, programs = PlaybackQueue(0), ProgramCatalog(())
        self.assertEqual(programs.frames, ())
        self.assertEqual(programs.export_state(), [])
        self.assertEqual(programs.metadata(queue), {"queue_revision": 0,
                                                  "current_program": None, "programs": []})
        self.assertIsNone(programs.current(queue))
        for direction in ("next", "previous"):
            with self.assertRaisesRegex(ProgramError, "queue_empty"):
                programs.neighbor(queue, direction)
        for operation in (lambda: programs.select(queue, 1), lambda: programs.occurrence(queue, 1),
                          lambda: programs.locate(queue, 1, 0)):
            with self.assertRaisesRegex(ProgramError, "unknown_program_id"):
                operation()
        with self.assertRaisesRegex(ProgramError, "unknown_source_program_id"):
            programs.source_tracks(1)

    def test_first_program_clear_and_reenqueue_preserve_source_boundaries(self):
        queue, programs = PlaybackQueue(0), ProgramCatalog([])
        added = programs.append((10, 20), whole_program=True)
        self.assertEqual(programs.export_state(), [])
        queue.commit_imports(queue.prepare_imports({"command": "import_program"}, 2))
        self.assertEqual(added.current(queue)["entries"], [1, 2])
        self.assertEqual(added.current(queue)["frames"], 30)
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.assertEqual(added.metadata(queue), {"queue_revision": 2,
                                               "current_program": None, "programs": []})
        self.assertIsNone(added.current(queue))
        self.assertEqual(added.export_state(), [[0, 1]])
        restored = ProgramCatalog.restore_state(added.export_state(), frames=added.frames)
        queue.commit_batch(queue.prepare_batch({"command": "enqueue", "tracks": (0, 1)}))
        row = restored.current(queue)
        self.assertEqual((row["program"], row["source_program"], row["entries"]), (3, 1, [3, 4]))

    def test_empty_restore_requires_exact_inventory_and_append_stays_positive(self):
        self.assertEqual(ProgramCatalog.restore_state([], frames=[]).export_state(), [])
        for state, frames in (([], (1,)), ([[]], ()), ([[0]], ()), ((), ()),
                              ([[0], []], (1,)), ([[True]], (1,))):
            with self.subTest(state=state, frames=frames):
                with self.assertRaisesRegex(ProgramError, "invalid_program_state"):
                    ProgramCatalog.restore_state(state, frames=frames)
        programs = ProgramCatalog(())
        for frames in ((), [], (0,), (True,), (MAX_FRAMES + 1,)):
            with self.subTest(frames=frames), self.assertRaisesRegex(ProgramError, "invalid_program_frames"):
                programs.append(frames, whole_program=True)
        with self.assertRaisesRegex(ProgramError, "program_queue_mismatch"):
            programs.metadata(PlaybackQueue(1))


class EmptyGroupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "rooms.json"
        self.path.write_text(json.dumps(catalog()))

    def test_group_selection_without_sources_still_validates_catalog_and_rooms(self):
        groups = SessionGroups(self.path, ())
        groups.commit(groups.prepare("pair"))
        self.assertEqual(groups.frames, ())
        self.assertEqual(groups.current.member_ids, (19, 701))
        with self.assertRaisesRegex(SessionGroupError, "invalid_group_rooms"):
            groups.prepare("pair", [999])
        for mutate in (lambda value: value["groups"][-1].update(rooms=[999]),
                       lambda value: value["rooms"][-1].update(profile="unknown")):
            value = deepcopy(catalog())
            mutate(value)
            self.path.write_text(json.dumps(value))
            with self.assertRaisesRegex(SessionGroupError, "invalid_group_catalog"):
                SessionGroups(self.path, [])

    def test_first_source_checks_actual_receiver_limit_and_fences_prior_selections(self):
        groups = SessionGroups(self.path, ())
        groups.commit(groups.prepare("pair"))
        pending = groups.prepare("mixed")
        before = groups.frames, groups.current, groups._revision
        with self.assertRaisesRegex(SessionGroupError, "receiver_frame_limit"):
            groups.prepare_source(MAX_FRAMES)
        self.assertEqual((groups.frames, groups.current, groups._revision), before)
        source = groups.prepare_source(256)
        groups.commit_source(source)
        self.assertEqual(groups.frames, (256,))
        self.assertIs(groups.current, before[1])
        with self.assertRaisesRegex(SessionGroupError, "stale_group_selection"):
            groups.commit(pending)
        with self.assertRaisesRegex(SessionGroupError, "stale_group_source_plan"):
            groups.commit_source(source)

    def test_first_program_geometry_and_empty_batch_refusals_are_atomic(self):
        groups = SessionGroups(self.path, [])
        groups.commit(groups.prepare("pair"))
        before = groups.frames, groups.current, groups._revision
        with self.assertRaisesRegex(SessionGroupError, "receiver_frame_limit"):
            groups.prepare_sources((256, MAX_FRAMES))
        for frames in ((), [], (0,), (True,)):
            with self.subTest(frames=frames), self.assertRaisesRegex(SessionGroupError, "invalid_group_track_horizons"):
                groups.prepare_sources(frames)
        self.assertEqual((groups.frames, groups.current, groups._revision), before)
        groups.commit(groups.prepare("protected"))
        current, revision = groups.current, groups._revision
        plan = groups.prepare_sources((MAX_FRAMES, 1))
        for altered in (replace(plan, frames=()), replace(plan, horizons=()),
                        replace(plan, _before_frames=(False,)), replace(plan, _before_frames=[])):
            with self.subTest(altered=altered), self.assertRaisesRegex(SessionGroupError, "invalid_group_source_plan"):
                groups.commit_sources(altered)
        self.assertEqual(groups.frames, ())
        groups.commit_sources(plan)
        self.assertEqual(groups.frames, (MAX_FRAMES, 1))
        self.assertIs(groups.current, current)
        self.assertEqual(groups._revision, revision + 1)


if __name__ == "__main__":
    unittest.main()
