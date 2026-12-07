"""Whole-program navigation uses real queue entries, never inferred samples."""
from dataclasses import FrozenInstanceError
from itertools import permutations
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts" / "playback"))

from pcm import MAX_FRAMES
from session_programs import ProgramCatalog, ProgramError
from session_queue import MAX_ENTRIES, MAX_TRACKS, PlaybackQueue


class ProgramIdentityTests(unittest.TestCase):
    def edit(self, queue, command):
        queue.commit(queue.prepare(command))

    def assert_code(self, code, operation):
        with self.assertRaises(ProgramError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)

    def test_default_groups_do_not_merge_independent_tracks(self):
        catalog, queue = ProgramCatalog((10, 20, 30)), PlaybackQueue(3)
        value = catalog.metadata(queue)
        self.assertEqual(value["queue_revision"], 0)
        self.assertEqual(value["current_program"], 1)
        self.assertEqual([(row["program"], row["source_program"], row["frames"])
                          for row in value["programs"]],
                         [(1, 1, 10), (2, 2, 20), (3, 3, 30)])
        self.assertEqual(catalog.neighbor(queue, "next"), 2)

    def test_whole_program_spans_and_navigation_from_an_interior_segment(self):
        catalog = ProgramCatalog((10, 20, 30, 40, 50, 60), ((0, 1, 2), (3,), (4, 5)))
        queue = PlaybackQueue(6)
        self.edit(queue, {"command": "select", "entry": 2})
        value = catalog.metadata(queue)
        self.assertEqual(value["queue_revision"], queue.revision)
        self.assertEqual(value["current_program"], 1)
        self.assertEqual(value["programs"], [
            {"program": 1, "source_program": 1, "entries": [1, 2, 3],
             "tracks": [0, 1, 2], "frames": 60,
             "queue_start_frame": 0, "queue_end_frame": 60},
            {"program": 4, "source_program": 4, "entries": [4],
             "tracks": [3], "frames": 40,
             "queue_start_frame": 60, "queue_end_frame": 100},
            {"program": 5, "source_program": 5, "entries": [5, 6],
             "tracks": [4, 5], "frames": 110,
             "queue_start_frame": 100, "queue_end_frame": 210},
        ])
        self.assertEqual(catalog.current(queue), value["programs"][0])
        self.assertEqual(catalog.select(queue, 1), 1)
        self.assertEqual(catalog.neighbor(queue, "next"), 4)
        self.assert_code("no_previous_program", lambda: catalog.neighbor(queue, "previous"))
        self.edit(queue, {"command": "select", "entry": 6})
        self.assertEqual(catalog.current(queue)["program"], 5)
        self.assertEqual(catalog.neighbor(queue, "previous"), 4)
        self.assert_code("no_next_program", lambda: catalog.neighbor(queue, "next"))

    def test_seek_boundaries_and_end_map_to_exact_real_segment(self):
        catalog = ProgramCatalog((10, 20, 30, 40), ((0, 1, 2), (3,)))
        queue = PlaybackQueue(4)
        expected = {0: (1, 0), 9: (1, 9), 10: (2, 0), 29: (2, 19),
                    30: (3, 0), 59: (3, 29), 60: (3, 30)}
        for frame, position in expected.items():
            with self.subTest(frame=frame):
                self.assertEqual(catalog.locate(queue, 1, frame), position)
        self.assertEqual(catalog.locate(queue, 4, 40), (4, 40))
        for frame in (-1, 61, True, False, 1.0, "1", None):
            with self.subTest(frame=frame):
                self.assert_code("invalid_program_frame",
                                 lambda: catalog.locate(queue, 1, frame))
        # An interior segment is not silently accepted as a different occurrence.
        self.assert_code("unknown_program_id", lambda: catalog.locate(queue, 2, 0))

    def test_repeated_complete_program_gets_an_independent_occurrence(self):
        catalog = ProgramCatalog((10, 20, 30), ((0, 1, 2),))
        queue = PlaybackQueue(3)
        for track in range(3):
            self.edit(queue, {"command": "enqueue", "track": track})
        rows = catalog.metadata(queue)["programs"]
        self.assertEqual([(row["program"], row["source_program"], row["entries"])
                          for row in rows],
                         [(1, 1, [1, 2, 3]), (4, 1, [4, 5, 6])])
        self.edit(queue, {"command": "select", "entry": 5})
        self.assertEqual(catalog.current(queue)["program"], 4)
        self.assertEqual(catalog.neighbor(queue, "previous"), 1)
        self.assertEqual(catalog.locate(queue, 4, 30), (6, 0))
        self.assert_code("no_next_program", lambda: catalog.neighbor(queue, "next"))

    def test_repeating_one_segment_splits_at_the_repetition(self):
        catalog = ProgramCatalog((10, 20, 30), ((0, 1, 2),))
        queue = PlaybackQueue(3)
        self.edit(queue, {"command": "enqueue", "track": 1, "after": 1})
        rows = catalog.metadata(queue)["programs"]
        self.assertEqual([(row["program"], row["entries"], row["tracks"], row["frames"])
                          for row in rows],
                         [(1, [1, 4], [0, 1], 30), (2, [2, 3], [1, 2], 50)])
        self.assertEqual(catalog.locate(queue, 1, 30), (4, 20))
        self.assertEqual(catalog.locate(queue, 2, 0), (2, 0))
        self.assertEqual(catalog.metadata(queue)["queue_revision"], queue.revision)

    def test_removed_middle_never_invents_missing_audio(self):
        catalog = ProgramCatalog((10, 20, 30), ((0, 1, 2),))
        queue = PlaybackQueue(3)
        self.edit(queue, {"command": "remove", "entry": 2})
        rows = catalog.metadata(queue)["programs"]
        self.assertEqual([(row["program"], row["source_program"], row["frames"])
                          for row in rows], [(1, 1, 10), (3, 1, 30)])
        self.assertEqual(catalog.neighbor(queue, "next"), 3)
        self.assertEqual(catalog.locate(queue, 3, 0), (3, 0))
        self.assert_code("invalid_program_frame", lambda: catalog.locate(queue, 1, 11))
        self.assertEqual(catalog.export_state(), [[0, 1, 2]])

    def test_removed_prefix_changes_occurrence_but_preserves_source_identity(self):
        catalog = ProgramCatalog((10, 20, 30), ((0, 1, 2),))
        queue = PlaybackQueue(3)
        self.edit(queue, {"command": "remove", "entry": 1})
        row = catalog.current(queue)
        self.assertEqual((row["program"], row["source_program"]), (2, 1))
        self.assertEqual(row["entries"], [2, 3])
        self.assertEqual(row["frames"], 50)
        self.assertEqual(catalog.select(queue, 2), 2)
        self.assertEqual(catalog.locate(queue, 2, 20), (3, 0))
        self.assert_code("unknown_program_id", lambda: catalog.select(queue, 1))

    def test_arbitrary_reordering_splits_nonconsecutive_source_ordinals(self):
        catalog = ProgramCatalog((10, 20, 30, 40), ((0, 1, 2, 3),))
        queue = PlaybackQueue(4)
        self.edit(queue, {"command": "move", "entry": 3, "before": 2})
        rows = catalog.metadata(queue)["programs"]
        self.assertEqual([row["program"] for row in rows], [1, 3, 2, 4])
        self.assertEqual([row["source_program"] for row in rows], [1, 1, 1, 1])
        self.assertEqual([row["queue_start_frame"] for row in rows], [0, 10, 40, 60])
        self.edit(queue, {"command": "move", "entry": 2, "before": 3})
        self.assertEqual(catalog.current(queue)["entries"], [1, 2, 3, 4])
        self.assertEqual(catalog.metadata(queue)["programs"][-1]["queue_end_frame"], 100)

    def test_every_reordered_sample_maps_back_without_loss_or_invention(self):
        catalog = ProgramCatalog((2, 3, 1, 2), ((0, 1), (2, 3)))
        for order in permutations((1, 2, 3, 4)):
            with self.subTest(order=order):
                queue = PlaybackQueue(4)
                for entry in reversed(order):
                    self.edit(queue, {"command": "move", "entry": entry,
                                      "before": queue.entries[0].entry})
                expected = [(entry.entry, offset) for entry in queue.entries
                            for offset in range(catalog.frames[entry.track])]
                rows = catalog.metadata(queue)["programs"]
                observed = [catalog.locate(queue, row["program"], frame)
                            for row in rows for frame in range(row["frames"])]
                self.assertEqual(observed, expected)
                self.assertEqual(rows[0]["queue_start_frame"], 0)
                self.assertEqual(rows[-1]["queue_end_frame"], len(expected))
                self.assertEqual(len({row["program"] for row in rows}), len(rows))

    def test_append_is_atomic_and_source_ids_are_not_list_positions(self):
        catalog = ProgramCatalog((10, 20), ((0, 1),))
        added = catalog.append((30, 40), whole_program=True)
        separate = added.append((50, 60), whole_program=False)
        self.assertEqual(catalog.export_state(), [[0, 1]])
        self.assertEqual(added.export_state(), [[0, 1], [2, 3]])
        self.assertEqual(separate.export_state(), [[0, 1], [2, 3], [4], [5]])
        self.assertEqual([row["source_program"] for row in separate.metadata(PlaybackQueue(6))["programs"]],
                         [1, 3, 5, 6])
        with self.assertRaises(FrozenInstanceError):
            added.frames = (1,)
        self.assert_code("invalid_program_append",
                         lambda: added.append((1,), whole_program=1))
        self.assert_code("invalid_program_frames",
                         lambda: added.append((True,), whole_program=True))
        full = ProgramCatalog((1,) * MAX_TRACKS)
        before = full.export_state()
        self.assert_code("program_source_limit",
                         lambda: full.append((1,), whole_program=False))
        self.assertEqual(full.export_state(), before)

    def test_restore_preserves_source_boundaries_after_queue_edits(self):
        catalog = ProgramCatalog((10, 20, 30, 40), ((0, 1), (2, 3)))
        queue = PlaybackQueue(4)
        self.edit(queue, {"command": "enqueue", "track": 0})
        self.edit(queue, {"command": "remove", "entry": 1})
        self.edit(queue, {"command": "select", "entry": 4})
        restored = ProgramCatalog.restore_state(catalog.export_state(), frames=catalog.frames)
        restored_queue = PlaybackQueue.restore_state(queue.export_state(), track_count=4)
        self.assertEqual(restored.metadata(restored_queue), catalog.metadata(queue))
        self.assertEqual(restored.current(restored_queue)["source_program"], 3)
        self.assertEqual(restored.locate(restored_queue, 3, 30), (4, 0))

    def test_projections_and_constructor_inputs_are_detached(self):
        frames, groups = [10, 20, 30], [[0, 1], [2]]
        catalog, queue = ProgramCatalog(frames, groups), PlaybackQueue(3)
        before = catalog.metadata(queue)
        frames[0] = 100
        groups[0].append(2)
        exported = catalog.export_state()
        exported[0][0] = 9
        row = catalog.current(queue)
        row["entries"].clear()
        row["frames"] = 900
        returned = catalog.metadata(queue)
        returned["programs"].clear()
        self.assertEqual(catalog.export_state(), [[0, 1], [2]])
        self.assertEqual(catalog.metadata(queue), before)

    def test_strict_json_restore_requires_exact_ordered_coverage(self):
        bad_states = [None, True, {}, (), ((0,),), [], [()], [[]], [[0], []],
                      [[True], [1]], [[0.0], [1]], [["0"], [1]],
                      [[0]], [[1], [0]], [[0], [0]], [[0, 2]], [[0, 1, 2]],
                      [[0], [1], [2]], [[0]] * (MAX_TRACKS + 1),
                      [[0] * (MAX_TRACKS + 1)]]
        for state in bad_states:
            with self.subTest(state=state):
                self.assert_code("invalid_program_state",
                                 lambda: ProgramCatalog.restore_state(state, frames=(10, 20)))
        good = ProgramCatalog.restore_state([[0, 1]], frames=(10, 20))
        self.assertEqual(good.export_state(), [[0, 1]])

    def test_frames_are_bounded_strict_integers(self):
        for frames in (None, (), [], (True,), (False,), (0,), (-1,), (1.0,), ("1",),
                       (MAX_FRAMES + 1,), (1,) * (MAX_TRACKS + 1)):
            with self.subTest(frames=frames):
                self.assert_code("invalid_program_frames", lambda: ProgramCatalog(frames))
        catalog = ProgramCatalog((MAX_FRAMES,) * MAX_TRACKS, (tuple(range(MAX_TRACKS)),))
        row = catalog.current(PlaybackQueue(MAX_TRACKS))
        self.assertEqual(row["frames"], MAX_FRAMES * MAX_TRACKS)
        self.assertEqual(len(row["entries"]), MAX_ENTRIES)

    def test_navigation_rejects_invalid_identifiers_and_directions(self):
        catalog, queue = ProgramCatalog((10, 20)), PlaybackQueue(2)
        for identifier in (True, False, 0, -1, 1.0, "1", None, 1 << 53):
            with self.subTest(identifier=identifier):
                self.assert_code("invalid_program_id",
                                 lambda: catalog.select(queue, identifier))
        self.assert_code("unknown_program_id", lambda: catalog.select(queue, 3))
        for direction in (None, True, 1, "", "NEXT", "current"):
            with self.subTest(direction=direction):
                self.assert_code("invalid_program_direction",
                                 lambda: catalog.neighbor(queue, direction))
        self.assert_code("program_queue_mismatch",
                         lambda: catalog.metadata(PlaybackQueue(1)))
        self.assert_code("program_queue_mismatch", lambda: catalog.metadata(None))


if __name__ == "__main__":
    unittest.main()

