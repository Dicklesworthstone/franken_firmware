"""Repeat intent survives stopped-session custody without changing geometry."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session_checkpoint as checkpoint
from session_programs import ProgramCatalog
from session_queue import PlaybackQueue
import test_session_checkpoint as fixture


INVALID_REPEAT = (None, False, True, 0, 1, 0.0, [], {}, ["queue"],
                  "", "all", "track", "Queue", "off ", "program\x00")


class RepeatCheckpointTests(unittest.TestCase):
    setUp = fixture.CheckpointTests.setUp
    track = fixture.CheckpointTests.track
    save = fixture.CheckpointTests.save
    failure = fixture.CheckpointTests.failure
    write_checkpoint = fixture.CheckpointTests.write_checkpoint

    def grouped_state(self):
        queue = PlaybackQueue(2)
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        queue.commit(queue.prepare({"command": "remove", "entry": 3}))
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        queue.commit(queue.prepare({"command": "enqueue", "track": 1}))
        queue.commit(queue.prepare({"command": "select", "entry": 5}))
        self.state.update(queue=queue.export_state(), programs=[[0, 1]], frame=113)
        # Previous failed work remains charged independently of repeat policy.
        self.state["storage"]["source_bytes"] += 12_345
        self.state["storage"]["canonical_bytes"] = 5432
        return self.state

    def round_trip(self):
        original = deepcopy(self.state)
        expected = (json.dumps(original, ensure_ascii=True, sort_keys=True,
                               separators=(",", ":"), allow_nan=False) + "\n").encode("ascii")
        digest = self.save()
        self.assertEqual(digest, hashlib.sha256(expected).hexdigest())
        self.assertEqual((self.old / checkpoint.CHECKPOINT_NAME).read_bytes(), expected)
        self.assertEqual(checkpoint.load_checkpoint(self.old), original)
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        expected_state = deepcopy(original)
        for index, track in enumerate(expected_state["tracks"]):
            track["path"] = f"source-{index:03}.wav"
        self.assertEqual(restored, expected_state)
        self.assertEqual(self.state, original)
        for previous, current in zip(original["tracks"], restored["tracks"]):
            self.assertEqual((self.old / previous["path"]).read_bytes(),
                             (self.new / current["path"]).read_bytes())
        # A second orderly stop keeps the policy and the same exact geometry.
        checkpoint.save_checkpoint(self.new, restored)
        self.assertEqual(checkpoint.load_checkpoint(self.new), restored)
        return restored

    def assert_grouped_round_trip(self, mode):
        self.grouped_state()["repeat"] = mode
        restored = self.round_trip()
        queue = PlaybackQueue.restore_state(restored["queue"], track_count=2)
        catalog = ProgramCatalog.restore_state(restored["programs"], frames=(257, 512))
        current = catalog.current(queue)
        self.assertEqual(restored["repeat"], mode)
        self.assertEqual((queue.current_id, queue.current_track), (5, 1))
        self.assertEqual(queue.export_state()["next_entry"], 6)
        self.assertEqual(restored["frame"], 113)
        self.assertEqual(current["program"], 4)
        self.assertEqual(current["entries"], [4, 5])
        self.assertEqual(current["tracks"], [0, 1])
        self.assertEqual(current["frames"], 769)

    def test_program_repeat_preserves_whole_program_occurrence_and_cursor(self):
        self.assert_grouped_round_trip("program")

    def test_queue_repeat_preserves_repeated_entries_and_source_ranges(self):
        self.assert_grouped_round_trip("queue")

    def test_explicit_off_policy_survives_both_stopped_checkpoints(self):
        self.assert_grouped_round_trip("off")

    def test_legacy_checkpoint_retains_exact_shape_and_logical_off_default(self):
        restored = self.round_trip()
        self.assertNotIn("repeat", restored)
        self.assertNotIn("programs", restored)
        self.assertEqual(restored.get("repeat", "off"), "off")

    def test_legacy_program_checkpoint_keeps_group_and_cursor_without_repeat(self):
        self.grouped_state()
        restored = self.round_trip()
        self.assertNotIn("repeat", restored)
        self.assertEqual(restored.get("repeat", "off"), "off")
        self.assertEqual(restored["programs"], [[0, 1]])
        self.assertEqual(restored["queue"]["current_entry"], 5)
        self.assertEqual(restored["frame"], 113)

    def test_invalid_repeat_refuses_before_any_checkpoint_output(self):
        for mode in INVALID_REPEAT:
            with self.subTest(mode=mode):
                state = deepcopy(self.state)
                state["repeat"] = mode
                before = deepcopy(state)
                self.failure(lambda: self.save(state), "invalid_checkpoint_state")
                self.assertEqual(state, before)
                self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
                self.assertEqual(list(self.old.glob("checkpoint-pending-*.json")), [])

    def test_invalid_saved_repeat_refuses_before_creating_restore_directory(self):
        self.grouped_state()
        for mode in INVALID_REPEAT:
            with self.subTest(mode=mode):
                state = deepcopy(self.state)
                state["repeat"] = mode
                self.write_checkpoint(json.dumps(state).encode("ascii"))
                self.failure(lambda: checkpoint.load_checkpoint(self.old),
                             "invalid_checkpoint_state")
                self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new),
                             "invalid_checkpoint_state")
                self.assertFalse(self.new.exists())

    def test_repeat_and_programs_are_independent_optional_fields_only(self):
        for with_programs in (False, True):
            for mode in (None, "off", "program", "queue"):
                with self.subTest(with_programs=with_programs, mode=mode):
                    state = deepcopy(self.state)
                    if with_programs:
                        state["programs"] = [[0, 1]]
                    if mode is not None:
                        state["repeat"] = mode
                    self.assertEqual(checkpoint._state(state), state)
                    state["repeat_count"] = 3
                    self.failure(lambda: self.save(state), "invalid_checkpoint_state")
                    self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_repeat_intent_on_cleared_queue_does_not_invent_cursor_or_entries(self):
        self.grouped_state()["repeat"] = "queue"
        queue = PlaybackQueue.restore_state(self.state["queue"], track_count=2)
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.state.update(queue=queue.export_state(), frame=None)
        restored = self.round_trip()
        self.assertEqual(restored["queue"]["entries"], [])
        self.assertIsNone(restored["queue"]["current_entry"])
        self.assertIsNone(restored["frame"])
        self.assertEqual(restored["queue"]["next_entry"], 6)
        self.assertEqual(restored["programs"], [[0, 1]])
        self.assertEqual(len(restored["tracks"]), 2)


if __name__ == "__main__":
    unittest.main()
