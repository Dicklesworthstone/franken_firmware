"""Checkpoint compatibility for logical programs spanning finite source runs."""
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))

import session_checkpoint as checkpoint
from session_queue import PlaybackQueue


class ProgramCheckpointState(unittest.TestCase):
    def state(self, count=3):
        return {
            "schema": checkpoint.SCHEMA,
            "tracks": [
                {"path": f"source-{index:03}.wav", "start_frame": 0,
                 "frames": 257 + index, "source_sha256": "a" * 64,
                 "pcm_sha256": "b" * 64}
                for index in range(count)
            ],
            "queue": PlaybackQueue(count).export_state(),
            "mix": None,
            "selection": {"members": 1, "profiles": ["prepared"],
                          "group_id": None, "catalog": None},
            "frame": 0,
            "storage": {"source_bytes": 4096 * count, "canonical_bytes": 0},
            "history": {"failure_count": 0, "last_failure": None, "exit_code": 0},
        }

    def test_legacy_checkpoint_keeps_its_exact_shape(self):
        original = self.state()
        restored = checkpoint._state(original)
        self.assertEqual(restored, original)
        self.assertNotIn("programs", restored)
        self.assertIsNot(restored, original)
        restored["tracks"][0]["frames"] = 1
        self.assertEqual(original["tracks"][0]["frames"], 257)

    def test_segment_groups_survive_without_aliasing_the_saved_state(self):
        original = self.state()
        original["programs"] = [[0, 1], [2]]
        restored = checkpoint._state(original)
        self.assertEqual(restored, original)
        restored["programs"][0].append(2)
        self.assertEqual(original["programs"], [[0, 1], [2]])

    def test_one_full_program_and_a_full_singleton_catalog_are_admitted(self):
        for groups in ([list(range(32))], [[index] for index in range(32)]):
            with self.subTest(groups=groups):
                state = self.state(32)
                state["programs"] = groups
                self.assertEqual(checkpoint._state(state), state)

    def test_grouping_must_be_a_complete_ordered_partition_of_sources(self):
        invalid = [
            None, {}, (), [], [0, 1, 2], [[]], [[], [0, 1, 2]],
            [[0], [2]], [[0, 1]], [[0, 1, 2, 3]],
            [[0, 0], [1, 2]], [[0], [0, 1, 2]], [[-1, 0, 1, 2]],
            [[1, 0], [2]], [[1], [0, 2]], [[0, 2], [1]],
            [[False, 1], [2]], [[0, True], [2]],
            [[0.0, 1], [2]], [["0", 1], [2]], [[0], [1], (2,)],
        ]
        for groups in invalid:
            with self.subTest(groups=groups):
                state = self.state()
                state["programs"] = groups
                before = deepcopy(state)
                with self.assertRaises(checkpoint.CheckpointError) as caught:
                    checkpoint._state(state)
                self.assertEqual(caught.exception.code, "invalid_checkpoint_models")
                self.assertEqual(state, before)

    def test_optional_programs_does_not_admit_other_top_level_fields(self):
        for with_programs in (False, True):
            with self.subTest(with_programs=with_programs):
                state = self.state()
                if with_programs:
                    state["programs"] = [[0, 1], [2]]
                state["unrecognized"] = "not part of the saved contract"
                with self.assertRaises(checkpoint.CheckpointError) as caught:
                    checkpoint._state(state)
                self.assertEqual(caught.exception.code, "invalid_checkpoint_state")

    def test_queue_repetitions_do_not_duplicate_program_source_identity(self):
        state = self.state()
        queue = PlaybackQueue(3)
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        state["queue"] = queue.export_state()
        state["programs"] = [[0, 1], [2]]
        restored = checkpoint._state(state)
        self.assertEqual(restored["programs"], [[0, 1], [2]])
        self.assertEqual([entry["track"] for entry in restored["queue"]["entries"]],
                         [0, 1, 2, 0])


class ProgramCheckpointFiles(unittest.TestCase):
    def test_grouping_survives_verified_file_custody_and_path_remapping(self):
        for with_programs in (False, True):
            with self.subTest(with_programs=with_programs):
                with tempfile.TemporaryDirectory(prefix="ffw-program-checkpoint-") as work:
                    root = Path(work)
                    saved = root / "saved"
                    saved.mkdir(mode=0o700)
                    state = ProgramCheckpointState().state()
                    expected_pcm = []
                    total = 0
                    for index, track in enumerate(state["tracks"]):
                        # Independent non-silent source bytes, including different
                        # final segment lengths, expose a misplaced source range.
                        pcm = bytes((index + frame) % 256
                                    for frame in range(track["frames"] * 4))
                        expected_pcm.append(pcm)
                        path = saved / track["path"]
                        with wave.open(str(path), "wb") as writer:
                            writer.setnchannels(2)
                            writer.setsampwidth(2)
                            writer.setframerate(48000)
                            writer.writeframes(pcm)
                        os.chmod(path, 0o400)
                        data = path.read_bytes()
                        total += len(data)
                        track["source_sha256"] = hashlib.sha256(data).hexdigest()
                        track["pcm_sha256"] = hashlib.sha256(pcm).hexdigest()
                    state["storage"]["source_bytes"] = total
                    if with_programs:
                        state["programs"] = [[0, 1], [2]]

                    checkpoint.save_checkpoint(saved, state)
                    self.assertEqual(checkpoint.load_checkpoint(saved), state)
                    restored_dir = root / "restored"
                    restored = checkpoint.restore_checkpoint(saved, restored_dir)
                    self.assertEqual(restored["queue"], state["queue"])
                    if with_programs:
                        self.assertEqual(restored["programs"], [[0, 1], [2]])
                    else:
                        self.assertNotIn("programs", restored)
                    for original, track, expected in zip(
                            state["tracks"], restored["tracks"], expected_pcm):
                        copied = restored_dir / track["path"]
                        self.assertTrue((saved / original["path"]).is_file())
                        self.assertEqual(hashlib.sha256(copied.read_bytes()).hexdigest(),
                                         track["source_sha256"])
                        with wave.open(str(copied), "rb") as source:
                            self.assertEqual(source.getnframes(), track["frames"])
                            self.assertEqual(source.readframes(track["frames"]), expected)


if __name__ == "__main__":
    unittest.main()

