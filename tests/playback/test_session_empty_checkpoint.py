"""Restore an empty queue without inventing a cursor or forgetting custody."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import stat
import sys
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session_checkpoint as checkpoint
from session_mix import SessionMix
from session_programs import ProgramCatalog
from session_queue import PlaybackQueue
from wave_source import read_wave
import test_session_checkpoint as fixture


class EmptyCheckpointTests(unittest.TestCase):
    setUp = fixture.CheckpointTests.setUp
    track = fixture.CheckpointTests.track
    save = fixture.CheckpointTests.save
    failure = fixture.CheckpointTests.failure
    write_checkpoint = fixture.CheckpointTests.write_checkpoint
    with_catalog = fixture.CheckpointTests.with_catalog

    def empty_sources(self):
        self.state.update(tracks=[], programs=[], frame=None,
                          queue=PlaybackQueue(0).export_state(),
                          storage={"source_bytes": 0, "canonical_bytes": 0})
        return self.state

    def clear_queue(self):
        queue = PlaybackQueue.restore_state(self.state["queue"], track_count=len(self.state["tracks"]))
        queue.commit(queue.prepare({"command": "clear_queue"}))
        self.state.update(queue=queue.export_state(), frame=None, programs=[[0, 1]])
        return self.state

    def test_zero_source_roundtrip_preserves_charged_storage_without_copying_unadmitted_files(self):
        self.empty_sources()
        # Charges can remain after failed or cancelled work without an admitted
        # source. A restart must retain these reservations rather than refunding
        # them based on the number of tracks copied to the new owner.
        self.state["storage"] = {"source_bytes": 12_345, "canonical_bytes": 44 + 257 * 4}
        digest = self.save()
        self.assertEqual(digest, hashlib.sha256((self.old / checkpoint.CHECKPOINT_NAME).read_bytes()).hexdigest())
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertEqual(restored, self.state)
        self.assertEqual(stat.S_IMODE(self.new.stat().st_mode), 0o700)
        self.assertEqual(list(self.new.iterdir()), [])
        queue = PlaybackQueue.restore_state(restored["queue"], track_count=0)
        self.assertEqual((queue.current_id, queue.current_index, queue.current_track), (None, None, None))
        self.assertEqual(queue.export_state()["next_entry"], 1)
        self.assertEqual(ProgramCatalog.restore_state(restored["programs"], frames=()).metadata(queue),
                         {"queue_revision": 0, "current_program": None, "programs": []})
        checkpoint.save_checkpoint(self.new, restored)
        self.assertEqual(checkpoint.load_checkpoint(self.new), self.state)

    def test_clear_preserves_source_groups_exact_ranges_entry_highwater_and_storage(self):
        previous_next = self.state["queue"]["next_entry"]
        self.clear_queue()
        self.state["storage"]["source_bytes"] += 65_536
        self.state["storage"]["canonical_bytes"] = 12_345
        self.save()
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertEqual(restored["queue"], self.state["queue"])
        self.assertEqual(restored["programs"], [[0, 1]])
        self.assertEqual(restored["storage"], self.state["storage"])
        self.assertIsNone(restored["frame"])
        self.assertEqual([track["path"] for track in restored["tracks"]],
                         ["source-000.wav", "source-001.wav"])
        expected = (self.pcm[37 * 4:294 * 4], self.other_pcm[29 * 4:541 * 4])
        for track, samples in zip(restored["tracks"], expected):
            self.assertEqual(read_wave(self.new / track["path"], start_frame=track["start_frame"],
                                       frame_count=track["frames"]).pcm, samples)
        queue = PlaybackQueue.restore_state(restored["queue"], track_count=2)
        self.assertEqual(queue.export_state()["next_entry"], previous_next)
        self.assertIsNone(queue.current_track)
        queue.commit(queue.prepare({"command": "enqueue", "track": 1}))
        self.assertEqual((queue.current_id, queue.current_track), (previous_next, 1))
        self.assertEqual(queue.export_state()["next_entry"], previous_next + 1)
        catalog = ProgramCatalog.restore_state(restored["programs"], frames=(257, 512))
        self.assertEqual(catalog.current(queue)["source_program"], 1)

    def test_zero_sources_preserve_catalog_override_and_inactive_room_mix(self):
        catalog_path, _ = self.with_catalog()
        self.empty_sources()
        self.state["selection"]["room_ids"] = [701]
        self.save()
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertEqual(restored["selection"], self.state["selection"])
        self.assertEqual(restored["mix"], self.state["mix"])
        self.assertEqual((self.new / "rooms.json").read_bytes(), catalog_path.read_bytes())
        self.assertEqual({path.name for path in self.new.iterdir()}, {"rooms.json"})
        mixer = SessionMix.restore_state(restored["mix"])
        mixer.select_members((19, 701))
        self.assertTrue(mixer.metadata()["members"]["19"]["muted"])
        self.assertEqual(mixer.metadata()["members"]["701"]["gain_percent"], 38)

    def test_empty_queue_rejects_every_numeric_or_malformed_cursor_before_publication(self):
        for empty_sources in (False, True):
            state = deepcopy(self.state)
            if empty_sources:
                state.update(tracks=[], programs=[], queue=PlaybackQueue(0).export_state())
            else:
                state["queue"]["entries"] = []
                state["queue"]["current_entry"] = None
            for frame in (0, 1, -1, True, False, "0", [], {}):
                with self.subTest(empty_sources=empty_sources, frame=frame):
                    state["frame"] = frame
                    self.failure(lambda: self.save(state), "invalid_checkpoint_frame")
                    self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        self.write_checkpoint(json.dumps(state).encode())
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "invalid_checkpoint_frame")
        self.assertFalse(self.new.exists())

    def test_empty_queue_models_reject_dangling_selection_source_and_program_mismatches(self):
        full = deepcopy(self.state)
        self.empty_sources()
        variants = []
        for field, value in (("current_entry", 1), ("track_count", 1), ("next_entry", 0),
                             ("next_entry", True), ("entries", [{"entry": 1, "track": 0}])):
            state = deepcopy(self.state)
            state["queue"][field] = value
            variants.append(state)
        state = deepcopy(self.state)
        state["programs"] = [[0]]
        variants.append(state)
        full["queue"]["entries"] = []
        full["frame"] = None
        variants.append(deepcopy(full))  # a removed selection cannot survive
        full["queue"]["current_entry"] = None
        for groups in ([], [[0]], [[0], [1], []]):
            state = deepcopy(full)
            state["programs"] = groups
            variants.append(state)
        for index, state in enumerate(variants):
            with self.subTest(index=index):
                self.failure(lambda: self.save(state), "invalid_checkpoint_models")
                self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        self.write_checkpoint(json.dumps(variants[-1]).encode())
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "invalid_checkpoint_models")
        self.assertFalse(self.new.exists())

    def test_cleared_queue_still_verifies_every_retained_source_before_restoring(self):
        self.clear_queue()
        self.save()
        self.imported.chmod(0o600)
        self.imported.write_bytes(b"changed retained source with no queue occurrence")
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "artifact_digest_mismatch")
        self.assertFalse(self.new.exists())

    def test_empty_queue_does_not_waive_storage_or_mix_selection_checks(self):
        self.clear_queue()
        self.state["storage"] = {"source_bytes": 0, "canonical_bytes": 0}
        self.failure(self.save, "checkpoint_storage_mismatch")
        self.empty_sources()
        mixer = SessionMix.restore_state(self.state["mix"])
        mixer.select_members((1,))
        self.state["mix"] = mixer.export_state()
        self.failure(self.save, "checkpoint_mix_selection_mismatch")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_zero_sources_keep_existing_publication_and_legacy_program_contracts(self):
        self.empty_sources()
        # Older v1 records omitted program grouping. No source means there is
        # no lost boundary to invent when the existing default is applied.
        self.state.pop("programs")
        with mock.patch.object(checkpoint.os, "fsync", side_effect=OSError("sync failed")):
            self.failure(self.save, "checkpoint_io_failed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        self.save()
        self.assertEqual(checkpoint.restore_checkpoint(self.old, self.new), self.state)


if __name__ == "__main__":
    unittest.main()
