"""A fresh owner can retain queued programs without carrying retired capacity."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session_checkpoint as checkpoint
from session_imports import LocalSourceImporter, SourceImportError
from session_programs import ProgramCatalog
from session_queue import PlaybackQueue, QueueError
from wave_source import read_wave
import test_session_checkpoint as fixture


class CompactRestoreTests(unittest.TestCase):
    track = fixture.CheckpointTests.track
    save = fixture.CheckpointTests.save
    failure = fixture.CheckpointTests.failure
    with_catalog = fixture.CheckpointTests.with_catalog

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="ffw-compact-restore-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.old = self.directory / "old"
        self.old.mkdir(mode=0o700)
        self.new = self.directory / "new"

    def inventory(self, count=6, *, groups=None, queued=(4, 4)):
        self.paths, self.pcm = [], []
        for index in range(count):
            path = self.old / f"source-{index:03}.wav"
            pcm = fixture.samples(600 + index, 1234 * index)
            fixture.write_wave(path, pcm)
            self.paths.append(path)
            self.pcm.append(pcm)
        queue = PlaybackQueue(count)
        queue.commit(queue.prepare({"command": "clear_queue"}))
        for index in queued:
            queue.commit(queue.prepare({"command": "enqueue", "track": index}))
        if queue.entries:
            queue.commit(queue.prepare({"command": "select", "entry": queue.entries[-1].entry}))
        self.state = {
            "schema": checkpoint.SCHEMA,
            "tracks": [self.track(path, 37, 257 + index) for index, path in enumerate(self.paths)],
            "queue": queue.export_state(), "mix": None,
            "selection": {"members": 2, "profiles": ["prepared", "prepared"],
                          "group_id": None, "catalog": None},
            "frame": 113 if queued else None,
            "storage": {"source_bytes": checkpoint.MAX_STORAGE_BYTES,
                        "canonical_bytes": checkpoint.MAX_STORAGE_BYTES},
            "history": {"failure_count": 2, "last_failure": {
                "attempt": 7, "failure_kind": "transport_failed", "phase": "playback"}, "exit_code": 0},
            "repeat": "program",
        }
        if groups is not None:
            self.state["programs"] = groups
        return self.state

    def saved_bytes(self):
        return {str(path.relative_to(self.old)): path.read_bytes()
                for path in self.old.rglob("*") if path.is_file()}

    def restore(self, **options):
        return checkpoint.restore_checkpoint(self.old, self.new, compact=True, **options)

    def test_full_inventory_and_exhausted_budgets_become_usable_in_the_new_owner(self):
        self.inventory(32, groups=[list(range(30)), [30, 31]], queued=(31, 31))
        self.save()
        before = self.saved_bytes()
        ordinary_dir = self.directory / "ordinary"
        ordinary = checkpoint.restore_checkpoint(self.old, ordinary_dir)
        self.assertEqual(ordinary["storage"], self.state["storage"])
        self.assertEqual(len(ordinary["tracks"]), 32)
        old_queue = PlaybackQueue.restore_state(ordinary["queue"], track_count=32)
        with self.assertRaisesRegex(QueueError, "queue_source_limit"):
            old_queue.prepare_import({"command": "import"})
        incoming = self.directory / "next.wav"
        incoming_pcm = fixture.samples(999, 716)
        fixture.write_wave(incoming, incoming_pcm)
        command = {"command": "import", "seq": 1, "path": str(incoming), "start_frame": 19, "frames": 377}
        old_importer = LocalSourceImporter(ordinary_dir, **ordinary["storage"])
        with self.assertRaisesRegex(SourceImportError, "snapshot_byte_limit"):
            old_importer.prepare(command, {1: "prepared", 2: "prepared"})

        restored = self.restore()
        self.assertEqual(len(restored["tracks"]), 2)
        self.assertEqual(restored["programs"], [[0, 1]])
        expected_cost = sum(path.stat().st_size for path in self.paths[30:])
        self.assertEqual(restored["storage"], {"source_bytes": expected_cost, "canonical_bytes": 0})
        new_queue = PlaybackQueue.restore_state(restored["queue"], track_count=2)
        plan = new_queue.prepare_import({"command": "import"})
        importer = LocalSourceImporter(self.new, **restored["storage"])
        prepared = importer.prepare(command, {1: "prepared", 2: "prepared"})
        new_queue.commit_import(plan)
        self.assertEqual((plan.imported_track, plan.entry), (2, self.state["queue"]["next_entry"]))
        self.assertEqual(read_wave(prepared.path, start_frame=prepared.start_frame,
                                   frame_count=prepared.frames).pcm, incoming_pcm[19 * 4:396 * 4])
        self.assertEqual((importer.source_bytes, importer.canonical_bytes),
                         (expected_cost + incoming.stat().st_size, 0))
        self.assertEqual(self.saved_bytes(), before)

    def test_fragment_and_duplicate_occurrences_retain_whole_original_groups_and_intent(self):
        self.inventory(groups=[[0, 1], [2], [3, 4, 5]])
        catalog, _ = self.with_catalog()
        self.state["selection"]["room_ids"] = [701]
        self.save()
        before = self.saved_bytes()
        original = deepcopy(self.state)
        restored = self.restore()
        self.assertEqual(restored["programs"], [[0, 1, 2]])
        self.assertEqual([row["track"] for row in restored["queue"]["entries"]], [1, 1])
        expected_queue = deepcopy(original["queue"])
        expected_queue["track_count"] = 3
        for entry in expected_queue["entries"]:
            entry["track"] = 1
        self.assertEqual(restored["queue"], expected_queue)
        for field in ("frame", "history", "repeat", "mix", "selection"):
            self.assertEqual(restored[field], original[field])
        self.assertEqual((self.new / "rooms.json").read_bytes(), catalog.read_bytes())
        for offset, track in enumerate(restored["tracks"], 3):
            expected = {**original["tracks"][offset], "path": f"source-{offset - 3:03}.wav"}
            self.assertEqual(track, expected)
            self.assertEqual((self.new / track["path"]).read_bytes(), self.paths[offset].read_bytes())
            self.assertEqual(read_wave(self.new / track["path"], start_frame=track["start_frame"],
                                      frame_count=track["frames"]).pcm,
                             self.pcm[offset][37 * 4:(37 + 257 + offset) * 4])
        queue = PlaybackQueue.restore_state(restored["queue"], track_count=3)
        programs = ProgramCatalog.restore_state(restored["programs"], frames=tuple(
            row["frames"] for row in restored["tracks"]))
        self.assertEqual(programs.sources()["source_programs"][0]["tracks"], [0, 1, 2])
        self.assertEqual([row["tracks"] for row in programs.metadata(queue)["programs"]], [[1], [1]])
        self.assertEqual(stat.S_IMODE(self.new.stat().st_mode), 0o700)
        self.assertTrue(all(stat.S_IMODE((self.new / row["path"]).stat().st_mode) == 0o400
                            for row in restored["tracks"]))
        self.assertEqual(self.saved_bytes(), before)
        checkpoint.save_checkpoint(self.new, restored)
        self.assertEqual(checkpoint.load_checkpoint(self.new), restored)

    def test_multiple_retained_groups_follow_source_order_while_queue_order_stays_exact(self):
        self.inventory(groups=[[0, 1], [2], [3, 4], [5]], queued=(5, 1, 5))
        self.save()
        restored = self.restore()
        self.assertEqual(restored["programs"], [[0, 1], [2]])
        self.assertEqual([row["track"] for row in restored["queue"]["entries"]], [2, 1, 2])
        self.assertEqual([row["entry"] for row in restored["queue"]["entries"]],
                         [row["entry"] for row in self.state["queue"]["entries"]])
        self.assertEqual([row["source_sha256"] for row in restored["tracks"]],
                         [self.state["tracks"][index]["source_sha256"] for index in (0, 1, 5)])

    def test_legacy_singleton_catalog_stays_implicit_and_normal_restore_is_unchanged(self):
        self.inventory(3, queued=(2,))
        self.state.pop("repeat")
        self.save()
        ordinary = checkpoint.restore_checkpoint(self.old, self.directory / "ordinary", compact=False)
        self.assertEqual(ordinary, self.state)
        restored = self.restore()
        self.assertNotIn("programs", restored)
        self.assertNotIn("repeat", restored)
        self.assertEqual(len(restored["tracks"]), 1)
        self.assertEqual(restored["queue"]["entries"], [{"entry": 4, "track": 0}])
        self.assertEqual(restored["queue"]["next_entry"], 5)

    def test_missing_and_corrupt_retired_media_do_not_block_the_selected_program(self):
        self.inventory(4, groups=[[0, 1], [2, 3]], queued=(3,))
        self.save()
        self.paths[0].rename(self.old / "retired-zero.offline")
        self.paths[1].chmod(0o600)
        self.paths[1].write_bytes(b"retired bytes are no longer available")
        before = self.saved_bytes()
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.directory / "ordinary"),
                     "checkpoint_io_failed")
        restored = self.restore()
        self.assertEqual(len(restored["tracks"]), 2)
        self.assertEqual(restored["programs"], [[0, 1]])
        self.assertEqual(self.saved_bytes(), before)

    def test_unqueued_segments_of_a_selected_whole_program_remain_mandatory(self):
        self.inventory(4, groups=[[0], [1, 2, 3]], queued=(3,))
        self.save()
        self.paths[1].rename(self.old / "needed-first-segment.offline")
        self.failure(self.restore, "checkpoint_io_failed")
        self.assertFalse(self.new.exists())

    def test_empty_queue_needs_no_retired_media_but_keeps_configuration_and_history(self):
        self.inventory(6, groups=[[0, 1, 2], [3, 4, 5]], queued=())
        self.with_catalog()
        self.save()
        for path in self.paths:
            path.rename(path.with_suffix(".offline"))
        restored = self.restore()
        self.assertEqual((restored["tracks"], restored["programs"], restored["frame"]), ([], [], None))
        self.assertEqual(restored["storage"], {"source_bytes": 0, "canonical_bytes": 0})
        self.assertEqual(restored["queue"], {**self.state["queue"], "track_count": 0})
        for field in ("selection", "mix", "repeat", "history"):
            self.assertEqual(restored[field], self.state[field])
        self.assertEqual(sorted(path.name for path in self.new.iterdir()), ["rooms.json"])

    def test_retired_metadata_and_the_original_profile_contract_are_still_strict(self):
        self.inventory(2, queued=(1,))
        cases = []
        malformed = deepcopy(self.state)
        malformed["tracks"][0]["path"] = "../outside.wav"
        cases.append((malformed, "invalid_artifact_path"))
        malformed = deepcopy(self.state)
        malformed["tracks"][0]["frames"] = True
        cases.append((malformed, "invalid_checkpoint_track"))
        malformed = deepcopy(self.state)
        malformed["tracks"][0]["frames"] = 1_000_000
        cases.append((malformed, "receiver_frame_limit"))
        malformed = deepcopy(self.state)
        malformed["programs"] = [[0]]
        cases.append((malformed, "invalid_checkpoint_models"))
        for value, reason in cases:
            with self.subTest(reason=reason):
                (self.old / checkpoint.CHECKPOINT_NAME).write_text(json.dumps(value))
                self.failure(self.restore, reason)
                self.assertFalse(self.new.exists())

    def test_selected_full_file_sizes_are_charged_and_bound_before_output(self):
        self.inventory(2, queued=(0, 1))
        total = sum(path.stat().st_size for path in self.paths)
        limit = total // 2 + 1
        self.state["storage"] = {"source_bytes": limit, "canonical_bytes": limit}
        self.save()
        with mock.patch.object(checkpoint, "MAX_STORAGE_BYTES", limit):
            self.failure(self.restore, "compact_snapshot_byte_limit")
            self.assertFalse(self.new.exists())
            ordinary = checkpoint.restore_checkpoint(self.old, self.directory / "ordinary")
            self.assertEqual(ordinary["storage"], self.state["storage"])
        restored = self.restore()
        self.assertEqual(restored["storage"], {"source_bytes": total, "canonical_bytes": 0})
        self.assertGreater(total, sum(44 + row["frames"] * 4 for row in restored["tracks"]))

    def test_catalog_and_selected_byte_integrity_are_required_before_output(self):
        self.inventory(2, queued=(1,))
        catalog, _ = self.with_catalog()
        self.save()
        catalog.chmod(0o600)
        catalog.write_bytes(b"{}")
        self.failure(self.restore, "artifact_digest_mismatch")
        self.assertFalse(self.new.exists())

    def test_strict_compact_boolean_and_existing_output_refuse_without_source_changes(self):
        self.inventory(2, queued=(1,))
        self.save()
        before = self.saved_bytes()
        for value in (None, 0, 1, "yes", [], {}):
            with self.subTest(value=value):
                self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new, compact=value),
                             "invalid_compact_restore")
                self.assertFalse(self.new.exists())
        self.new.mkdir(mode=0o700)
        marker = self.new / "existing"
        marker.write_bytes(b"keep this owner")
        self.failure(self.restore, "restore_directory_exists")
        self.assertEqual(marker.read_bytes(), b"keep this owner")
        self.assertEqual(self.saved_bytes(), before)

    def test_manifest_replacement_during_copy_cannot_return_a_restored_state(self):
        self.inventory(2, queued=(0, 1))
        self.save()
        changed = False

        def replace():
            nonlocal changed
            if not changed and (self.new / "source-000.wav").exists():
                changed = True
                manifest = self.old / checkpoint.CHECKPOINT_NAME
                manifest.rename(self.old / "earlier-manifest.json")
                manifest.write_text(json.dumps(self.state))

        self.failure(lambda: self.restore(checkpoint=replace), "artifact_changed")
        self.assertTrue(changed)
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())

    def test_late_copy_cannot_change_an_earlier_selected_source(self):
        self.inventory(2, queued=(0, 1))
        self.save()
        changed = False

        def mutate():
            nonlocal changed
            if not changed and (self.new / "source-001.wav").exists():
                changed = True
                self.paths[0].chmod(0o600)
                self.paths[0].write_bytes(b"replaced after its copied bytes were verified")

        self.failure(lambda: self.restore(checkpoint=mutate), "artifact_changed")
        self.assertTrue(changed)
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())

    def test_cancelled_copy_retains_no_success_or_new_checkpoint_and_preserves_old_run(self):
        self.inventory(2, queued=(0, 1))
        self.save()
        before = self.saved_bytes()

        class Cancelled(Exception):
            pass

        def cancel():
            first = self.new / "source-000.wav"
            if first.exists() and first.stat().st_size:
                raise Cancelled()

        with self.assertRaises(Cancelled):
            self.restore(checkpoint=cancel)
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())
        self.assertEqual(self.saved_bytes(), before)
        recovered = checkpoint.restore_checkpoint(self.old, self.directory / "retry", compact=True)
        self.assertEqual(len(recovered["tracks"]), 2)

    def test_copy_sync_failure_never_claims_a_restorable_checkpoint(self):
        self.inventory(2, queued=(1,))
        self.save()
        before = self.saved_bytes()
        with mock.patch.object(checkpoint.os, "fsync", side_effect=OSError("private storage failure")):
            self.failure(self.restore, "checkpoint_io_failed")
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())
        self.assertEqual(self.saved_bytes(), before)


if __name__ == "__main__":
    unittest.main()
