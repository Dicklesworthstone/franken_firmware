"""Retained original programs remain discoverable independently of playback.

These deterministic model/owner tests exercise publication and command receipts.
The process suite separately verifies worker files, checkpoint recovery and PCM.
"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
from session_imports import PreparedImport, PreparedProgram, SourceImportError
from session_import_worker import ImportResult
from session_programs import ProgramCatalog
from session_queue import QueueError
from test_session_import_async import Input, Output, Signals
from test_session_import_cancel import ControlledImporter


class SourceCatalogTests(unittest.TestCase):
    def setUp(self):
        self.make_owner()

    def make_owner(self, frames=(1000, 2000, 3000, 4000, 5000, 6000), groups=None):
        self.input, self.output, self.importer = Input(), Output(), ControlledImporter()
        options = {"members": 1, "profiles": ["prepared"]}
        if groups is not None:
            options["_programs"] = groups
        self.owner = session.Session(
            "no-renderer", "/private/owner",
            tuple(session.Track(Path(f"/private/source-{i}.wav"), 7, count)
                  for i, count in enumerate(frames)),
            options, self.input, self.output, Signals(), source_importer=self.importer,
            play=mock.Mock(side_effect=AssertionError("catalog read started playback")))
        self.sequence = 0

    def send(self, kind, *, active=False, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        self.input.rows.append(command)
        self.owner.poll(active=active)
        return command, self.output.rows[-1]

    def test_original_partition_has_exact_geometry_and_detached_results(self):
        frames = (480000, 17, 41, 29)
        catalog = ProgramCatalog(frames, [[0, 1], [2], [3]])
        expected = {"source_revision": 4, "source_programs": [
            {"source_program": 1, "tracks": [0, 1], "segment_frames": [480000, 17], "frames": 480017},
            {"source_program": 3, "tracks": [2], "segment_frames": [41], "frames": 41},
            {"source_program": 4, "tracks": [3], "segment_frames": [29], "frames": 29}]}
        self.assertEqual(catalog.sources(), expected)
        returned = catalog.sources()
        returned["source_programs"][0]["tracks"].clear()
        returned["source_programs"][0]["segment_frames"][0] = 1
        returned["source_programs"].pop()
        self.assertEqual(catalog.sources(), expected)
        restored = ProgramCatalog.restore_state(catalog.export_state(), frames=frames)
        self.assertEqual(restored.sources(), expected)
        appended = catalog.append((500, 7), whole_program=True).sources()
        self.assertEqual(appended["source_revision"], 6)
        self.assertEqual(appended["source_programs"][-1],
                         {"source_program": 5, "tracks": [4, 5],
                          "segment_frames": [500, 7], "frames": 507})

    def test_empty_inventory_and_maximum_segmented_program_are_bounded(self):
        self.make_owner(())
        self.assertEqual(self.owner.source_page(), {
            "source_revision": 0, "offset": 0, "next_offset": None, "source_programs": []})
        self.make_owner((1000000,) * 32, [list(range(32))])
        _, receipt = self.send("sources")
        page = receipt["sources"]
        self.assertEqual((page["source_revision"], page["next_offset"]), (32, None))
        self.assertEqual(page["source_programs"][0]["frames"], 32000000)
        self.assertEqual(page["source_programs"][0]["tracks"], list(range(32)))
        self.assertLess(len(json.dumps({"schema": session.SCHEMA, **receipt}).encode()), 4096)
        self.assertNotIn("/private", json.dumps(receipt))

    def test_removed_segments_clear_and_enqueue_preserve_original_sources(self):
        self.make_owner(groups=[[0, 1], [2], [3], [4], [5]])
        original = deepcopy(self.owner.source_page())
        self.owner.queue.commit(self.owner.queue.prepare({"command": "remove", "entry": 2}))
        self.assertEqual(self.owner.program_page()["programs"][0]["tracks"], [0])
        self.assertEqual(self.owner.source_page(), original)
        _, cleared = self.send("clear_queue")
        self.assertEqual(cleared["event"], "completed")
        self.assertEqual(self.owner.program_page()["programs"], [])
        self.assertEqual(self.owner.source_page(), original)
        retained = self.owner.source_page(4, original["source_revision"])
        self.assertEqual(retained["source_programs"][0]["source_program"], 6)
        _, enqueued = self.send("enqueue_program", source_program=1)
        self.assertEqual(enqueued["event"], "completed")
        self.assertEqual(self.owner.program_page()["programs"][0]["tracks"], [0, 1])
        self.assertEqual(self.owner.source_page(), original)
        self.owner.play.assert_not_called()

    def test_pages_require_strict_offsets_and_one_source_revision(self):
        for offset in (True, -4, 1, 32, [], "4"):
            with self.subTest(offset=offset), self.assertRaisesRegex(QueueError, "invalid_source_offset"):
                self.owner.source_page(offset)
        with self.assertRaisesRegex(QueueError, "source_revision_required"):
            self.owner.source_page(4)
        for revision in (False, -1, "6", [], 5, 7):
            with self.subTest(revision=revision), self.assertRaisesRegex(QueueError, "source_revision_mismatch"):
                self.owner.source_page(4, revision)
        self.assertEqual(self.owner.source_page(4, 6)["source_programs"][0]["source_program"], 5)
        self.assertFalse(self.owner.done)

    def test_start_pending_read_has_no_playback_or_filesystem_effect(self):
        self.owner.state, self.owner.frame = "starting", 19
        self.owner.start_command = {"seq": 99, "command": "play"}
        before = (self.owner.queue.export_state(), self.owner.frame, self.owner.state,
                  self.owner.start_command, self.owner.transition, self.owner.want_play)
        with mock.patch.object(session, "_read_file", side_effect=AssertionError("read performed media I/O")):
            _, receipt = self.send("sources", active=True)
        self.assertEqual(receipt["event"], "completed")
        self.assertEqual(receipt["sources"]["source_revision"], 6)
        self.assertEqual((self.owner.queue.export_state(), self.owner.frame, self.owner.state,
                          self.owner.start_command, self.owner.transition, self.owner.want_play), before)
        self.owner.play.assert_not_called()

    def test_successful_publication_invalidates_later_pages_but_preserves_replay(self):
        read, first = self.send("sources")
        imported, _ = self.send("import", path="/private/new.wav", frames=500)
        self.assertEqual(self.owner.source_page(4, 6)["source_revision"], 6)
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.owner.results[imported["seq"]]["response"]["event"], "completed")
        self.assertEqual(self.owner.source_page()["source_revision"], 7)
        with self.assertRaisesRegex(QueueError, "source_revision_mismatch"):
            self.owner.source_page(4, 6)
        self.input.rows.append(read)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**first, "replayed": True})
        _, fresh = self.send("sources")
        self.assertEqual(fresh["sources"]["source_revision"], 7)
        self.assertEqual(self.owner.source_page(4, 7)["source_programs"][-1],
                         {"source_program": 7, "tracks": [6], "segment_frames": [500], "frames": 500})

    def test_failure_and_acknowledged_cancellation_do_not_publish_sources(self):
        for cancelled in (False, True):
            with self.subTest(cancelled=cancelled):
                self.make_owner()
                before = self.owner.source_page()
                imported, _ = self.send("import", path="/private/new.wav", frames=500)
                if cancelled:
                    self.send("cancel_import", import_seq=imported["seq"])
                reason = "source_import_cancelled" if cancelled else "source_unavailable"
                self.importer.finish(error=SourceImportError(reason))
                self.owner.poll()
                self.assertEqual(self.owner.results[imported["seq"]]["response"]["reason"], reason)
                self.assertEqual(self.owner.source_page(), before)
                self.assertEqual(self.owner.source_page(4, 6)["source_revision"], 6)

    def test_whole_program_publication_adds_one_row_and_all_segment_ordinals(self):
        imported, _ = self.send("import_program", path="/private/new.wav")
        horizons = (session.SEGMENT_FRAMES, 17)
        prepared = PreparedProgram(tuple(
            PreparedImport(Path(f"/private/owner/import-{i}.wav"), 0, frames, "a" * 64, "b" * 64)
            for i, frames in enumerate(horizons)))
        self.importer.ready.append(ImportResult(imported["seq"], prepared, None))
        self.owner.poll()
        self.assertEqual(self.owner.results[imported["seq"]]["response"]["event"], "completed")
        last = self.owner.source_page(4, 8)
        self.assertEqual(last["source_programs"][-1],
                         {"source_program": 7, "tracks": [6, 7],
                          "segment_frames": list(horizons), "frames": sum(horizons)})
        self.assertIsNone(last["next_offset"])


if __name__ == "__main__":
    unittest.main()
