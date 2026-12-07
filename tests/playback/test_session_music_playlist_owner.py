"""Whole-file playlist boundaries survive the owner transaction and navigation."""
from dataclasses import replace
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

from session_imports import PreparedImport, PreparedPlaylist
from session_import_worker import ImportResult
from session_program import SEGMENT_FRAMES
import test_session_playlist_owner as fixture


class ControlledMusicPlaylist(fixture.ControlledPlaylist):
    def prepared(self):
        return PreparedPlaylist(tuple(
            PreparedImport(self.directory / "imports" / f"attempt-{len(self.submissions):04}"
                           / f"source-{index:03}.wav", 0, frames,
                           str(index + 1) * 64, str(index + 3) * 64)
            for index, frames in enumerate((SEGMENT_FRAMES, 257, SEGMENT_FRAMES, SEGMENT_FRAMES, 313))),
            "d" * 64, program_segments=(2, 3))


class MusicPlaylistOwnerTests(unittest.TestCase):
    setUp = fixture.PlaylistOwnerTests.setUp
    send = fixture.PlaylistOwnerTests.send
    receipt = fixture.PlaylistOwnerTests.receipt
    inventory = fixture.PlaylistOwnerTests.inventory
    playing = fixture.PlaylistOwnerTests.playing
    observe_stop = fixture.PlaylistOwnerTests.observe_stop
    observe_start = fixture.PlaylistOwnerTests.observe_start
    finish_import = fixture.PlaylistOwnerTests.finish_import

    def make_owner(self, *, group_id="prepared", mix=True, play=None):
        fixture.PlaylistOwnerTests.make_owner(self, group_id=group_id, mix=mix, play=play)
        self.importer = ControlledMusicPlaylist(self.directory)
        self.owner.importer = self.importer

    def test_all_files_publish_together_with_one_original_program_per_file(self):
        self.playing()
        before = self.inventory()
        command, _ = self.send()
        self.assertEqual(self.inventory(), before)
        self.finish_import()
        result = self.receipt(command)
        self.assertEqual((result["effect"], result["state"], result["entry"], result["queue_revision"]),
                         ("playlist_imported", "playing", 1, 1))
        self.assertEqual(result["imported_tracks"], [1, 2, 3, 4, 5])
        self.assertEqual(result["imported_entries"], [2, 3, 4, 5, 6])
        self.assertEqual((result["imported_programs"], result["source_programs"]), ([2, 4], [2, 4]))
        self.assertEqual((result["imported_frames"], result["playlist_sha256"]),
                         (3 * SEGMENT_FRAMES + 570, "d" * 64))
        self.assertEqual(self.owner.programs.export_state(), [[0], [1, 2], [3, 4, 5]])
        self.assertIsNone(self.owner.transition)
        self.assertEqual(self.owner.mixer.metadata(), before[-1])
        result_query, _ = self.send("result", result_seq=command["seq"])
        self.assertEqual(self.receipt(result_query)["result"]["source_programs"], [2, 4])

    def test_program_navigation_and_reuse_follow_files_instead_of_segments(self):
        self.send("replace_playlist")
        self.finish_import()
        self.send("seek_program", program=2, frame=SEGMENT_FRAMES + 7)
        self.assertEqual((self.owner.track, self.owner.frame), (2, 7))
        self.send("next_program")
        self.assertEqual((self.owner.track, self.owner.frame), (3, 0))
        self.send("seek_program", program=4, frame=SEGMENT_FRAMES + 5)
        self.assertEqual((self.owner.track, self.owner.frame), (4, 5))
        self.send("halt")
        self.assertEqual((self.owner.track, self.owner.frame), (3, 0))
        self.send("clear_queue")
        copied, _ = self.send("enqueue_program", source_program=4)
        self.assertEqual(self.receipt(copied)["imported_entries"], [7, 8, 9])
        self.assertEqual([entry.track for entry in self.owner.queue.entries], [3, 4, 5])
        self.assertEqual(self.owner.programs.export_state(), [[0], [1, 2], [3, 4, 5]])

    def test_full_queue_replacement_keeps_boundaries_private_until_confirmed_stop(self):
        for _ in range(31):
            self.send("enqueue", track=0)
        self.playing()
        before = self.inventory()
        command, _ = self.send("replace_playlist", play=True)
        self.finish_import()
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.observe_stop(cursor=17)
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.assertEqual(self.owner.queue.revision, 32)
        self.assertEqual(self.owner.programs.export_state(), [[0], [1, 2], [3, 4, 5]])
        self.observe_start()
        result = self.receipt(command)
        self.assertEqual((result["state"], result["stop_confirmed"], result["imported_programs"]),
                         ("playing", True, [33, 35]))
        self.assertEqual(result["source_programs"], [2, 4])

    def test_invalid_partition_or_internal_segment_refuses_before_old_stop(self):
        bad_groups = ((), [], (0, 5), (1,), (2, 4), (True, 4), ("2", 3), (2.0, 3))
        changes = [{"program_segments": groups} for groups in bad_groups]
        for index, frames in ((0, 100), (0, SEGMENT_FRAMES + 1), (1, SEGMENT_FRAMES + 1), (3, 100)):
            tracks = list(self.importer.prepared().tracks)
            tracks[index] = replace(tracks[index], frames=frames)
            changes.append({"tracks": tuple(tracks)})
        for fields in changes:
            with self.subTest(fields=fields):
                self.make_owner()
                self.playing()
                before = self.inventory()
                command, _ = self.send("replace_playlist")
                prepared = replace(self.importer.prepared(), **fields)
                self.importer.ready.append(ImportResult(command["seq"], prepared=prepared))
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(command)["reason"], "invalid_prepared_import")
                self.assertEqual(self.inventory(), before)
                self.assertIsNone(self.owner.transition)

    def test_cancelled_completed_batch_cannot_publish_any_song(self):
        for kind in ("import_playlist", "replace_playlist"):
            with self.subTest(kind=kind):
                self.make_owner()
                self.playing()
                before = self.inventory()
                command, _ = self.send(kind)
                cancel, _ = self.send("cancel_import", import_seq=command["seq"])
                self.finish_import()
                self.assertEqual(self.receipt(command)["reason"], "source_import_cancelled")
                self.assertEqual(self.receipt(cancel)["effect"], "source_import_cancelled")
                self.assertEqual(self.inventory(), before)
                self.assertIsNone(self.owner.transition)

    def test_replayed_replacement_cannot_rebuild_a_later_queue(self):
        command, _ = self.send("replace_playlist")
        self.finish_import()
        completed = dict(self.receipt(command))
        self.send("clear_queue")
        self.send("enqueue_program", source_program=4)
        before = self.inventory()
        self.input.rows.append(command)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**completed, "replayed": True})
        self.assertEqual(self.inventory(), before)
        self.assertEqual(len(self.importer.submissions), 1)


if __name__ == "__main__":
    unittest.main()
