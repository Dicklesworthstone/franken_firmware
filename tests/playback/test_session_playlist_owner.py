"""Whole playlist publication and independent program identity at owner boundaries."""
from dataclasses import replace
from pathlib import Path
import signal
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

from cancellation import PlaybackCancelled
from session_imports import PreparedImport, PreparedPlaylist, SourceImportError
from session_import_worker import ImportResult
from session_queue import PlaybackQueue, QueueError
import test_session_import_async as fixtures
import test_session_import_cancel as cancellation
import test_session_replace as replacement


class ControlledPlaylist(cancellation.ControlledImporter):
    def __init__(self, directory):
        super().__init__()
        self.directory = directory

    def prepared(self):
        return PreparedPlaylist(tuple(
            PreparedImport(self.directory / "imports" / f"attempt-{len(self.submissions):04}"
                           / f"source-{index:03}.wav", 0, frames,
                           str(index + 1) * 64, str(index + 3) * 64)
            for index, frames in enumerate((1000, 377))), "c" * 64)


class PlaylistOwnerTests(unittest.TestCase):
    setUp = fixtures.AsyncSourcePublicationTests.setUp
    observe_stop = fixtures.AsyncSourcePublicationTests.observe_stop
    receipt = replacement.ReplacementOwnerTests.receipt
    inventory = replacement.ReplacementOwnerTests.inventory
    playing = replacement.ReplacementOwnerTests.playing
    observe_start = replacement.ReplacementOwnerTests.observe_start
    finish_import = replacement.ReplacementOwnerTests.finish_import

    def make_owner(self, *, group_id="prepared", mix=True, play=None):
        fixtures.AsyncSourcePublicationTests.make_owner(self, group_id=group_id, mix=mix, play=play)
        self.importer = ControlledPlaylist(self.directory)
        self.owner.importer = self.importer

    def send(self, kind="import_playlist", *, active=None, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind in {"import_playlist", "replace_playlist"}:
            command = {"path": str(self.directory / "selection.json"), **command}
        self.input.rows.append(command)
        self.owner.poll(active=self.owner.state in {"starting", "playing"} if active is None else active)
        return command, self.output.rows[-1]

    def test_append_publishes_whole_selection_without_restarting_old_audio(self):
        self.playing()
        before = self.inventory()
        command, accepted = self.send(after=1)
        self.assertEqual(accepted["event"], "accepted")
        self.assertEqual(self.inventory(), before)
        self.send("status")
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.finish_import()
        completed = self.receipt(command)
        self.assertEqual((completed["effect"], completed["state"], completed["entry"]),
                         ("playlist_imported", "playing", 1))
        self.assertEqual((completed["imported_tracks"], completed["imported_entries"],
                          completed["imported_sources"], completed["imported_frames"]),
                         ([1, 2], [2, 3], 2, 1377))
        self.assertEqual((completed["imported_programs"], completed["source_programs"],
                          completed["playlist_sha256"]), ([2, 3], [2, 3], "c" * 64))
        self.assertEqual(self.owner.queue.revision, 1)
        self.assertEqual(self.owner.programs.export_state(), [[0], [1], [2]])
        self.assertIsNone(self.owner.transition)
        self.assertIsNone(self.owner.start_command)
        self.assertEqual(self.owner.groups.frames, (1000, 1000, 377))
        self.assertEqual(self.owner.mixer.metadata(), before[-1])
        queried, _ = self.send("result", result_seq=command["seq"])
        for field in ("playlist_sha256", "imported_programs", "source_programs"):
            self.assertEqual(self.receipt(queried)["result"][field], completed[field])

    def test_replacement_from_full_queue_holds_all_old_state_through_stop(self):
        for _ in range(31):
            self.send("enqueue", track=0)
        self.playing()
        before = self.inventory()
        command, _ = self.send("replace_playlist", play=True)
        self.assertEqual(self.importer.submissions[-1][2], {"max_tracks": 31})
        self.finish_import()
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.import_status(), {"seq": command["seq"], "state": "switching"})
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.observe_stop(cursor=27)
        self.assertEqual(self.owner.queue.metadata()["entries"],
                         [{"entry": 33, "track": 1}, {"entry": 34, "track": 2}])
        self.assertEqual((self.owner.frame, self.owner.queue.revision), (0, 32))
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.assertTrue(self.owner.want_play)
        self.observe_start()
        completed = self.receipt(command)
        self.assertEqual((completed["effect"], completed["state"], completed["stop_confirmed"]),
                         ("playlist_replaced", "playing", True))
        self.assertEqual(completed["imported_programs"], [33, 34])
        self.assertEqual([row["tracks"] for row in self.owner.source_page()["source_programs"]],
                         [[0], [1], [2]])

    def test_paused_replacement_and_first_append_keep_each_entry_independent(self):
        for kind in ("import_playlist", "replace_playlist"):
            with self.subTest(kind=kind):
                self.make_owner()
                self.send("clear_queue")
                command, _ = self.send(kind)
                self.finish_import()
                completed = self.receipt(command)
                self.assertEqual((completed["state"], completed["frame"], completed["entry"]),
                                 ("paused", 0, 2))
                self.assertFalse(self.owner.want_play)
                self.assertEqual(self.owner.programs.export_state(), [[0], [1], [2]])
                self.send("next_program")
                self.assertEqual((self.owner.track, self.owner.frame), (2, 0))
                self.send("enqueue_program", source_program=2)
                self.assertEqual(self.owner.queue.entries[-1].track, 1)

    def test_late_failure_and_admitted_cancel_publish_no_prefix(self):
        for kind in ("import_playlist", "replace_playlist"):
            for cause in ("decoder_exit", "cancelled_success", "cancelled_error"):
                with self.subTest(kind=kind, cause=cause):
                    self.make_owner()
                    self.playing()
                    before = self.inventory()
                    command, _ = self.send(kind)
                    if cause.startswith("cancelled"):
                        cancel, _ = self.send("cancel_import", import_seq=command["seq"])
                    error = (SourceImportError("decoder_exit") if cause == "decoder_exit" else
                             SourceImportError("source_import_cancelled") if cause == "cancelled_error" else None)
                    self.importer.finish(error=error)
                    self.owner.poll(active=True)
                    expected = "decoder_exit" if cause == "decoder_exit" else "source_import_cancelled"
                    self.assertEqual(self.receipt(command)["reason"], expected)
                    if cause.startswith("cancelled"):
                        self.assertEqual(self.receipt(cancel)["effect"], "source_import_cancelled")
                    self.assertEqual(self.inventory(), before)
                    self.assertEqual(self.owner.state, "playing")
                    self.assertIsNone(self.owner.transition)
                    self.assertIsNone(self.owner.pending_import)
                    self.assertEqual(self.send(kind)[1]["event"], "accepted")

    def test_removed_append_target_refuses_complete_batch_after_preparation(self):
        self.send("enqueue", track=0)
        command, _ = self.send(after=2)
        self.send("remove", entry=2)
        before = self.inventory()
        self.finish_import()
        self.assertEqual(self.receipt(command)["reason"], "unknown_queue_entry")
        self.assertEqual(self.inventory(), before)
        self.assertEqual(len(self.owner.tracks), 1)

    def test_later_playback_choice_fences_replacement_but_does_not_cancel_append(self):
        for kind in ("import_playlist", "replace_playlist"):
            with self.subTest(kind=kind):
                self.make_owner()
                command, _ = self.send(kind)
                self.send("clear_queue")
                self.importer.finish()
                self.owner.service_import()
                if kind == "replace_playlist":
                    self.assertEqual(self.receipt(command)["reason"], "source_replacement_superseded")
                    self.assertFalse(self.owner.queue.entries)
                    self.assertEqual(len(self.owner.tracks), 1)
                else:
                    self.assertEqual(self.receipt(command)["effect"], "playlist_imported")
                    self.assertEqual(self.owner.queue.current_track, 1)
                    self.assertEqual(len(self.owner.tracks), 3)
                self.assertFalse(self.owner.want_play)

    def test_unconfirmed_stop_keeps_complete_old_inventory_and_queue(self):
        self.playing()
        before = self.inventory()
        command, _ = self.send("replace_playlist", play=True)
        self.finish_import()
        failure = PlaybackCancelled(signal.SIGTERM)
        failure.report = {"stop_confirmed": False}
        self.owner.stopped_attempt(failure)
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.receipt(command)["reason"], "stop_unconfirmed")
        self.assertTrue(self.owner.done)
        self.assertIsNone(self.owner.start_command)

    def test_invalid_batch_receipts_cannot_publish_any_prefix_or_request_stop(self):
        for fault in ("digest", "empty", "path", "zero", "rtp", "duplicate"):
            with self.subTest(fault=fault):
                self.make_owner()
                self.playing()
                before = self.inventory()
                command, _ = self.send("replace_playlist")
                prepared = self.importer.prepared()
                first, second = prepared.tracks
                if fault == "digest":
                    prepared = replace(prepared, manifest_sha256="z" * 64)
                elif fault == "empty":
                    prepared = replace(prepared, tracks=())
                else:
                    changes = ({"path": Path("/unowned/source.wav")} if fault == "path" else
                               {"frames": 0} if fault == "zero" else
                               {"rtp": {}} if fault == "rtp" else {"path": first.path})
                    prepared = replace(prepared, tracks=(first, replace(second, **changes)))
                self.importer.ready.append(ImportResult(command["seq"], prepared=prepared))
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(command)["reason"], "invalid_prepared_import")
                self.assertEqual(self.inventory(), before)
                self.assertIsNone(self.owner.transition)

    def test_retry_preserves_whole_receipt_and_cannot_replace_newer_queue(self):
        command, _ = self.send("replace_playlist")
        self.finish_import()
        receipt = dict(self.receipt(command))
        self.send("clear_queue")
        self.send("enqueue_program", source_program=1)
        before = self.inventory()
        self.input.rows.append(command)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**receipt, "replayed": True})
        self.assertEqual(self.inventory(), before)
        self.assertEqual(len(self.importer.submissions), 1)


class PlaylistQueueTests(unittest.TestCase):
    def test_append_and_replacement_use_one_revision_and_fresh_identities(self):
        for kind in ("import_playlist", "replace_playlist"):
            with self.subTest(kind=kind):
                queue = PlaybackQueue(1)
                before = queue.export_state()
                plan = queue.prepare_imports({"command": kind}, 2)
                self.assertEqual(queue.export_state(), before)
                queue.commit_imports(plan)
                self.assertEqual((queue.track_count, queue.revision), (3, 1))
                self.assertEqual([entry.entry for entry in queue.entries],
                                 [2, 3] if kind == "replace_playlist" else [1, 2, 3])
                self.assertEqual(queue.current_id, 2 if kind == "replace_playlist" else 1)

    def test_source_capacity_and_stale_plan_refuse_without_partial_edits(self):
        for kind in ("import_playlist", "replace_playlist"):
            queue = PlaybackQueue(31)
            before = queue.export_state()
            with self.subTest(kind=kind), self.assertRaisesRegex(QueueError, "queue_source_limit"):
                queue.prepare_imports({"command": kind}, 2)
            self.assertEqual(queue.export_state(), before)
            queue = PlaybackQueue(1)
            plan = queue.prepare_imports({"command": kind}, 2)
            queue.commit(queue.prepare({"command": "clear_queue"}))
            before = queue.export_state()
            with self.assertRaisesRegex(QueueError, "stale_queue_plan"):
                queue.commit_imports(plan)
            self.assertEqual(queue.export_state(), before)


if __name__ == "__main__":
    unittest.main()
