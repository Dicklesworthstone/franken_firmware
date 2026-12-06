"""Atomic whole-program publication through a delayed, independent worker fixture.

Starts and STOP cursors in this file are injected owner observations. The
companion process suite verifies actual host transport and captured samples.
"""
from dataclasses import replace
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
from session_imports import PreparedImport, PreparedProgram, SourceImportError
from session_import_worker import ImportResult
import test_session_import_async as fixtures


SEGMENT_FRAMES = 480_000
TAIL_FRAMES = 257


class ControlledProgramImporter(fixtures.ControlledImporter):
    """No media work: the test decides when a complete batch becomes visible."""

    def __init__(self, directory):
        super().__init__()
        self.directory = directory
        self.limits = []

    def submit(self, command, profiles, *, max_tracks=None):
        super().submit(command, profiles)
        self.limits.append(max_tracks)

    def prepared(self):
        return PreparedProgram(tuple(
            PreparedImport(self.directory / "imports" / "attempt-0001" / f"source-{index:03}.wav",
                           0, frames, str(index + 1) * 64, str(index + 3) * 64)
            for index, frames in enumerate((SEGMENT_FRAMES, TAIL_FRAMES))))


class ProgramPublicationTests(unittest.TestCase):
    setUp = fixtures.AsyncSourcePublicationTests.setUp
    receipt = fixtures.AsyncSourcePublicationTests.receipt
    inventory = fixtures.AsyncSourcePublicationTests.inventory
    observe_start = fixtures.AsyncSourcePublicationTests.observe_start
    observe_stop = fixtures.AsyncSourcePublicationTests.observe_stop

    def make_owner(self, *, group_id="prepared", mix=True):
        fixtures.AsyncSourcePublicationTests.make_owner(self, group_id=group_id, mix=mix)
        self.importer = ControlledProgramImporter(self.directory)
        self.owner.importer = self.importer

    def send(self, kind="import_program", *, active=False, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind == "import_program":
            command = {"path": str(self.directory / "original-program.wav"), **command}
        self.input.rows.append(command)
        self.owner.poll(active=active)
        return command, self.output.rows[-1]

    def finish_import(self, *, active=False):
        self.importer.finish()
        self.owner.poll(active=active)

    def test_delayed_preparation_does_not_block_play_status_or_acknowledged_pause(self):
        program, accepted = self.send()
        self.assertEqual(accepted, {"event": "accepted", "seq": program["seq"],
                                    "command": "import_program"})
        self.assertEqual(self.importer.limits, [31])
        self.assertEqual(self.inventory()[1]["revision"], 0)
        self.assertEqual(len(self.owner.tracks), 1)
        self.input.rows.append(program)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**accepted, "replayed": True})
        self.assertEqual(len(self.importer.submissions), 1)

        play, _ = self.send("play")
        self.assertTrue(self.owner.want_play)
        self.observe_start()
        self.assertEqual(self.receipt(play["seq"])["state"], "playing")
        _, status = self.send("status", active=True)
        self.assertEqual((status["state"], status["frame"]), ("playing", None))
        self.assertEqual(status["source_import"], {"seq": program["seq"], "state": "preparing"})
        pause, _ = self.send("pause", active=True)
        self.assertEqual(self.owner.transition, pause)
        self.observe_stop(cursor=23)
        paused = self.receipt(pause["seq"])
        self.assertEqual((paused["state"], paused["frame"], paused["stop_confirmed"]),
                         ("paused", 42, True))
        mix_before = self.owner.mixer.metadata()
        self.finish_import()
        completed = self.receipt(program["seq"])
        self.assertEqual((completed["state"], completed["frame"], completed["entry"]),
                         ("paused", 42, 1))
        self.assertEqual(self.owner.mixer.metadata(), mix_before)
        self.assertFalse(self.owner.want_play)
        self.assertEqual(self.owner.groups.frames, (1000, SEGMENT_FRAMES, TAIL_FRAMES))

    def test_whole_batch_publishes_one_revision_and_never_reuses_removed_entry_ids(self):
        self.send("enqueue", track=0)
        self.send("enqueue", track=0)
        self.send("remove", entry=3)
        self.assertEqual(self.owner.queue.revision, 3)
        program, _ = self.send(after=1)
        initial_track = self.owner.tracks[0]
        mix_before = self.owner.mixer.metadata()
        self.owner.state = "playing"
        self.finish_import(active=True)
        completed = self.receipt(program["seq"])
        self.assertEqual((completed["effect"], completed["imported_tracks"],
                          completed["imported_entries"], completed["imported_sources"],
                          completed["imported_frames"]),
                         ("program_imported", [1, 2], [4, 5], 2, SEGMENT_FRAMES + TAIL_FRAMES))
        self.assertEqual(self.owner.queue.metadata(), {
            "revision": 4, "current_entry": 1, "entries": [
                {"entry": 1, "track": 0}, {"entry": 4, "track": 1},
                {"entry": 5, "track": 2}, {"entry": 2, "track": 0}]})
        self.assertEqual(self.owner.queue.track_count, 3)
        self.assertIs(self.owner.tracks[0], initial_track)
        self.assertEqual([(track.start_frame, track.frames) for track in self.owner.tracks[1:]],
                         [(0, SEGMENT_FRAMES), (0, TAIL_FRAMES)])
        self.assertEqual((completed["state"], completed["frame"]), ("playing", None))
        self.assertEqual((self.owner.frame, self.owner.queue.current_id), (19, 1))
        self.assertEqual(self.owner.mixer.metadata(), mix_before)
        self.assertIsNone(self.owner.transition)

        self.input.rows.append(program)
        self.owner.poll(active=True)
        self.assertEqual(self.output.rows[-1], {**completed, "replayed": True})
        self.input.rows.append({**program, "decode": True})
        self.owner.poll(active=True)
        self.assertEqual(self.output.rows[-1]["reason"], "sequence_conflict")
        self.assertEqual(self.receipt(program["seq"]), completed)
        self.assertEqual(len(self.importer.submissions), 1)
        self.assertEqual(self.owner.queue.revision, 4)
        self.assertNotIn(str(self.directory), json.dumps([self.output.rows, self.owner.snapshot()]))

    def test_removed_after_target_rejects_all_segments_and_leaves_ids_for_retry(self):
        self.send("enqueue", track=0)
        program, _ = self.send(after=2)
        self.send("remove", entry=2)
        before = self.inventory()
        self.finish_import()
        rejected = self.receipt(program["seq"])
        self.assertEqual((rejected["event"], rejected["reason"]),
                         ("rejected", "unknown_queue_entry"))
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.groups.frames, (1000,))
        retry, _ = self.send(after=1)
        self.finish_import()
        self.assertEqual(self.receipt(retry["seq"])["imported_entries"], [3, 4])
        self.assertEqual(self.receipt(retry["seq"])["imported_tracks"], [1, 2])
        self.assertEqual((self.owner.frame, self.owner.queue.current_id), (19, 1))

    def test_capacity_is_checked_again_for_the_entire_batch_before_any_publication(self):
        program, _ = self.send()
        for _ in range(30):
            self.send("enqueue", track=0)
        self.assertEqual(len(self.owner.queue.entries), 31)
        before = self.inventory()
        self.finish_import()
        rejected = self.receipt(program["seq"])
        self.assertEqual((rejected["event"], rejected["reason"]), ("rejected", "queue_full"))
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.groups.frames, (1000,))
        self.send("remove", entry=31)
        retry, _ = self.send()
        self.assertEqual(self.importer.limits, [31, 2])
        revision = self.owner.queue.revision
        self.finish_import()
        self.assertEqual(self.receipt(retry["seq"])["imported_entries"], [32, 33])
        self.assertEqual(len(self.owner.queue.entries), 32)
        self.assertEqual(self.owner.queue.revision, revision + 1)
        self.assertEqual(self.owner.queue.track_count, 3)

    def test_group_handoff_defers_ready_batch_until_stop_and_revalidates_new_members(self):
        self.owner.state, self.owner.attempt_start = "playing", 19
        program, _ = self.send(active=True)
        self.assertEqual(self.importer.submissions[0][1], {19: "prepared"})
        selected, _ = self.send("group", active=True, group_id="other")
        pending = self.owner.pending_group
        self.assertIsNotNone(pending)
        self.importer.finish()
        polls = self.importer.polls
        self.owner.poll(active=True)
        self.assertEqual(self.importer.polls, polls)
        self.assertIs(self.owner.pending_group, pending)
        self.assertEqual(self.owner.groups.frames, (1000,))
        self.assertEqual(len(self.owner.tracks), 1)

        self.observe_stop(cursor=23)
        self.assertEqual(self.owner.groups.current.profiles, {701: "prepared"})
        self.assertEqual(self.owner.start_command, selected)
        mix_before = self.owner.mixer.metadata()
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(program["seq"])["event"], "completed")
        self.assertEqual(self.owner.groups.frames, (1000, SEGMENT_FRAMES, TAIL_FRAMES))
        self.assertEqual((self.owner.frame, self.owner.queue.current_id), (42, 1))
        self.assertEqual(self.owner.mixer.metadata(), mix_before)
        self.assertEqual(self.owner.start_command, selected)
        self.observe_start()
        switched = self.receipt(selected["seq"])
        self.assertEqual((switched["state"], switched["group_id"]), ("playing", "other"))

    def test_stop_rejects_pending_batch_and_late_success_cannot_revive_it(self):
        program, _ = self.send()
        before = self.inventory()
        _, stopped = self.send("stop")
        self.assertTrue(self.owner.done)
        self.assertEqual(self.receipt(self.sequence)["stop_confirmed"], True)
        rejected = dict(self.receipt(program["seq"]))
        self.assertEqual((rejected["event"], rejected["reason"]), ("rejected", "session_stopped"))
        self.assertEqual(self.owner.snapshot()["source_import"]["state"], "discarding")
        self.importer.finish()
        self.owner.service_import()
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.groups.frames, (1000,))
        self.assertEqual(self.receipt(program["seq"]), rejected)
        self.assertEqual((self.owner.state, self.owner.want_play), ("stopped", False))
        self.assertIsNone(self.owner.snapshot()["source_import"])
        self.assertFalse(any(row["event"] == "completed" and row.get("seq") == program["seq"]
                             for row in self.output.rows))

    def test_failed_preparation_retains_one_terminal_result_and_allows_new_program(self):
        program, _ = self.send(decode=True)
        before = self.inventory()
        self.importer.finish(error=SourceImportError("decoder_failed"))
        self.owner.poll()
        self.assertEqual(self.receipt(program["seq"])["reason"], "decoder_failed")
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.groups.frames, (1000,))
        later, _ = self.send()
        self.finish_import()
        self.assertEqual(self.receipt(later["seq"])["imported_tracks"], [1, 2])
        self.assertEqual(sum(row["event"] in {"completed", "rejected"}
                             and row.get("seq") == program["seq"] for row in self.output.rows), 1)

    def test_malformed_batch_never_exposes_a_valid_prefix(self):
        for fault in ("short_prefix", "empty", "duplicate_path", "outside_owner", "bad_tail_hash"):
            with self.subTest(fault=fault):
                self.make_owner()
                program, _ = self.send()
                good = self.importer.prepared().tracks
                if fault == "short_prefix":
                    tracks = (replace(good[0], frames=SEGMENT_FRAMES - 1), good[1])
                elif fault == "empty":
                    tracks = ()
                elif fault == "duplicate_path":
                    tracks = (good[0], replace(good[1], path=good[0].path))
                elif fault == "outside_owner":
                    tracks = (good[0], replace(good[1], path=self.directory.parent / "outside.wav"))
                else:
                    tracks = (good[0], replace(good[1], pcm_sha256="not-a-digest"))
                before = self.inventory()
                self.importer.ready.append(ImportResult(program["seq"], PreparedProgram(tracks)))
                self.owner.poll()
                self.assertEqual(self.receipt(program["seq"])["reason"], "invalid_prepared_import")
                self.assertEqual(self.inventory(), before)
                self.assertEqual(self.owner.groups.frames, (1000,))
                self.assertEqual((self.owner.state, self.owner.frame), ("paused", 19))


if __name__ == "__main__":
    unittest.main()
