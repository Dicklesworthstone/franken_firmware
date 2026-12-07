"""Replacement publication waits for old STOP and observed successor START.

Controlled worker and receiver observations exercise owner ordering without
decoding media or starting subprocesses. Real transport is covered separately.
"""
from dataclasses import replace
import json
from pathlib import Path
import signal
import sys
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

from cancellation import PlaybackCancelled
from session_imports import PreparedImport, PreparedProgram, SourceImportError
from session_import_worker import ImportResult
from session_program import SEGMENT_FRAMES
import test_session_import_async as fixtures
import test_session_import_cancel as cancel_fixtures
from test_session_recovery import proof


class ControlledReplacementImporter(cancel_fixtures.ControlledImporter):
    def __init__(self, directory):
        super().__init__()
        self.directory = directory

    def prepared(self):
        return PreparedProgram(tuple(
            PreparedImport(self.directory / "imports" / f"attempt-{len(self.submissions):04}"
                           / f"source-{index:03}.wav", 0, frames,
                           str(index + 1) * 64, str(index + 3) * 64)
            for index, frames in enumerate((SEGMENT_FRAMES, 257))))


class ReplacementOwnerTests(unittest.TestCase):
    setUp = fixtures.AsyncSourcePublicationTests.setUp
    observe_stop = fixtures.AsyncSourcePublicationTests.observe_stop

    def make_owner(self, *, group_id="prepared", mix=True, play=None):
        fixtures.AsyncSourcePublicationTests.make_owner(self, group_id=group_id, mix=mix, play=play)
        self.importer = ControlledReplacementImporter(self.directory)
        self.owner.importer = self.importer

    def send(self, kind="replace_program", *, active=None, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind == "replace_program":
            command = {"path": str(self.directory / "replacement.wav"), **command}
        self.input.rows.append(command)
        self.owner.poll(active=self.owner.state in {"starting", "playing"} if active is None else active)
        return command, self.output.rows[-1]

    def receipt(self, command):
        return self.owner.results[command["seq"]]["response"]

    def inventory(self):
        return (self.owner.tracks, self.owner.queue.export_state(), self.owner.programs.export_state(),
                self.owner.groups.frames, self.owner.groups.metadata(), self.owner.mixer.metadata())

    def playing(self):
        self.owner.state, self.owner.attempt_start = "playing", self.owner.frame

    def observe_start(self):
        self.owner.want_play = False
        fixtures.AsyncSourcePublicationTests.observe_start(self)

    def finish_import(self):
        self.importer.finish()
        self.owner.poll(active=self.owner.state in {"starting", "playing"})

    def test_full_old_queue_holds_candidate_and_controller_until_confirmed_stop(self):
        for _ in range(31):
            self.send("enqueue", track=0)
        self.playing()
        before = self.inventory()
        command, accepted = self.send()
        self.assertEqual(accepted["event"], "accepted")
        self.assertEqual(self.importer.submissions[-1][2], {"max_tracks": 31})
        self.finish_import()
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.transition["seq"], command["seq"])
        self.assertIsNotNone(self.owner.pending_replacement)
        self.assertEqual(self.owner.import_status(), {"seq": command["seq"], "state": "switching"})
        self.assertEqual(self.receipt(command)["event"], "accepted")

        self.sequence += 1
        status = {"command": "status", "seq": self.sequence}
        self.input.rows.append(status)
        polls = self.importer.polls
        self.owner.poll(active=True)
        self.assertEqual(list(self.input.rows), [status])
        self.assertEqual(self.importer.polls, polls)
        self.assertEqual(self.owner.transition["seq"], command["seq"])
        self.observe_stop(cursor=23)
        completed = self.receipt(command)
        self.assertEqual((completed["event"], completed["effect"], completed["stop_confirmed"]),
                         ("completed", "program_replaced", True))
        self.assertEqual((completed["state"], completed["frame"], completed["entry"]), ("paused", 0, 33))
        self.assertEqual((completed["queue_revision"], completed["imported_tracks"],
                          completed["imported_entries"], completed["imported_frames"]),
                         (32, [1, 2], [33, 34], SEGMENT_FRAMES + 257))
        self.assertEqual(self.owner.queue.metadata()["entries"],
                         [{"entry": 33, "track": 1}, {"entry": 34, "track": 2}])
        self.assertIs(self.owner.tracks[0], before[0][0])
        self.assertEqual(self.owner.groups.frames, (1000, SEGMENT_FRAMES, 257))
        self.assertEqual(self.owner.mixer.metadata(), before[-1])
        self.assertFalse(self.owner.want_play)
        self.assertIsNone(self.owner.pending_replacement)
        self.owner.poll()
        self.assertEqual(self.receipt(status)["state"], "paused")
        self.assertNotIn(str(self.directory), json.dumps([self.output.rows, self.owner.snapshot()]))

    def test_quiescent_replacement_defaults_paused_and_preserves_retained_sources(self):
        self.owner.frame = 431
        command, _ = self.send()
        self.finish_import()
        completed = self.receipt(command)
        self.assertEqual((completed["state"], completed["frame"], completed["track"]), ("paused", 0, 1))
        self.assertEqual((completed["imported_program"], completed["source_program"]), (2, 2))
        self.assertIsNone(self.owner.transition)
        self.assertIsNone(self.owner.start_command)
        self.assertFalse(self.owner.want_play)
        self.assertEqual(len(self.owner.tracks), 3)
        self.send("enqueue", track=0)
        self.assertEqual(self.owner.queue.entries[-1].track, 0)

    def test_play_replacement_completes_only_after_observed_start_with_current_revision(self):
        self.playing()
        command, _ = self.send(play=True)
        self.finish_import()
        self.observe_stop(cursor=23)
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.assertTrue(self.owner.want_play)
        self.assertEqual(self.owner.start_command["seq"], command["seq"])
        self.assertEqual((self.owner.queue.current_id, self.owner.frame), (2, 0))
        self.owner.state, self.owner.want_play = "starting", False
        self.send("enqueue", active=True, track=0)
        self.assertEqual(self.owner.queue.revision, 2)
        self.observe_start()
        completed = self.receipt(command)
        self.assertEqual((completed["event"], completed["state"], completed["effect"],
                          completed["queue_revision"]), ("completed", "playing", "program_replaced", 2))
        self.assertIsNone(self.owner.start_command)

    def test_unconfirmed_stop_cannot_publish_or_start_any_replacement_prefix(self):
        self.playing()
        before = self.inventory()
        command, _ = self.send(play=True)
        self.finish_import()
        error = PlaybackCancelled(signal.SIGTERM)
        error.report = {"stop_confirmed": False}
        self.owner.stopped_attempt(error)
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.receipt(command)["reason"], "stop_unconfirmed")
        self.assertTrue(self.owner.done)
        self.assertEqual((self.owner.state, self.owner.exit_code), ("failed", 1))
        self.assertIsNone(self.owner.start_command)
        self.owner.service_import()
        self.assertIsNone(self.owner.pending_replacement)
        self.assertIsNone(self.owner.pending_import)
        self.assertFalse(any(row["event"] == "started" for row in self.output.rows))

    def test_every_candidate_segment_is_validated_before_stop_or_inventory_mutation(self):
        for fault in ("short_prefix", "empty_tail", "foreign_path", "duplicate_path", "rtp"):
            with self.subTest(fault=fault):
                self.make_owner()
                self.playing()
                before = self.inventory()
                command, _ = self.send(play=True)
                first, last = self.importer.prepared().tracks
                if fault == "short_prefix":
                    first = replace(first, frames=1)
                elif fault == "empty_tail":
                    last = replace(last, frames=0)
                elif fault == "foreign_path":
                    last = replace(last, path=Path("/unowned/program.wav"))
                elif fault == "duplicate_path":
                    last = replace(last, path=first.path)
                else:
                    last = replace(last, rtp={})
                self.importer.ready.append(ImportResult(command["seq"], PreparedProgram((first, last))))
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(command)["reason"], "invalid_prepared_import")
                self.assertEqual(self.inventory(), before)
                self.assertEqual(self.owner.state, "playing")
                self.assertIsNone(self.owner.transition)
                self.assertIsNone(self.owner.pending_replacement)

    def test_cancel_accepted_before_success_discards_complete_candidate_without_stop(self):
        for error in (None, SourceImportError("source_import_cancelled")):
            with self.subTest(terminal_error=error):
                self.make_owner()
                self.playing()
                before = self.inventory()
                command, _ = self.send(play=True)
                cancel, _ = self.send("cancel_import", import_seq=command["seq"])
                self.importer.finish(error=error)
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(command)["reason"], "source_import_cancelled")
                self.assertEqual(self.receipt(cancel)["effect"], "source_import_cancelled")
                self.assertEqual(self.inventory(), before)
                self.assertIsNone(self.owner.transition)
                self.assertIsNone(self.owner.pending_replacement)
                self.assertIsNone(self.owner.import_status())
                self.assertIs(self.owner.importer, self.importer)
                self.assertEqual(self.send()[1]["event"], "accepted")

    def test_completion_winning_cancel_still_waits_for_stop(self):
        self.playing()
        before = self.inventory()
        command, _ = self.send()
        self.importer.cancel_outcome = False
        cancel, _ = self.send("cancel_import", import_seq=command["seq"])
        self.assertEqual(self.receipt(cancel)["reason"], "source_import_already_finished")
        self.owner.poll(active=True)
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.observe_stop()
        self.assertEqual(self.receipt(command)["effect"], "program_replaced")
        self.assertEqual(self.receipt(cancel)["reason"], "source_import_already_finished")

    def test_later_accepted_transport_queue_and_group_choices_supersede_slow_replacement(self):
        choices = (("pause", {}), ("halt", {}), ("seek", {"frame": 73}),
                   ("select", {"entry": 1}), ("enqueue", {"track": 0}),
                   ("clear_queue", {}), ("group", {"group_id": "other"}))
        for kind, fields in choices:
            with self.subTest(kind=kind):
                self.make_owner()
                self.playing()
                command, _ = self.send(play=True)
                later, _ = self.send(kind, **fields)
                rejected = dict(self.receipt(command))
                self.assertEqual(rejected["reason"], "source_replacement_superseded")
                self.assertEqual(self.importer.cancellations, [command["seq"]])
                self.assertEqual(self.owner.import_status()["state"], "discarding")
                self.importer.finish()
                if self.owner.transition is not None:
                    self.observe_stop(cursor=23)
                retained = (self.owner.tracks, self.owner.queue.export_state(), self.owner.groups.frames)
                self.owner.service_import()
                self.assertEqual((self.owner.tracks, self.owner.queue.export_state(), self.owner.groups.frames),
                                 retained)
                self.assertEqual(self.receipt(command), rejected)
                self.assertIsNone(self.owner.pending_import)
                self.assertIsNone(self.owner.pending_replacement)
                self.assertEqual(len(self.owner.tracks), 1)
                self.assertNotEqual(self.receipt(later).get("reason"), "source_replacement_superseded")

    def test_later_play_supersedes_replacement_before_initial_start(self):
        command, _ = self.send(play=True)
        later, _ = self.send("play")
        self.assertEqual(self.receipt(command)["reason"], "source_replacement_superseded")
        self.importer.finish()
        self.owner.service_import()
        self.assertEqual(self.owner.start_command, later)
        self.assertEqual(len(self.owner.tracks), 1)
        self.observe_start()
        self.assertEqual(self.receipt(later)["state"], "playing")

    def test_reads_rejected_commands_mix_and_unchanged_group_do_not_supersede(self):
        command, _ = self.send()
        for kind, fields in (("status", {}), ("queue", {}), ("programs", {}), ("sources", {}),
                             ("result", {"result_seq": command["seq"]}),
                             ("seek", {"frame": True}), ("select", {"entry": 99}),
                             ("group", {"group_id": "missing"}),
                             ("group", {"group_id": "prepared"}),
                             ("mix", {"ramp_frames": 32, "master": {"gain_percent": 25}})):
            with self.subTest(kind=kind, fields=fields):
                self.send(kind, **fields)
                self.assertEqual(self.receipt(command)["event"], "accepted")
                self.assertFalse(self.importer.cancellations)
        self.finish_import()
        self.assertEqual(self.receipt(command)["effect"], "program_replaced")
        self.assertEqual(self.owner.mixer.metadata()["master"]["gain_percent"], 25)

    def test_recoverable_failure_retires_consumed_candidate_and_releases_import_slot(self):
        self.playing()
        before = self.inventory()
        command, _ = self.send(play=True)
        self.finish_import()
        self.assertFalse(self.importer.busy)
        failure = ValueError("transport failed before replacement STOP handoff")
        failure.failure_report = proof(981, prefix=23)
        self.assertTrue(self.owner.recover_attempt(failure, SimpleNamespace(controller_failed=False)))
        self.assertEqual(self.receipt(command)["reason"], "playback_failed")
        self.assertEqual(self.inventory(), before)
        polls = self.importer.polls
        self.owner.service_import()
        self.assertEqual(self.importer.polls, polls)
        self.assertIsNone(self.owner.pending_replacement)
        self.assertIsNone(self.owner.pending_import)
        self.assertFalse(self.owner.want_play)
        retry, _ = self.send()
        self.finish_import()
        self.assertEqual(self.receipt(retry)["effect"], "program_replaced")

    def test_replayed_and_conflicting_replacement_never_resubmit_or_republish(self):
        command, accepted = self.send()
        self.input.rows.append(command)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**accepted, "replayed": True})
        self.finish_import()
        completed = dict(self.receipt(command))
        before = self.inventory()
        self.input.rows.append(command)
        self.owner.poll()
        self.assertEqual(self.output.rows[-1], {**completed, "replayed": True})
        self.input.rows.append({**command, "play": True})
        self.owner.poll()
        self.assertEqual(self.output.rows[-1]["reason"], "sequence_conflict")
        self.assertEqual(self.receipt(command), completed)
        self.assertEqual(self.inventory(), before)
        self.assertEqual(len(self.importer.submissions), 1)

    def test_replacement_preserves_and_settles_an_already_queued_initial_start(self):
        calls = []

        def play(_binary, source, _members, _directory, **options):
            calls.append(source)
            try:
                options["cancellation"].check()
            except PlaybackCancelled as error:
                error.report = {"stop_confirmed": True,
                                "resume_position": {"status": "exact", "source_frame": 0}}
                raise
            self.fail("prepared handoff failed to cancel the queued old start")

        self.make_owner(mix=False, play=play)
        original, _ = self.send("play")
        command, _ = self.send(play=True)
        self.finish_import()
        self.assertEqual(self.owner.start_command, original)
        self.assertEqual(self.owner.transition["seq"], command["seq"])
        self.owner.attempt_play()
        self.assertEqual(calls, [Path("first.wav")])
        interrupted = self.receipt(original)
        self.assertEqual((interrupted["event"], interrupted["outcome"], interrupted["stop_confirmed"]),
                         ("completed", "interrupted", True))
        self.assertEqual(self.receipt(command)["event"], "accepted")
        self.assertEqual(self.owner.start_command["seq"], command["seq"])
        self.assertEqual(len(self.owner.tracks), 3)
        self.observe_start()
        self.assertEqual(self.receipt(command)["state"], "playing")


if __name__ == "__main__":
    unittest.main()
