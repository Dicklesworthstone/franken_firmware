"""Targeted source cancellation keeps audio and publication independent.

Controlled worker outcomes exercise the two completion races and owner STOP
fences. Real decoder cleanup, accounting and UDP playback have separate process
coverage in test_session_import_cancel_worker and test_session_import_cancel_process.
"""
from collections import deque
import json
from pathlib import Path
import signal
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))

import session
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
from session_groups import SessionGroups
from session_imports import PreparedImport, PreparedProgram, SourceImportError
from session_import_worker import ImportResult
from test_session_import_async import Input, Output, Signals


class ControlledImporter:
    asynchronous = True

    def __init__(self):
        self.job = None
        self.ready = deque()
        self.submissions = []
        self.cancellations = []
        self.cancel_outcome = True
        self.polls = 0

    @property
    def busy(self):
        return self.job is not None

    def submit(self, command, profiles, **limits):
        if self.busy:
            raise SourceImportError("source_import_busy")
        self.job = dict(command)
        self.submissions.append((dict(command), dict(profiles), limits))

    def cancel(self, sequence):
        self.cancellations.append(sequence)
        outcome = self.cancel_outcome
        if isinstance(outcome, Exception):
            raise outcome
        if outcome is False:
            # Completion becomes available between the owner's initial poll
            # and its cancellation request; the worker has already won.
            self.finish()
        return outcome

    def prepared(self):
        source = PreparedImport(Path("/private/frozen-import.wav"),
                                self.job.get("start_frame", 0),
                                self.job.get("frames", 500), "a" * 64, "b" * 64)
        return PreparedProgram((source,)) if self.job["command"] == "import_program" else source

    def finish(self, *, error=None):
        self.ready.append(ImportResult(self.job["seq"],
                                       self.prepared() if error is None else None, error))

    def poll(self):
        self.polls += 1
        if not self.ready:
            return None
        result = self.ready.popleft()
        self.job = None
        return result


class ImportCancellationTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="ffw-owner-import-cancel-"))
        catalog = self.directory / "rooms.json"
        catalog.write_text(json.dumps({
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 19, "label": "Room A", "profile": "prepared"}],
            "groups": [{"id": "prepared", "label": "Prepared", "rooms": [19]}]}))
        self.catalog = catalog
        self.make_owner()

    def make_owner(self):
        self.input, self.output, self.importer = Input(), Output(), ControlledImporter()
        groups = SessionGroups(self.catalog, (1000,))
        groups.commit(groups.prepare("prepared"))
        options = {"_groups": groups, "room_catalog": self.catalog, "group_id": "prepared",
                   "_live_mix": {"members": (19,), "plan": {
                       "schema": MIX_SCHEMA, "master": {"gain_percent": 70},
                       "members": {"19": {"gain_percent": 40, "muted": True}}}}}
        self.owner = session.Session(
            Path("speaker"), self.directory, (session.Track(Path("first.wav"), 7, 1000),),
            options, self.input, self.output, Signals(), source_importer=self.importer)
        self.owner.frame, self.owner.state = 19, "playing"
        self.sequence = 0

    def send(self, kind, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind in {"import", "import_program", "import_rtp"}:
            command = {"path": "/private/new.wav", **command}
            if kind == "import":
                command = {"frames": 500, **command}
            elif kind == "import_rtp":
                command = {"rate": 48_000, "payload_type": 96, **command}
        self.input.rows.append(command)
        self.owner.poll(active=True)
        return command, self.output.rows[-1]

    def replay(self, command):
        self.input.rows.append(command)
        self.owner.poll(active=True)
        return self.output.rows[-1]

    def receipt(self, command):
        return self.owner.results[command["seq"]]["response"]

    def inventory(self):
        return (self.owner.tracks, self.owner.queue.export_state(), self.owner.programs,
                self.owner.groups.metadata(), self.owner.groups.frames,
                self.owner.mixer.metadata(), self.owner.frame, self.owner.state,
                self.owner.want_play, self.owner.start_command, self.owner.transition)

    def test_all_import_forms_wait_for_cleanup_without_changing_current_playback(self):
        for kind in ("import", "import_program", "import_rtp"):
            with self.subTest(kind=kind):
                self.make_owner()
                imported, _ = self.send(kind)
                before = self.inventory()
                cancelled, accepted = self.send("cancel_import", import_seq=imported["seq"])
                self.assertEqual(accepted, {"event": "accepted", "seq": 2,
                                           "command": "cancel_import", "import_seq": 1})
                self.assertEqual(self.owner.import_status(),
                                 {"seq": 1, "state": "cancelling", "cancel_seq": 2})
                self.assertEqual(self.replay(cancelled), {**accepted, "replayed": True})
                self.assertEqual(self.send(kind)[1]["reason"], "source_import_busy")
                self.assertEqual(self.send("cancel_import", import_seq=1)[1]["reason"],
                                 "source_import_cancel_pending")
                self.assertEqual(self.importer.cancellations, [1])
                self.assertTrue(self.importer.busy)
                self.assertEqual(self.inventory(), before)
                self.assertEqual(self.receipt(imported)["event"], "accepted")
                self.assertEqual(self.receipt(cancelled)["event"], "accepted")

                self.importer.finish(error=SourceImportError("source_import_cancelled"))
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(imported), {
                    "event": "rejected", "seq": 1, "reason": "source_import_cancelled", "cancel_seq": 2})
                terminal = self.receipt(cancelled)
                self.assertEqual((terminal["event"], terminal["effect"], terminal["import_seq"]),
                                 ("completed", "source_import_cancelled", 1))
                self.assertEqual(self.inventory(), before)
                self.assertIsNone(self.owner.import_status())
                self.assertFalse(self.importer.busy)
                self.assertEqual(self.replay(cancelled), {**terminal, "replayed": True})
                self.assertEqual(self.send(kind)[1]["event"], "accepted")
                self.assertEqual(len(self.importer.submissions), 2)

    def test_admitted_cancel_fences_a_later_success_for_every_import_form(self):
        for kind in ("import", "import_program", "import_rtp"):
            with self.subTest(kind=kind):
                self.make_owner()
                imported, _ = self.send(kind)
                cancelled, _ = self.send("cancel_import", import_seq=imported["seq"])
                before = self.inventory()
                self.importer.finish()
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(imported)["reason"], "source_import_cancelled")
                self.assertEqual(self.receipt(cancelled)["event"], "completed")
                self.assertEqual(self.inventory(), before)
                self.assertEqual(len(self.owner.tracks), 1)

    def test_completion_observed_before_cancel_is_preserved_and_published(self):
        imported, _ = self.send("import")
        self.importer.cancel_outcome = False
        cancelled, response = self.send("cancel_import", import_seq=imported["seq"])
        self.assertEqual(response["reason"], "source_import_already_finished")
        self.assertIsNone(self.owner.pending_import_cancel)
        self.assertEqual(self.owner.import_status(), {"seq": 1, "state": "preparing"})
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(imported)["event"], "completed")
        self.assertEqual(self.receipt(imported)["imported_track"], 1)
        self.assertEqual(self.receipt(cancelled)["reason"], "source_import_already_finished")
        self.assertEqual((len(self.owner.tracks), self.owner.frame, self.owner.state), (2, 19, "playing"))

    def test_pending_receipts_survive_status_traffic_and_project_both_identities(self):
        imported, _ = self.send("import")
        cancelled, _ = self.send("cancel_import", import_seq=imported["seq"])
        for _ in range(session.MAX_RESULTS + 20):
            _, response = self.send("status")
            self.assertEqual(response["source_import"],
                             {"seq": 1, "state": "cancelling", "cancel_seq": 2})
            self.assertLessEqual(len(self.owner.results), session.MAX_RESULTS)
        self.assertEqual(self.owner._result(2)["import_seq"], 1)
        self.importer.finish(error=SourceImportError("source_import_cancelled"))
        self.owner.poll(active=True)
        self.assertEqual(self.send("result", result_seq=1)[1]["result"], self.owner._result(1))
        self.assertEqual(self.send("result", result_seq=2)[1]["result"], self.owner._result(2))
        self.assertEqual(self.owner._result(1)["cancel_seq"], 2)
        self.assertEqual(self.owner._result(2)["import_seq"], 1)
        self.assertEqual(self.replay(imported)["reason"], "source_import_cancelled")
        self.assertEqual(self.replay(cancelled)["effect"], "source_import_cancelled")
        self.assertNotIn("/private", json.dumps(self.output.rows))

    def test_old_cancel_retries_and_new_requests_cannot_affect_successor_import(self):
        first, _ = self.send("import")
        cancelled, _ = self.send("cancel_import", import_seq=first["seq"])
        self.importer.finish(error=SourceImportError("source_import_cancelled"))
        self.owner.poll(active=True)
        second, _ = self.send("import")
        self.assertEqual(self.replay(cancelled)["effect"], "source_import_cancelled")
        self.assertEqual(self.send("cancel_import", import_seq=first["seq"])[1]["reason"],
                         "source_import_not_pending")
        self.assertEqual(self.owner.pending_import["seq"], second["seq"])
        self.assertEqual(self.importer.cancellations, [first["seq"]])
        self.importer.finish()
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(second)["event"], "completed")
        self.assertEqual(len(self.owner.tracks), 2)

    def test_cancel_remains_available_while_receiver_start_is_pending(self):
        self.owner.start_command = {"seq": 99, "command": "play"}
        imported, _ = self.send("import")
        before = self.inventory()
        cancelled, result = self.send("cancel_import", import_seq=imported["seq"])
        self.assertEqual(result["event"], "accepted")
        self.importer.finish(error=SourceImportError("source_import_cancelled"))
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(cancelled)["event"], "completed")
        self.assertEqual(self.inventory(), before)

    def test_stop_handoff_defers_settlement_until_observed_stop(self):
        imported, _ = self.send("import")
        cancelled, _ = self.send("cancel_import", import_seq=imported["seq"])
        paused, _ = self.send("pause")
        self.importer.finish(error=SourceImportError("source_import_cancelled"))
        previous_polls = self.importer.polls
        self.owner.service_import()
        self.assertEqual(self.importer.polls, previous_polls)
        self.assertEqual(self.receipt(cancelled)["event"], "accepted")
        stopped = PlaybackCancelled(signal.SIGTERM)
        stopped.report = {"stop_confirmed": True,
                          "resume_position": {"status": "exact", "source_frame": 37}}
        self.owner.stopped_attempt(stopped)
        self.owner.service_import()
        self.assertEqual(self.receipt(paused)["event"], "completed")
        self.assertEqual(self.receipt(cancelled)["event"], "completed")
        self.assertEqual((self.owner.state, self.owner.frame, len(self.owner.tracks)), ("paused", 37, 1))

    def test_shutdown_or_rejection_cannot_be_revived_by_late_worker_outcome(self):
        for shutdown in (False, True):
            for success in (False, True):
                with self.subTest(shutdown=shutdown, success=success):
                    self.make_owner()
                    imported, _ = self.send("import")
                    cancelled, _ = self.send("cancel_import", import_seq=imported["seq"])
                    if shutdown:
                        self.owner.finish({"command": "stop"}, stop_confirmed=True)
                    else:
                        self.owner._reject_pending("transport_failed", stop_confirmed=True)
                    before = (dict(self.receipt(imported)), dict(self.receipt(cancelled)))
                    error = None if success else SourceImportError("source_import_cancelled")
                    self.importer.finish(error=error)
                    self.owner.service_import()
                    self.assertEqual((self.receipt(imported), self.receipt(cancelled)), before)
                    self.assertEqual(len(self.owner.tracks), 1)
                    self.assertIsNone(self.owner.import_status())
                    self.assertTrue(all(row["event"] == "rejected" for row in before))

    def test_worker_failures_never_masquerade_as_confirmed_cancellation(self):
        for reason in ("output_short", "source_import_timeout", "source_import_cleanup_failed"):
            with self.subTest(reason=reason):
                self.make_owner()
                imported, _ = self.send("import")
                cancelled, _ = self.send("cancel_import", import_seq=imported["seq"])
                self.importer.finish(error=SourceImportError(reason))
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(imported)["reason"], reason)
                self.assertEqual(self.receipt(cancelled)["reason"], reason)
                self.assertEqual(self.receipt(cancelled)["event"], "rejected")
                self.assertEqual(len(self.owner.tracks), 1)
                self.assertEqual(self.owner.importer is None, reason == "source_import_cleanup_failed")
                self.assertEqual(self.owner.exit_code, int(reason == "source_import_cleanup_failed"))

    def test_malformed_worker_results_retire_imports_without_cancellation_success(self):
        for bad in (ImportResult(3, object()), ImportResult(True, object()), ImportResult(1, object()),
                    ImportResult(1, None, ValueError("private decoder diagnostic")), ImportResult(1)):
            with self.subTest(result=bad):
                self.make_owner()
                imported, _ = self.send("import")
                cancelled, _ = self.send("cancel_import", import_seq=imported["seq"])
                self.importer.ready.append(bad)
                self.owner.poll(active=True)
                self.assertEqual(self.receipt(imported)["reason"], "invalid_import_result")
                self.assertEqual(self.receipt(cancelled)["reason"], "invalid_import_result")
                self.assertIsNone(self.owner.importer)
                self.assertEqual((self.owner.exit_code, len(self.owner.tracks)), (1, 1))
                self.assertNotIn("private decoder", json.dumps(self.output.rows))

    def test_invalid_targets_and_unsupported_cancellation_leave_original_pending(self):
        imported, _ = self.send("import")
        for target in (None, True, 0, -1, 1.0, "1", session.MAX_SEQUENCE + 1):
            self.assertEqual(self.send("cancel_import", import_seq=target)[1]["reason"],
                             "invalid_import_sequence")
        self.assertEqual(self.send("cancel_import", import_seq=2)[1]["reason"], "source_import_not_pending")
        self.importer.cancel = None
        self.assertEqual(self.send("cancel_import", import_seq=1)[1]["reason"],
                         "source_import_cancel_unavailable")
        self.assertEqual(self.importer.cancellations, [])
        self.assertEqual(self.receipt(imported)["event"], "accepted")
        self.importer.finish()
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(imported)["event"], "completed")

    def test_cancel_admission_failure_preserves_failure_and_cleanup_certainty(self):
        for outcome in (None, SourceImportError("source_import_cleanup_failed"),
                        SourceImportError("source_import_worker_failed")):
            with self.subTest(outcome=outcome):
                self.make_owner()
                imported, _ = self.send("import")
                self.importer.cancel_outcome = outcome
                cancelled, response = self.send("cancel_import", import_seq=imported["seq"])
                expected = "invalid_import_result" if outcome is None else outcome.code
                self.assertEqual(response["reason"], expected)
                self.assertEqual(self.receipt(cancelled)["event"], "rejected")
                self.assertIsNone(self.owner.pending_import_cancel)
                fatal = expected in {"invalid_import_result", "source_import_cleanup_failed"}
                self.assertEqual(self.owner.importer is None, fatal)
                self.assertEqual(self.receipt(imported)["event"], "rejected" if fatal else "accepted")
                self.assertEqual(len(self.owner.tracks), 1)


if __name__ == "__main__":
    unittest.main()
