"""Worker completion cannot replace active output or revive rejected commands.

The deterministic worker delivers only when a test makes a result available.
These owner tests exercise scheduling and publication; real process preparation
and receiver observations have separate integration coverage.
"""
from collections import deque
from dataclasses import replace
import json
from pathlib import Path
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
from session_groups import SessionGroups
from session_imports import PreparedImport, SourceImportError
from session_import_worker import ImportResult


class Input:
    def __init__(self):
        self.rows = deque()

    def read(self):
        return self.rows.popleft() if self.rows else None


class Output:
    def __init__(self):
        self.rows = []

    def emit(self, row):
        self.rows.append(row)

    def service(self):
        pass


class Signals:
    def check(self):
        pass


class ControlledImporter:
    """Single outstanding job; busy remains true until its outcome is read."""

    asynchronous = True

    def __init__(self):
        self.submissions = []
        self.job = None
        self.ready = deque()
        self.polls = 0

    @property
    def busy(self):
        return self.job is not None

    def submit(self, command, profiles):
        if self.busy:
            raise SourceImportError("source_import_busy")
        self.job = dict(command)
        self.submissions.append((dict(command), dict(profiles)))

    def poll(self):
        self.polls += 1
        if not self.ready:
            return None
        result = self.ready.popleft()
        self.job = None
        return result

    def prepared(self):
        command = self.job
        return PreparedImport(Path("/private/frozen-import.wav"),
                              0 if command["decode"] else command["start_frame"],
                              command["frames"], "a" * 64, "b" * 64)

    def finish(self, *, error=None):
        self.ready.append(ImportResult(self.job["seq"],
                                       self.prepared() if error is None else None, error))

    def prepare(self, *_args, **_kwargs):
        raise AssertionError("synchronous source preparation on the session owner")


class AsyncSourcePublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.catalog = self.directory / "rooms.json"
        self.catalog.write_text(json.dumps({
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 19, "label": "Room A", "profile": "prepared"},
                      {"id": 701, "label": "Room B", "profile": "prepared"},
                      {"id": 83, "label": "Room C", "profile": "play5"}],
            "groups": [{"id": "prepared", "label": "Prepared", "rooms": [19]},
                       {"id": "other", "label": "Other", "rooms": [701]},
                       {"id": "protected", "label": "Protected", "rooms": [83]}]}))
        self.make_owner()

    def make_owner(self, *, group_id=None, mix=False, play=None):
        self.input, self.output, self.importer = Input(), Output(), ControlledImporter()
        options, members = {}, (1, 2)
        if group_id is not None:
            groups = SessionGroups(self.catalog, (1000,))
            groups.commit(groups.prepare(group_id))
            options.update(_groups=groups, room_catalog=self.catalog, group_id=group_id)
            members = groups.current.member_ids
        if mix:
            options["_live_mix"] = {"members": members, "plan": {
                "schema": MIX_SCHEMA, "master": {"gain_percent": 70},
                "members": {str(members[0]): {"gain_percent": 40, "muted": True}}}}
        self.owner = session.Session(
            Path("speaker"), self.directory, (session.Track(Path("first.wav"), 7, 1000),),
            options, self.input, self.output, Signals(), play=play, source_importer=self.importer)
        self.owner.frame = 19
        self.sequence = 0

    def send(self, kind="import", *, active=False, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        if kind == "import":
            command = {"path": "/private/new.wav", "frames": 500, **command}
        self.input.rows.append(command)
        self.owner.poll(active=active)
        return command, self.output.rows[-1]

    def receipt(self, sequence):
        return self.owner.results[sequence]["response"]

    def inventory(self):
        return self.owner.tracks, self.owner.queue.metadata(), self.owner.queue.track_count

    def observe_stop(self, cursor=7):
        error = PlaybackCancelled(signal.SIGTERM)
        error.report = {"stop_confirmed": True,
                        "resume_position": {"status": "exact", "source_frame": cursor}}
        self.owner.stopped_attempt(error)

    def observe_start(self):
        self.owner.attempt_start = self.owner.frame
        members = (self.owner.groups.metadata()["members"] if self.owner.groups is not None
                   else [{"id": 1, "profile": "prepared"}, {"id": 2, "profile": "prepared"}])
        self.owner.started({"event": "started", "stream_id": 2, "epoch": 1,
                            "frames": self.owner.tracks[self.owner.track].frames - self.owner.frame,
                            "anchor_ns": 2_000_000_000, "members": members})

    def test_pending_retry_replays_acceptance_without_submitting_another_job(self):
        self.owner.state = "playing"
        original, accepted = self.send(active=True)
        self.assertEqual(accepted, {"event": "accepted", "seq": 1, "command": "import"})
        self.assertEqual(self.owner.snapshot()["source_import"], {"seq": 1, "state": "preparing"})
        self.input.rows.append(original)
        self.owner.poll(active=True)
        self.assertEqual(self.output.rows[-1], {**accepted, "replayed": True})
        self.assertEqual(len(self.importer.submissions), 1)
        self.assertEqual(len(self.owner.tracks), 1)
        self.assertTrue(self.importer.busy)
        self.importer.finish()
        self.owner.poll(active=True)
        completed = self.receipt(1)
        self.assertEqual((completed["event"], completed["imported_track"]), ("completed", 1))
        self.input.rows.append(original)
        self.owner.poll(active=True)
        self.assertEqual(self.output.rows[-1], {**completed, "replayed": True})
        self.assertEqual(len(self.importer.submissions), 1)
        self.assertEqual(len(self.owner.tracks), 2)
        self.assertIsNone(self.owner.snapshot().get("source_import"))
        self.assertNotIn("/private", json.dumps([self.owner.snapshot(), self.output.rows]))

    def test_busy_new_request_is_rejected_before_acceptance_without_replacing_pending_job(self):
        self.send()
        _, result = self.send(path="/private/other.wav")
        self.assertEqual((result["event"], result["reason"]), ("rejected", "source_import_busy"))
        self.assertFalse(any(row["event"] == "accepted" and row.get("seq") == 2
                             for row in self.output.rows))
        self.assertEqual(len(self.importer.submissions), 1)
        self.assertEqual(self.receipt(1)["event"], "accepted")
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(1)["event"], "completed")
        self.assertEqual(self.send(path="/private/third.wav")[1]["event"], "accepted")

    def test_live_status_mix_and_queue_edits_continue_while_source_is_preparing(self):
        self.make_owner(mix=True)
        self.owner.state, self.owner.attempt_start = "playing", 19
        original_track = self.owner.tracks[0]
        with self.owner.mixer.attempt(self.directory, 1, 981):
            self.send(active=True)
            _, status = self.send("status", active=True)
            self.assertEqual((status["event"], status["state"], status["frame"]),
                             ("completed", "playing", None))
            mix_command, accepted = self.send("mix", active=True, ramp_frames=32,
                                               master={"gain_percent": 35})
            self.assertEqual(accepted["event"], "accepted")
            record = self.owner.mixer.pending[mix_command["seq"]]
            self.owner.mix_applied({**record, "seq": mix_command["seq"], "at_frame": 16})
            self.assertEqual(self.receipt(mix_command["seq"])["event"], "completed")
            _, edited = self.send("enqueue", active=True, track=0)
            self.assertEqual((edited["event"], edited["affected_entry"]), ("completed", 2))
            mix_before = self.owner.mixer.metadata()
            self.importer.finish()
            self.owner.poll(active=True)
            result = self.receipt(1)
            self.assertEqual((result["event"], result["state"], result["frame"]),
                             ("completed", "playing", None))
            self.assertEqual((result["imported_track"], result["affected_entry"]), (1, 3))
            self.assertEqual(self.owner.mixer.metadata(), mix_before)
            self.assertEqual(mix_before["master"]["gain_percent"], 35)
            self.assertEqual((self.owner.queue.current_id, self.owner.frame), (1, 19))
            self.assertIs(self.owner.tracks[0], original_track)
            self.assertIsNone(self.owner.transition)
            self.assertIsNone(self.owner.start_command)
            self.assertFalse(self.owner.want_play)

    def test_removed_insertion_target_rejects_completion_without_admitting_the_source(self):
        self.owner.queue.commit(self.owner.queue.prepare({"command": "enqueue", "track": 0}))
        self.owner.state = "playing"
        self.send(after=2, active=True)
        self.send("remove", entry=2, active=True)
        before = self.inventory()
        self.importer.finish()
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(1)["reason"], "unknown_queue_entry")
        self.assertEqual(self.inventory(), before)
        self.assertEqual((self.owner.state, self.owner.frame), ("playing", 19))
        self.assertIsNone(self.owner.transition)

    def test_completion_rechecks_receiver_geometry_after_a_group_change(self):
        self.make_owner(group_id="protected")
        self.send(frames=session.MAX_FRAMES)
        _, selected = self.send("group", group_id="prepared")
        self.assertEqual((selected["event"], selected["group_id"]), ("completed", "prepared"))
        before = self.inventory()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(1)["reason"], "receiver_frame_limit")
        self.assertEqual(self.inventory(), before)
        self.assertEqual(self.owner.groups.frames, (1000,))
        self.assertEqual((self.owner.groups.current.group_id, self.owner.frame), ("prepared", 19))
        self.send()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.owner.groups.frames, (1000, 500))

    def test_failed_preparation_has_one_terminal_result_and_allows_a_later_import(self):
        self.send()
        before = self.inventory()
        self.importer.finish(error=SourceImportError("output_short"))
        self.owner.poll()
        self.assertEqual(self.receipt(1)["reason"], "output_short")
        self.assertEqual(self.inventory(), before)
        self.send()
        self.importer.finish()
        self.owner.poll()
        self.assertEqual(self.receipt(2)["imported_track"], 1)
        self.assertEqual(sum(row["event"] in {"completed", "rejected"} and row.get("seq") == 1
                             for row in self.output.rows), 1)

    def test_finished_or_rejected_import_never_publishes_when_its_worker_returns(self):
        for action in ("finish", "recover", "reject"):
            with self.subTest(action=action):
                self.make_owner()
                self.owner.state = "playing"
                self.send(active=True)
                if action == "finish":
                    self.owner.finish({"command": "stop"}, stop_confirmed=True)
                elif action == "recover":
                    error = OSError("transport failure")
                    error.failure_report = {
                        "schema": "ffw.host-group-failure-stop.v1", "stop_confirmed": True,
                        "frames": 1000, "phase": "playback", "failure_kind": "transport_failed",
                        "resume_position": {"status": "exact", "source_frame": 31}}
                    self.assertTrue(self.owner.recover_attempt(
                        error, SimpleNamespace(controller_failed=False)))
                else:
                    self.owner._reject_pending("test_cancelled", stop_confirmed=True)
                rejected = dict(self.receipt(1))
                self.assertEqual(rejected["event"], "rejected")
                self.assertEqual(self.owner.snapshot()["source_import"]["state"], "discarding")
                before = self.inventory()
                self.importer.finish()
                self.owner.service_import()
                self.assertEqual(self.inventory(), before)
                self.assertEqual(self.receipt(1), rejected)
                self.assertIsNone(self.owner.snapshot().get("source_import"))
                self.assertFalse(any(row["event"] == "completed" and row.get("seq") == 1
                                     for row in self.output.rows))

    def test_stale_worker_identity_cannot_complete_the_pending_sequence(self):
        for sequence in (0, 2, True):
            with self.subTest(sequence=sequence):
                self.make_owner()
                self.send()
                before = self.inventory()
                self.importer.ready.append(ImportResult(sequence, self.importer.prepared()))
                self.owner.poll()
                self.assertEqual(self.receipt(1)["event"], "rejected")
                self.assertEqual(self.inventory(), before)
                self.assertFalse(self.owner.want_play)

    def test_malformed_worker_geometry_is_rejected_before_queue_or_horizon_changes(self):
        changes = ({"frames": 499}, {"frames": True}, {"frames": 500.0},
                   {"start_frame": 1}, {"start_frame": False},
                   {"path": Path("relative.wav")}, {"source_sha256": "not-a-digest"},
                   {"pcm_sha256": "B" * 64})
        for changed in changes:
            with self.subTest(changed=changed):
                self.make_owner(group_id="prepared")
                self.send()
                before = self.inventory()
                prepared = replace(self.importer.prepared(), **changed)
                self.importer.ready.append(ImportResult(1, prepared))
                self.owner.poll()
                self.assertEqual(self.receipt(1)["reason"], "invalid_prepared_import")
                self.assertEqual(self.inventory(), before)
                self.assertEqual(self.owner.groups.frames, (1000,))

    def test_queue_handoff_keeps_its_plan_until_stop_then_import_can_publish_before_start(self):
        self.owner.queue.commit(self.owner.queue.prepare({"command": "enqueue", "track": 0}))
        self.owner.state, self.owner.attempt_start = "playing", 19
        self.send(active=True)
        selected, _ = self.send("select", active=True, entry=2)
        pending = self.owner.pending_queue
        self.assertIsNotNone(pending)
        self.importer.finish()
        polls = self.importer.polls
        self.owner.poll(active=True)
        self.assertEqual(self.importer.polls, polls)
        self.assertIs(self.owner.pending_queue, pending)
        self.assertEqual(len(self.owner.tracks), 1)
        self.observe_stop()
        self.assertEqual(self.owner.queue.current_id, 2)
        self.assertEqual(self.owner.start_command, selected)
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(1)["event"], "completed")
        self.assertEqual(self.owner.start_command, selected)
        self.assertEqual((self.owner.queue.current_id, self.owner.frame), (2, 0))
        self.observe_start()
        result = self.receipt(selected["seq"])
        self.assertEqual((result["event"], result["state"], result["entry"]),
                         ("completed", "playing", 2))
        self.assertEqual(result["queue_revision"], self.owner.queue.revision)

    def test_group_handoff_keeps_its_plan_until_stop_then_import_can_publish_before_start(self):
        self.make_owner(group_id="prepared", mix=True)
        self.owner.state, self.owner.attempt_start = "playing", 19
        self.send(active=True)
        selected, _ = self.send("group", active=True, group_id="other")
        pending = self.owner.pending_group
        self.assertIsNotNone(pending)
        self.importer.finish()
        polls = self.importer.polls
        self.owner.poll(active=True)
        self.assertEqual(self.importer.polls, polls)
        self.assertIs(self.owner.pending_group, pending)
        self.assertEqual(self.owner.groups.frames, (1000,))
        self.observe_stop()
        self.assertEqual(self.owner.groups.current.group_id, "other")
        self.assertEqual(self.owner.start_command, selected)
        mix_before = self.owner.mixer.metadata()
        self.owner.poll(active=True)
        self.assertEqual(self.receipt(1)["event"], "completed")
        self.assertEqual(self.owner.groups.frames, (1000, 500))
        self.assertEqual((self.owner.groups.current.group_id, self.owner.frame), ("other", 26))
        self.assertEqual(self.owner.mixer.metadata(), mix_before)
        self.observe_start()
        result = self.receipt(selected["seq"])
        self.assertEqual((result["event"], result["state"], result["group_id"]),
                         ("completed", "playing", "other"))
        self.assertTrue(result["stop_confirmed"])

    def test_source_finishing_after_natural_queue_end_never_restarts_output(self):
        calls = []

        def playback(_binary, _source, _members, _directory, **options):
            calls.append(options)
            options["on_started"]({"event": "started", "stream_id": 1, "epoch": 1,
                                   "frames": options["wav_frames"], "anchor_ns": 2_000_000_000,
                                   "members": [{"id": 1, "profile": "prepared"}]})

        self.make_owner(play=playback)
        self.send()
        self.send("play")
        self.owner.attempt_play()
        self.assertEqual((self.owner.state, self.owner.frame, self.owner.want_play),
                         ("ended", 1000, False))
        self.assertTrue(any(row["event"] == "queue_ended" for row in self.output.rows))
        self.importer.finish()
        self.owner.poll()
        self.assertEqual((self.receipt(1)["event"], self.receipt(1)["state"]),
                         ("completed", "ended"))
        self.assertEqual((self.owner.frame, self.owner.want_play, self.owner.queue.current_id),
                         (1000, False, 1))
        self.assertEqual(len(self.owner.tracks), 2)
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
