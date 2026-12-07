"""Retained songs replace a complete queue without allocating source inventory."""
from collections import deque
from dataclasses import replace
import json
from pathlib import Path
import signal
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
from cancellation import PlaybackCancelled
from session_queue import MAX_ENTRY_ID, MAX_REVISION, PlaybackQueue, QueueError
import test_session as fixture
from test_session_replace import ControlledReplacementImporter


class RetainedQueueTests(unittest.TestCase):
    def test_full_inventory_and_queue_are_replaced_in_one_revision_without_new_sources(self):
        queue = PlaybackQueue(32)
        before = queue.export_state()
        plan = queue.prepare_batch({"command": "replace", "tracks": (31, 0, 1, 31)})
        self.assertEqual(queue.export_state(), before)
        self.assertEqual(plan.imported_entries, (33, 34, 35, 36))
        queue.commit_batch(plan)
        self.assertEqual(queue.track_count, 32)
        self.assertEqual([(entry.entry, entry.track) for entry in queue.entries],
                         [(33, 31), (34, 0), (35, 1), (36, 31)])
        self.assertEqual((queue.current_id, queue.revision, queue.export_state()["next_entry"]), (33, 1, 37))
        restored = PlaybackQueue.restore_state(queue.export_state(), track_count=32)
        self.assertEqual(restored.export_state(), queue.export_state())

    def test_empty_queue_reuses_retained_sources_and_never_recycles_entry_ids(self):
        queue = PlaybackQueue(3)
        queue.commit(queue.prepare({"command": "clear_queue"}))
        queue.commit_batch(queue.prepare_batch({"command": "replace", "tracks": (2, 0, 2)}))
        self.assertEqual([(entry.entry, entry.track) for entry in queue.entries], [(4, 2), (5, 0), (6, 2)])
        queue.commit_batch(queue.prepare_batch({"command": "replace", "tracks": (2, 0, 2)}))
        self.assertEqual([entry.entry for entry in queue.entries], [7, 8, 9])
        self.assertEqual((queue.track_count, queue.revision), (3, 3))

    def test_invalid_capacity_and_exhausted_identity_refuse_before_any_mutation(self):
        cases = [({"tracks": ()}, "invalid_queue_track"),
                 ({"tracks": [0]}, "invalid_queue_track"),
                 ({"tracks": (True,)}, "invalid_queue_track"),
                 ({"tracks": (3,)}, "invalid_queue_track"),
                 ({"tracks": (0,) * 33}, "invalid_queue_track"),
                 ({"tracks": (0,), "after": 1}, "invalid_queue_command"),
                 ({"tracks": (0,), "seq": True}, "invalid_queue_command")]
        for fields, reason in cases:
            queue = PlaybackQueue(3)
            before = queue.export_state()
            with self.subTest(fields=fields), self.assertRaisesRegex(QueueError, reason):
                queue.prepare_batch({"command": "replace", **fields})
            self.assertEqual(queue.export_state(), before)
        for name, value, reason in (("_next_id", MAX_ENTRY_ID, "queue_entry_id_limit"),
                                    ("_revision", MAX_REVISION, "queue_revision_limit")):
            queue = PlaybackQueue(3)
            setattr(queue, name, value)
            before = queue.export_state()
            with self.subTest(counter=name), self.assertRaisesRegex(QueueError, reason):
                queue.prepare_batch({"command": "replace", "tracks": (0, 1)})
            self.assertEqual(queue.export_state(), before)

    def test_stale_foreign_and_forged_replacements_never_commit(self):
        queue = PlaybackQueue(3)
        plan = queue.prepare_batch({"command": "replace", "tracks": (2, 0, 2)})
        before = queue.export_state()
        forged = [replace(plan, changed=1), replace(plan, next_id=33),
                  replace(plan, _before_track_count=4), replace(plan, imported_entries=(4, 5, True)),
                  replace(plan, _command=(("command", "replace"), ("tracks", (True, 0, 2)))),
                  replace(plan, entries=tuple(reversed(plan.entries))),
                  PlaybackQueue(3).prepare_batch({"command": "replace", "tracks": (2, 0, 2)})]
        for wrong in forged:
            with self.subTest(wrong=wrong), self.assertRaises(QueueError):
                queue.commit_batch(wrong)
            self.assertEqual(queue.export_state(), before)
        queue.commit(queue.prepare({"command": "select", "entry": 2}))
        before = queue.export_state()
        with self.assertRaisesRegex(QueueError, "stale_queue_plan"):
            queue.commit_batch(plan)
        self.assertEqual(queue.export_state(), before)


class WaitingInput:
    def __init__(self):
        self.rows = deque()

    def read(self):
        return self.rows.popleft() if self.rows else None

    def wait(self):
        pass


class RetainedSelectionOwnerTests(unittest.TestCase):
    def make_owner(self, *, count=5, groups=None, importer=False):
        self.directory = Path("/private/retained-selection")
        self.input, self.output = WaitingInput(), fixture.Output()
        self.playback = fixture.Playback([])
        if groups is None:
            groups = [[0, 1], [2, 3], [4]] if count == 5 else [[index] for index in range(count)]
        tracks = tuple(session.Track(self.directory / f"source-{index:03}.wav", index * 13, 1000 + index)
                       for index in range(count))
        self.importer = ControlledReplacementImporter(self.directory) if importer else None
        self.owner = session.Session(Path("speaker"), self.directory, tracks,
                                     {"members": 1, "_programs": groups}, self.input, self.output,
                                     fixture.Signals(), play=self.playback, source_importer=self.importer)
        self.sequence = 0
        return self.owner

    def send(self, kind="replace_programs", *, active=None, **fields):
        self.sequence += 1
        command = {"seq": self.sequence, "command": kind, **fields}
        self.input.rows.append(command)
        self.owner.poll(active=self.owner.state in {"starting", "playing"} if active is None else active)
        return command, self.output.rows[-1]

    def receipt(self, command):
        return self.owner.results[command["seq"]]["response"]

    def observe_stop(self, *, confirmed=True):
        error = PlaybackCancelled(signal.SIGTERM)
        error.report = {"stop_confirmed": confirmed,
                        "resume_position": {"status": "unknown", "source_frame": None}}
        self.owner.stopped_attempt(error)

    def observe_start(self):
        self.owner.state, self.owner.want_play = "starting", False
        self.owner.started({"event": "started", "stream_id": 123, "epoch": 9,
                            "frames": self.owner.tracks[self.owner.track].frames,
                            "anchor_ns": 123456789, "members": [{"id": 1, "profile": "prepared"}]})

    def test_full_inventory_reorders_whole_songs_and_duplicates_without_source_changes(self):
        owner = self.make_owner(count=32, groups=[[0, 1], *[[index] for index in range(2, 32)]])
        sources, catalog = owner.tracks, owner.programs
        owner.frame = 111
        request, result = self.send(source_programs=[31, 1, 31], queue_revision=0)
        self.assertEqual((result["effect"], result["state"], result["frame"], result["stop_confirmed"]),
                         ("programs_replaced", "paused", 0, True))
        self.assertEqual(result["source_programs"], [31, 1, 31])
        self.assertEqual(result["enqueued_programs"], [33, 34, 36])
        self.assertEqual(result["enqueued_entries"], [33, 34, 35, 36])
        self.assertEqual([(entry.entry, entry.track) for entry in owner.queue.entries],
                         [(33, 30), (34, 0), (35, 1), (36, 30)])
        self.assertEqual(owner.queue.revision, 1)
        self.assertIs(owner.tracks, sources)
        self.assertIs(owner.programs, catalog)
        self.assertIsNone(owner.importer)
        self.assertFalse(owner.want_play)
        self.assertEqual([row["source_program"] for row in owner.program_page()["programs"]], [31, 1, 31])
        self.assertNotIn(str(self.directory), json.dumps(self.receipt(request)))

    def test_playing_selection_waits_for_stop_and_defaults_paused_even_with_unknown_cursor(self):
        owner = self.make_owner()
        owner.state, owner.frame = "playing", 123
        before = owner.queue.export_state()
        request, accepted = self.send(source_programs=[5, 1])
        self.assertEqual(accepted["event"], "accepted")
        self.assertEqual(owner.queue.export_state(), before)
        self.assertEqual(owner.transition, request)
        self.assertIsNotNone(owner.pending_queue)
        self.observe_stop()
        result = self.receipt(request)
        self.assertEqual((result["state"], result["track"], result["frame"]), ("paused", 4, 0))
        self.assertEqual(result["enqueued_entries"], [6, 7, 8])
        self.assertEqual(result["enqueued_programs"], [6, 7])
        self.assertFalse(owner.want_play)
        self.assertIsNone(owner.start_command)

    def test_play_waits_for_actual_start_and_reports_the_observed_queue_revision(self):
        owner = self.make_owner()
        request, _ = self.send(source_programs=[5, 1], play=True)
        self.assertEqual(self.receipt(request)["event"], "accepted")
        self.assertTrue(owner.want_play)
        owner.state, owner.want_play = "starting", False
        self.send("enqueue", track=4, active=True)
        self.assertEqual(owner.queue.revision, 2)
        self.observe_start()
        result = self.receipt(request)
        self.assertEqual((result["event"], result["state"], result["queue_revision"]),
                         ("completed", "playing", 2))
        self.assertEqual(result["enqueued_entries"], [6, 7, 8])
        self.assertIsNone(result["frame"])

    def test_unconfirmed_stop_preserves_old_queue_and_cannot_start_replacement(self):
        owner = self.make_owner()
        owner.state = "playing"
        before = owner.queue.export_state()
        request, _ = self.send(source_programs=[5, 1], play=True)
        self.observe_stop(confirmed=False)
        self.assertEqual(owner.queue.export_state(), before)
        self.assertTrue(owner.done)
        self.assertEqual((self.receipt(request)["reason"], self.receipt(request)["stop_confirmed"]),
                         ("stop_unconfirmed", False))
        self.assertIsNone(owner.start_command)

    def test_interruption_before_start_retains_the_selection_without_claiming_playback(self):
        for action in ("pause", "halt"):
            owner = self.make_owner()
            chosen, _ = self.send(source_programs=[5, 1], play=True)
            owner.state, owner.want_play = "starting", False
            interrupted, _ = self.send(action, active=True)
            self.observe_stop()
            with self.subTest(action=action):
                result = self.receipt(chosen)
                self.assertEqual((result["event"], result["outcome"], result["state"], result["stop_confirmed"]),
                                 ("completed", "interrupted", "paused", True))
                self.assertEqual(result["enqueued_entries"], [6, 7, 8])
                self.assertEqual(self.receipt(interrupted)["event"], "completed")
                self.assertEqual([entry.track for entry in owner.queue.entries], [4, 0, 1])
                self.assertIsNone(owner.start_command)
                self.assertFalse(owner.want_play)
                self.assertFalse(any(row["event"] == "started" for row in self.output.rows))

    def test_second_selection_cannot_replace_a_pending_start(self):
        owner = self.make_owner()
        chosen, _ = self.send(source_programs=[5, 1], play=True)
        before = owner.queue.export_state()
        owner.state, owner.want_play = "starting", False
        _, result = self.send(source_programs=[3], play=True, active=True)
        self.assertEqual((result["event"], result["reason"]), ("rejected", "start_pending"))
        self.assertEqual(owner.queue.export_state(), before)
        self.assertEqual(owner.start_command, chosen)
        self.assertIsNone(owner.transition)
        self.observe_start()
        self.assertEqual(self.receipt(chosen)["state"], "playing")

    def test_invalid_late_identity_capacity_and_policy_are_refused_before_stop(self):
        cases = [({}, "invalid_program_selection"),
                 ({"source_programs": []}, "invalid_program_selection"),
                 ({"source_programs": (1,)}, "invalid_program_selection"),
                 ({"source_programs": [1] * 33}, "invalid_program_selection"),
                 ({"source_programs": [1, 2]}, "unknown_source_program_id"),
                 ({"source_programs": [1, True]}, "invalid_source_program_id"),
                 ({"source_programs": [1] * 17}, "queue_full"),
                 ({"source_programs": [1], "play": 1}, "invalid_program_selection"),
                 ({"source_programs": [1], "queue_revision": 1}, "queue_revision_mismatch")]
        for fields, reason in cases:
            owner = self.make_owner()
            owner.state, owner.frame = "playing", 123
            before = owner.queue.export_state()
            with self.subTest(fields=fields):
                _, result = self.send(**fields)
                self.assertEqual((result["event"], result["reason"]), ("rejected", reason))
                self.assertEqual(owner.queue.export_state(), before)
                self.assertEqual((owner.state, owner.frame), ("playing", 123))
                self.assertIsNone(owner.transition)
                self.assertIsNone(owner.pending_queue)

    def test_retries_and_reconciliation_cannot_replace_a_newer_selection(self):
        owner = self.make_owner()
        original, first = self.send(source_programs=[5, 1])
        self.send(source_programs=[3], play=True)
        before = owner.queue.export_state()
        owner.state, owner.want_play = "starting", False
        self.input.rows.append(original)
        owner.poll(active=True)
        self.assertEqual(self.output.rows[-1], {**first, "replayed": True})
        self.assertEqual(owner.queue.export_state(), before)
        self.input.rows.append({**original, "source_programs": [3]})
        owner.poll(active=True)
        self.assertEqual(self.output.rows[-1]["reason"], "sequence_conflict")
        _, result = self.send("result", result_seq=original["seq"], active=True)
        self.assertEqual(result["result"]["enqueued_programs"], [6, 7])
        self.assertEqual(result["result"]["enqueued_entries"], [6, 7, 8])
        self.assertEqual(result["result"]["source_programs"], [5, 1])
        self.assertEqual(owner.queue.export_state(), before)

    def test_pending_append_waits_for_stop_then_appends_against_the_new_queue(self):
        owner = self.make_owner(importer=True)
        owner.state = "playing"
        append, _ = self.send("import_program", path="/private/new.wav")
        chosen, _ = self.send(source_programs=[5, 1])
        self.importer.finish()
        polls = self.importer.polls
        owner.service_import()
        self.assertEqual(self.importer.polls, polls)
        self.assertEqual(len(owner.tracks), 5)
        self.observe_stop()
        owner.service_import()
        self.assertEqual(self.receipt(chosen)["enqueued_entries"], [6, 7, 8])
        self.assertEqual(self.receipt(append)["event"], "completed")
        self.assertEqual([entry.track for entry in owner.queue.entries], [4, 0, 1, 5, 6])
        self.assertEqual((owner.queue.current_id, owner.frame, owner.state), (6, 0, "paused"))
        self.assertEqual(owner.queue.revision, 2)

    def test_pending_insert_cannot_publish_against_an_entry_removed_by_replacement(self):
        owner = self.make_owner(importer=True)
        owner.state = "playing"
        append, _ = self.send("import_program", path="/private/new.wav", after=4)
        self.send(source_programs=[5, 1])
        self.importer.finish()
        self.observe_stop()
        owner.service_import()
        self.assertEqual(self.receipt(append)["reason"], "unknown_queue_entry")
        self.assertEqual([entry.track for entry in owner.queue.entries], [4, 0, 1])
        self.assertEqual(len(owner.tracks), 5)

    def test_retained_selection_supersedes_an_older_background_replacement_even_if_it_finishes(self):
        owner = self.make_owner(importer=True)
        owner.state = "playing"
        old, _ = self.send("replace_program", path="/private/new.wav", play=True)
        chosen, _ = self.send(source_programs=[5, 1])
        self.assertEqual(self.receipt(old)["reason"], "source_replacement_superseded")
        self.assertEqual(self.importer.cancellations, [old["seq"]])
        self.importer.finish()
        self.observe_stop()
        before = owner.queue.export_state()
        owner.service_import()
        self.assertEqual(owner.queue.export_state(), before)
        self.assertEqual(len(owner.tracks), 5)
        self.assertEqual(self.receipt(chosen)["event"], "completed")
        self.assertFalse(owner.want_play)

    def test_empty_queue_keeps_source_identity_and_maximal_receipt_remains_bounded(self):
        owner = self.make_owner(count=32)
        self.send("clear_queue")
        owner.queue._next_id = MAX_ENTRY_ID - 31
        _, result = self.send(source_programs=list(range(32, 0, -1)))
        self.assertEqual((result["track"], result["state"], len(result["enqueued_entries"])), (31, "paused", 32))
        self.assertEqual(result["enqueued_entries"][-1], MAX_ENTRY_ID)
        self.assertLess(len(json.dumps(result).encode()), 4096)
        self.assertEqual(len(owner.tracks), 32)


if __name__ == "__main__":
    unittest.main()
