"""Repeat follows committed logical occurrences and successful natural completion."""
from collections import deque
from pathlib import Path
import signal
import sys
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
from cancellation import PlaybackCancelled
from test_session import Output, Playback, Signals, command
import test_session_recovery as recovery
from test_session_replace import ControlledReplacementImporter


class WaitingInput:
    def __init__(self, rows=()):
        self.rows = deque(rows)

    def read(self):
        return self.rows.popleft() if self.rows else None

    def wait(self):
        pass


class RepeatOwnerTests(unittest.TestCase):
    def make_owner(self, *, groups=((0, 1), (2, 3)), frames=(1000, 500, 700, 300),
                   outcomes=None, play=None, restored=None):
        self.input, self.output = WaitingInput(), Output()
        self.playback = Playback(["complete"] * 20 if outcomes is None else outcomes)
        self.directory = Path("/private/repeat-session")
        tracks = tuple(session.Track(self.directory / f"source-{index:03}.wav", 37 + index, count)
                       for index, count in enumerate(frames))
        options = {"members": 1, "_programs": groups}
        if restored is not None:
            options["_restored_state"] = restored
        self.owner = session.Session(Path("speaker"), self.directory, tracks, options,
                                     self.input, self.output, Signals(), play=self.playback if play is None else play)
        self.sequence = 0
        return self.owner

    def send(self, kind, *, active=False, **fields):
        self.sequence += 1
        row = command(self.sequence, kind, **fields)
        self.input.rows.append(row)
        self.owner.poll(active=active)
        return row, self.output.rows[-1]

    def complete_attempt(self):
        self.assertTrue(self.owner.want_play)
        self.owner.attempt_play()

    def test_default_off_advances_once_through_the_existing_queue(self):
        owner = self.make_owner()
        self.assertEqual(owner.position()["repeat"], "off")
        self.send("play")
        for _ in range(4):
            self.complete_attempt()
        self.assertEqual([source.name for source, *_ in self.playback.calls],
                         [f"source-{index:03}.wav" for index in range(4)])
        self.assertEqual((owner.state, owner.frame, owner.want_play), ("ended", 300, False))
        ended = [row for row in self.output.rows if row["event"] == "queue_ended"]
        self.assertEqual(len(ended), 1)
        self.assertEqual(ended[0]["repeat"], "off")

    def test_program_repeat_traverses_all_segments_then_loops_only_that_occurrence(self):
        owner = self.make_owner()
        inventory, entries = owner.tracks, owner.queue.entries
        self.send("set_repeat", mode="program")
        self.assertEqual(owner.queue.revision, 0)
        self.send("play")
        for expected in (2, 1, 2, 1):
            self.complete_attempt()
            self.assertEqual((owner.queue.current_id, owner.frame), (expected, 0))
        self.assertEqual([row["track"] for row in self.output.rows if row["event"] == "track_completed"],
                         [0, 1, 0, 1])
        self.assertFalse(any(row["event"] == "queue_ended" for row in self.output.rows))
        self.assertEqual(owner.queue.entries, entries)
        self.assertIs(owner.tracks, inventory)
        self.assertEqual(owner.queue.revision, 4)

    def test_queue_repeat_wraps_only_after_the_final_entry_without_new_identities(self):
        owner = self.make_owner()
        before = owner.queue.export_state()
        self.send("set_repeat", mode="queue")
        self.assertEqual(owner.queue.export_state(), before)
        self.send("play")
        for expected in (2, 3, 4, 1, 2):
            self.complete_attempt()
            self.assertEqual(owner.queue.current_id, expected)
        after = owner.queue.export_state()
        self.assertEqual(after["entries"], before["entries"])
        self.assertEqual(after["next_entry"], before["next_entry"])
        self.assertEqual(owner.programs.export_state(), [[0, 1], [2, 3]])
        self.assertEqual(owner.queue.revision, 5)

    def test_single_entry_repeat_rewinds_without_changing_queue_revision(self):
        owner = self.make_owner(groups=((0,),), frames=(1000,))
        self.send("set_repeat", mode="program")
        self.send("play")
        for _ in range(3):
            self.complete_attempt()
            self.assertEqual((owner.queue.current_id, owner.frame, owner.queue.revision), (1, 0, 0))

    def test_program_repeat_obeys_removed_and_split_occurrences(self):
        owner = self.make_owner(groups=((0, 1, 2), (3,)))
        self.send("remove", entry=2)
        self.send("set_repeat", mode="program")
        self.send("play")
        self.complete_attempt()
        self.assertEqual(owner.queue.current_id, 1)
        self.assertEqual(owner.programs.current(owner.queue)["tracks"], [0])

        owner = self.make_owner(groups=((0, 1, 2), (3,)))
        self.send("move", entry=4, before=2)
        self.send("select", entry=2)
        self.send("set_repeat", mode="program")
        self.send("play")
        self.complete_attempt()
        self.assertEqual(owner.queue.current_id, 3)
        self.complete_attempt()
        self.assertEqual(owner.queue.current_id, 2)
        self.assertEqual(owner.programs.current(owner.queue)["entries"], [2, 3])

    def test_repeat_of_duplicate_program_stays_with_its_selected_queue_occurrence(self):
        owner = self.make_owner()
        self.send("enqueue_program", source_program=1)
        self.send("select_program", program=5)
        self.send("set_repeat", mode="program")
        self.send("play")
        self.complete_attempt()
        self.assertEqual(owner.queue.current_id, 6)
        self.complete_attempt()
        self.assertEqual((owner.queue.current_id, owner.position()["program"]), (5, 5))
        self.assertEqual([entry.entry for entry in owner.queue.entries], [1, 2, 3, 4, 5, 6])

    def test_live_policy_command_runs_in_actual_playback_checkpoint_without_a_transition(self):
        observations = []

        def play(_binary, _source, _members, _directory, **options):
            options["on_started"]({"event": "started", "stream_id": 1, "epoch": 1,
                                   "frames": options["wav_frames"], "anchor_ns": 123456789,
                                   "members": [{"id": 1, "profile": "prepared"}]})
            before = self.owner.queue.export_state()
            self.sequence += 1
            self.input.rows.append(command(self.sequence, "set_repeat", mode="program"))
            options["cancellation"].check()
            self.assertIsNone(self.owner.transition)
            self.assertEqual(self.owner.queue.export_state(), before)
            observations.append(dict(self.output.rows[-1]))
            return {"frames": options["wav_frames"]}

        owner = self.make_owner(groups=((0,),), frames=(1000,), play=play)
        self.send("play")
        self.complete_attempt()
        self.assertEqual(observations[0]["event"], "completed")
        self.assertEqual((observations[0]["effect"], observations[0]["repeat"], observations[0]["changed"]),
                         ("repeat_changed", "program", True))
        self.assertEqual(observations[0]["state"], "playing")
        self.assertIsNone(observations[0]["frame"])
        self.assertEqual((owner.frame, owner.want_play, owner.attempt), (0, True, 1))

    def test_policy_change_during_pending_start_keeps_the_existing_start_receipt(self):
        owner = self.make_owner()
        start, _ = self.send("play")
        owner.state = "starting"
        before = owner.queue.export_state()
        _command, completed = self.send("set_repeat", mode="queue", active=True)
        self.assertEqual(completed["effect"], "repeat_changed")
        self.assertEqual(owner.start_command, start)
        self.assertEqual(owner.queue.export_state(), before)
        self.assertIsNone(owner.transition)
        self.assertEqual(owner._result(start["seq"])["event"], "accepted")

    def test_empty_and_already_ended_queues_do_not_start_when_policy_changes(self):
        owner = self.make_owner(groups=(), frames=())
        _command, completed = self.send("set_repeat", mode="queue")
        self.assertEqual((completed["repeat"], completed["state"], completed["frame"]), ("queue", "paused", None))
        self.assertFalse(owner.want_play)
        self.assertFalse(self.playback.calls)
        self.assertEqual(owner.queue.revision, 0)

        owner = self.make_owner(groups=((0,),), frames=(1000,))
        self.send("play")
        self.complete_attempt()
        self.assertEqual(owner.state, "ended")
        self.send("set_repeat", mode="program")
        self.assertEqual((owner.state, owner.frame, owner.want_play, owner.attempt), ("ended", 1000, False, 1))
        self.send("play")
        self.assertFalse(owner.want_play)
        self.assertEqual(len(self.playback.calls), 1)

    def test_strict_modes_retries_and_result_reconciliation_preserve_original_outcomes(self):
        owner = self.make_owner()
        before = owner.queue.export_state()
        for mode in (None, True, 0, [], {}, "", "Program", "all"):
            with self.subTest(mode=mode):
                _command, result = self.send("set_repeat", mode=mode)
                self.assertEqual(result["reason"], "invalid_repeat_mode")
                self.assertEqual(owner.repeat, "off")
        self.assertEqual(self.send("set_repeat")[1]["reason"], "invalid_repeat_mode")
        self.assertEqual(self.send("set_repeat", mode="queue", extra=1)[1]["reason"], "invalid_command")
        original, completed = self.send("set_repeat", mode="program")
        self.assertTrue(completed["changed"])
        self.assertFalse(self.send("set_repeat", mode="program")[1]["changed"])
        self.send("set_repeat", mode="queue")
        self.input.rows.append(original)
        owner.poll()
        self.assertEqual(self.output.rows[-1], {**completed, "replayed": True})
        self.assertEqual(owner.repeat, "queue")
        self.input.rows.append({**original, "mode": "off"})
        owner.poll()
        self.assertEqual(self.output.rows[-1]["reason"], "sequence_conflict")
        queried = self.send("result", result_seq=original["seq"])[1]["result"]
        self.assertEqual((queried["repeat"], queried["effect"], queried["changed"]),
                         ("program", "repeat_changed", True))
        self.assertEqual(owner.queue.export_state(), before)
        self.assertEqual(owner.snapshot()["repeat"], "queue")

    def test_explicit_pause_halt_stop_and_end_seek_never_trigger_repeat(self):
        for kind, fields in (("pause", {}), ("halt", {}), ("stop", {}), ("clear_queue", {}),
                             ("seek", {"frame": 1000})):
            with self.subTest(command=kind):
                owner = self.make_owner(outcomes=[1000])
                self.send("set_repeat", mode="program")
                self.send("play")
                self.sequence += 1
                self.input.rows.append(command(self.sequence, kind, **fields))
                owner.attempt_play()
                self.assertFalse(owner.want_play)
                self.assertEqual(len(self.playback.calls), 1)
                self.assertFalse(any(row["event"] == "track_completed" for row in self.output.rows))
                self.assertEqual(owner.repeat, "program")

    def test_explicit_next_program_overrides_the_repeated_occurrence(self):
        owner = self.make_owner(outcomes=[900, "complete"])
        self.send("set_repeat", mode="program")
        self.send("play")
        self.sequence += 1
        self.input.rows.append(command(self.sequence, "next_program"))
        owner.attempt_play()
        self.assertEqual((owner.queue.current_id, owner.frame, owner.want_play), (3, 0, True))
        self.complete_attempt()
        self.assertEqual(owner.queue.current_id, 4)

    def test_recoverable_failure_and_unconfirmed_stop_never_loop_even_at_the_end(self):
        playback = recovery.Playback([{"error": OSError("source failed"), "report": recovery.proof(1000, prefix=1000)}])
        owner = self.make_owner(play=playback)
        self.send("set_repeat", mode="queue")
        self.send("play")
        owner.attempt_play()
        self.assertEqual((owner.state, owner.frame, owner.want_play), ("paused", 1000, False))
        self.assertEqual(owner.queue.current_id, 1)
        self.assertEqual(self.output.rows[-1]["repeat"], "queue")

        owner = self.make_owner(outcomes=["unconfirmed"])
        self.send("set_repeat", mode="program")
        self.send("play")
        self.sequence += 1
        self.input.rows.append(command(self.sequence, "pause"))
        owner.attempt_play()
        self.assertEqual((owner.state, owner.done, owner.want_play), ("failed", True, False))
        self.assertEqual(self.output.rows[-1]["repeat"], "program")
        self.assertEqual(len(self.playback.calls), 1)

    def test_pending_replacement_survives_policy_changes_before_and_after_its_stop_fence(self):
        owner = self.make_owner()
        owner.state = "playing"
        importer = ControlledReplacementImporter(self.directory)
        owner.importer = importer
        replacement, _ = self.send("replace_program", path="/private/replacement.wav", play=True, active=True)
        self.send("set_repeat", mode="program", active=True)
        self.assertEqual(importer.cancellations, [])
        self.assertEqual(owner.pending_import["seq"], replacement["seq"])
        importer.finish()
        self.assertTrue(owner.service_import())
        self.sequence += 1
        update = command(self.sequence, "set_repeat", mode="queue")
        self.input.rows.append(update)
        owner.poll(active=True)
        self.assertEqual(list(self.input.rows), [update])
        self.assertEqual(owner.transition["seq"], replacement["seq"])
        stopped = PlaybackCancelled(signal.SIGTERM)
        stopped.report = {"stop_confirmed": True, "resume_position": {"status": "exact", "source_frame": 0}}
        owner.stopped_attempt(stopped)
        state = owner.queue.export_state()
        owner.state = "starting"
        owner.poll(active=True)
        self.assertEqual(owner.repeat, "queue")
        self.assertEqual(owner.queue.export_state(), state)
        self.assertEqual(owner.start_command["seq"], replacement["seq"])
        self.assertTrue(owner.want_play)
        self.assertEqual(importer.cancellations, [])

    def test_checkpoint_producer_and_constructor_preserve_repeat_without_restoring_playback(self):
        owner = self.make_owner()
        self.send("set_repeat", mode="queue")
        owner.frame = 37
        self.send("stop")
        importer = SimpleNamespace(storage_state=lambda: {"source_bytes": 0, "canonical_bytes": 0})
        with mock.patch.object(session.session_checkpoint, "save_checkpoint", return_value="saved") as save:
            self.assertEqual(owner.save_stopped(importer), "saved")
        state = save.call_args.args[1]
        self.assertEqual(state["repeat"], "queue")
        self.assertEqual(self.output.rows[-1]["repeat"], "queue")
        for policy in (None, "off", "program", "queue"):
            restored = dict(state)
            if policy is None:
                restored.pop("repeat")
            else:
                restored["repeat"] = policy
            owner = self.make_owner(restored=restored)
            self.assertEqual(owner.repeat, "off" if policy is None else policy)
            self.assertEqual((owner.state, owner.frame, owner.want_play), ("paused", 37, False))
            self.assertEqual(owner.queue.export_state(), state["queue"])

    def test_repeat_retains_the_existing_256_attempt_hard_bound(self):
        owner = self.make_owner(groups=((0,),), frames=(1,), outcomes=["complete"] * session.MAX_ATTEMPTS)
        self.input.rows.extend([command(1, "set_repeat", mode="queue"), command(2, "play")])
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(self.playback.calls), 256)
        self.assertEqual(self.output.rows[-1]["reason"], "attempt_limit")
        self.assertEqual(self.output.rows[-1]["repeat"], "queue")


if __name__ == "__main__":
    unittest.main()
