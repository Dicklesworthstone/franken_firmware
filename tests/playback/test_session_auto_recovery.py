"""Bound automatic continuation to observed STOP, exact position and user intent."""
from collections import deque
import json
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import test_session as fixtures
import test_session_recovery as recovery_fixture
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
from session_groups import SessionGroups
from session_imports import SourceImportError
from session_recovery import RecoveryBudget, RecoveryError

command = fixtures.command
proof = recovery_fixture.proof


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value


class Commands:
    def __init__(self, clock, rows):
        self.clock, self.rows, self.waits = clock, deque(rows), 0

    def read(self):
        return self.rows.popleft() if self.rows else None

    def wait(self):
        self.waits += 1
        if self.waits > 100:
            raise AssertionError("owner failed to make bounded progress")
        self.clock.value += 0.05


class Events(fixtures.Output):
    def __init__(self):
        super().__init__()
        self.hook = lambda row: None

    def emit(self, row):
        super().emit(row)
        self.hook(row)


class AutomaticRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = 0

    def owner(self, steps, *, maximum=1, count=1, options=None, signals=None):
        self.serial += 1
        directory = self.root / str(self.serial)
        directory.mkdir()
        clock = Clock()
        commands, events = Commands(clock, [command(1, "play")]), Events()
        playback = recovery_fixture.Playback(steps)
        owner = session.Session(
            Path("speaker"), directory,
            tuple(session.Track(Path(f"source-{i}.wav"), 37, 1000) for i in range(count)),
            {"_recover_attempts": maximum, **(options or {})}, commands, events,
            fixtures.Signals() if signals is None else signals, play=playback, clock=clock)
        return owner, events, playback, commands, clock

    @staticmethod
    def failure(*, frames=1000, prefix=256, **fields):
        return {"error": ValueError("transport failure"), "report": proof(frames, prefix=prefix, **fields)}

    @staticmethod
    def rows(events, event):
        return [row for row in events.rows if row["event"] == event]

    def finish_at_end(self, events, commands, *, sequence=2):
        events.hook = lambda row: commands.rows.append(command(sequence, "stop")) \
            if row["event"] == "queue_ended" else None

    def test_exact_observed_failure_retries_only_remaining_frames_without_command_completion(self):
        owner, events, playback, commands, clock = self.owner([self.failure(), {}])
        self.finish_at_end(events, commands)
        self.assertEqual(owner.run(), 1)
        self.assertEqual([(row["wav_start_frame"], row["wav_frames"]) for row in playback.calls],
                         [(37, 1000), (293, 744)])
        self.assertEqual(playback.order, ["start", "observed_stop", "start", "complete"])
        self.assertEqual([row["delay_ms"] for row in self.rows(events, "recovery_scheduled")], [250])
        self.assertGreaterEqual(clock.value, 0.25)
        self.assertEqual([row["seq"] for row in self.rows(events, "started")], [1, None])
        self.assertEqual(len([row for row in events.rows if row["event"] == "completed" and row["seq"] == 1]), 1)
        self.assertEqual(owner.snapshot()["recovery"], {
            "max_attempts": 1, "attempts": 1, "remaining_attempts": 0, "pending": None})
        self.assertEqual(owner.failure_count, 1)

    def test_all_three_retries_have_bounded_backoff_despite_incremental_progress(self):
        owner, events, playback, commands, clock = self.owner(
            [self.failure(frames=1000 - n, prefix=1) for n in range(4)], maximum=3)
        events.hook = lambda row: commands.rows.append(command(2, "stop")) \
            if row["event"] == "playback_failed" and row["failure_count"] == 4 else None
        self.assertEqual(owner.run(), 1)
        self.assertEqual([row["delay_ms"] for row in self.rows(events, "recovery_scheduled")], [250, 500, 1000])
        self.assertEqual([row["retry"] for row in self.rows(events, "recovery_retry")], [1, 2, 3])
        self.assertEqual((len(playback.calls), owner.frame, owner.failure_count), (4, 4, 4))
        self.assertGreaterEqual(clock.value, 1.75)

    def test_success_and_explicit_replay_do_not_replenish_lifetime_budget(self):
        owner, events, playback, commands, _ = self.owner([self.failure(), {}, self.failure()])

        def react(row):
            if row["event"] == "queue_ended":
                commands.rows.extend([command(2, "seek", frame=0), command(3, "play")])
            elif row["event"] == "playback_failed" and row["failure_count"] == 2:
                commands.rows.extend([command(4, "status"), command(5, "stop")])

        events.hook = react
        self.assertEqual(owner.run(), 1)
        self.assertEqual((len(playback.calls), owner.recovery.attempts), (3, 1))
        self.assertEqual(len(self.rows(events, "recovery_scheduled")), 1)
        status = next(row for row in events.rows if row.get("seq") == 4 and row["event"] == "completed")
        self.assertEqual((status["state"], status["recovery"]["remaining_attempts"]), ("paused", 0))

    def test_default_zero_preserves_manual_recovery(self):
        owner, events, playback, commands, _ = self.owner([self.failure()], maximum=0)
        events.hook = lambda row: commands.rows.append(command(2, "stop")) \
            if row["event"] == "playback_failed" else None
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertFalse(self.rows(events, "recovery_scheduled"))

    def test_only_started_playback_transport_or_process_failures_can_retry(self):
        cases = [self.failure(phase=phase) for phase in ("preparing", "provisioning", "finishing", "exporting")]
        cases += [self.failure(failure_kind=kind) for kind in
                  ("decoder_failed", "io_failed", "validation_failed", "unknown")]
        cases += [self.failure(prefix=None), self.failure(prefix=1000),
                  {**self.failure(prefix=0), "started": False}]
        for step in cases:
            with self.subTest(step=step):
                owner, events, playback, commands, _ = self.owner([step])
                events.hook = lambda row: commands.rows.append(command(2, "stop")) \
                    if row["event"] == "playback_failed" else None
                self.assertEqual(owner.run(), 1)
                self.assertEqual(len(playback.calls), 1)
                self.assertFalse(self.rows(events, "recovery_scheduled"))
        owner, events, playback, commands, _ = self.owner([self.failure(failure_kind="process_failed"), {}])
        self.finish_at_end(events, commands)
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 2)

    def test_unconfirmed_or_unclean_stop_is_terminal_even_when_enabled(self):
        for fields in ({"stop_confirmed": False}, {"cleanup_failed": True}, {"schema": "wrong"}):
            with self.subTest(fields=fields):
                owner, events, playback, _, _ = self.owner([self.failure(**fields)], maximum=3)
                self.assertEqual(owner.run(), 1)
                self.assertEqual(len(playback.calls), 1)
                self.assertEqual(events.rows[-1]["event"], "failed")
                self.assertFalse(self.rows(events, "recovery_scheduled"))

    def test_already_admitted_pause_prevents_scheduling_after_failure(self):
        def pause(options):
            owner = options["cancellation"].owner
            owner.commands.rows.append(command(2, "pause"))
            owner.poll(active=True)

        owner, events, playback, commands, _ = self.owner([{**self.failure(), "hook": pause}])
        events.hook = lambda row: commands.rows.append(command(3, "stop")) \
            if row["event"] == "playback_failed" else None
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertFalse(self.rows(events, "recovery_scheduled"))

    def test_admitted_playback_and_queue_choices_cancel_scheduled_recovery(self):
        choices = [command(2, "pause"), command(2, "halt"), command(2, "stop"),
                   command(2, "seek", frame=700), command(2, "next"),
                   command(2, "seek_queue", frame=1100), command(2, "select", entry=2),
                   command(2, "next_program"), command(2, "select_program", program=2),
                   command(2, "seek_program", program=1, frame=500), command(2, "clear_queue"),
                   command(2, "remove", entry=1), command(2, "move", entry=2, before=1),
                   command(2, "enqueue", track=0), command(2, "enqueue_program", source_program=1),
                   command(2, "remove_program", program=1),
                   command(2, "replace_programs", source_programs=[2])]
        for choice in choices:
            with self.subTest(command=choice["command"]):
                owner, events, playback, commands, _ = self.owner([self.failure()], count=2)
                events.hook = lambda row: commands.rows.extend([choice, command(3, "stop")]) \
                    if row["event"] == "recovery_scheduled" else None
                self.assertEqual(owner.run(), 1)
                self.assertEqual(len(playback.calls), 1)
                cancelled = self.rows(events, "recovery_cancelled")
                self.assertEqual([(row["seq"], row["reason"]) for row in cancelled], [(2, "playback_command")])
                self.assertEqual(owner.recovery.attempts, 0)

    def test_explicit_resume_cancels_timer_and_uses_normal_command_observation(self):
        owner, events, playback, commands, _ = self.owner([self.failure(), {}])

        def react(row):
            if row["event"] == "recovery_scheduled":
                commands.rows.append(command(2, "resume"))
            elif row["event"] == "queue_ended":
                commands.rows.append(command(3, "stop"))

        events.hook = react
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 2)
        self.assertEqual([row["seq"] for row in self.rows(events, "started")], [1, 2])
        self.assertFalse(self.rows(events, "recovery_retry"))
        self.assertEqual(owner.recovery.attempts, 0)

    def test_replayed_and_rejected_commands_preserve_pending_recovery(self):
        owner, events, playback, commands, _ = self.owner([self.failure(), {}])

        def react(row):
            if row["event"] == "recovery_scheduled":
                commands.rows.extend([command(1, "play"), command(2, "seek", frame=1001), command(3, "status")])
            elif row["event"] == "queue_ended":
                commands.rows.append(command(4, "stop"))

        events.hook = react
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 2)
        self.assertFalse(self.rows(events, "recovery_cancelled"))
        self.assertTrue(any(row.get("seq") == 1 and row.get("replayed") for row in events.rows))
        self.assertTrue(any(row.get("seq") == 2 and row.get("reason") == "invalid_seek_frame" for row in events.rows))

    def test_due_retry_cannot_overtake_pause_behind_status_in_command_fifo(self):
        owner, events, playback, commands, clock = self.owner([self.failure()])

        def react(row):
            if row["event"] == "recovery_scheduled":
                clock.value = 10.0
                commands.rows.extend([command(2, "status"), command(3, "pause"), command(4, "stop")])

        events.hook = react
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(self.rows(events, "recovery_cancelled")[0]["seq"], 3)
        self.assertFalse(self.rows(events, "recovery_retry"))

    def test_new_source_replacement_cancels_only_after_worker_admission(self):
        class Importer:
            asynchronous = True

            def __init__(self, refused):
                self.refused, self.submitted = refused, []

            def submit(self, record, profiles, **limits):
                if self.refused:
                    raise SourceImportError("source_import_busy")
                self.submitted.append((record, profiles, limits))

            def poll(self):
                return None

        for refused in (False, True):
            for kind in ("replace_program", "replace_playlist"):
                with self.subTest(refused=refused, command=kind):
                    owner, events, playback, commands, _ = self.owner(
                        [self.failure(), *([{}] if refused else [])], options={"members": 1})
                    owner.importer = importer = Importer(refused)

                    def react(row):
                        if row["event"] == "recovery_scheduled":
                            commands.rows.append(command(2, kind, path="/unavailable/replacement.wav"))
                        elif row["event"] == "recovery_cancelled" or row["event"] == "queue_ended":
                            commands.rows.append(command(3, "stop"))

                    events.hook = react
                    self.assertEqual(owner.run(), 1)
                    self.assertEqual(len(playback.calls), 2 if refused else 1)
                    self.assertEqual(len(importer.submitted), 0 if refused else 1)
                    self.assertEqual(len(self.rows(events, "recovery_cancelled")), 0 if refused else 1)
                    self.assertEqual(owner.recovery.attempts, 1 if refused else 0)

    def test_mix_and_repeat_remain_responsive_without_cancelling_recovery(self):
        owner, events, playback, commands, _ = self.owner(
            [self.failure(), {}], options={"_live_mix": {"members": (19,), "plan": {"schema": MIX_SCHEMA}}})

        def react(row):
            if row["event"] == "recovery_scheduled":
                commands.rows.extend([command(2, "mix", ramp_frames=32, master={"gain_percent": 41}),
                                      command(3, "set_repeat", mode="off"), command(4, "status")])
            elif row["event"] == "queue_ended":
                commands.rows.append(command(5, "stop"))

        events.hook = react
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 2)
        self.assertFalse(self.rows(events, "recovery_cancelled"))
        status = next(row for row in events.rows if row.get("seq") == 4 and row["event"] == "completed")
        self.assertEqual(status["mix"]["master"]["gain_percent"], 41)
        self.assertEqual(status["recovery"]["pending"], {"retry": 1, "delay_ms": 250})
        plan = json.loads(Path(playback.calls[1]["mix_path"]).read_text())
        self.assertEqual(plan["master"]["gain_percent"], 41)

    def test_pending_mute_prevents_retry_but_observed_mute_is_preserved_on_retry(self):
        for applied in (False, True):
            with self.subTest(applied=applied):
                def request_mute(options):
                    owner = options["cancellation"].owner
                    owner.commands.rows.append(command(2, "mix", ramp_frames=32,
                                                       master={"muted": True, "gain_percent": 25}))
                    owner.poll(active=True)
                    self.assertIn(2, owner.mixer.pending)
                    if applied:
                        options["on_mix_applied"]({**owner.mixer.pending[2], "seq": 2, "at_frame": 64})

                owner, events, playback, commands, _ = self.owner(
                    [{**self.failure(), "hook": request_mute}, *([{}] if applied else [])],
                    options={"_live_mix": {"members": (19,), "plan": {"schema": MIX_SCHEMA}}})

                def react(row):
                    if row["event"] == "queue_ended" or not applied and row["event"] == "playback_failed":
                        commands.rows.append(command(3, "stop"))

                events.hook = react
                self.assertEqual(owner.run(), 1)
                self.assertEqual(len(playback.calls), 2 if applied else 1)
                self.assertEqual(len(self.rows(events, "recovery_retry")), int(applied))
                self.assertEqual(owner.mixer.metadata()["master"]["muted"], applied)
                self.assertEqual(owner.mixer.metadata()["master"]["gain_percent"], 25 if applied else 100)
                if applied:
                    plan = json.loads(Path(playback.calls[1]["mix_path"]).read_text())
                    self.assertTrue(plan["master"]["muted"])
                    self.assertEqual(plan["master"]["gain_percent"], 25)
                else:
                    refused = next(row for row in events.rows if row.get("seq") == 2 and row["event"] == "rejected")
                    self.assertEqual(refused["reason"], "mix_not_applied")
                    self.assertEqual(owner.mixer.pending, {})

    def test_group_change_cancels_and_revalidates_against_same_owner(self):
        catalog = self.root / "rooms.json"
        catalog.write_text(json.dumps({"schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 19, "label": "Room", "profile": "prepared"}],
            "groups": [{"id": name, "label": name, "rooms": [19]} for name in ("first", "second")]}))
        groups = SessionGroups(catalog, (1000,))
        groups.commit(groups.prepare("first"))
        owner, events, playback, commands, _ = self.owner(
            [self.failure()], options={"_groups": groups, "group_id": "first"})
        events.hook = lambda row: commands.rows.extend([command(2, "group", group_id="second"), command(3, "stop")]) \
            if row["event"] == "recovery_scheduled" else None
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(owner.groups.current.group_id, "second")
        self.assertEqual(self.rows(events, "recovery_cancelled")[0]["seq"], 2)

    def test_eof_and_signal_cancel_without_successor(self):
        for use_signal in (False, True):
            with self.subTest(signal=use_signal):
                owner, events, playback, commands, _ = self.owner([self.failure()])

                def react(row):
                    if row["event"] == "recovery_scheduled":
                        if use_signal:
                            owner.signals.check = lambda: (_ for _ in ()).throw(PlaybackCancelled(signal.SIGTERM))
                        else:
                            commands.rows.append(session.EOF)

                events.hook = react
                self.assertEqual(owner.run(), 143 if use_signal else 1)
                self.assertEqual(len(playback.calls), 1)
                self.assertTrue(owner.output_stop_confirmed)
                self.assertIsNone(owner.recovery.pending)
                self.assertFalse(self.rows(events, "recovery_retry"))

    def test_changed_private_selection_is_fenced_before_dispatch(self):
        owner, events, playback, commands, clock = self.owner([self.failure()])

        def react(row):
            if row["event"] == "recovery_scheduled":
                owner.frame += 1
                clock.value = 10.0
            elif row["event"] == "recovery_cancelled":
                commands.rows.append(command(2, "stop"))

        events.hook = react
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(self.rows(events, "recovery_cancelled")[0]["reason"], "selection_changed")


class RecoveryConfigurationTests(unittest.TestCase):
    def test_bound_rejects_non_integer_and_outside_values(self):
        for value in (None, True, False, -1, 4, 1.0, "1", [], {}):
            with self.subTest(value=value), self.assertRaisesRegex(RecoveryError, "invalid_recover_attempts"):
                RecoveryBudget(value)
        for value in range(4):
            self.assertEqual(RecoveryBudget(value).metadata()["remaining_attempts"], value)

    def test_invalid_clock_never_dispatches(self):
        clock = Clock()
        budget = RecoveryBudget(1, clock=clock)
        budget.schedule((1, 0, 256))
        for value in (-1, float("nan"), float("inf"), True):
            with self.subTest(value=value):
                clock.value = value
                with self.assertRaisesRegex(RecoveryError, "invalid_recovery_clock"):
                    budget.take()
                self.assertEqual(budget.attempts, 0)

    def test_cli_option_reaches_owner_and_is_explicit_for_each_restore(self):
        parser = session.argument_parser()
        args = parser.parse_args(["--binary", sys.executable, "--empty", "--output-dir", "unused",
                                  "--recover-attempts", "3"])
        with patch.object(session, "prepare", return_value=((), {})):
            tracks, options = session.prepare_arguments(args)
        self.assertEqual((tracks, options), ((), {"_recover_attempts": 3}))
        args.recover_attempts = True
        with patch.object(session, "prepare") as prepare, self.assertRaisesRegex(session.SessionError, "invalid_recover_attempts"):
            session.prepare_arguments(args)
        prepare.assert_not_called()
        state = {"tracks": [], "selection": {"members": 1, "profiles": ["prepared"], "group_id": None,
                                                "catalog": None}, "storage": {"source_bytes": 0, "canonical_bytes": 0}}
        for enabled in (False, True):
            args = parser.parse_args(["--binary", sys.executable, "--restore-session", "old", "--output-dir", "new",
                                      *(["--recover-attempts", "2"] if enabled else [])])
            with patch.object(session.session_checkpoint, "restore_checkpoint", return_value=state):
                _, options = session.prepare_arguments(args)
            self.assertEqual(options.get("_recover_attempts", 0), 2 if enabled else 0)


if __name__ == "__main__":
    unittest.main()
