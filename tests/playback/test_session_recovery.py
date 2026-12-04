"""Ordinary attempt failures retain control only after independent STOP proof.

Owner tests inject terminal observations and verify command/state semantics. The
process case exercises the real group supervisor and scripted receiver peers;
neither layer qualifies native decoding or physical output.
"""
from collections import deque
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import group
import session
import test_failure_stop as process_fixture
import test_session as fixtures
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
from session_groups import SessionGroupError
from session_mix import SessionMixError
from session_queue import QueueError
from test_session_results import terminal


command = fixtures.command


def proof(frames, *, prefix=256, **fields):
    return {"schema": "ffw.host-group-failure-stop.v1", "stop_confirmed": True,
            "frames": frames, "phase": "playback", "failure_kind": "transport_failed",
            "resume_position": {"status": "exact" if type(prefix) is int else "unknown",
                                "source_frame": prefix}, **fields}


class Playback:
    """Reproduce the group boundary, including decorated callback failures."""
    def __init__(self, steps):
        self.steps = deque(steps)
        self.calls, self.order = [], []

    def __call__(self, binary, source, members, directory, **options):
        self.calls.append(options)
        self.order.append("start")
        step = self.steps.popleft()
        report = step.get("report", proof(options["wav_frames"]))
        try:
            if step.get("started", True):
                options["on_started"]({"event": "started", "stream_id": len(self.calls),
                                       "epoch": 1, "frames": options["wav_frames"],
                                       "anchor_ns": 123456789,
                                       "members": [{"id": 19, "profile": "prepared"}]})
            if "hook" in step:
                step["hook"](options)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            error.failure_report = report
            self.order.append("observed_stop")
            raise
        if "error" in step:
            error = step["error"]
            if report is not None:
                error.failure_report = report
            self.order.append("observed_stop")
            raise error
        self.order.append("complete")
        return {"frames": options["wav_frames"]}


class SessionRecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.owners = 0

    def owner(self, commands, steps, *, options=None, output=None, signals=None):
        self.owners += 1
        directory = self.directory / f"owner-{self.owners}"
        directory.mkdir()
        output = fixtures.Output() if output is None else output
        playback = Playback(steps)
        owner = session.Session(
            Path("speaker"), directory, (session.Track(Path("source.wav"), 37, 1000),),
            {} if options is None else options, fixtures.Input(commands), output,
            fixtures.Signals() if signals is None else signals, play=playback)
        return owner, output, playback

    @staticmethod
    def failures(rows):
        return [row for row in rows if row["event"] == "playback_failed"]

    def test_confirmed_attempt_failure_keeps_commands_available_without_auto_restart(self):
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "status"), command(3, "stop")],
            [{"error": OSError("private source pathname must not appear")}])
        self.assertEqual(owner.run(), 1)
        self.assertEqual(playback.order, ["start", "observed_stop"])
        recovered = self.failures(output.rows)
        self.assertEqual(len(recovered), 1)
        self.assertTrue(recovered[0]["recoverable"])
        self.assertTrue(recovered[0]["stop_confirmed"])
        self.assertEqual((recovered[0]["state"], recovered[0]["frame"]), ("paused", 256))
        status = terminal(output.rows, 2)[-1]
        self.assertEqual(status["failure_count"], 1)
        self.assertEqual(status["state"], "paused")
        self.assertTrue(status["resume_available"])
        self.assertNotIn("private source", json.dumps(output.rows))
        self.assertTrue(terminal(output.rows, 3)[-1]["stop_confirmed"])

    def test_explicit_resume_uses_exact_prefix_but_completed_retry_keeps_failure_exit(self):
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume"), command(3, "status"), command(4, "stop")],
            [{"error": ValueError("transport failed")}, {}])
        self.assertEqual(owner.run(), 1)
        self.assertEqual([(row["wav_start_frame"], row["wav_frames"]) for row in playback.calls],
                         [(37, 1000), (293, 744)])
        self.assertEqual(playback.order, ["start", "observed_stop", "start", "complete"])
        self.assertEqual(terminal(output.rows, 2)[-1]["state"], "playing")
        self.assertEqual(terminal(output.rows, 3)[-1]["failure_count"], 1)
        self.assertEqual(sum(row["event"] == "queue_ended" for row in output.rows), 1)

    def test_unknown_or_invalid_prefix_requires_explicit_seek_before_play(self):
        positions = ({"status": "unknown", "source_frame": None},
                     {"status": "exact", "source_frame": -1},
                     {"status": "exact", "source_frame": 1001},
                     {"status": "exact", "source_frame": True}, [], None)
        for position in positions:
            with self.subTest(position=position):
                owner, output, playback = self.owner(
                    [command(1, "play"), command(2, "resume"), command(3, "seek", frame=700),
                     command(4, "play"), command(5, "stop")],
                    [{"error": ValueError("source incomplete"),
                      "report": proof(1000, resume_position=position)}, {}])
                self.assertEqual(owner.run(), 1)
                self.assertIsNone(self.failures(output.rows)[0]["frame"])
                self.assertEqual(terminal(output.rows, 2)[-1]["reason"], "resume_position_unknown")
                self.assertEqual(playback.calls[1]["wav_start_frame"], 737)

    def test_exact_prefix_is_relative_to_the_current_attempt(self):
        owner, output, playback = self.owner(
            [command(1, "seek", frame=200), command(2, "play"), command(3, "resume"), command(4, "stop")],
            [{"error": ValueError("source incomplete"), "report": proof(800, prefix=77)}, {}])
        self.assertEqual(owner.run(), 1)
        self.assertEqual(self.failures(output.rows)[0]["frame"], 277)
        self.assertEqual([(row["wav_start_frame"], row["wav_frames"]) for row in playback.calls],
                         [(237, 800), (314, 723)])

    def test_unconfirmed_missing_wrong_or_cleanup_failed_proof_remains_fatal(self):
        reports = [None, {}, proof(1000, stop_confirmed=False), proof(1000, stop_confirmed=1),
                   proof(1000, schema="ffw.host-group-cancellation.v1"), proof(999), proof(True),
                   proof(1000, cleanup_failed=True), proof(1000, cleanup_failed="false")]
        for report in reports:
            with self.subTest(report=report):
                owner, output, playback = self.owner(
                    [command(1, "play"), command(2, "resume"), command(3, "stop")],
                    [{"error": ValueError("failed attempt"), "report": report}])
                self.assertEqual(owner.run(), 1)
                self.assertEqual(len(playback.calls), 1)
                self.assertFalse(self.failures(output.rows))
                self.assertEqual(output.rows[-1]["event"], "failed")

    def test_error_cleanup_failure_cannot_be_overridden_by_its_report(self):
        error = OSError("cleanup failed")
        error.cleanup_failed = True
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume")], [{"error": error}])
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertFalse(self.failures(output.rows))

    def test_typed_controller_errors_never_recover_even_with_stop_proof(self):
        for error in (session.SessionError("controller_failed"), SessionGroupError("group_failed"),
                      SessionMixError("mix_failed"), QueueError("queue_failed")):
            with self.subTest(error=type(error).__name__):
                owner, output, playback = self.owner(
                    [command(1, "play"), command(2, "resume")], [{"error": error}])
                self.assertEqual(owner.run(), 1)
                self.assertFalse(self.failures(output.rows))
                self.assertEqual(len(playback.calls), 1)

    def test_start_callback_exception_stays_fatal_despite_confirmed_group_cleanup(self):
        class BrokenObserver(fixtures.Output):
            def emit(self, row):
                if row["event"] == "started":
                    raise ValueError("observer failed")
                super().emit(row)

        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume")], [{}], output=BrokenObserver())
        self.assertEqual(owner.run(), 1)
        self.assertFalse(self.failures(output.rows))
        self.assertEqual(len(playback.calls), 1)

    def test_control_checkpoint_exception_stays_fatal_despite_confirmed_cleanup(self):
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume")],
            [{"hook": lambda options: options["cancellation"].check()}])
        original = owner.commands.read
        calls = 0

        def read():
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("controller input unavailable")
            return original()

        owner.commands.read = read
        self.assertEqual(owner.run(), 1)
        self.assertFalse(self.failures(output.rows))
        self.assertEqual(len(playback.calls), 1)

    def test_mix_callback_exception_stays_fatal_despite_confirmed_cleanup(self):
        options = {"_live_mix": {"members": (19,), "plan": {"schema": MIX_SCHEMA}}}
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume")],
            [{"hook": lambda options: options["on_mix_applied"]({"seq": 8})}], options=options)

        def failed_observer(_observation):
            raise OSError("mix observer failed")

        owner.mix_applied = failed_observer
        self.assertEqual(owner.run(), 1)
        self.assertFalse(self.failures(output.rows))
        self.assertEqual(len(playback.calls), 1)

    def test_pending_start_is_rejected_and_retries_cannot_restart_the_failed_attempt(self):
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "result", result_seq=1),
             command(1, "play"), command(3, "stop")],
            [{"error": ValueError("admission failed"), "started": False,
              "report": proof(1000, prefix=0)}])
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        result = terminal(output.rows, 2)[-1]["result"]
        self.assertEqual((result["event"], result["reason"]), ("rejected", "playback_failed"))
        self.assertTrue(terminal(output.rows, 1)[-1]["replayed"])
        self.assertIsNone(owner.start_command)

    def test_pending_mix_is_rejected_after_pipe_cleanup_and_does_not_change_intent(self):
        options = {"_live_mix": {"members": (19,), "plan": {"schema": MIX_SCHEMA}}}
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "mix", ramp_frames=32, master={"gain_percent": 25}),
             command(3, "status"), command(4, "stop")],
            [{"hook": lambda options: options["cancellation"].check(),
              "error": ValueError("transport failed")}], options=options)
        self.assertEqual(owner.run(), 1)
        self.assertEqual(terminal(output.rows, 2)[-1]["reason"], "mix_not_applied")
        self.assertEqual(terminal(output.rows, 3)[-1]["mix"]["master"]["gain_percent"], 100)
        self.assertIsNone(owner.mixer.reader)
        self.assertIsNone(owner.mixer.writer)
        self.assertEqual(owner.mixer.pending, {})
        self.assertEqual(len(playback.calls), 1)

    def test_recovery_preserves_queue_and_inventory_and_clears_uncommitted_transition(self):
        owner = None

        def pending(_options):
            # A terminal source error wins over an accepted but uncommitted
            # selection. Recovery must not apply it or silently restart.
            owner.poll(active=True)

        owner, output, playback = self.owner(
            [command(1, "enqueue", track=0, after=1), command(2, "play"),
             command(3, "select", entry=2), command(4, "status"), command(5, "stop")],
            [{"hook": pending, "error": ValueError("transport failed")}])
        original_tracks = owner.tracks
        self.assertEqual(owner.run(), 1)
        self.assertIs(owner.tracks, original_tracks)
        self.assertEqual([row["entry"] for row in owner.queue.metadata()["entries"]], [1, 2])
        self.assertEqual(owner.queue.current_id, 1)
        self.assertEqual(terminal(output.rows, 3)[-1]["reason"], "playback_failed")
        self.assertIsNone(owner.transition)
        self.assertIsNone(owner.pending_queue)
        self.assertIsNone(owner.pending_group)
        self.assertFalse(owner.want_play)
        self.assertEqual(len(playback.calls), 1)

    def test_mix_context_cleanup_error_is_fatal_after_an_otherwise_recoverable_failure(self):
        options = {"_live_mix": {"members": (19,), "plan": {"schema": MIX_SCHEMA}}}
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume")],
            [{"error": ValueError("source failed")}], options=options)

        @contextmanager
        def context(*_args):
            try:
                yield {}
            finally:
                error = OSError("mix cleanup failed")
                error.failure_report = proof(1000)
                raise error

        owner.mixer.attempt = context
        self.assertEqual(owner.run(), 1)
        self.assertEqual(len(playback.calls), 1)
        self.assertFalse(self.failures(output.rows))

    def test_snapshot_failure_before_play_is_never_recoverable(self):
        owner, output, playback = self.owner(
            [command(1, "play"), command(2, "resume")], [])
        owner.snapshots = ((self.directory / "missing-snapshot", "0" * 64, 1000),)
        self.assertEqual(owner.run(), 1)
        self.assertFalse(playback.calls)
        self.assertFalse(self.failures(output.rows))
        self.assertEqual(output.rows[-1]["reason"], "snapshot_unavailable")

    def test_signal_exit_after_recovery_remains_the_signal_exit_code(self):
        output = fixtures.Output()

        class Signals:
            def check(inner):
                if any(row["event"] == "playback_failed" for row in output.rows):
                    raise PlaybackCancelled(signal.SIGTERM)

        owner, output, playback = self.owner(
            [command(1, "play")], [{"error": OSError("source failed")}],
            output=output, signals=Signals())
        self.assertEqual(owner.run(), 143)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(output.rows[-1]["reason"], "SIGTERM")


class SessionRecoveryProcessTests(unittest.TestCase):
    setUp = process_fixture.FailureStopTests.setUp

    def test_real_group_stop_restores_command_handling_after_source_io_failure(self):
        tracks, options = session.prepare(
            self.root / "session", (session.Track(self.wave, 0, 257),), members=2)
        output = fixtures.Output()

        class RecoveryCommands(fixtures.Input):
            def read(inner):
                if inner.rows and inner.rows[0]["seq"] != 1 and not any(
                        row["event"] == "playback_failed" for row in output.rows):
                    return None
                return super().read()

        owner = session.Session(self.binary, self.root / "session", tracks, options,
                                RecoveryCommands([command(1, "play"), command(2, "status"), command(3, "stop")]),
                                output, fixtures.Signals())
        with mock.patch.object(group, "publish", side_effect=OSError("synthetic private source failure")):
            self.assertEqual(owner.run(), 1)
        directory = self.root / "session" / "attempt-0001"
        report = json.loads((directory / "failure-stop.json").read_text())
        self.assertTrue(report["stop_confirmed"])
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertEqual(report["resume_position"]["source_frame"], 0)
        self.assertFalse((directory / "audio").exists())
        for member in (1, 2):
            self.assertEqual((directory / f"member-{member}.commands").read_text().splitlines(),
                             ["KEY", "START", "STOP"])
        for path in directory.glob("*.pid"):
            with self.assertRaises(ProcessLookupError):
                os.kill(int(path.read_text()), 0)
        self.assertEqual(terminal(output.rows, 2)[-1]["state"], "paused")
        self.assertEqual(terminal(output.rows, 2)[-1]["frame"], 0)
        self.assertTrue(terminal(output.rows, 3)[-1]["stop_confirmed"])
        self.assertEqual(sum(row["event"] == "playback_failed" for row in output.rows), 1)


if __name__ == "__main__":
    unittest.main()

