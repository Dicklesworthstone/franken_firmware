"""Album recovery owns retry timing, command intent and every retiring worker.

The existing album fixture provides real frozen sources, source views, control
pipes, threads and RunEvidence. Only the receiver scheduler boundary is
substituted. Process/UDP coverage lives in test_album_recovery_process.py.
"""
from copy import deepcopy
from dataclasses import dataclass, field
from pathlib import Path
import sys
from threading import Event
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import album_session
from cancellation import PlaybackCancelled
from mix import SCHEMA as MIX_SCHEMA
from session_mix import SessionMix
import test_album_session as fixture
from wave_source import WaveTransferError


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value


@dataclass
class FailureRun(fixture.Run):
    fail: Event = field(default_factory=Event)


class _EitherEvent:
    """Let the fixture fail independently of the owner's user-cancel event."""

    def __init__(self, owner_stop, failure):
        self.owner_stop, self.failure = owner_stop, failure

    def wait(self, timeout):
        return (self.owner_stop.is_set() or self.failure.wait(timeout)
                or self.owner_stop.is_set())


class Playback(fixture.Playback):
    def __call__(self, binary, directory, tracks, members, signals, **options):
        run = self.runs[0]
        observed = SimpleNamespace(event=_EitherEvent(signals.event, run.fail))
        try:
            return super().__call__(binary, directory, tracks, members, observed, **options)
        except PlaybackCancelled as stopped:
            if not run.fail.is_set():
                raise
            # The shared fixture already supplied this STOP observation to the
            # real RunEvidence. Decorate the same observation as the ordinary
            # transport exception returned by a failed group scheduler.
            failure = WaveTransferError("fixture missing transport credit", ())
            failure.failure_report = {
                "schema": "ffw.host-group-failure-stop.v1",
                "failure_kind": "transport_failed", "phase": "playback", **stopped.report}
            raise failure from None


class AlbumRecoveryOwnerTests(unittest.TestCase):
    setUp = fixture.AlbumSessionTests.setUp
    cleanup_workers = fixture.AlbumSessionTests.cleanup_workers
    issue = fixture.AlbumSessionTests.issue
    pump = fixture.AlbumSessionTests.pump
    playing = fixture.AlbumSessionTests.playing
    result = fixture.AlbumSessionTests.result
    stop = fixture.AlbumSessionTests.stop

    def owner(self, maximum=1):
        directory = self.root / f"owner-{len(self.owners)}"
        directory.mkdir(mode=0o700)
        clock = Clock()
        mixer = SessionMix(fixture.MEMBERS, {"schema": MIX_SCHEMA})
        owner = album_session.AlbumSession(
            Path(sys.executable), directory, self.album, fixture.MEMBERS, None,
            mixer, fixture.Input(), fixture.Output(), fixture.Signals(),
            recover_attempts=maximum, clock=clock)
        self.owners.append(owner)
        return owner, clock

    def playback(self, *runs):
        self.runs.extend(runs)
        playback = Playback(runs)
        patcher = mock.patch.object(album_session.continuous, "schedule", side_effect=playback)
        patcher.start()
        self.addCleanup(patcher.stop)
        return playback

    def fail_attempt(self, owner, run):
        run.fail.set()
        self.pump(owner, lambda: owner.job is None)

    @staticmethod
    def events(owner, name):
        return [row for row in owner.events.rows if row["event"] == name]

    def test_exact_retry_waits_for_retirement_and_backoff_without_recompleting_play(self):
        first, second = FailureRun(257, delayed_stop=True), FailureRun(0)
        playback = self.playback(first, second)
        owner, clock = self.owner()
        self.playing(owner)
        old_thread = owner.job.thread
        first.fail.set()
        self.assertTrue(first.stopping.wait(1))
        owner.service_job()
        owner.service_recovery()
        self.assertTrue(old_thread.is_alive())
        self.assertIsNone(owner.recovery.pending)
        self.assertEqual(len(playback.calls), 1)
        first.release.set()
        self.pump(owner, lambda: owner.job is None)
        self.assertFalse(old_thread.is_alive())
        self.assertEqual((owner.state, owner.cursor, owner.failure_count, owner.exit_code),
                         ("paused", 257, 1, 1))
        history = deepcopy(owner.last_failure)
        self.assertEqual((owner.recovery.pending.retry, owner.recovery.pending.delay_ms), (1, 250))
        clock.value = 0.249
        owner.service_recovery()
        self.assertEqual(len(playback.calls), 1)
        clock.value = 0.25
        owner.service_recovery()
        self.pump(owner, lambda: owner.state == "playing")
        self.assertEqual(playback.calls[1]["pcm"], self.pcm[257 * 4:])
        self.assertFalse(playback.calls[1]["previous_alive"])
        self.assertEqual(tuple(track.frames for track in playback.calls[1]["tracks"]), (767, 1024, 352))
        self.assertEqual(sum(row["event"] == "completed" and row.get("seq") == 1
                             for row in owner.events.rows), 1)
        self.assertEqual(len(self.events(owner, "recovery_retry")), 1)
        self.assertEqual(owner.recovery.attempts, 1)
        self.assertEqual(owner.last_failure, history)
        self.stop(owner, 2)
        self.assertEqual((owner.failure_count, owner.exit_code), (1, 1))

    def test_incremental_progress_never_replenishes_lifetime_retry_budget(self):
        runs = [FailureRun(1) for _ in range(3)]
        playback = self.playback(*runs)
        owner, clock = self.owner(maximum=2)
        self.playing(owner)
        for index, run in enumerate(runs, 1):
            self.fail_attempt(owner, run)
            self.assertEqual((owner.cursor, owner.failure_count, owner.exit_code), (index, index, 1))
            if index < len(runs):
                self.assertEqual(owner.recovery.pending.delay_ms, (250, 500)[index - 1])
                clock.value += owner.recovery.pending.delay_ms / 1000
                owner.service_recovery()
                self.pump(owner, lambda: owner.state == "playing")
        self.assertIsNone(owner.recovery.pending)
        clock.value += 10
        owner.service_recovery()
        self.assertEqual((len(playback.calls), owner.attempt, owner.recovery.attempts), (3, 3, 2))
        self.assertEqual([row["retry"] for row in self.events(owner, "recovery_retry")], [1, 2])
        self.stop(owner, 2)

    def test_default_zero_budget_leaves_manual_recovery_available(self):
        run = FailureRun(256)
        self.playback(run)
        owner, clock = self.owner(maximum=0)
        self.playing(owner)
        self.fail_attempt(owner, run)
        clock.value = 10
        owner.service_recovery()
        self.assertIsNone(owner.recovery.pending)
        self.assertEqual(owner.attempt, 1)
        self.assertTrue(owner.position()["resume_available"])
        self.assertFalse(self.events(owner, "recovery_scheduled"))
        self.stop(owner, 2)

    def test_unknown_cursor_and_unconfirmed_stop_cannot_schedule_successor(self):
        for position in (None, "unconfirmed"):
            with self.subTest(position=position):
                run = FailureRun(position)
                playback = self.playback(run)
                owner, clock = self.owner(maximum=3)
                self.playing(owner)
                self.fail_attempt(owner, run)
                clock.value = 10
                owner.service_recovery()
                self.assertIsNone(owner.recovery.pending)
                self.assertFalse(self.events(owner, "recovery_scheduled"))
                self.assertEqual((len(playback.calls), owner.attempt), (1, 1))
                self.assertIsNone(owner.mixer.writer)
                if position is None:
                    self.assertEqual(owner.state, "paused")
                    self.assertIsNone(owner.cursor)
                    self.assertFalse(owner.position()["resume_available"])
                    self.stop(owner, 2)
                else:
                    self.assertEqual((owner.state, owner.done, owner.exit_code), ("failed", True, 1))

    def test_unapplied_mute_blocks_retry_even_after_pending_command_is_rejected(self):
        run = FailureRun(256)
        self.playback(run)
        owner, clock = self.owner(maximum=3)
        self.playing(owner)
        self.issue(owner, 2, "mix", ramp_frames=32, master={"muted": True})
        self.assertEqual(self.result(owner, 2)["event"], "accepted")
        self.assertTrue(owner.mixer.pending)
        self.fail_attempt(owner, run)
        self.assertEqual((self.result(owner, 2)["event"], self.result(owner, 2)["reason"]),
                         ("rejected", "mix_not_applied"))
        self.assertFalse(owner.mixer.pending)
        self.assertEqual((owner.cursor, owner.exit_code), (256, 1))
        clock.value = 10
        owner.service_recovery()
        self.assertIsNone(owner.recovery.pending)
        self.assertFalse(self.events(owner, "recovery_scheduled"))
        self.assertEqual(owner.attempt, 1)
        self.stop(owner, 3)

    def test_queries_invalid_and_replayed_commands_preserve_retry_and_paused_mix_updates(self):
        first, second = FailureRun(256), FailureRun(0)
        playback = self.playback(first, second)
        owner, clock = self.owner()
        self.playing(owner)
        self.fail_attempt(owner, first)
        pending = owner.recovery.pending
        self.assertIsNotNone(pending)
        self.issue(owner, 1, "play")
        self.assertTrue(owner.events.rows[-1]["replayed"])
        self.assertIs(owner.recovery.pending, pending)
        self.issue(owner, 2, "seek_queue", frame=self.album.frames + 1)
        self.assertEqual(self.result(owner, 2)["event"], "rejected")
        self.assertIs(owner.recovery.pending, pending)
        for sequence, kind in ((3, "status"), (4, "programs")):
            self.issue(owner, sequence, kind)
            self.assertEqual(self.result(owner, sequence)["event"], "completed")
            self.assertIs(owner.recovery.pending, pending)
        self.issue(owner, 5, "mix", ramp_frames=32, master={"muted": True})
        self.assertEqual(self.result(owner, 5)["effect"], "stored_for_next_start")
        self.assertIs(owner.recovery.pending, pending)
        clock.value = 0.25
        owner.service_recovery()
        self.pump(owner, lambda: owner.state == "playing")
        self.assertTrue(playback.calls[1]["mix"]["master"]["muted"])
        self.assertFalse(self.events(owner, "recovery_cancelled"))
        self.stop(owner, 6)

    def test_due_retry_cannot_overtake_queued_status_then_pause(self):
        first = FailureRun(256)
        self.playback(first)
        owner, clock = self.owner()
        self.playing(owner)
        self.fail_attempt(owner, first)
        clock.value = 1
        owner.commands.rows.extend([
            {"seq": 2, "command": "status"},
            {"seq": 3, "command": "pause"},
            {"seq": 4, "command": "stop"}])
        self.assertEqual(owner.run(), 1)
        self.assertEqual((owner.attempt, owner.recovery.attempts), (1, 0))
        self.assertIsNone(owner.recovery.pending)
        self.assertFalse(self.events(owner, "recovery_retry"))
        cancelled = self.events(owner, "recovery_cancelled")
        self.assertEqual([(row.get("seq"), row["reason"]) for row in cancelled],
                         [(3, "playback_command")])
        self.assertEqual(self.result(owner, 3)["queue_frame"], 256)

    def test_dispatch_rechecks_settled_cursor_and_membership_identity(self):
        for field, value in (("cursor", 257), ("members", (1,))):
            with self.subTest(field=field):
                run = FailureRun(256)
                self.playback(run)
                owner, clock = self.owner()
                self.playing(owner)
                self.fail_attempt(owner, run)
                setattr(owner, field, value)
                clock.value = 1
                owner.service_recovery()
                self.assertIsNone(owner.recovery.pending)
                self.assertEqual((owner.attempt, owner.recovery.attempts), (1, 0))
                self.assertEqual(self.events(owner, "recovery_cancelled")[-1]["reason"],
                                 "selection_changed")
                self.assertFalse(self.events(owner, "recovery_retry"))
                self.stop(owner, 2)

    def test_pending_pause_during_failed_worker_retirement_prevents_retry(self):
        run = FailureRun(256, delayed_stop=True)
        self.playback(run)
        owner, clock = self.owner()
        self.playing(owner)
        run.fail.set()
        self.assertTrue(run.stopping.wait(1))
        self.issue(owner, 2, "pause")
        self.assertEqual(self.result(owner, 2)["event"], "accepted")
        run.release.set()
        self.pump(owner, lambda: owner.job is None)
        self.assertEqual(self.result(owner, 2)["event"], "completed")
        self.assertEqual((owner.state, owner.cursor), ("paused", 256))
        self.assertEqual((owner.failure_count, owner.exit_code), (1, 1))
        self.assertEqual(owner.last_failure, {"reason": "playback_failed", "attempt": 1})
        clock.value = 10
        owner.service_recovery()
        self.assertIsNone(owner.recovery.pending)
        self.assertFalse(self.events(owner, "recovery_scheduled"))
        self.assertEqual(owner.attempt, 1)
        self.stop(owner, 3)

    def test_genuine_failure_during_signal_stop_preserves_failure_and_signal_exit(self):
        for exit_code in (130, 143):
            with self.subTest(exit_code=exit_code):
                run = FailureRun(256, delayed_stop=True)
                self.playback(run)
                owner, _clock = self.owner()
                self.playing(owner)
                run.fail.set()
                self.assertTrue(run.stopping.wait(1))
                owner.exit_code = exit_code
                owner._stop_owner({"command": "signal"})
                run.release.set()
                self.pump(owner, lambda: owner.done)
                self.assertEqual((owner.state, owner.cursor, owner.failure_count, owner.exit_code),
                                 ("stopped", 256, 1, exit_code))
                self.assertEqual(owner.last_failure, {"reason": "playback_failed", "attempt": 1})
                self.assertTrue(owner.output_stop_confirmed)
                self.assertIsNone(owner.job)
                self.assertIsNone(owner.recovery.pending)
                self.assertFalse(self.events(owner, "recovery_scheduled"))

    def test_transport_failure_without_observed_start_never_retries(self):
        def fail_before_start(_binary, _directory, tracks, _members, _signals, **options):
            error = WaveTransferError("fixture startup transport failure", ())
            error.failure_report = {
                "schema": "ffw.host-group-failure-stop.v1",
                "failure_kind": "transport_failed", "phase": "playback",
                "frames": tracks[0].frames, "stop_confirmed": True,
                "started_members": [], "stopped_members": [], "completed_members": [],
                "member_errors": {}, "sender": {"state": "not_started"},
                "resume_position": {"status": "exact", "source_frame": 0}}
            options["attempt"].begin(0)
            options["attempt"].failed(0, error)
            raise error

        owner, clock = self.owner(maximum=3)
        with mock.patch.object(album_session.continuous, "schedule", side_effect=fail_before_start):
            self.issue(owner, 1, "play")
            self.pump(owner, lambda: owner.job is None)
        self.assertEqual(self.result(owner, 1)["event"], "rejected")
        self.assertEqual((owner.state, owner.cursor, owner.failure_count, owner.exit_code),
                         ("paused", 0, 1, 1))
        self.assertFalse(self.events(owner, "started"))
        clock.value = 10
        owner.service_recovery()
        self.assertIsNone(owner.recovery.pending)
        self.assertFalse(self.events(owner, "recovery_scheduled"))
        self.assertEqual(owner.attempt, 1)
        self.stop(owner, 2)


    def test_retry_setup_failure_stays_paused_without_another_automatic_attempt(self):
        first = FailureRun(256)
        playback = self.playback(first)
        owner, clock = self.owner(maximum=3)
        self.playing(owner)
        self.fail_attempt(owner, first)
        # Exclusive setup must preserve previous artifacts and leave no owned
        # worker or control pipe behind when the automatic start cannot enter.
        blocked = owner.directory / "mix-0002.json"
        blocked.write_text("existing evidence")
        clock.value = 0.25
        owner.service_recovery()
        self.assertEqual((owner.state, owner.cursor, owner.attempt, owner.failure_count,
                          owner.exit_code, owner.recovery.attempts),
                         ("paused", 256, 2, 2, 1, 1))
        self.assertEqual(owner.last_failure, {"reason": "album_start_unavailable", "attempt": 2})
        self.assertIsNone(owner.job)
        self.assertIsNone(owner.mix_context)
        self.assertIsNone(owner.mixer.reader)
        self.assertIsNone(owner.mixer.writer)
        self.assertIsNone(owner.recovery.pending)
        self.assertEqual(blocked.read_text(), "existing evidence")
        clock.value = 10
        owner.service_recovery()
        self.assertEqual((owner.attempt, len(playback.calls)), (2, 1))
        self.stop(owner, 2)


if __name__ == "__main__":
    unittest.main()
