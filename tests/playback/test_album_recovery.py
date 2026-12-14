"""Album retry admission uses complete window retirement, never transport credit."""
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
from album import MAX_ALBUM_FRAMES, SEGMENT_FRAMES
from album_evidence import RunEvidence
from album_recovery import retryable_failure
from cancellation import PlaybackCancelled
from session_recovery import RecoveryBudget
from test_album_evidence import MEMBERS, report, started, tracks
from wave_source import WaveTransferError


def failure(frames=SEGMENT_FRAMES, prefix=256, *, error=None, **fields):
    error = WaveTransferError("private transport diagnostic", ()) if error is None else error
    kind = "process_failed" if isinstance(error, subprocess.SubprocessError) else "transport_failed"
    error.failure_report = {
        **report(prefix), "schema": "ffw.host-group-failure-stop.v1", "frames": frames,
        "phase": "playback", "failure_kind": kind, **fields,
    }
    return error


def eligible(error, retirement, *, remaining_frames=SEGMENT_FRAMES, **flags):
    return retryable_failure(
        error, retirement, remaining_frames=remaining_frames,
        **{"announced": True, "pending_intent": False, "pending_mix": False, **flags})


class AlbumRecoveryTests(unittest.TestCase):
    def stopped(self, error=None, *, frames=SEGMENT_FRAMES):
        error = failure(frames) if error is None else error
        evidence = RunEvidence(tracks(frames), MEMBERS)
        evidence.begin(0)
        evidence.started(0, started(frames))
        evidence.failed(0, error)
        return error, evidence.retirement()

    def test_transport_and_process_failures_with_exact_stop_can_retry(self):
        for error in (failure(), failure(error=subprocess.CalledProcessError(1, ["private-child"]))):
            with self.subTest(error=type(error).__name__):
                error, retirement = self.stopped(error)
                before = deepcopy((error.failure_report, retirement))
                self.assertTrue(eligible(error, retirement))
                self.assertEqual((error.failure_report, retirement), before)

    def test_resume_uses_whole_prefix_after_complete_predecessor(self):
        evidence = RunEvidence(tracks(SEGMENT_FRAMES, SEGMENT_FRAMES), MEMBERS)
        evidence.begin(0)
        evidence.started(0, started())
        evidence.complete(0)
        evidence.begin(1)
        evidence.started(1, started())
        error = failure(prefix=257)
        evidence.failed(1, error)
        retirement = evidence.retirement()
        self.assertEqual(retirement["source_frame"], SEGMENT_FRAMES + 257)
        # The album cursor exceeds one window. It is deliberately not compared
        # with the failing group's frame count or its transport credit.
        self.assertTrue(eligible(error, retirement, remaining_frames=2 * SEGMENT_FRAMES))

    def test_every_overlapping_window_must_stop_without_a_source_hole(self):
        for successor in (0, 1, None):
            with self.subTest(successor=successor):
                evidence = RunEvidence(tracks(SEGMENT_FRAMES, 1000), MEMBERS)
                for index, frames in enumerate((SEGMENT_FRAMES, 1000)):
                    evidence.begin(index)
                    evidence.started(index, started(frames))
                    evidence.credit(index, frames)
                error = failure(prefix=256)
                evidence.failed(0, error)
                evidence.failed(1, failure(frames=1000, prefix=successor))
                retirement = evidence.retirement()
                self.assertTrue(retirement["stop_confirmed"])
                self.assertEqual(eligible(error, retirement, remaining_frames=SEGMENT_FRAMES + 1000),
                                 successor == 0)
                if successor != 0:
                    self.assertIsNone(retirement["source_frame"])

    def test_missing_or_unclean_stop_and_divergent_positions_never_retry(self):
        for changes in ({"stop_confirmed": False}, {"cleanup_failed": True},
                        {"member_errors": {"19": "stop_deadline"}},
                        {"stopped_members": [19]},
                        {"resume_position": {"status": "unknown", "source_frame": None}}):
            with self.subTest(changes=changes):
                error, retirement = self.stopped(failure(**changes))
                self.assertFalse(eligible(error, retirement))
        error = failure()
        error.cleanup_failed = True
        error, retirement = self.stopped(error)
        self.assertFalse(eligible(error, retirement))

    def test_eof_unknown_cursor_prestart_or_pending_intent_cannot_restart(self):
        error, retirement = self.stopped()
        for cursor in (None, True, -1, SEGMENT_FRAMES, SEGMENT_FRAMES + 1):
            with self.subTest(cursor=cursor):
                self.assertFalse(eligible(error, {**retirement, "source_frame": cursor}))
        for flags in ({"announced": False}, {"announced": 1}, {"pending_intent": True},
                      {"pending_mix": True}, {"pending_mix": None}):
            with self.subTest(flags=flags):
                self.assertFalse(eligible(error, retirement, **flags))
        for reason in ("not_started", "position_unknown", "noncontiguous_source_prefix"):
            self.assertFalse(eligible(error, {**retirement, "reason": reason}))

    def test_only_direct_playback_transport_or_process_report_qualifies(self):
        _, retirement = self.stopped()
        for error in (ValueError("callback failed"), OSError("source unavailable"),
                      PlaybackCancelled(15)):
            with self.subTest(error=type(error).__name__):
                self.assertFalse(eligible(failure(error=error), retirement))
        for phase in ("preparing", "provisioning", "finishing", "exporting", "unknown"):
            self.assertFalse(eligible(failure(phase=phase), retirement))
        for kind in ("decoder_failed", "io_failed", "validation_failed", "process_failed", "unknown"):
            self.assertFalse(eligible(failure(failure_kind=kind), retirement))
        for field in ("report", "window_retirement"):
            error = failure()
            setattr(error, field, error.failure_report)
            del error.failure_report
            self.assertFalse(eligible(error, retirement))

    def test_invalid_report_bounds_and_cleanup_flags_are_not_truthy_proof(self):
        _, retirement = self.stopped()
        for fields in ({"schema": "wrong"}, {"stop_confirmed": 1}, {"cleanup_failed": 0},
                       {"frames": True}, {"frames": 0}, {"frames": SEGMENT_FRAMES + 1}):
            with self.subTest(fields=fields):
                self.assertFalse(eligible(failure(**fields), retirement))
        for remaining in (True, 0, -1, MAX_ALBUM_FRAMES + 1, "480000"):
            self.assertFalse(eligible(failure(), retirement, remaining_frames=remaining))
        self.assertFalse(eligible(failure(), {**retirement, "stop_confirmed": 1}))
        self.assertFalse(eligible(failure(), retirement, remaining_frames=1000))

    def test_shared_budget_is_opt_in_and_not_replenished_by_progress(self):
        error, retirement = self.stopped()
        self.assertTrue(eligible(error, retirement))
        selection = ("pinned-source", 256, "living", MEMBERS)
        self.assertFalse(RecoveryBudget().schedule(selection))
        now = [0.0]
        budget = RecoveryBudget(3, clock=lambda: now[0])
        for retry, delay in enumerate((250, 500, 1000), 1):
            selected = (selection[0], retry * 256, *selection[2:])
            self.assertTrue(budget.schedule(selected))
            self.assertEqual(budget.pending.delay_ms, delay)
            self.assertIsNone(budget.take())
            now[0] += delay / 1000
            self.assertEqual(budget.take().selection, selected)
        self.assertFalse(budget.schedule(selection))
        self.assertEqual(budget.metadata(), {"max_attempts": 3, "attempts": 3,
                                            "remaining_attempts": 0, "pending": None})

    def test_cancel_preserves_budget_and_cannot_dispatch_stale_selection(self):
        now = [0.0]
        budget = RecoveryBudget(1, clock=lambda: now[0])
        first = ("pinned-source", 256, "living", MEMBERS)
        self.assertTrue(budget.schedule(first))
        self.assertEqual(budget.cancel().selection, first)
        now[0] = 1.0
        self.assertIsNone(budget.take())
        self.assertEqual(budget.attempts, 0)
        second = ("pinned-source", 701, "living", (19, 900))
        self.assertTrue(budget.schedule(second))
        now[0] = 1.25
        self.assertEqual(budget.take().selection, second)


if __name__ == "__main__":
    unittest.main()
