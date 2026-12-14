"""Admission for automatic album recovery after every worker has retired.

The owner retains its failure history and uses the shared RecoveryBudget for
timing, lifetime limits and cancellation. This predicate cannot establish STOP
or a resume cursor: both must come from the complete RunEvidence retirement.
"""
import subprocess

from album import MAX_ALBUM_FRAMES, SEGMENT_FRAMES
from wave_source import WaveTransferError


def retryable_failure(error, retirement, *, remaining_frames, announced,
                      pending_intent, pending_mix):
    """Admit only a stopped transient failure of already started playback.

    Call after joining the scheduler, with the intent and mix flags captured
    before rejecting pending commands. ``remaining_frames`` covers the entire
    attempted album suffix, not merely the failing window. The owner's retry
    selection must bind its immutable source, exact absolute cursor and group,
    and be rechecked before taking the budget's pending retry.

    Only the original group transport/process exception and its direct failure
    report qualify. A cancellation, source/clock/callback/assembly validation
    error, or a separate retirement report cannot authorize another START.
    """
    if (announced is not True or pending_intent is not False or pending_mix is not False
            or type(remaining_frames) is not int
            or not 1 <= remaining_frames <= MAX_ALBUM_FRAMES
            or type(retirement) is not dict
            or retirement.get("stop_confirmed") is not True
            or retirement.get("reason") != "clean_prepared_prefix"):
        return False
    cursor = retirement.get("source_frame")
    if type(cursor) is not int or not 0 <= cursor < remaining_frames:
        return False

    kind = ("transport_failed" if isinstance(error, WaveTransferError) else
            "process_failed" if isinstance(error, subprocess.SubprocessError) else None)
    report = getattr(error, "failure_report", None)
    if (kind is None or type(report) is not dict
            or report.get("schema") != "ffw.host-group-failure-stop.v1"
            or report.get("failure_kind") != kind or report.get("phase") != "playback"
            or report.get("stop_confirmed") is not True
            or report.get("cleanup_failed", False) is not False
            or getattr(error, "cleanup_failed", False) is not False):
        return False
    frames = report.get("frames")
    return type(frames) is int and 1 <= frames <= min(SEGMENT_FRAMES, remaining_frames)
