"""Cleanup provenance survives failed diagnostic writes without real processes.

The STOP observation is injected independently of mocked process retirement.
These checks qualify the host owner's failure gate, not physical output.
"""
from contextlib import ExitStack
from pathlib import Path
import os
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import group
import run_loopback
import session
import test_session as fixtures
from cancellation import PlaybackCancelled


class RecoveryCleanupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.runs = 0

    def exercise(self, primary, *, failure=None):
        self.runs += 1
        directory = self.directory / str(self.runs)
        directory.mkdir()
        # No subprocess, descriptor, signal or wait reaches the operating system.
        process = mock.Mock(pid=65001)
        if failure == "wait":
            process.wait.side_effect = OSError("injected wait failure")
        supervisor = object.__new__(run_loopback.Children)
        supervisor.artifacts = directory
        supervisor.selector = mock.Mock()
        if failure == "selector":
            supervisor.selector.close.side_effect = OSError("injected selector close failure")
        supervisor.status = mock.Mock(return_value=SimpleNamespace(si_code=os.CLD_EXITED, si_status=0))
        supervisor.children = [{"name": "receiver", "process": process, "pgid": process.pid,
                                "events": [], "bytes": 0, "raw_stdout": bytearray(),
                                "stderr": bytearray()}]
        control = group._RunControl(None)
        control.directory, control.frames, control.anchor_ns = directory, 1000, 123456789
        stop = {"stop_confirmed": True, "started_members": [], "stopped_members": [],
                "completed_members": [], "unstarted_members": [], "member_positions": {},
                "member_errors": {}, "resume_position": {"status": "exact", "source_frame": 0}}
        write_text = Path.write_text
        marker_attempts = []

        def write(path, data, *args, **kwargs):
            if primary is not None and failure in {"retirement", "wait"}:
                # Failed process retirement is remembered before any diagnostic
                # write can itself fail or replace durable evidence.
                self.assertIs(getattr(primary, "cleanup_failed", False), True)
            if path.name == "cleanup-errors.json":
                marker_attempts.append(path)
                raise OSError("injected cleanup marker write failure")
            return write_text(path, data, *args, **kwargs)

        caught = None
        with ExitStack() as patches:
            patches.enter_context(mock.patch.object(group, "Children", return_value=supervisor))
            patches.enter_context(mock.patch.object(group, "stop_group", return_value=stop))
            signal_group = patches.enter_context(mock.patch.object(run_loopback.os, "killpg"))
            if failure == "retirement":
                signal_group.side_effect = OSError("injected group retirement failure")
            patches.enter_context(mock.patch.object(run_loopback.os, "kill"))
            patches.enter_context(mock.patch.object(run_loopback.os, "read", return_value=b""))
            patches.enter_context(mock.patch.object(Path, "write_text", new=write))
            try:
                with control.children(directory):
                    if primary is not None:
                        raise primary
            except BaseException as error:
                caught = error
        supervisor.selector.close.assert_called_once_with()
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close.assert_called_once_with()
        self.assertEqual(len(marker_attempts), int(failure is not None))
        self.assertFalse((directory / "cleanup-errors.json").exists())
        return caught, control

    def owner(self):
        return session.Session(Path("speaker"), self.directory,
                               (session.Track(Path("source.wav"), 0, 1000),), {},
                               fixtures.Input([]), fixtures.Output(), fixtures.Signals())

    def test_failed_cleanup_preserves_primary_and_blocks_recovery_without_marker(self):
        for failure in ("retirement", "wait", "selector"):
            with self.subTest(failure=failure):
                primary = ValueError("ordinary transport failure")
                caught, _control = self.exercise(primary, failure=failure)
                self.assertIs(caught, primary)
                self.assertIs(caught.cleanup_failed, True)
                self.assertIs(caught.failure_report["cleanup_failed"], True)
                self.assertIs(caught.failure_report["stop_confirmed"], False)
                owner = self.owner()
                before = owner.position()
                self.assertFalse(owner.recover_attempt(caught, session._AttemptControl(owner)))
                self.assertEqual(owner.position(), before)
                self.assertEqual(owner.failure_count, 0)
                self.assertFalse(owner.events.rows)

    def test_clean_retirement_allows_independently_stopped_failure_to_recover(self):
        primary = ValueError("ordinary transport failure")
        caught, _control = self.exercise(primary)
        self.assertIs(caught, primary)
        self.assertFalse(getattr(caught, "cleanup_failed", False))
        self.assertIs(caught.failure_report["stop_confirmed"], True)
        self.assertNotIn("cleanup_failed", caught.failure_report)
        owner = self.owner()
        self.assertTrue(owner.recover_attempt(caught, session._AttemptControl(owner)))
        self.assertEqual((owner.state, owner.frame, owner.failure_count), ("paused", 0, 1))
        self.assertFalse(owner.want_play)

    def test_cleanup_failure_without_primary_raises_flagged_error_without_marker(self):
        for failure in ("retirement", "wait", "selector"):
            with self.subTest(failure=failure):
                caught, _control = self.exercise(None, failure=failure)
                self.assertIsInstance(caught, run_loopback.OracleError)
                self.assertIs(caught.cleanup_failed, True)
                self.assertFalse(hasattr(caught, "failure_report"))
                owner = self.owner()
                self.assertFalse(owner.recover_attempt(caught, session._AttemptControl(owner)))
                self.assertFalse(owner.events.rows)

    def test_cancellation_preserves_primary_and_withdraws_stop_proof_without_marker(self):
        for failure in ("wait", "selector"):
            with self.subTest(failure=failure):
                primary = PlaybackCancelled(signal.SIGTERM)
                caught, control = self.exercise(primary, failure=failure)
                self.assertIs(caught, primary)
                self.assertIs(caught.cleanup_failed, True)
                control.record_cancellation(caught)
                self.assertIs(caught.report["cleanup_failed"], True)
                self.assertIs(caught.report["stop_confirmed"], False)


if __name__ == "__main__":
    unittest.main()
