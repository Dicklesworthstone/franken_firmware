"""The attachable owner shares admission and preserves observed failure outcomes."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import signal
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
import session_server
import test_session as fixtures
from cancellation import PlaybackCancelled
from session_imports import SourceImportError


class Signals:
    def __enter__(self):
        return self

    def __exit__(self, *_arguments):
        return False

    def check(self):
        pass

    def suspend(self):
        pass


class OwnerInspectionTests(unittest.TestCase):
    def test_inspection_is_path_free_detached_and_does_not_consume_commands(self):
        owner = session.Session(Path("speaker"), Path("output"),
                                (session.Track(Path("/private/source.wav"), 37, 1000),), {},
                                fixtures.Input([]), fixtures.Output(), fixtures.Signals())
        owner.state, owner.frame, owner.attempt = "playing", 256, 1
        owner.failure_count = 1
        owner.last_failure = {"attempt": 1, "failure_kind": "io_failed", "phase": "playback"}
        observed = owner.snapshot()
        self.assertIsNone(observed["frame"])
        self.assertFalse(observed["resume_available"])
        self.assertEqual(observed["sources"], 1)
        self.assertNotIn("/private/", json.dumps(observed))
        observed["queue"]["entries"][0]["track"] = 99
        observed["last_failure"]["phase"] = "invented"
        for _ in range(2000):
            current = owner.snapshot()
        self.assertEqual(current["queue"]["entries"], [{"entry": 1, "track": 0}])
        self.assertEqual(current["last_failure"]["phase"], "playback")
        self.assertEqual((owner.sequence, owner.command_count, owner.attempt), (0, 0, 1))
        self.assertEqual(owner.results, {})


class ServiceLifecycleTests(unittest.TestCase):
    def invoke(self, prepare, control, owner, worker=None):
        output, errors = io.StringIO(), io.StringIO()
        worker = mock.Mock() if worker is None else worker
        with mock.patch.object(session_server, "Cancellation", Signals), \
             mock.patch.object(session, "prepare_arguments", prepare), \
             mock.patch.object(session_server, "SourceImportWorker", worker), \
             mock.patch.object(session_server, "SocketControl", control), \
             mock.patch.object(session, "Session", owner), \
             redirect_stdout(output), redirect_stderr(errors):
            code = session_server.main(["--binary", "speaker", "--input", "source.wav",
                                        "--output-dir", "session-output"])
        return code, output.getvalue(), errors.getvalue()

    def test_failed_source_admission_never_exposes_a_control_listener(self):
        prepare = mock.Mock(side_effect=session.SessionError("invalid_queue"))
        control, owner = mock.Mock(), mock.Mock()
        code, output, errors = self.invoke(prepare, control, owner)
        self.assertEqual(code, 1)
        self.assertEqual(output, "")
        self.assertIn("invalid_queue", errors)
        control.assert_not_called()
        owner.assert_not_called()

    def test_signalled_admission_does_not_create_a_listener(self):
        prepare = mock.Mock(side_effect=PlaybackCancelled(signal.SIGTERM))
        control, owner = mock.Mock(), mock.Mock()
        code, output, errors = self.invoke(prepare, control, owner)
        self.assertEqual(code, 143)
        self.assertEqual((output, errors), ("", ""))
        control.assert_not_called()
        owner.assert_not_called()

    def test_owner_controls_both_ports_and_a_failed_final_drain_cannot_return_success(self):
        tracks = (session.Track(Path("source.wav"), 0, 1000),)
        prepare = mock.Mock(return_value=(tracks, {"_import_options": {}}))
        port = mock.Mock(incarnation="12" * 16)
        port.drain.side_effect = OSError("injected socket failure")
        control = mock.Mock(return_value=port)
        state = mock.Mock()
        state.run.return_value = 0
        owner = mock.Mock(return_value=state)
        code, output, errors = self.invoke(prepare, control, owner)
        self.assertEqual(code, 1)
        self.assertIs(owner.call_args.args[4], port)
        self.assertIs(owner.call_args.args[5], port)
        ready = json.loads(output)
        self.assertEqual((ready["event"], ready["session"]), ("service_ready", "12" * 16))
        self.assertIn("input_or_control_failed", errors)
        state.run.assert_called_once_with()
        port.close.assert_called_once_with()

    def test_preparer_must_be_ready_before_listener_or_owner_exists(self):
        tracks = (session.Track(Path("source.wav"), 0, 1000),)
        prepare = mock.Mock(return_value=(tracks, {"_import_options": {}}))
        worker = mock.Mock(side_effect=SourceImportError("source_import_start_timeout"))
        control, owner = mock.Mock(), mock.Mock()
        code, output, errors = self.invoke(prepare, control, owner, worker)
        self.assertEqual((code, output), (1, ""))
        self.assertIn("source_import_start_timeout", errors)
        control.assert_not_called()
        owner.assert_not_called()

    def test_worker_cleanup_follows_owner_and_cannot_be_reported_as_success(self):
        tracks = (session.Track(Path("source.wav"), 0, 1000),)
        prepare = mock.Mock(return_value=(tracks, {"_import_options": {"source_bytes": 4044}}))
        port, state, preparer = mock.Mock(incarnation="12" * 16), mock.Mock(), mock.Mock()
        order = []
        state.run.side_effect = lambda: order.append("owner_stopped") or 0
        def uncertain_cleanup():
            order.append("preparer_cleanup")
            raise SourceImportError("source_import_cleanup_failed")
        preparer.close.side_effect = uncertain_cleanup
        worker, owner = mock.Mock(return_value=preparer), mock.Mock(return_value=state)
        code, output, errors = self.invoke(prepare, mock.Mock(return_value=port), owner, worker)
        self.assertEqual(code, 1)
        self.assertEqual(order, ["owner_stopped", "preparer_cleanup"])
        self.assertIn("source_import_cleanup_failed", errors)
        self.assertEqual(json.loads(output)["event"], "service_ready")
        self.assertIs(owner.call_args.kwargs["source_importer"], preparer)
        self.assertEqual(worker.call_args.kwargs["source_bytes"], 4044)
        port.drain.assert_called_once_with(timeout=1.0)
        port.close.assert_called_once_with()

    def test_listener_failure_still_retires_prestarted_worker(self):
        tracks = (session.Track(Path("source.wav"), 0, 1000),)
        prepare = mock.Mock(return_value=(tracks, {"_import_options": {}}))
        preparer, owner = mock.Mock(), mock.Mock()
        code, output, _errors = self.invoke(
            prepare, mock.Mock(side_effect=OSError("listener failed")), owner,
            mock.Mock(return_value=preparer))
        self.assertEqual((code, output), (1, ""))
        owner.assert_not_called()
        preparer.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
