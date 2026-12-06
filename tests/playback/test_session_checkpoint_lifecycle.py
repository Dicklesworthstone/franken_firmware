"""A saved owner becomes recoverable only after all final cleanup succeeds."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
from pathlib import Path
import signal
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
import session_checkpoint as checkpoint
import session_server
from cancellation import Cancellation, PlaybackCancelled
from session_imports import SourceImportError
import test_session_checkpoint as storage_fixtures


class Output(io.StringIO):
    def fileno(self):
        return 1


class CheckpointLifecycleTests(unittest.TestCase):
    def invoke(self, interface, *, failure=None, save=True, first_signal=None,
               state="stopped", exit_code=0, event_initialization_fails=False):
        # Compose the existing real source fixture without inheriting its tests.
        fixture = storage_fixtures.CheckpointTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        signals = Cancellation()
        original_handlers = {number: signal.getsignal(number)
                             for number in (signal.SIGINT, signal.SIGTERM)}
        order = []
        output, errors = Output(), io.StringIO()
        owner = mock.Mock(state=state)
        importer = mock.Mock()
        commands, events = mock.Mock(), mock.Mock()
        control = mock.Mock(incarnation="31" * 16)

        def suspended():
            self.assertIsNotNone(signals._handlers)
            self.assertTrue(signals._suspended)
            for number in original_handlers:
                self.assertEqual(signal.getsignal(number), signals._record)
            if first_signal is not None:
                signals._record(signal.SIGTERM, None)
                self.assertEqual(signals.signum, first_signal)
            signals.check()

        def close(name):
            order.append(name)
            suspended()
            if failure == name:
                if name == "importer_close":
                    raise SourceImportError("source_import_cleanup_failed")
                raise OSError("private diagnostic must not escape")

        def run():
            order.append("owner")
            if first_signal is not None:
                signals._record(first_signal, None)
                with self.assertRaises(PlaybackCancelled) as caught:
                    signals.check()
                self.assertEqual(caught.exception.signum, first_signal)
            return exit_code

        def publish(producer):
            order.append("checkpoint")
            suspended()
            self.assertIs(producer, importer)
            if failure == "checkpoint":
                raise session.SessionError("checkpoint_io_failed")
            fixture.state["history"]["exit_code"] = exit_code
            return checkpoint.save_checkpoint(fixture.old, fixture.state)

        owner.run.side_effect = run
        owner.save_stopped.side_effect = publish
        importer.close.side_effect = lambda: close("importer_close")
        commands.close.side_effect = lambda: close("commands_close")
        events.close.side_effect = lambda: close("events_close")
        control.drain.side_effect = lambda **_kwargs: close("control_drain")
        control.close.side_effect = lambda: close("control_close")
        module = session if interface == "stdin" else session_server
        arguments = ["--binary", "speaker", "--input", "source.wav",
                     "--output-dir", str(fixture.old)]
        if save:
            arguments.append("--checkpoint-on-stop")
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(module, "Cancellation", return_value=signals))
            stack.enter_context(mock.patch.object(session, "prepare_arguments", return_value=(
                (session.Track(fixture.source, 37, 257),), {"_import_options": {}})))
            stack.enter_context(mock.patch.object(module, "SourceImportWorker", return_value=importer))
            stack.enter_context(mock.patch.object(session, "Session", return_value=owner))
            if interface == "stdin":
                stack.enter_context(mock.patch.object(session, "Commands", return_value=commands))
                stack.enter_context(mock.patch.object(session, "Events", return_value=events,
                    side_effect=OSError("event initialization failed")
                    if event_initialization_fails else None))
                stack.enter_context(mock.patch.object(sys, "stdin", mock.Mock(fileno=lambda: 0)))
            else:
                stack.enter_context(mock.patch.object(session_server, "SocketControl", return_value=control))
            stack.enter_context(redirect_stdout(output))
            stack.enter_context(redirect_stderr(errors))
            code = module.main(arguments)
        self.assertIsNone(signals._handlers)
        self.assertEqual({number: signal.getsignal(number) for number in original_handlers},
                         original_handlers)
        return code, order, owner, fixture, errors.getvalue()

    def expected_order(self, interface):
        if interface == "stdin":
            return ["owner", "importer_close", "events_close", "commands_close"]
        return ["owner", "control_drain", "importer_close", "control_close"]

    def test_checkpoint_is_durable_only_after_all_final_cleanup(self):
        for interface in ("stdin", "service"):
            with self.subTest(interface=interface):
                code, order, owner, fixture, errors = self.invoke(interface)
                self.assertEqual((code, errors), (0, ""))
                self.assertEqual(order, self.expected_order(interface) + ["checkpoint"])
                self.assertEqual(checkpoint.load_checkpoint(fixture.old), fixture.state)
                owner.save_stopped.assert_called_once()

    def test_each_cleanup_failure_prevents_publication(self):
        cases = (("stdin", "importer_close", "source_import_cleanup_failed"),
                 ("stdin", "events_close", "event_consumer_unavailable"),
                 ("stdin", "commands_close", "command_consumer_unavailable"),
                 ("service", "control_drain", "input_or_control_failed"),
                 ("service", "importer_close", "source_import_cleanup_failed"),
                 ("service", "control_close", "control_cleanup_failed"))
        for interface, failure, reason in cases:
            with self.subTest(interface=interface, failure=failure):
                code, order, owner, fixture, errors = self.invoke(interface, failure=failure)
                self.assertEqual(code, 1)
                self.assertEqual(order, self.expected_order(interface))
                self.assertIn(reason, errors)
                self.assertNotIn("private diagnostic", errors)
                owner.save_stopped.assert_not_called()
                self.assertFalse((fixture.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_save_remains_opt_in_for_both_interfaces(self):
        for interface in ("stdin", "service"):
            with self.subTest(interface=interface):
                code, order, owner, fixture, errors = self.invoke(interface, save=False)
                self.assertEqual((code, errors), (0, ""))
                self.assertEqual(order, self.expected_order(interface))
                owner.save_stopped.assert_not_called()
                self.assertFalse((fixture.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_terminal_failure_still_cannot_publish(self):
        for interface in ("stdin", "service"):
            with self.subTest(interface=interface):
                code, order, owner, fixture, errors = self.invoke(interface, state="failed", exit_code=1)
                self.assertEqual((code, errors), (1, ""))
                self.assertEqual(order, self.expected_order(interface))
                owner.save_stopped.assert_not_called()
                self.assertFalse((fixture.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_repeated_signals_during_final_cleanup_and_save_preserve_first_exit(self):
        for interface in ("stdin", "service"):
            with self.subTest(interface=interface):
                code, order, _owner, fixture, errors = self.invoke(
                    interface, first_signal=signal.SIGINT, exit_code=130)
                self.assertEqual((code, errors), (130, ""))
                self.assertEqual(order, self.expected_order(interface) + ["checkpoint"])
                self.assertEqual(checkpoint.load_checkpoint(fixture.old)["history"]["exit_code"], 130)

    def test_publication_failure_is_reported_after_cleanup(self):
        for interface in ("stdin", "service"):
            with self.subTest(interface=interface):
                code, order, owner, fixture, errors = self.invoke(interface, failure="checkpoint")
                self.assertEqual(code, 1)
                self.assertEqual(order, self.expected_order(interface) + ["checkpoint"])
                self.assertIn("checkpoint_io_failed", errors)
                owner.save_stopped.assert_called_once()
                self.assertFalse((fixture.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_partial_stdin_initialization_still_retires_preparer_and_commands(self):
        code, order, owner, fixture, errors = self.invoke("stdin", event_initialization_fails=True)
        self.assertEqual(code, 1)
        self.assertEqual(order, ["importer_close", "commands_close"])
        self.assertIn("input_or_playback_failed", errors)
        owner.run.assert_not_called()
        owner.save_stopped.assert_not_called()
        self.assertFalse((fixture.old / checkpoint.CHECKPOINT_NAME).exists())


if __name__ == "__main__":
    unittest.main()
