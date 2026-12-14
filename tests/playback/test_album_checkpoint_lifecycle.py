"""Album custody is published after controller retirement, under signal cleanup."""
from collections import deque
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import hashlib
import io
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import album_checkpoint as checkpoint
import album_session
from album_view import PreparedAlbum
from cancellation import Cancellation
from mix import SCHEMA as MIX_SCHEMA
import session
import session_server
import session_socket
from session_mix import SessionMix
from session_sources import PreparedTrack


class Output(io.StringIO):
    def fileno(self):
        return 1


class AlbumCheckpointLifecycleTests(unittest.TestCase):
    def invoke(self, service=False, *, failure=None, save=True, first_signal=None):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        pcm = bytes(4 * 257)
        path = directory / "source.wav"
        with wave.open(str(path), "wb") as output:
            output.setparams((2, 2, 48000, 0, "NONE", ""))
            output.writeframes(pcm)
        path.chmod(0o400)
        prepared = PreparedAlbum((PreparedTrack(path, 257, hashlib.sha256(path.read_bytes()).hexdigest(),
                                                 hashlib.sha256(pcm).hexdigest()),),
                                 {"manifest_sha256": "a" * 64,
                                  "programs": [{"start_frame": 0, "frames": 257}]})
        signals, order = Cancellation(), []
        original_handlers = {number: signal.getsignal(number)
                             for number in (signal.SIGINT, signal.SIGTERM)}
        commands, events, control = mock.Mock(), mock.Mock(), mock.Mock(incarnation="a" * 32)
        rows = deque([{"seq": 1, "command": "stop"}])
        commands.read.side_effect = control.read.side_effect = lambda: rows.popleft() if rows else None

        def close(name):
            order.append(name)
            self.assertTrue(signals._suspended)
            self.assertIsNotNone(signals._handlers)
            signals._record(signal.SIGTERM, None)
            signals.check()
            if failure == name:
                raise OSError("private-path-detail")

        commands.close.side_effect = lambda: close("commands_close")
        events.close.side_effect = lambda: close("events_close")
        control.drain.side_effect = lambda **_kwargs: close("control_drain")
        control.close.side_effect = lambda: close("control_close")
        original_save = checkpoint.save_checkpoint

        def publish(*args, **kwargs):
            order.append("checkpoint")
            self.assertTrue(signals._suspended)
            self.assertIsNotNone(signals._handlers)
            signals.check()
            if failure == "checkpoint":
                raise checkpoint.CheckpointError("checkpoint_io_failed")
            return original_save(*args, **kwargs)

        def ready(*_args):
            if first_signal is not None:
                signals._record(first_signal, None)
            return prepared, (1, 2), None, SessionMix((1, 2), {"schema": MIX_SCHEMA}), None

        arguments = ["--binary", sys.executable, "--album", "unused.json", "--output-dir", str(directory)]
        if save:
            arguments.append("--checkpoint-on-stop")
        output, errors = Output(), io.StringIO()
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(album_session, "Cancellation", return_value=signals))
            stack.enter_context(mock.patch.object(album_session, "prepare", side_effect=ready))
            stack.enter_context(mock.patch.object(checkpoint, "save_checkpoint", side_effect=publish))
            stack.enter_context(mock.patch.object(session, "Commands", return_value=commands))
            stack.enter_context(mock.patch.object(session, "Events", return_value=events))
            stack.enter_context(mock.patch.object(session_socket, "SocketControl", return_value=control))
            stack.enter_context(mock.patch.object(sys, "stdin", mock.Mock(fileno=lambda: 0)))
            stack.enter_context(redirect_stdout(output))
            stack.enter_context(redirect_stderr(errors))
            code = (session_server if service else session).main(arguments)
        self.assertIsNone(signals._handlers)
        self.assertEqual({number: signal.getsignal(number) for number in original_handlers}, original_handlers)
        self.assertNotIn("private-path-detail", errors.getvalue())
        return directory, code, order, errors.getvalue()

    def test_both_entry_points_publish_after_every_controller_has_retired(self):
        for service in (False, True):
            with self.subTest(service=service):
                directory, code, order, errors = self.invoke(service)
                self.assertEqual((code, errors), (0, ""))
                expected = ["control_drain", "control_close"] if service else ["events_close", "commands_close"]
                self.assertEqual(order, expected + ["checkpoint"])
                state = checkpoint.load_checkpoint(directory)
                self.assertEqual((state["cursor"], state["current_program"], state["history"]["exit_code"]),
                                 (0, 1, 0))

    def test_each_controller_cleanup_failure_prevents_publication(self):
        for service, failure in ((False, "events_close"), (False, "commands_close"),
                                 (True, "control_drain"), (True, "control_close")):
            with self.subTest(service=service, failure=failure):
                directory, code, order, errors = self.invoke(service, failure=failure)
                self.assertEqual(code, 1)
                self.assertNotIn("checkpoint", order)
                self.assertTrue(errors)
                self.assertFalse((directory / checkpoint.CHECKPOINT_NAME).exists())

    def test_signalled_stop_keeps_first_signal_through_publication(self):
        for service in (False, True):
            with self.subTest(service=service):
                directory, code, order, errors = self.invoke(service, first_signal=signal.SIGINT)
                self.assertEqual((code, errors), (130, ""))
                self.assertEqual(order[-1], "checkpoint")
                self.assertEqual(checkpoint.load_checkpoint(directory)["history"]["exit_code"], 130)

    def test_checkpoint_requires_opt_in_and_publication_errors_change_exit_status(self):
        for service in (False, True):
            with self.subTest(service=service):
                directory, code, order, errors = self.invoke(service, save=False)
                self.assertEqual((code, errors), (0, ""))
                self.assertNotIn("checkpoint", order)
                self.assertFalse((directory / checkpoint.CHECKPOINT_NAME).exists())
                directory, code, order, errors = self.invoke(service, failure="checkpoint")
                self.assertEqual(code, 1)
                self.assertEqual(order[-1], "checkpoint")
                self.assertIn("checkpoint_io_failed", errors)
                self.assertFalse((directory / checkpoint.CHECKPOINT_NAME).exists())


if __name__ == "__main__":
    unittest.main()
