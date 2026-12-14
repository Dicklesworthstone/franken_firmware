"""Album custody survives controller retirement and rejected EOF restarts."""
from collections import deque
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from copy import deepcopy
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
sys.path.insert(0, str(ROOT / "tests/playback"))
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
import test_album_session as owner_fixture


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


class AlbumCheckpointRestartTests(unittest.TestCase):
    cleanup_workers = owner_fixture.AlbumSessionTests.cleanup_workers

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.owners, self.runs, self.runners, self.inputs = [], [], [], []
        self.addCleanup(self.cleanup_workers)

    def owner_at_eof(self, name, prior_state):
        directory = self.directory / name / "original"
        directory.mkdir(mode=0o700, parents=True)
        pcm = bytes(range(256)) * 16
        path = directory / "source.wav"
        with wave.open(str(path), "wb") as output:
            output.setparams((2, 2, 48000, 0, "NONE", ""))
            output.writeframes(pcm)
        path.chmod(0o400)
        source_sha = hashlib.sha256(path.read_bytes()).hexdigest()
        pcm_sha = hashlib.sha256(pcm).hexdigest()
        prepared = PreparedAlbum((PreparedTrack(path, 1024, source_sha, pcm_sha),), {
            "manifest_sha256": "a" * 64,
            "programs": [{"start_frame": 0, "frames": 333},
                         {"start_frame": 333, "frames": 333},
                         {"start_frame": 666, "frames": 358}]})
        mixer = SessionMix((1, 2), {
            "schema": MIX_SCHEMA, "master": {"gain_percent": 70},
            "members": {"2": {"muted": True, "gain_percent": 38}}, "active_rooms": [1]})
        state = checkpoint._state({
            "schema": checkpoint.SCHEMA,
            "tracks": [{"path": path.name, "start_frame": 0, "frames": prepared.frames,
                        "source_sha256": source_sha, "pcm_sha256": pcm_sha}],
            "playlist": prepared.playlist,
            "selection": {"members": 2, "profiles": ["prepared", "prepared"],
                          "group_id": None, "catalog": None},
            "mix": mixer.export_state(), "cursor": prepared.frames, "current_program": 3,
            "history": {"failure_count": 0, "last_failure": None, "exit_code": 0}})
        owner = album_session.AlbumSession(
            Path(sys.executable), directory, prepared, (1, 2), None, mixer,
            owner_fixture.Input(), owner_fixture.Output(), owner_fixture.Signals(),
            start_frame=0 if prior_state == "paused" else prepared.frames,
            restored_state=state if prior_state == "paused" else None)
        if prior_state == "ended":
            owner.state, owner.attempt, owner.revision = "ended", 3, 7
        self.owners.append(owner)
        return owner

    def checkpoint_after_rejection(self, owner, expected_mix):
        owner.commands.rows.append({"seq": 2, "command": "stop"})
        owner.poll()
        self.assertTrue(owner.done)
        self.assertEqual(owner.state, "stopped")
        digest = owner.save_stopped()
        self.assertEqual(hashlib.sha256((owner.directory / checkpoint.CHECKPOINT_NAME).read_bytes()).hexdigest(),
                         digest)
        saved = checkpoint.load_checkpoint(owner.directory)
        self.assertEqual((saved["cursor"], saved["current_program"]), (1024, 3))
        self.assertEqual(saved["mix"], expected_mix)
        target = owner.directory.parent / "restored"
        restored = checkpoint.restore_checkpoint(owner.directory, target)
        for field in ("playlist", "selection", "mix", "cursor", "current_program", "history"):
            self.assertEqual(restored[field], saved[field], field)
        for original, copied in zip(saved["tracks"], restored["tracks"]):
            self.assertEqual((owner.directory / original["path"]).read_bytes(),
                             (target / copied["path"]).read_bytes())
        tracks = tuple(PreparedTrack(target / row["path"], row["frames"], row["source_sha256"],
                                     row["pcm_sha256"]) for row in restored["tracks"])
        prepared = PreparedAlbum(tracks, restored["playlist"])
        mixer = SessionMix.restore_state(restored["mix"])
        replacement = album_session.AlbumSession(
            Path(sys.executable), target, prepared, mixer.members, None, mixer,
            owner_fixture.Input(), owner_fixture.Output(), owner_fixture.Signals(),
            restored_state=restored)
        self.owners.append(replacement)
        position = replacement.position()
        self.assertEqual((position["state"], position["program"], position["program_frame"],
                          position["queue_frame"]), ("paused", 3, 358, 1024))
        self.assertEqual((replacement.sequence, replacement.attempt, replacement.revision), (0, 0, 1))
        self.assertEqual(replacement.mixer.export_state(), expected_mix)
        self.assertTrue(replacement.output_stop_confirmed)
        self.assertIsNone(replacement.job)
        self.assertEqual(list(target.glob("attempt-*")), [])
        self.assertEqual(list(target.glob("mix-*.json")), [])

    def rejected_restart(self, fault):
        for prior_state in ("paused", "ended"):
            for command in ("play", "resume"):
                with self.subTest(fault=fault, state=prior_state, command=command):
                    owner = self.owner_at_eof(f"{fault}-{prior_state}-{command}", prior_state)
                    if fault == "attempt_limit":
                        owner.attempt = album_session.MAX_ATTEMPTS
                    before = deepcopy(owner.position())
                    before_attempt = owner.attempt
                    before_mix = owner.mixer.export_state()
                    collision = None
                    if fault == "setup_collision":
                        collision = owner.directory / f"mix-{owner.attempt + 1:04}.json"
                        collision.write_bytes(b"existing attempt evidence\n")
                        collision.chmod(0o400)
                    with ExitStack() as stack:
                        scheduler = stack.enter_context(mock.patch.object(
                            album_session.continuous, "schedule",
                            side_effect=AssertionError("rejected restart launched a scheduler")))
                        starter = None
                        if fault == "thread_start":
                            starter = stack.enter_context(mock.patch.object(
                                album_session.Thread, "start", side_effect=RuntimeError("thread unavailable")))
                        owner.commands.rows.append({"seq": 1, "command": command})
                        owner.poll()
                        scheduler.assert_not_called()
                        if starter is not None:
                            starter.assert_called_once()
                    replies = [row for row in owner.events.rows if row.get("seq") == 1]
                    self.assertEqual([row["event"] for row in replies], ["accepted", "rejected"])
                    expected = "attempt_limit" if fault == "attempt_limit" else "album_start_unavailable"
                    self.assertEqual(replies[-1]["reason"], expected)
                    for row in replies:
                        self.assertEqual({key: row[key] for key in before}, before)
                    self.assertEqual(owner.position(), before)
                    self.assertEqual(owner.attempt, before_attempt + (fault != "attempt_limit"))
                    self.assertEqual(owner.mixer.export_state(), before_mix)
                    self.assertTrue(owner.output_stop_confirmed)
                    for attribute in ("job", "mix_context", "start_command", "transition"):
                        self.assertIsNone(getattr(owner, attribute), attribute)
                    self.assertEqual((owner.mixer.reader, owner.mixer.writer, owner.mixer.frames),
                                     (None, None, None))
                    self.assertEqual(list(owner.directory.glob("attempt-*")), [])
                    if collision is not None:
                        self.assertEqual(collision.read_bytes(), b"existing attempt evidence\n")
                    self.checkpoint_after_rejection(owner, before_mix)

    def test_setup_collision_keeps_eof_selection_and_checkpoint_restorable(self):
        self.rejected_restart("setup_collision")

    def test_thread_start_failure_keeps_eof_selection_and_checkpoint_restorable(self):
        self.rejected_restart("thread_start")

    def test_attempt_limit_keeps_eof_selection_and_checkpoint_restorable(self):
        self.rejected_restart("attempt_limit")


if __name__ == "__main__":
    unittest.main()
