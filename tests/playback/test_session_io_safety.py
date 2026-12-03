"""Regression for shared command/event descriptor shutdown.

A terminal or duplex controller may duplicate one open file description onto
stdin and stdout. Restoring stdin's blocking flag before draining stdout can
both hang shutdown and leave the caller's surviving descriptor nonblocking.
These tests run the CLI with actual duplicated Unix sockets and pipe failures;
no speaker process is launched because the admitted command is an idle STOP.
"""
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session

SESSION = ROOT / "scripts/playback/session.py"
STOP = b'{"seq":1,"command":"stop"}\n'


class SharedDescriptorShutdownTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source.wav"
        with wave.open(str(self.source), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(struct.pack("<hh", 13, -29) * 64)

    def launch(self, stdin, stdout):
        return subprocess.Popen(
            [sys.executable, str(SESSION), "--binary", sys.executable,
             "--input", str(self.source), "--members", "1",
             "--output-dir", str(self.root / "session")],
            stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
        )

    def finish(self, process):
        try:
            _, errors = process.communicate(timeout=6)
        except subprocess.TimeoutExpired:
            # Retire only this test's child. A regression must fail within the
            # test budget instead of leaving a blocked writer in the CI worker.
            process.kill()
            _, errors = process.communicate(timeout=3)
            self.fail("controller exceeded its bounded event shutdown deadline")
        return process.returncode, errors

    def drain_available(self, peer):
        peer.setblocking(False)
        received = bytearray()
        while True:
            try:
                data = peer.recv(4096)
            except BlockingIOError:
                break
            if not data:
                break
            received.extend(data)
            self.assertLessEqual(len(received), 64 * 1024)
        return [json.loads(line) for line in received.splitlines()]

    def fill_output(self, endpoint):
        endpoint.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        endpoint.setblocking(False)
        written = 0
        try:
            for _ in range(1024):
                try:
                    written += endpoint.send(b"x" * 4096)
                except BlockingIOError:
                    self.assertGreater(written, 0)
                    return
            self.fail("test socket did not reach its bounded send capacity")
        finally:
            endpoint.setblocking(True)

    def test_duplex_stop_restores_original_blocking_mode(self):
        controller, client = socket.socketpair()
        with controller, client:
            client.sendall(STOP)
            process = self.launch(controller, controller)
            result, errors = self.finish(process)
            self.assertEqual(result, 0, errors.decode("utf-8", errors="replace"))
            # getblocking() caches socket-local state; interrogate the actual
            # file description that the subprocess changed through its dup FDs.
            self.assertTrue(os.get_blocking(controller.fileno()))
            os.fstat(controller.fileno())
            events = self.drain_available(client)
            self.assertEqual(events[-1]["event"], "stopped")
            self.assertIs(events[-1]["stop_confirmed"], True)
            self.assertTrue(all(row["schema"] == "ffw.playback-session.v1" for row in events))

    def test_full_duplex_output_does_not_block_shutdown_or_leak_flags(self):
        controller, client = socket.socketpair()
        with controller, client:
            self.fill_output(controller)
            client.sendall(STOP)
            process = self.launch(controller, controller)
            result, errors = self.finish(process)
            self.assertEqual(result, 1)
            self.assertIn(b"event_consumer_unavailable", errors)
            # Even the timeout/error path must restore the command descriptor
            # after Events.close has restored the intermediate nonblocking mode.
            self.assertTrue(os.get_blocking(controller.fileno()))
            os.fstat(controller.fileno())

    def test_original_nonblocking_duplex_mode_is_preserved(self):
        controller, client = socket.socketpair()
        with controller, client:
            controller.setblocking(False)
            client.sendall(STOP)
            process = self.launch(controller, controller)
            result, errors = self.finish(process)
            self.assertEqual(result, 0, errors.decode("utf-8", errors="replace"))
            self.assertFalse(os.get_blocking(controller.fileno()))
            self.assertEqual(self.drain_available(client)[-1]["event"], "stopped")

    def test_broken_output_still_restores_independent_command_descriptor(self):
        read_fd, write_fd = os.pipe()
        output_read_fd, output_write_fd = os.pipe()
        os.close(output_read_fd)
        with os.fdopen(read_fd, "rb", buffering=0) as commands, \
                os.fdopen(write_fd, "wb", buffering=0) as writer, \
                os.fdopen(output_write_fd, "wb", buffering=0) as events:
            writer.write(STOP)
            self.assertTrue(os.get_blocking(commands.fileno()))
            process = self.launch(commands, events)
            result, errors = self.finish(process)
            self.assertEqual(result, 1)
            self.assertIn(b"event_consumer_unavailable", errors)
            self.assertTrue(os.get_blocking(commands.fileno()))
            self.assertTrue(os.get_blocking(events.fileno()))

    def startup_output_failure(self, *, during_fileno):
        for blocking in (True, False):
            with self.subTest(blocking=blocking, during_fileno=during_fileno):
                read_fd, write_fd = os.pipe()
                with os.fdopen(read_fd, "rb", buffering=0) as commands, \
                        os.fdopen(write_fd, "wb", buffering=0):
                    os.set_blocking(commands.fileno(), blocking)
                    output = mock.Mock()
                    if during_fileno:
                        output.fileno.side_effect = OSError("output descriptor unavailable")
                    else:
                        # Fail inside the actual Events constructor.
                        output.fileno.return_value = -1
                    errors = io.StringIO()
                    directory = self.root / f"startup-{int(during_fileno)}-{int(blocking)}"
                    with mock.patch.object(session.sys, "stdin", commands), \
                            mock.patch.object(session.sys, "stdout", output), \
                            redirect_stderr(errors):
                        result = session.main([
                            "--binary", sys.executable, "--input", str(self.source),
                            "--members", "1", "--output-dir", str(directory)])
                    self.assertEqual(result, 1)
                    self.assertIn("session failed:", errors.getvalue())
                    self.assertEqual(os.get_blocking(commands.fileno()), blocking)
                    self.assertFalse(list(directory.glob("attempt-*")))

    def test_event_constructor_failure_restores_original_command_mode(self):
        self.startup_output_failure(during_fileno=False)

    def test_output_descriptor_lookup_failure_restores_original_command_mode(self):
        self.startup_output_failure(during_fileno=True)


if __name__ == "__main__":
    unittest.main()
