"""A due album retry cannot overtake a complete command buffered on stdin.

These checks use real nonblocking Commands pipes and the album owner loop.
Only the receiver scheduler boundary uses the existing deterministic fixture.
"""
import os
from pathlib import Path
import sys
from threading import Thread
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import test_album_recovery_owner as fixture


class AlbumRecoveryInputTests(unittest.TestCase):
    setUp = fixture.AlbumRecoveryOwnerTests.setUp
    cleanup_workers = fixture.AlbumRecoveryOwnerTests.cleanup_workers
    issue = fixture.AlbumRecoveryOwnerTests.issue
    pump = fixture.AlbumRecoveryOwnerTests.pump
    playing = fixture.AlbumRecoveryOwnerTests.playing
    result = fixture.AlbumRecoveryOwnerTests.result
    owner = fixture.AlbumRecoveryOwnerTests.owner
    playback = fixture.AlbumRecoveryOwnerTests.playback
    fail_attempt = fixture.AlbumRecoveryOwnerTests.fail_attempt

    def due_owner(self):
        first, second = fixture.FailureRun(256), fixture.FailureRun(0)
        playback = self.playback(first, second)
        owner, clock = self.owner()
        self.playing(owner)
        self.fail_attempt(owner, first)
        self.assertEqual((owner.state, owner.cursor, owner.attempt), ("paused", 256, 1))
        self.assertIsNotNone(owner.recovery.pending)
        clock.value = 1.0
        reader, writer = os.pipe()
        owner.commands = session.Commands(reader)
        self.inputs.append((owner.commands, reader, writer))
        return owner, writer, playback, second

    def test_discarded_oversize_tail_cannot_hide_buffered_pause_from_due_retry(self):
        owner, writer, playback, _ = self.due_owner()
        # An overlong record can arrive in multiple writes. Its rejected first
        # chunk leaves Commands discarding bytes through the next newline.
        oversized = b"x" * (session.MAX_COMMAND_BYTES + 1)
        self.assertEqual(os.write(writer, oversized), len(oversized))
        self.assertTrue(owner.poll())
        self.assertEqual(owner.events.rows[-1]["reason"], "oversized_command")
        self.assertTrue(owner.commands.discarding)
        records = (b'\n{"seq":2,"command":"pause"}\n'
                   b'{"seq":3,"command":"stop"}\n')
        self.assertEqual(os.write(writer, records), len(records))

        # The first read in run() consumes only the discarded record's tail
        # and returns None, with pause already complete in Commands.buffer.
        # The owner must continue that input before servicing its due timer.
        self.assertEqual(owner.run(), 1)
        self.assertEqual((owner.attempt, owner.recovery.attempts, len(playback.calls)), (1, 0, 1))
        self.assertIsNone(owner.recovery.pending)
        self.assertFalse(any(row["event"] == "recovery_retry" for row in owner.events.rows))
        self.assertFalse((owner.directory / "attempt-0002").exists())
        paused = self.result(owner, 2)
        self.assertEqual((paused["event"], paused["state"], paused["queue_frame"]),
                         ("completed", "paused", 256))
        self.assertTrue(paused["stop_confirmed"])
        cancelled = [row for row in owner.events.rows if row["event"] == "recovery_cancelled"]
        self.assertEqual([(row.get("seq"), row["reason"]) for row in cancelled],
                         [(2, "playback_command")])
        self.assertEqual(self.result(owner, 3)["event"], "completed")

    def test_incomplete_normal_record_allows_due_retry_without_admitting_a_command(self):
        owner, writer, playback, second = self.due_owner()
        fragment = b'{"seq":2,"command":"status"'
        self.assertEqual(os.write(writer, fragment), len(fragment))
        results, errors = [], []

        def run_owner():
            try:
                results.append(owner.run())
            except BaseException as error:
                errors.append(error)

        runner = Thread(target=run_owner, name="album-input-owner")
        self.runners.append(runner)
        runner.start()
        try:
            # A merely partial record is not a pending complete command. The
            # due retry must start while its closing brace/newline are absent.
            self.assertTrue(second.started.wait(2), "partial stdin record starved the due retry")
            self.assertEqual((owner.attempt, owner.recovery.attempts, len(playback.calls)), (2, 1, 2))
            self.assertFalse(any(row.get("seq") == 2 for row in owner.events.rows))
            self.assertEqual(bytes(owner.commands.buffer), fragment)
            self.assertEqual(playback.calls[1]["pcm"], self.pcm[256 * 4:])
            self.assertFalse(playback.calls[1]["previous_alive"])
        finally:
            # Complete the same ordinary record and retire the real owner and
            # worker even when a readiness assertion above fails.
            tail = b'}\n{"seq":3,"command":"stop"}\n'
            self.assertEqual(os.write(writer, tail), len(tail))
            runner.join(timeout=3)
        self.assertFalse(runner.is_alive(), "album input owner did not retire")
        self.assertEqual(errors, [])
        self.assertEqual(results, [1])
        self.assertEqual(self.result(owner, 2)["event"], "completed")
        self.assertEqual(self.result(owner, 3)["event"], "completed")
        self.assertIsNone(owner.job)
        self.assertIsNone(owner.mixer.reader)
        self.assertIsNone(owner.mixer.writer)


if __name__ == "__main__":
    unittest.main()
