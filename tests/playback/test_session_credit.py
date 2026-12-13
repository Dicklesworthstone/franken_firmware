"""Live transport observations never become a resume cursor."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import test_session as fixtures
from test_session_results import terminal


class CreditTests(unittest.TestCase):
    def test_status_tracks_attempts_without_inventing_a_playout_position(self):
        output = fixtures.Output()
        command = fixtures.command
        commands = fixtures.Input([
            command(1, "play"), command(2, "status"), command(3, "pause"),
            command(4, "resume"), command(5, "status"), command(6, "pause"),
            command(7, "status"), command(8, "resume"), command(9, "stop")])
        callbacks = []
        playback = fixtures.Playback([173, "unknown"])

        def play(*args, **options):
            start = options["on_started"]
            progress = options["on_progress"]
            callbacks.append(progress)

            def report(row):
                start(row)
                self.assertEqual(owner.snapshot()["transport"]["credit_frames"], 0)
                progress(256)
                progress(options["wav_frames"])
                self.assertEqual(owner.snapshot()["transport"]["credit_frames"], options["wav_frames"])

            playback(*args, **{**options, "on_started": report})

        owner = session.Session(Path("speaker"), Path("out"),
                                (session.Track(Path("input"), 100, 777),), {},
                                commands, output, fixtures.Signals(), play=play)
        self.assertIsNone(owner.snapshot()["transport"])
        self.assertEqual(owner.run(), 0)
        for seq, offset in ((2, 0), (5, 173)):
            status = terminal(output.rows, seq)[0]
            self.assertEqual(status["transport"], {"attempt_start_frame": offset,
                             "attempt_frames": 777 - offset, "credit_frames": 777 - offset})
            for field in ("frame", "program_frame", "queue_frame"):
                self.assertIsNone(status[field])
        self.assertIsNone(terminal(output.rows, 7)[0]["transport"])
        self.assertEqual(terminal(output.rows, 8)[0]["reason"], "resume_position_unknown")
        self.assertEqual(len(callbacks), 2)
        with self.assertRaisesRegex(session.SessionError, "invalid_transport_credit"):
            callbacks[0](1)

    def test_invalid_or_stale_credit_cannot_advance_an_attempt(self):
        owner = session.Session(Path("speaker"), Path("out"), (session.Track(Path("in"), 0, 12),),
                                {}, fixtures.Input([]), fixtures.Output(), fixtures.Signals())
        owner.attempt, owner.attempt_start, owner.state = 2, 7, "playing"
        owner.observe_credit(2, 3)
        for attempt, count in ((1, 4), (2, True), (2, 3), (2, 2), (2, 6)):
            with self.assertRaisesRegex(session.SessionError, "invalid_transport_credit"):
                owner.observe_credit(attempt, count)
        self.assertEqual(owner.transport()["credit_frames"], 3)
