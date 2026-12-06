"""Whole-program admission, finite receiver rollover, and exact PCM custody."""
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
from unittest import mock
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import session_program as program
import test_session_process as peer


class ProgramTests(unittest.TestCase):
    setUp = peer.SessionProcessTests.setUp
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    stop = peer.SessionProcessTests.stop

    def arguments(self, *extra):
        return ["--binary", str(self.binary), "--program", str(self.source),
                "--output-dir", str(self.run), "--room-catalog", str(self.catalog),
                "--group", "selected", *extra]

    def test_complete_program_reaches_every_receiver_over_three_epochs(self):
        frames = 1_000_013
        pcm = random.Random(83).randbytes(frames * 4)
        self.write_wave(self.source, pcm)
        self.process = subprocess.Popen([sys.executable, str(peer.SESSION),
                                         *self.arguments("--checkpoint-on-stop")],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        self.assertEqual(self.wait_event("ready")["tracks"], 3)
        self.source.write_bytes(b"original replaced")
        self.send(1, "play")
        self.wait_event("queue_ended", timeout=65)
        counts = [row["frame"] for row in self.events if row["event"] == "track_completed"]
        self.assertEqual(counts, [480_000, 480_000, 40_013])
        position = 0
        for attempt, count in enumerate(counts, 1):
            for member in peer.MEMBERS:
                path = self.run / f"attempt-{attempt:04}/audio/member-{member}.wav"
                with wave.open(str(path), "rb") as reader:
                    self.assertEqual(reader.getnframes(), count)
                    self.assertEqual(reader.readframes(count), pcm[position * 4:(position + count) * 4])
            position += count
        self.assertEqual(position, frames)
        self.stop(2)
        saved = json.loads((self.run / "checkpoint.json").read_text())
        self.assertEqual([row["frames"] for row in saved["tracks"]], counts)
        self.assertEqual(saved["storage"], {"source_bytes": 0, "canonical_bytes": len(pcm) + 44 * 3})

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires FFmpeg for FLAC")
    def test_complete_flac_decodes_once_and_preserves_every_sample(self):
        frames = 1_000_013
        pcm = random.Random(47).randbytes(frames * 4)
        self.write_wave(self.source, pcm)
        encoded = self.root / "program.flac"
        subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-i", str(self.source),
                        "-c:a", "flac", str(encoded)], check=True, timeout=15)
        self.source = encoded
        args = session.argument_parser().parse_args(self.arguments("--decode"))
        with mock.patch.object(program, "DecodedSource", wraps=program.DecodedSource) as decoder:
            tracks, options = session.prepare_arguments(args)
        self.assertEqual(decoder.call_count, 1)
        self.assertEqual([track.frames for track in tracks], [480_000, 480_000, 40_013])
        position = 0
        for track in tracks:
            with wave.open(str(track.path), "rb") as source:
                self.assertEqual(source.readframes(track.frames), pcm[position * 4:(position + track.frames) * 4])
            position += track.frames
        self.assertEqual(options["_import_options"]["canonical_bytes"], len(pcm) + 3 * 44)

    def test_decoded_program_limits_cleanup_and_frame_alignment(self):
        decoder = self.root / "synthetic-decoder"
        for index, (count, exit_code, reason) in enumerate((
                (0, 0, "invalid_program_output"), (5, 0, "invalid_program_output"),
                (17, 0, "program_frame_limit"), (16, 7, "decoder_exit"),
                (16, 0, None))):
            with self.subTest(count=count, exit_code=exit_code):
                decoder.write_text(f"#!{sys.executable}\nimport os, sys\n"
                                   f"os.write(1, bytes({count}))\nsys.exit({exit_code})\n")
                decoder.chmod(0o700)
                self.run = self.root / f"test-{index}"
                args = session.argument_parser().parse_args(
                    self.arguments("--decode", "--decoder-binary", str(decoder)))
                with mock.patch.object(program, "SEGMENT_FRAMES", 2), mock.patch.object(program, "MAX_TRACKS", 2):
                    if reason is None:
                        tracks, _ = session.prepare_arguments(args)
                        self.assertEqual([track.frames for track in tracks], [2, 2])
                    else:
                        with self.assertRaisesRegex(session.SessionError, reason):
                            session.prepare_arguments(args)
                        self.assertFalse((self.run / "session.json").exists())

    def test_segment_offsets_and_storage_budgets_precede_publication(self):
        with mock.patch.object(program, "SEGMENT_FRAMES", 500), mock.patch.object(program, "MAX_TRACKS", 2):
            args = session.argument_parser().parse_args(self.arguments())
            with self.assertRaisesRegex(session.SessionError, "program_segment_limit"):
                session.prepare_arguments(args)
        self.assertEqual(list(self.run.iterdir()), [])

    def test_modified_source_never_publishes_a_ready_inventory(self):
        touched = False
        def change_after_first_write():
            nonlocal touched
            if (self.run / "source-000.wav").exists() and not touched:
                os.utime(self.source, ns=(1, 1))
                touched = True
        with mock.patch.object(program, "SEGMENT_FRAMES", 500):
            args = session.argument_parser().parse_args(self.arguments())
            with self.assertRaisesRegex(session.SessionError, "program_source_changed"):
                session.prepare_arguments(args, checkpoint=change_after_first_write)
        self.assertTrue(touched)
        self.assertFalse((self.run / "session.json").exists())

    def test_whole_program_refuses_excerpt_arguments_before_creating_run(self):
        args = session.argument_parser().parse_args(self.arguments("--frames", "512"))
        with self.assertRaisesRegex(session.SessionError, "program_has_own_ranges"):
            session.prepare_arguments(args)
        self.assertFalse(self.run.exists())


if __name__ == "__main__":
    unittest.main()
