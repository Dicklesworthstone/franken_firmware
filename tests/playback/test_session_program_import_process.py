"""Runtime whole-program import through the real owner and independent peers.

The preparer, FFmpeg when installed, owner and localhost transport are real
processes. Exact WAV oracles qualify host behavior, not physical receivers.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_process as peer
import test_session_checkpoint_process as checkpoint_fixture


SEGMENT_FRAMES = 480_000
TAIL_FRAMES = 257
FFMPEG = shutil.which("ffmpeg")


def wave_bytes(pcm):
    """Build the independent, standard PCM16 WAV representation."""
    output = io.BytesIO()
    with wave.open(output, "wb") as writer:
        writer.setparams((2, 2, 48_000, 0, "NONE", ""))
        writer.writeframes(pcm)
    return output.getvalue()


class ProgramImportProcessTests(unittest.TestCase):
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    assert_capture = peer.SessionProcessTests.assert_capture
    complete = checkpoint_fixture.CheckpointProcessTests.complete
    stop_saving = checkpoint_fixture.CheckpointProcessTests.stop_saving
    restore_saving = checkpoint_fixture.CheckpointProcessTests.restore_saving

    def setUp(self):
        peer.SessionProcessTests.setUp(self)
        samples = bytearray((SEGMENT_FRAMES + TAIL_FRAMES) * 4)
        for frame in range(SEGMENT_FRAMES + TAIL_FRAMES):
            struct.pack_into("<hh", samples, frame * 4,
                             (frame * 43 + 71) % 65536 - 32768,
                             32767 - (frame * 59 + 11) % 65536)
        self.program_pcm = bytes(samples)
        self.program = self.root / "whole-program.wav"
        self.write_wave(self.program, self.program_pcm)

    def start_saving(self, *, decoder=None):
        decoding = ([] if decoder is None else [
            "--decode", "--frames", str(peer.FRAMES), "--decoder-binary", str(decoder)])
        self.process = subprocess.Popen(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary),
             "--input", str(self.source), *decoding, "--room-catalog", str(self.catalog),
             "--group", "selected", "--output-dir", str(self.run), "--checkpoint-on-stop"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        ready = self.wait_event("ready")
        self.assertEqual((ready["state"], ready["frame"]), ("paused", 0))

    def assert_imported(self, receipt):
        self.assertEqual((receipt["effect"], receipt["imported_tracks"], receipt["imported_entries"],
                          receipt["imported_sources"], receipt["imported_frames"]),
                         ("program_imported", [1, 2], [2, 3], 2, SEGMENT_FRAMES + TAIL_FRAMES))
        self.assertEqual(receipt["queue_revision"], 1)
        self.assertFalse((self.run / "attempt-0001").exists())

    def assert_segments(self, state, directory):
        self.assertEqual(len(state["tracks"]), 3)
        self.assertEqual([(track["start_frame"], track["frames"]) for track in state["tracks"][1:]],
                         [(0, SEGMENT_FRAMES), (0, TAIL_FRAMES)])
        for index, pcm in enumerate((self.program_pcm[:SEGMENT_FRAMES * 4],
                                     self.program_pcm[SEGMENT_FRAMES * 4:]), 1):
            source = state["tracks"][index]
            expected = wave_bytes(pcm)
            self.assertEqual(source["pcm_sha256"], hashlib.sha256(pcm).hexdigest())
            self.assertEqual(source["source_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertEqual((directory / source["path"]).read_bytes(), expected)

    def test_raw_program_is_atomic_replayable_and_restores_exact_short_tail(self):
        startup_bytes = self.source.stat().st_size
        self.start_saving()
        self.complete(1, "seek", frame=19)
        imported = self.complete(2, "import_program", path=str(self.program))
        self.assert_imported(imported)
        self.assertEqual((imported["state"], imported["frame"], imported["entry"]), ("paused", 19, 1))
        replay = self.complete(2, "import_program", path=str(self.program))
        self.assertEqual(replay, {**imported, "replayed": True})
        self.assertFalse((self.run / "imports" / "attempt-0002").exists())
        position = self.complete(3, "seek_queue",
                                 frame=peer.FRAMES + SEGMENT_FRAMES + 17, queue_revision=1)
        self.assertEqual((position["track"], position["entry"], position["frame"]), (2, 3, 17))
        previous = self.run
        state = self.stop_saving(4)
        self.assertEqual(state["queue"]["entries"], [
            {"entry": 1, "track": 0}, {"entry": 2, "track": 1}, {"entry": 3, "track": 2}])
        self.assertEqual(state["storage"], {
            "source_bytes": startup_bytes,
            "canonical_bytes": 2 * 44 + (SEGMENT_FRAMES + TAIL_FRAMES) * 4})
        self.assert_segments(state, previous)
        self.program.write_bytes(b"original program replaced after admission")
        self.source.write_bytes(b"original startup media replaced after admission")
        self.catalog.write_bytes(b"original room catalog replaced after admission")

        ready = self.restore_saving(previous)
        self.assertEqual((ready["state"], ready["track"], ready["entry"], ready["frame"]),
                         ("paused", 2, 3, 17))
        self.send(1, "resume")
        self.wait_event("queue_ended")
        self.assert_capture(1, self.program_pcm[(SEGMENT_FRAMES + 17) * 4:])
        restored = self.stop_saving(2)
        self.assertEqual(restored["storage"], state["storage"])
        self.assert_segments(restored, self.run)

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for whole-program runtime decoding")
    def test_whole_flac_decodes_once_and_preserves_both_segments_across_restart(self):
        encoded = self.root / "whole-program.flac"
        conversion = subprocess.run(
            [FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
             "-i", str(self.program), "-c:a", "flac", "-threads", "1", str(encoded)],
            capture_output=True, timeout=10)
        self.assertEqual(conversion.returncode, 0, conversion.stderr)
        counter = self.root / "decoder-starts"
        decoder = self.root / "counting-ffmpeg"
        decoder.write_text(
            f"#!{sys.executable}\nimport os\nfrom pathlib import Path\nimport sys\n"
            f"with Path({str(counter)!r}).open('ab') as output:\n"
            "    output.write(b'decode\\n')\n"
            f"os.execv({FFMPEG!r}, [{FFMPEG!r}, *sys.argv[1:]])\n")
        decoder.chmod(0o700)
        startup_bytes = self.source.stat().st_size
        self.start_saving(decoder=decoder)
        self.assertEqual(counter.read_bytes().splitlines(), [b"decode"])
        imported = self.complete(1, "import_program", path=str(encoded), decode=True)
        self.assert_imported(imported)
        self.assertEqual(counter.read_bytes().splitlines(), [b"decode", b"decode"])
        self.complete(2, "seek_queue", frame=peer.FRAMES + SEGMENT_FRAMES + 1, queue_revision=1)
        previous = self.run
        state = self.stop_saving(3)
        self.assertEqual(state["storage"], {
            "source_bytes": startup_bytes,
            "canonical_bytes": (44 + peer.FRAMES * 4)
                               + 2 * 44 + (SEGMENT_FRAMES + TAIL_FRAMES) * 4})
        self.assert_segments(state, previous)
        encoded.write_bytes(b"original encoded media replaced after admission")
        self.program.write_bytes(b"original uncompressed program replaced after admission")
        self.source.write_bytes(b"original startup media replaced after admission")

        ready = self.restore_saving(previous)
        self.assertEqual((ready["track"], ready["entry"], ready["frame"]), (2, 3, 1))
        self.send(1, "resume")
        self.wait_event("queue_ended")
        self.assert_capture(1, self.program_pcm[(SEGMENT_FRAMES + 1) * 4:])
        restored = self.stop_saving(2)
        self.assertEqual(restored["storage"], state["storage"])
        self.assert_segments(restored, self.run)
        self.assertEqual(counter.read_bytes().splitlines(), [b"decode", b"decode"])


if __name__ == "__main__":
    unittest.main()
