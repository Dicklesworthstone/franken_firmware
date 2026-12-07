"""Captured RTP reaches both independent UDP peers through the session owner.

The owner, preparation worker, converter and transport run as real host
processes. These peers validate packets and samples, not native or hardware
rendering. Restore must need neither the original capture nor its converter.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_checkpoint
import test_session_process as peer
import test_session_checkpoint_process as checkpoints
from test_rtp_source import packet, dump, report, control


class RtpProcessTests(unittest.TestCase):
    setUp = peer.SessionProcessTests.setUp
    write_wave = staticmethod(peer.SessionProcessTests.write_wave)
    retire = peer.SessionProcessTests.retire
    send = peer.SessionProcessTests.send
    wait_event = peer.SessionProcessTests.wait_event
    held = peer.SessionProcessTests.held
    start = peer.SessionProcessTests.start
    stop = peer.SessionProcessTests.stop
    assert_capture = peer.SessionProcessTests.assert_capture
    complete = checkpoints.CheckpointProcessTests.complete
    stop_saving = checkpoints.CheckpointProcessTests.stop_saving
    restore_saving = checkpoints.CheckpointProcessTests.restore_saving

    def capture(self, *, rate=48000, payload_type=97):
        count = 1777
        pairs = [((frame * 997 + 37) % 65536 - 32768,
                  32767 - (frame * 277 + 19) % 65536) for frame in range(count)]
        big = b"".join(struct.pack(">hh", *pair) for pair in pairs)
        little = b"".join(struct.pack("<hh", *pair) for pair in pairs)
        first = packet(65535, 0xffffff00, big[:257 * 4], pt=payload_type)
        second = packet(0, 1, big[257 * 4:], pt=payload_type)
        wire = dump(second, first, second) + control(report(0xffffff00, 1 << 42))
        path = self.root / "synthetic-capture.rtpdump"
        path.write_bytes(wire)
        return path, wire, little, big

    def start_saving(self):
        self.process = subprocess.Popen(
            [sys.executable, str(peer.SESSION), "--binary", str(self.binary), "--input", str(self.source),
             "--room-catalog", str(self.catalog), "--group", "selected", "--output-dir", str(self.run),
             "--checkpoint-on-stop"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "FFW_SESSION_PROCESS_FAULT": "no-hold"})
        self.assertEqual(self.wait_event("ready")["state"], "paused")

    def test_frozen_capture_restores_sender_clock_and_exact_suffix_for_both_rooms(self):
        path, wire, pcm, _ = self.capture()
        self.start_saving()
        admitted = self.complete(1, "import_rtp", path=str(path), rate=48000, payload_type=97)
        self.assertEqual((admitted["affected_entry"], admitted["imported_frames"]), (2, len(pcm) // 4))
        self.assertEqual(admitted["rtp"]["capture_sha256"], hashlib.sha256(wire).hexdigest())
        self.assertEqual(admitted["rtp"]["canonical_pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        self.assertEqual(admitted["rtp"]["sender_clock"]["first_frame_ntp64"], "0000040000000000")
        self.assertFalse((self.run / "attempt-0001").exists())
        replay = self.complete(1, "import_rtp", path=str(path), rate=48000, payload_type=97)
        self.assertEqual(replay, {**admitted, "replayed": True})
        self.assertFalse((self.run / "imports/attempt-0002").exists())
        position = self.complete(2, "seek_queue", frame=peer.FRAMES + 37, queue_revision=1)
        self.assertEqual((position["entry"], position["frame"]), (2, 37))
        previous = self.run
        state = self.stop_saving(3)
        self.assertEqual(state["tracks"][1]["rtp"], admitted["rtp"])
        path.write_bytes(b"original capture replaced")
        self.source.write_bytes(b"original audio replaced")
        self.catalog.write_bytes(b"original catalog replaced")
        ready = self.restore_saving(previous)
        self.assertEqual((ready["state"], ready["entry"], ready["frame"]), ("paused", 2, 37))
        self.send(1, "resume")
        self.wait_event("queue_ended")
        self.assert_capture(1, pcm[37 * 4:])
        restored = self.stop_saving(2)
        self.assertEqual(restored["tracks"][1]["rtp"], admitted["rtp"])
        self.assertEqual(restored["storage"], state["storage"])
        self.assertNotIn(str(path), json.dumps(self.events))

        # A valid-looking provenance record cannot bind a different horizon.
        manifest = self.run / "checkpoint.json"
        manifest.chmod(0o600)
        restored["tracks"][1]["rtp"]["canonical_frames"] += 1
        manifest.write_text(json.dumps(restored))
        with self.assertRaisesRegex(session_checkpoint.CheckpointError, "invalid_checkpoint_track"):
            session_checkpoint.load_checkpoint(self.run)

    def test_import_while_playing_keeps_output_then_pause_fences_capture_selection(self):
        path, _, pcm, _ = self.capture()
        self.start()
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        self.held()
        admitted = self.complete(2, "import_rtp", path=str(path), rate=48000, payload_type=97)
        self.assertEqual((admitted["state"], admitted["entry"], admitted["frame"]), ("playing", 1, None))
        paused = self.complete(3, "pause")
        self.assertEqual((paused["frame"], paused["stop_confirmed"]), (256, True))
        self.complete(4, "select", entry=admitted["affected_entry"])
        path.write_bytes(b"original replaced after capture admission")
        self.send(5, "play")
        self.wait_event("queue_ended")
        self.assert_capture(2, pcm)
        self.stop(6)

    def test_discontinuous_capture_rejects_without_poisoning_later_admission(self):
        path, wire, _, _ = self.capture()
        path.write_bytes(dump(packet(1, 0, bytes(4)), packet(3, 1, bytes(4))))
        self.start(fault="no-hold")
        self.send(1, "import_rtp", path=str(path), rate=48000, payload_type=97)
        rejected = self.wait_event("rejected", seq=1)
        self.assertEqual(rejected["reason"], "invalid_rtp_source")
        current = self.complete(2, "queue")
        self.assertEqual((current["sources"], current["queue_revision"]), (1, 0))
        self.assertFalse((self.run / "attempt-0001").exists())
        path.write_bytes(wire)
        imported = self.complete(3, "import_rtp", path=str(path), rate=48000, payload_type=97)
        self.assertEqual((imported["event"], imported["affected_entry"]), ("completed", 2))
        self.stop(4)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires FFmpeg for 44.1 kHz conversion")
    def test_44100_capture_converts_once_and_renders_one_canonical_program(self):
        path, _, _, big = self.capture(rate=44100, payload_type=10)
        self.start(fault="no-hold")
        admitted = self.complete(1, "import_rtp", path=str(path), rate=44100, payload_type=10)
        frames = (1777 * 160 + 146) // 147
        self.assertEqual(admitted["imported_frames"], frames)
        proof = admitted["rtp"]["conversion"]["decoder"]
        self.assertTrue(proof["complete"])
        self.assertEqual((proof["frames"], proof["returncode"]), (frames, 0))
        oracle = subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "s16be",
                                 "-ar", "44100", "-ac", "2", "-i", "pipe:0", "-ar", "48000",
                                 "-f", "s16le", "pipe:1"], input=big + bytes(256),
                                capture_output=True, check=True, timeout=10)
        pcm = oracle.stdout[:frames * 4]
        self.assertEqual(len(pcm), frames * 4)
        self.assertEqual(admitted["rtp"]["canonical_pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        self.complete(2, "select", entry=2)
        self.send(3, "play")
        self.wait_event("queue_ended")
        self.assert_capture(1, pcm)
        self.stop(4)


if __name__ == "__main__":
    unittest.main()
