"""Interactive room changes share one timeline even during receiver rollover."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
from cancellation import Cancellation
import continuous
from live_mix import control_pipe
from mix import MixError, SCHEMA, parse_program_plan
from program_control import ProgramControl, ProgramLiveWindow
import session_program
import test_wave_group as fixtures


def command(seq, ramp=128, **kwargs):
    return (json.dumps({"seq": seq, "ramp_frames": ramp, **kwargs}) + "\n").encode()


class ProgramControlTests(unittest.TestCase):
    def setUp(self):
        fixtures.WaveGroupTests.setUp(self)
        self.rd, self.wr = os.pipe()
        self.addCleanup(os.close, self.rd)
        self.addCleanup(os.close, self.wr)

    def test_fragmentation_sequence_and_ramps_survive_window_switch(self):
        plan = parse_program_plan({"schema": SCHEMA, "active_rooms": [7],
                                   "events": [{"at_frame": 480_031, "ramp_frames": 64,
                                               "master": {"gain_delta_percent": -19}}]},
                                  members=[7, 13], frames=1_040_000)
        owner = ProgramControl(self.rd, plan, [7, 13], plan.frames)
        old = ProgramLiveWindow(owner, 0, 480_000)
        new = ProgramLiveWindow(owner, 480_000, 480_000)
        data = struct.pack("<hh", 12345, -21941) * 256
        with control_pipe(self.rd, None):
            first = command(1, 512, active_rooms=[13])
            second = command(2, members={"13": {"gain_delta_percent": -25}})
            os.write(self.wr, first + second[:5])
            a = old.before_block(479_488)
            b = old.before_block(479_744)
            record = old.metadata()
            os.write(self.wr, second[5:] + first)
            c = new.before_block(0)
            d = new.before_block(256)
            self.assertEqual(owner.receipt()["applied"], [{"seq": 1, "at_frame": 479_488},
                                                          {"seq": 2, "at_frame": 480_000}])
            self.assertEqual(owner.receipt()["rejected"], {"stale_sequence": 1})
            self.assertEqual(record, old.metadata())
            self.assertEqual(len(record["plan"]["events"]), 1)
            replay = parse_program_plan(owner.metadata(), members=[7, 13], frames=plan.frames)
            for frame, window, snapshot in ((479488, old, a), (479744, old, b), (0, new, c), (256, new, d)):
                for room in (7, 13):
                    self.assertEqual(snapshot.render(room, frame, data),
                                     replay.render(room, window.start + frame, data))
        self.assertTrue(os.get_blocking(self.rd))

    def test_delayed_tail_cannot_consume_commands_or_change_future_audio(self):
        owner = ProgramControl(self.rd, None, [1], 1024)
        old, new = ProgramLiveWindow(owner, 0, 512), ProgramLiveWindow(owner, 512, 512)
        pcm = struct.pack("<hh", 16384, -8192) * 256
        with control_pipe(self.rd, None):
            os.write(self.wr, command(1, master={"gain_delta_percent": -50}))
            new_first = new.before_block(0)
            os.write(self.wr, command(2, master={"muted": True}))
            self.assertEqual(old.before_block(256).render(1, 256, pcm), pcm)
            self.assertEqual(new.before_block(0).render(1, 0, pcm), new_first.render(1, 0, pcm))
            last = new.before_block(256).render(1, 256, pcm)
            self.assertEqual(last[:4], struct.pack("<hh", 8192, -4096))
            self.assertEqual(last[512:], bytes(512))
            self.assertEqual(owner.receipt()["applied"], [{"seq": 1, "at_frame": 512},
                                                          {"seq": 2, "at_frame": 768}])
            self.assertEqual(old.metadata()["plan"]["events"], [])

    def test_short_last_packet_does_not_consume_next_windows_scheduled_event(self):
        plan = parse_program_plan({"schema": SCHEMA, "events": [
            {"at_frame": 305, "ramp_frames": 5, "master": {"gain_percent": 100}}]},
            members=[19], frames=620)
        owner = ProgramControl(self.rd, plan, [19], 620)
        with control_pipe(self.rd, None):
            ProgramLiveWindow(owner, 0, 300).before_block(256)
            os.write(self.wr, command(1, 4, master={"gain_percent": 0}))
            packet = ProgramLiveWindow(owner, 300, 320).before_block(0)
            data = struct.pack("<hh", 16000, -16000) * 256
            rendered = packet.render(19, 0, data)
            self.assertEqual(rendered[16:24], bytes(8))
            self.assertEqual(rendered[40:], data[40:])
            with self.assertRaises(MixError):
                packet.render(19, 256, data)

    def test_commands_cross_packet_and_overlapping_receiver_boundaries(self):
        boundary = 24_000
        frames = boundary + 10000
        sample = struct.pack("<hh", 16384, -8192)
        with wave.open(str(self.source), "wb") as w:
            w.setparams((2, 2, 48000, 0, "NONE", ""))
            w.writeframes(sample * frames)
        output = self.directory / "control"
        os.write(self.wr, command(1, 32768, active_rooms=[]))
        with patch.object(session_program, "SEGMENT_FRAMES", boundary):
            result = continuous.play_program(self.receiver, self.source, output, signals=Cancellation(),
                                             mix_control_fd=self.rd)
        self.assertTrue(os.get_blocking(self.rd))
        self.assertEqual(result["mix_control"]["applied"], [{"seq": 1, "at_frame": 0}])
        self.assertEqual(len(result["segments"]), 2)
        for room in (1, 2):
            with wave.open(str(output / f"audio/member-{room}.wav"), "rb") as w:
                samples = w.readframes(frames)
            for at in (0, 256, boundary - 4, boundary, boundary + 512):
                self.assertEqual(struct.unpack_from("<hh", samples, at * 4),
                                 (16384 - at // 2, -8192 + at // 4))

    def test_cli_rejects_corrupted_window_and_restores_pipe(self):
        fixtures.WaveGroupTests.make_program(self, 512)
        output = self.directory / "original"
        os.write(self.wr, command(5, master={"gain_percent": 0}))
        execute = [sys.executable, str(ROOT / "scripts/playback/continuous.py"), "--binary", str(self.receiver),
                   "--program", str(self.source), "--mix-control-fd", str(self.rd), "--output-dir", str(output)]
        result = subprocess.run(execute, pass_fds=(self.rd,), capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["mix_control"]["applied"], [{"at_frame": 0, "seq": 5}])
        self.assertTrue(os.get_blocking(self.rd))
        original = continuous.assemble
        def tamper(*args, **kwargs):
            folder = args[0]
            path = folder / "segment-0000/audio/session.json"
            report = json.loads(path.read_bytes())
            report["mix"]["plan"]["events"] = []
            path.write_text(json.dumps(report))
            return original(*args, **kwargs)
        os.write(self.wr, command(6, master={"muted": True}))
        bad = self.directory / "bad"
        with patch.object(continuous, "assemble", side_effect=tamper), self.assertRaisesRegex(ValueError, "mix window"):
            continuous.play_program(self.receiver, self.source, bad, mix_control_fd=self.rd,
                                    signals=Cancellation())
        self.assertTrue(os.get_blocking(self.rd))
        self.assertFalse((bad / "audio").exists())


if __name__ == "__main__":
    unittest.main()
