"""Recover authenticated PCM across receiver rollover on isolated loopback."""
import hashlib
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import continuous
from cancellation import Cancellation
from pcm import EXPORT_BATCH_BLOCKS
import test_wave_group as fixtures


class _DropFirst(socket.socket):
    """Lose every original before the independent receiver sees it.

    Only byte-identical retries from the same sender reach the fixture's
    authenticator, sample oracle and FFWR feedback. No sender is mocked.
    """
    def recvfrom(self, size):
        if not hasattr(self, "pending"):
            self.pending = set()
        while True:
            packet = super().recvfrom(size)
            if packet in self.pending:
                self.pending.remove(packet)
                return packet
            self.pending.add(packet)
            if len(self.pending) > 16:
                raise AssertionError("missing identical retry within credit window")


class ContinuousLossTests(unittest.TestCase):
    setUp = fixtures.WaveGroupTests.setUp
    make_program = fixtures.WaveGroupTests.make_program

    def lossy_receiver(self):
        self.receiver.write_text(f"#!{sys.executable}\nimport runpy\n"
                                 f"runpy.run_path({str(Path(__file__).resolve())!r}, "
                                 "run_name='__loss_receiver__')\n")
        return self.receiver

    def test_second_copies_recover_two_rooms_across_real_ten_second_rollover(self):
        boundary = 480_000
        frames = boundary + 257
        # Divisible by eight so the transition is exact in both channels.
        sample = struct.pack("<hh", 12000, -16000)
        with wave.open(str(self.source), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(sample * frames)
        mix = self.directory / "mix.json"
        mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "active_rooms": [1],
                                   "events": [{"at_frame": boundary - 4, "ramp_frames": 8,
                                               "active_rooms": [2]}]}))
        output = self.directory / "run"
        result = subprocess.run([sys.executable, str(ROOT / "scripts/playback/continuous.py"),
                                 "--binary", str(self.lossy_receiver()), "--program", str(self.source),
                                 "--members", "2", "--mix", str(mix), "--pcm-copies", "2",
                                 "--output-dir", str(output)], capture_output=True, timeout=45)
        self.assertEqual(result.returncode, 0, result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary, json.loads((output / "audio/session.json").read_bytes()))
        self.assertEqual(summary["pcm_copies"], 2)
        self.assertEqual(summary["frames"], frames)
        for member in summary["members"].values():
            self.assertEqual((member["duplicate_packets"], member["expired_duplicates"]), (1877, 0))
        for index, blocks in enumerate((1875, 2)):
            receipt = json.loads((output / f"segment-{index:04}/audio/session.json").read_bytes())
            self.assertEqual(receipt["anchor_ns"], summary["anchor_ns"] + index * 10**10)
            for peer in ("1", "2"):
                counters = receipt["transport"][peer]
                self.assertEqual(counters["sent_packets"], blocks)
                self.assertEqual(counters["consumed_next"], blocks)
                self.assertEqual(counters["sent_copies"], 2 * blocks)
                self.assertEqual(counters["duplicate_packets"], blocks)
                self.assertEqual(counters["expired_duplicates"], 0)
        for member, gains in ((1, range(8, 0, -1)), (2, range(8))):
            before, after = (sample, bytes(4)) if member == 1 else (bytes(4), sample)
            ramp = b"".join(struct.pack("<hh", 1500 * g, -2000 * g) for g in gains)
            expected = before * (boundary - 4) + ramp + after * (frames - boundary - 4)
            name = f"member-{member}"
            with wave.open(str(output / f"audio/{name}.wav"), "rb") as reader:
                self.assertEqual(reader.readframes(frames + 1), expected)
            self.assertEqual(summary["members"][name]["pcm_sha256"], hashlib.sha256(expected).hexdigest())

    def test_invalid_copy_count_cannot_provision_a_receiver(self):
        self.make_program(257)
        with patch.object(continuous.group, "play") as send:
            for index, copies in enumerate((True, 0, 3, "2", 2.0)):
                with self.subTest(copies=copies), self.assertRaises(ValueError):
                    continuous.play_program(self.receiver, self.source, self.directory / f"bad-{index}",
                                            pcm_copies=copies, signals=Cancellation())
            send.assert_not_called()

    def test_eight_rooms_keep_receiving_during_the_previous_groups_export(self):
        # The whole first capture is verified while all eight rooms still
        # need timely originals and second copies for the next second.
        frames = 480_000 + 48_001
        pcm = struct.pack("<hh", 123, -456) * frames
        with wave.open(str(self.source), "wb") as writer:
            writer.setparams((2, 2, 48000, 0, "NONE", ""))
            writer.writeframes(pcm)
        mix = self.directory / "eight.json"
        mix.write_text(json.dumps({"schema": "ffw.playback-mix.v1", "active_rooms": [1, 3, 5, 7]}))
        output = self.directory / "eight"
        checkpoint = continuous._SegmentControl.export_checkpoint
        batches = []

        def observe(control):
            batches.append(control)
            checkpoint(control)

        with patch.object(continuous._SegmentControl, "export_checkpoint", observe):
            result = continuous.play_program(self.lossy_receiver(), self.source, output,
                                             members=8, mix_path=mix, signals=Cancellation(), pcm_copies=2)
        self.assertEqual(len(set(batches)), 1, "only the overlapping predecessor should yield")
        self.assertEqual(len(batches), 8 * (1874 // EXPORT_BATCH_BLOCKS))
        for member in range(1, 9):
            row = result["members"][f"member-{member}"]
            self.assertEqual(row["expired_duplicates"], 0)
            self.assertEqual(row["duplicate_packets"], 1875 + 188)
            expected = pcm if member % 2 else bytes(len(pcm))
            with wave.open(str(output / "audio" / row["file"]), "rb") as audio:
                self.assertEqual(audio.readframes(frames + 1), expected)

    def test_provision_starts_every_room_before_waiting_on_ready(self):
        commands = []

        class Children:
            def spawn(self, name, args):
                return int(name.split("-")[1])

            def command(self, member, command):
                commands.append((member, command.split()[0]))

            def event(child, member, event):
                self.assertEqual(commands, [(7, "KEY"), (19, "KEY"), (41, "KEY")])
                self.assertEqual(event, "ready")
                return {"peer_id": member, "media": f"127.0.0.1:{10000 + member}",
                        "control": f"127.0.0.1:{20000 + member}"}

        profiles = dict.fromkeys((7, 19, 41), "prepared")
        peers, receivers = continuous.group.provision_receivers(
            Children(), self.receiver, profiles, self.directory, bytes(32), [])
        self.assertEqual(set(peers), set(profiles))
        self.assertEqual(set(receivers), set(profiles))

    def test_inconsistent_copy_receipt_withholds_even_complete_samples(self):
        self.make_program(257)
        output = self.directory / "corrupt"
        play = continuous.group.play

        def corrupt(binary, source, members, folder, **options):
            result = play(binary, source, members, folder, **options)
            path = folder / "audio/session.json"
            row = json.loads(path.read_bytes())
            row["transport"]["2"]["duplicate_packets"] -= 1
            path.write_text(json.dumps(row))
            return result

        with patch.object(continuous.group, "play", side_effect=corrupt), self.assertRaises(ValueError):
            continuous.play_program(self.lossy_receiver(), self.source, output,
                                    members=2, pcm_copies=2, signals=Cancellation())
        self.assertTrue((output / "segment-0000/audio/member-2.wav").is_file())
        self.assertFalse((output / "audio").exists())


if __name__ == "__loss_receiver__":
    with patch.object(socket, "socket", _DropFirst):
        fixtures.receive(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
