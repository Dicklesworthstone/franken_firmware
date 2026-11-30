"""Exercise interactive group controls with an independent localhost receiver."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from live_mix import MAX_LINE, LiveMix, control_pipe
from mix import MAX_EVENTS, MixError, parse_plan


def command(seq, **fields):
    return (json.dumps({"seq": seq, "ramp_frames": 4, **fields}) + "\n").encode()


class ControlPipeTests(unittest.TestCase):
    def setUp(self):
        self.reader, self.writer = os.pipe()
        self.addCleanup(os.close, self.reader)
        self.addCleanup(os.close, self.writer)

    def test_fragmentation_backpressure_and_atomic_rejections(self):
        session = LiveMix(self.reader, None, [4, 91], 8192)
        good = command(1, members={"91": {"gain_percent": 25}})
        with control_pipe(self.reader, None):
            self.assertFalse(os.get_blocking(self.reader))
            os.write(self.writer, good[:10])
            session.before_block(0)
            os.write(self.writer, good[10:] + good + command(2, master={"muted": True},
                                                             members={"7": {"muted": True}}))
            for frame in (256, 512, 768):
                session.before_block(frame)
            # The failed group edit must neither change master gain nor retire seq 2.
            os.write(self.writer, command(2, master={"gain_percent": 50}))
            session.before_block(1024)
            os.write(self.writer, b"x" * (MAX_LINE + 1))
            session.before_block(1280)
            os.write(self.writer, b"x\n" + command(3, members={"91": {"muted": True}}))
            session.before_block(1536)
            session.before_block(1792)
            evidence = session.receipt()
            self.assertEqual(evidence["rejected"], {"stale_sequence": 1, "unknown_member": 1,
                                                    "oversized_command": 1})
            self.assertEqual(evidence["applied"], [{"seq": 1, "at_frame": 256},
                                                   {"seq": 2, "at_frame": 1024},
                                                   {"seq": 3, "at_frame": 1792}])
            self.assertEqual(session.plan.render(4, 260, struct.pack("<hh", 12000, -12000)),
                             struct.pack("<hh", 12000, -12000))
            self.assertEqual(session.plan.render(91, 260, struct.pack("<hh", 12000, -12000)),
                             struct.pack("<hh", 3000, -3000))
        self.assertTrue(os.get_blocking(self.reader))

    def test_empty_and_partial_eof_and_fd_restoration_on_error(self):
        with os.fdopen(os.dup(self.reader), "rb") as duplicate, \
                self.assertRaisesRegex(MixError, "independent_control_pipe"):
            with control_pipe(self.reader, duplicate):
                self.fail("audio and control alias admitted")
        with self.assertRaisesRegex(MixError, "independent_control_pipe"):
            with control_pipe(self.writer, None):
                self.fail("write end admitted")
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        os.write(writer, b'{"seq":1')
        os.close(writer)
        session = LiveMix(reader, None, [1], 2048)
        with self.assertRaisesRegex(RuntimeError, "test"):
            with control_pipe(reader, None):
                for frame in (0, 256, 512):
                    session.before_block(frame)
                raise RuntimeError("test")
        self.assertEqual(session.receipt(), {"applied": [], "rejected": {"incomplete_command": 1},
                                            "eof_observed": True})
        self.assertTrue(os.get_blocking(reader))

    def test_scheduled_and_live_events_share_a_replayable_timeline_and_budget(self):
        plan = parse_plan({"schema": "ffw.playback-mix.v1", "members": {"3": {"role": "right"}},
                           "events": [{"at_frame": 256 + i * 256, "ramp_frames": 1,
                                       "master": {"gain_percent": 50}} for i in range(MAX_EVENTS - 1)]},
                          members=[3], frames=40_000)
        session = LiveMix(self.reader, plan, [3], 40_000)
        with control_pipe(self.reader, None):
            os.write(self.writer, command(1, master={"muted": True}) * 2)
            session.before_block(256)
            session.before_block(33_024)
            os.write(self.writer, command(2, master={"muted": False}))
            session.before_block(33_280)
        self.assertEqual(session.receipt()["rejected"], {"scheduled_frame": 1, "event_limit": 1})
        self.assertEqual(session.metadata()["events"][-1],
                         {"at_frame": 33_024, "ramp_frames": 4, "master": {"muted": True}})

    def test_live_and_scheduled_updates_inside_packets_match_static_replay(self):
        # Fill the shared event budget. The first packet has 126 scheduled
        # changes after the live command; packet two interrupts the last ramp.
        peers = range(11, 19)
        scheduled = [{"at_frame": i + 1, "ramp_frames": 350, "members": {
            str(p): {"gain_percent": (i + p) % 101} for p in peers}} for i in range(126)]
        base = parse_plan({"schema": "ffw.playback-mix.v1", "events": scheduled},
                          members=peers, frames=1024)
        controller = LiveMix(self.reader, base, peers, 1024)
        snapshots = []
        with control_pipe(self.reader, None):
            os.write(self.writer, command(1, master={"gain_percent": 65}))
            snapshots.append(controller.before_block(0))
            os.write(self.writer, command(2, members={"11": {"muted": True}}))
            for at in (256, 512, 768):
                snapshots.append(controller.before_block(at))
        metadata = controller.metadata()
        self.assertEqual(len(metadata["events"]), 128)
        self.assertEqual(controller.receipt()["rejected"], {})
        replay = parse_plan(metadata, members=peers, frames=1024)
        pcm = struct.pack("<hh", 15361, -12683) * 256
        for index, snapshot in enumerate(snapshots):
            at = index * 256
            for peer in peers:
                self.assertEqual(snapshot.render(peer, at, pcm), replay.render(peer, at, pcm))

    def test_gain_change_after_first_packet_reaches_only_selected_room(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            receiver = directory / "receiver"
            fixture = ROOT / "tests/playback/test_wave_group.py"
            receiver.write_text(f"#!{sys.executable}\nimport runpy\n"
                                f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n")
            receiver.chmod(0o700)
            wav = directory / "program.wav"
            frames = 24_000
            sample = struct.pack("<hh", 8192, -16384)
            with wave.open(str(wav), "wb") as out:
                out.setparams((2, 2, 48_000, 0, "NONE", ""))
                out.writeframes(sample * frames)
            output = directory / "run"
            rooms = directory / "rooms.json"
            rooms.write_text(json.dumps({"schema": "ffw.room-catalog.v1",
                "rooms": [{"id": 19, "label": "Kitchen", "profile": "prepared"},
                          {"id": 701, "label": "Study", "profile": "prepared"}],
                "groups": [{"id": "downstairs", "label": "Downstairs", "rooms": [701, 19]}]}))
            args = [sys.executable, str(ROOT / "scripts/playback/group.py"), "--input", str(wav),
                    "--binary", str(receiver), "--output-dir", str(output), "--room-catalog", str(rooms),
                    "--group", "downstairs",
                    "--mix-control-fd", str(self.reader)]
            env = {**os.environ, "FFW_TEST_WAVE_SIGNAL_FIRST": "1", "FFW_TEST_WAVE_SIGNAL_PEER": "19"}
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=env, pass_fds=(self.reader,)) as process:
                try:
                    deadline = time.monotonic() + 6
                    while not (output / "first-datagram.sha256").exists():
                        if process.poll() is not None:
                            _, stderr = process.communicate()
                            self.fail(f"coordinator exited before the first packet: {stderr.decode()}")
                        if time.monotonic() >= deadline:
                            self.fail("room 19 did not observe initial media")
                        time.sleep(0.003)
                    # Real producer sends this after a receiver verified packet zero.
                    update = command(1, members={"701": {"muted": True}})
                    os.write(self.writer, update + update)
                    stdout, stderr = process.communicate(timeout=8)
                finally:
                    if process.poll() is None:
                        process.kill()
            self.assertEqual(process.returncode, 0, stderr.decode())
            result = json.loads(stdout)
            self.assertEqual(json.loads((output / "audio/session.json").read_bytes()), result)
            applied = result["mix_control"]["applied"]
            self.assertEqual(len(applied), 1)
            at = applied[0]["at_frame"]
            self.assertGreater(at, 0)
            self.assertEqual(at % 256, 0)
            self.assertEqual(result["mix_control"]["rejected"], {"stale_sequence": 1})
            self.assertEqual(result["mix"]["events"], [{"at_frame": at, "ramp_frames": 4,
                                                        "members": {"701": {"muted": True}}}])
            ramp = b"".join(struct.pack("<hh", 2048 * i, -4096 * i) for i in (4, 3, 2, 1))
            expected = (sample * frames, sample * at + ramp + bytes((frames - at - 4) * 4))
            self.assertEqual(set(result["transport"]), {"19", "701"})
            for member, samples in zip((19, 701), expected):
                row = result["members"][f"member-{member}"]
                with wave.open(str(output / "audio" / row["file"]), "rb") as capture:
                    self.assertEqual(capture.readframes(frames + 1), samples)
                self.assertEqual(row["pcm_sha256"], row["expected_pcm_sha256"])
        self.assertTrue(os.get_blocking(self.reader))


if __name__ == "__main__":
    unittest.main()
