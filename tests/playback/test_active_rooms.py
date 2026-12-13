"""Exercise standby, transitions and relative gains on one fixed host timeline."""
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group
import mix
from live_mix import LiveMix, control_pipe


def plan(**fields):
    return mix.parse_plan({"schema": mix.SCHEMA, **fields}, members=(1, 19, 701), frames=1024)


def samples(renderer, member, start, count):
    pcm = struct.pack("<hh", 16000, -8000) * count
    return list(struct.iter_unpack("<hh", renderer.render(member, start, pcm)))


def command(seq, **updates):
    return (json.dumps({"seq": seq, "ramp_frames": 4, **updates}) + "\n").encode()


class ActiveRoomTests(unittest.TestCase):
    def pipe(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        self.addCleanup(os.close, writer)
        return reader, writer

    def test_active_rooms_must_be_a_unique_subset_of_member_ids(self):
        self.assertNotIn("active_rooms", plan().metadata())
        for value in (None, 1, "1", [1, 1], [True], [1.0], ["19"], [7], [[]], [1, 19, 701, 2]):
            with self.subTest(value=value):
                with self.assertRaisesRegex(mix.MixError, "invalid_active_rooms"):
                    plan(active_rooms=value)
                with self.assertRaisesRegex(mix.MixError, "invalid_active_rooms"):
                    plan(events=[{"at_frame": 1, "ramp_frames": 2, "active_rooms": value}])

    def test_all_standby_preserves_provisioned_members_and_master_intent(self):
        renderer = plan(active_rooms=[], master={"gain_percent": 50},
                        events=[{"at_frame": 1, "ramp_frames": 2, "active_rooms": [1]},
                                {"at_frame": 5, "ramp_frames": 2, "active_rooms": []}])
        self.assertEqual(renderer.members, (1, 19, 701))
        self.assertEqual(renderer.metadata()["active_rooms"], [])
        self.assertEqual([s[0] for s in samples(renderer, 1, 0, 9)],
                         [0, 0, 4000, 8000, 8000, 8000, 4000, 0, 0])
        self.assertEqual(samples(renderer, 19, 0, 9), [(0, 0)] * 9)
        with self.assertRaisesRegex(mix.MixError, "invalid_members"):
            mix.parse_plan(renderer.metadata(), members=(), frames=1024)

    def test_standby_remembers_role_gain_and_mute_independently(self):
        renderer = plan(active_rooms=[701, 1],
                        members={"19": {"role": "right"}, "701": {"muted": True}},
                        events=[
                            {"at_frame": 1, "ramp_frames": 2, "members": {"19": {"gain_delta_percent": -50}}},
                            {"at_frame": 5, "ramp_frames": 4, "active_rooms": [19]},
                            {"at_frame": 11, "ramp_frames": 2, "active_rooms": [701, 19]},
                            {"at_frame": 14, "ramp_frames": 2, "master": {"muted": True}},
                            {"at_frame": 17, "ramp_frames": 2, "active_rooms": [1, 701],
                             "members": {"701": {"muted": False}}},
                            {"at_frame": 21, "ramp_frames": 2, "master": {"muted": False}}])
        self.assertEqual(renderer.metadata()["active_rooms"], [1, 701])
        self.assertEqual(renderer.metadata()["events"][2]["active_rooms"], [19, 701])
        self.assertEqual(samples(renderer, 1, 5, 5),
                         [(16000, -8000), (12000, -6000), (8000, -4000), (4000, -2000), (0, 0)])
        self.assertEqual(samples(renderer, 19, 0, 11),
                         [(0, 0)] * 6 + [(n, n) for n in (-1000, -2000, -3000, -4000, -4000)])
        self.assertEqual(samples(renderer, 701, 0, 24),
                         [(0, 0)] * 22 + [(8000, -4000), (16000, -8000)])
        self.assertEqual(samples(renderer, 19, 16, 8), [(0, 0)] * 8)

    def test_reversing_a_handoff_starts_from_each_current_gain(self):
        renderer = plan(active_rooms=[1],
                        events=[{"at_frame": 251, "ramp_frames": 8, "active_rooms": [19]},
                                {"at_frame": 255, "ramp_frames": 4, "active_rooms": [1]}])
        self.assertEqual([s[0] for s in samples(renderer, 1, 251, 9)],
                         [16000, 14000, 12000, 10000, 8000, 10000, 12000, 14000, 16000])
        self.assertEqual([s[0] for s in samples(renderer, 19, 251, 9)],
                         [0, 2000, 4000, 6000, 8000, 6000, 4000, 2000, 0])

    def test_delta_targets_prior_intent_and_clamps_before_composition(self):
        renderer = plan(master={"gain_percent": 50}, events=[
            {"at_frame": 0, "ramp_frames": 8, "master": {"gain_delta_percent": -100}},
            {"at_frame": 4, "ramp_frames": 2, "master": {"gain_delta_percent": 50},
             "members": {"19": {"gain_delta_percent": -50}}},
            {"at_frame": 7, "ramp_frames": 2, "master": {"gain_delta_percent": 100},
             "members": {"19": {"gain_delta_percent": 100}}},
            {"at_frame": 10, "ramp_frames": 2, "members": {"19": {"gain_delta_percent": -100}}}])
        self.assertEqual([s[0] for s in samples(renderer, 1, 0, 10)],
                         [8000, 7000, 6000, 5000, 4000, 6000, 8000, 8000, 12000, 16000])
        self.assertEqual([s[0] for s in samples(renderer, 19, 4, 9)],
                         [4000, 4000, 4000, 4000, 10000, 16000, 16000, 8000, 0])

    def test_relative_gain_only_allowed_in_unambiguous_updates(self):
        with self.assertRaisesRegex(mix.MixError, "invalid_settings"):
            plan(master={"gain_delta_percent": 1})
        with self.assertRaisesRegex(mix.MixError, "invalid_settings"):
            plan(members={"1": {"gain_delta_percent": 1}})
        for patch in [{"gain_delta_percent": v} for v in (-101, 101, None, True, 1.0, "-1")] + [
                {"gain_delta_percent": 0, "gain_percent": 20}]:
            with self.subTest(patch=patch), self.assertRaisesRegex(mix.MixError, "invalid_gain_delta"):
                plan(events=[{"at_frame": 5, "ramp_frames": 4, "master": patch}])

    def test_invalid_batch_and_duplicate_do_not_move_room_or_repeat_delta(self):
        reader, writer = self.pipe()
        observed = []
        live = LiveMix(reader, plan(active_rooms=[1]), (1, 19, 701), 1024, on_applied=observed.append)
        wrong = command(4, active_rooms=[999], master={"gain_delta_percent": -25})
        valid = command(4, active_rooms=[701, 19], master={"gain_delta_percent": -25})
        with control_pipe(reader, None):
            os.write(writer, wrong + valid + valid)
            first, second, third = (live.before_block(i) for i in (0, 256, 512))
        self.assertEqual(samples(first, 1, 8, 1), [(16000, -8000)])
        self.assertEqual(samples(first, 19, 8, 1), [(0, 0)])
        self.assertEqual([s[0] for s in samples(second, 19, 256, 5)], [0, 3000, 6000, 9000, 12000])
        self.assertEqual(samples(third, 19, 516, 1), [(12000, -6000)])
        self.assertEqual(live.receipt()["rejected"], {"invalid_active_rooms": 1, "stale_sequence": 1})
        self.assertEqual(observed, [{"seq": 4, "at_frame": 256, "ramp_frames": 4,
                                     "active_rooms": [19, 701], "master": {"gain_delta_percent": -25}}])

    def test_group_delivers_current_samples_across_live_and_scheduled_changes(self):
        # Independent UDP fixture receivers authenticate each block and check
        # the common presentation time, even while their room is in standby.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            receiver = root / "receiver"
            fixture = ROOT / "tests/playback/test_wave_group.py"
            receiver.write_text(f"#!{sys.executable}\nimport runpy\n"
                                f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n")
            receiver.chmod(0o700)
            frames = 777
            source = root / "source.wav"
            with wave.open(str(source), "wb") as out:
                out.setparams((2, 2, 48000, 0, "NONE", ""))
                out.writeframes(b"".join(struct.pack("<hh", 8*i, -8*i) for i in range(frames)))
            path = root / "mix.json"
            path.write_text(json.dumps({"schema": mix.SCHEMA, "active_rooms": [1],
                                        "events": [{"at_frame": 509, "ramp_frames": 4,
                                                    "active_rooms": [2, 1]}]}))
            reader, writer = self.pipe()
            os.write(writer, command(1, members={"2": {"gain_delta_percent": -50}})
                     + command(2, active_rooms=[2]))
            output = root / "run"
            result = group.play(receiver, source, 2, output, wav_frames=frames,
                                mix_path=path, mix_control_fd=reader)
            self.assertEqual(result["mix_control"]["applied"],
                             [{"seq": 1, "at_frame": 0}, {"seq": 2, "at_frame": 256}])
            replay = mix.parse_plan(result["mix"], members=[1, 2], frames=frames)
            for room in (1, 2):
                expected = bytearray()
                for i in range(frames):
                    join = min(4, max(0, i - 256))
                    rejoin = min(4, max(0, i - 509))
                    value = 2*i*(4 - join + rejoin) if room == 1 else i*join
                    expected.extend(struct.pack("<hh", value, -value))
                with wave.open(str(output / "audio" / f"member-{room}.wav"), "rb") as capture:
                    self.assertEqual(capture.readframes(frames + 1), expected)
                for i in (0, 256, 512, 768):
                    block = b"".join(struct.pack("<hh", 8*j, -8*j) for j in range(i, min(i+256, frames)))
                    self.assertEqual(replay.render(room, i, block), expected[i*4:(i+256)*4])


if __name__ == "__main__":
    unittest.main()
