"""Exact PCM controls, bounded manifest admission and random-access envelopes."""
from dataclasses import FrozenInstanceError
import json
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import mix


def pcm(pairs):
    return b"".join(struct.pack("<hh", *pair) for pair in pairs)


def samples(data):
    return list(struct.iter_unpack("<hh", data))


def plan(*, frames=256, peer_ids=(1, 2), **fields):
    return mix.parse_plan({"schema": mix.SCHEMA, **fields}, members=peer_ids, frames=frames)


class MixTests(unittest.TestCase):
    def test_default_is_exact_identity_for_every_signed_sample(self):
        admitted = plan(frames=65_536, peer_ids=(8, 2, 1))
        self.assertEqual(admitted.members, (1, 2, 8))
        for start in range(0, 65_536, 256):
            block = pcm((i - 32768, 32767 - i) for i in range(start, start + 256))
            self.assertIs(admitted.render(2, start, block), block)
        metadata = admitted.metadata()
        self.assertEqual(metadata["master"], {"gain_percent": 100, "muted": False})
        self.assertEqual(metadata["members"]["8"],
                         {"gain_percent": 100, "muted": False, "role": "stereo"})

    def test_all_routes_include_signed_limits_and_mono_tie_rounding(self):
        original = [(-32768, 32767), (32767, 32766), (1, 0), (-1, 0), (1234, -3210)]
        admitted = plan(peer_ids=(1, 2, 3, 4), frames=5,
                        **{"members": {"1": {"role": "stereo"}, "2": {"role": "left"},
                                       "3": {"role": "right"}, "4": {"role": "mono"}}})
        block = pcm(original)
        self.assertEqual(samples(admitted.render(1, 0, block)), original)
        self.assertEqual(samples(admitted.render(2, 0, block)), [(a, a) for a, _ in original])
        self.assertEqual(samples(admitted.render(3, 0, block)), [(b, b) for _, b in original])
        self.assertEqual(samples(admitted.render(4, 0, block)),
                         [(-1, -1), (32767, 32767), (1, 1), (-1, -1), (-988, -988)])

    def test_static_master_trim_and_mute_are_composed(self):
        admitted = plan(master={"gain_percent": 80},
                        **{"members": {"1": {"gain_percent": 50},
                                       "2": {"gain_percent": 75, "muted": True}}})
        block = pcm([(10000, -10000), (32767, -32768)])
        self.assertEqual(samples(admitted.render(1, 0, block)), [(4000, -4000), (13107, -13107)])
        self.assertEqual(admitted.render(2, 0, block), bytes(len(block)))
        muted = plan(master={"muted": True})
        self.assertEqual(muted.render(1, 0, block), bytes(len(block)))

    def test_half_gain_rounds_both_signs_away_from_zero(self):
        admitted = plan(master={"gain_percent": 50})
        self.assertEqual(samples(admitted.render(1, 0, pcm([(1, -1), (3, -3), (32767, -32768)]))),
                         [(1, -1), (2, -2), (16384, -16384)])

    def test_static_routes_match_scalar_reference_for_every_signed_sample(self):
        def nearest(numerator, denominator):
            lower, remainder = divmod(numerator, denominator)
            if 2 * remainder == denominator:
                return lower if numerator < 0 else lower + 1
            return lower + int(2 * remainder > denominator)

        # Each channel visits every signed word once. The odd stride and
        # odd offset give odd sums, testing both signs of downmix ties.
        tail = [(-32768, -32768), (32767, 32767), (-3, -1), (-1, 1), (1, 3)]
        roles = ("stereo", "left", "right", "mono")
        for master, trim in ((100, 100), (100, 50), (73, 89), (1, 1)):
            gain = nearest(master * trim * 65536, 10000)
            rooms = {str(i): {"role": role, "gain_percent": trim}
                     for i, role in enumerate(roles, 1)}
            admitted = plan(frames=65536 + len(tail), peer_ids=(1, 2, 3, 4),
                            master={"gain_percent": master}, members=rooms)
            for start in range(0, 65537, 256):
                pairs = tail if start == 65536 else [
                    (n - 32768, (257 * n + 137) % 65536 - 32768) for n in range(start, start + 256)]
                block = pcm(pairs)
                stereo = [(nearest(left * gain, 65536), nearest(right * gain, 65536))
                          for left, right in pairs]
                mono = [nearest(nearest(left + right, 2) * gain, 65536) for left, right in pairs]
                expected = (stereo, [(v, v) for v, _ in stereo], [(v, v) for _, v in stereo],
                            [(v, v) for v in mono])
                for member, reference in enumerate(expected, 1):
                    self.assertEqual(admitted.render(member, start, block), pcm(reference),
                                     (master, trim, roles[member - 1], start))

    def test_simultaneous_master_and_trim_ramp_one_final_gain(self):
        admitted = plan(events=[{"at_frame": 2, "ramp_frames": 4,
                                 "master": {"gain_percent": 50},
                                 "members": {"1": {"gain_percent": 50}}}])
        output = samples(admitted.render(1, 0, pcm([(8000, -8000)] * 8)))
        # The target is 25%; the halfway point is 62.5%, not .75*.75.
        self.assertEqual([left for left, _ in output], [8000, 8000, 8000, 6500, 5000, 3500, 2000, 2000])
        self.assertEqual([right for _, right in output], [-left for left, _ in output])
        self.assertEqual(samples(admitted.render(2, 4, pcm([(8000, -8000)]))), [(6000, -6000)])

    def test_non_packet_aligned_ramp_reaches_exact_declared_endpoint(self):
        admitted = plan(master={"gain_percent": 0},
                        events=[{"at_frame": 37, "ramp_frames": 5,
                                 "master": {"gain_percent": 50}}])
        output = samples(admitted.render(1, 0, pcm([(10000, -10000)] * 45)))
        self.assertEqual(output[:38], [(0, 0)] * 38)
        self.assertEqual(output[38:], [(n, -n) for n in (1000, 2000, 3000, 4000, 5000, 5000, 5000)])

    def test_interrupted_ramp_starts_at_current_gain_without_discontinuity(self):
        admitted = plan(events=[{"at_frame": 2, "ramp_frames": 8,
                                 "master": {"gain_percent": 0}},
                                {"at_frame": 5, "ramp_frames": 4,
                                 "master": {"gain_percent": 50}}])
        output = samples(admitted.render(1, 2, pcm([(16000, -16000)] * 9)))
        expected = (16000, 14000, 12000, 10000, 9500, 9000, 8500, 8000, 8000)
        self.assertEqual(output, [(value, -value) for value in expected])

    def test_gain_updates_while_muted_preserve_intent_without_restarting_mute(self):
        admitted = plan(events=[{"at_frame": 2, "ramp_frames": 8, "master": {"muted": True}},
                                {"at_frame": 4, "ramp_frames": 7,
                                 "members": {"1": {"gain_percent": 20}}},
                                {"at_frame": 5, "ramp_frames": 10, "master": {"muted": True}},
                                {"at_frame": 14, "ramp_frames": 2, "master": {"muted": False}}])
        output = samples(admitted.render(1, 0, pcm([(10000, -10000)] * 18)))
        self.assertEqual(output[6], (5000, -5000))
        self.assertEqual(output[10:15], [(0, 0)] * 5)
        self.assertEqual(output[15:], [(1000, -1000), (2000, -2000), (2000, -2000)])

    def test_master_mute_dominates_room_unmute_and_room_mute_survives_master_unmute(self):
        admitted = plan(**{"members": {"1": {"muted": True}, "2": {"muted": True}},
                           "events": [
                               {"at_frame": 2, "ramp_frames": 2, "master": {"muted": True}},
                               {"at_frame": 3, "ramp_frames": 2, "members": {"2": {"muted": False}}},
                               {"at_frame": 8, "ramp_frames": 4, "master": {"muted": False}}]})
        self.assertEqual(admitted.render(1, 0, pcm([(10000, -10000)] * 14)), bytes(14 * 4))
        output = samples(admitted.render(2, 0, pcm([(10000, -10000)] * 14)))
        self.assertEqual(output[:9], [(0, 0)] * 9)
        self.assertEqual(output[9:], [(n, -n) for n in (2500, 5000, 7500, 10000, 10000)])

    def test_unrelated_room_event_does_not_change_existing_ramp(self):
        admitted = plan(events=[{"at_frame": 2, "ramp_frames": 8,
                                 "members": {"1": {"muted": True}}},
                                {"at_frame": 4, "ramp_frames": 7,
                                 "members": {"2": {"gain_percent": 50}}}])
        self.assertEqual(samples(admitted.render(1, 6, pcm([(8000, -8000)] * 5))),
                         [(4000, -4000), (3000, -3000), (2000, -2000), (1000, -1000), (0, 0)])

    def test_event_at_zero_preserves_initial_sample_and_changes_following_samples(self):
        admitted = plan(events=[{"at_frame": 0, "ramp_frames": 2, "master": {"gain_percent": 0}}])
        self.assertEqual(samples(admitted.render(1, 0, pcm([(8000, -8000)] * 4))),
                         [(8000, -8000), (4000, -4000), (0, 0), (0, 0)])

    def test_block_splitting_and_reverse_random_access_are_identical(self):
        rng = random.Random(29723)
        original = pcm((rng.randrange(-32768, 32768), rng.randrange(-32768, 32768)) for _ in range(1025))
        admitted = plan(frames=1025, **{"members": {"1": {"role": "mono", "gain_percent": 83}},
                                       "events": [
                                           {"at_frame": 37, "ramp_frames": 151, "master": {"gain_percent": 21}},
                                           {"at_frame": 130, "ramp_frames": 241, "members": {"1": {"muted": True}}},
                                           {"at_frame": 410, "ramp_frames": 59, "members": {"1": {"muted": False}}},
                                           {"at_frame": 513, "ramp_frames": 200, "master": {"gain_percent": 97}}]})
        expected = b"".join(admitted.render(1, start, original[start*4:(start+256)*4])
                            for start in range(0, 1025, 256))
        parts = []
        start = 0
        while start < 1025:
            end = min(1025, start + rng.randint(1, 256))
            parts.append((start, original[start*4:end*4], expected[start*4:end*4]))
            start = end
        for start, block, transformed in reversed(parts):
            self.assertEqual(admitted.render(1, start, block), transformed)
        self.assertEqual(admitted.render(2, 1025, b""), b"")

    def test_final_frame_can_be_ramp_target_and_metadata_is_replayable(self):
        original = {"schema": mix.SCHEMA, "members": {"2": {"role": "right"}},
                    "events": [{"at_frame": 252, "ramp_frames": 4, "master": {"muted": True}}]}
        admitted = mix.parse_plan(original, frames=257, members=(2, 1))
        replay = mix.parse_plan(admitted.metadata(), frames=257, members=(1, 2))
        block = pcm([(10000, -10000)] * 5)
        self.assertEqual(admitted.render(2, 252, block), replay.render(2, 252, block))
        self.assertEqual(samples(replay.render(2, 256, block[:4])), [(0, 0)])
        original["members"]["2"]["role"] = "left"
        original["events"][0]["master"]["muted"] = False
        metadata = admitted.metadata()
        metadata["members"]["2"]["role"] = "left"
        self.assertEqual(admitted.metadata()["members"]["2"]["role"], "right")
        self.assertEqual(admitted.render(2, 252, block), replay.render(2, 252, block))
        with self.assertRaises(FrozenInstanceError):
            admitted.frames = 999

    def test_full_event_and_peer_limits_are_usable(self):
        events = [{"at_frame": at, "ramp_frames": 1,
                   "master": {"gain_percent": 0 if at % 4 == 0 else 100}}
                  for at in range(0, 256, 2)]
        admitted = plan(frames=257, peer_ids=range(1, 9), events=events)
        block = pcm([(32767, -32768)] * 256)
        for member in admitted.members:
            transformed = samples(admitted.render(member, 0, block))
            self.assertEqual(transformed[0], (32767, -32768))
            self.assertEqual(transformed[1], (0, 0))
            self.assertEqual(transformed[3], (32767, -32768))

    def test_invalid_group_and_render_arguments_are_rejected(self):
        for peers in ((), (1, 1), (True,), (0,), (-1,), (0x1000000,), tuple(range(1, 10)), None):
            with self.subTest(peers=peers), self.assertRaises(mix.MixError):
                plan(peer_ids=peers)
        for frames in (False, 0, -1, 1_000_001, 1.0, "10"):
            with self.subTest(frames=frames), self.assertRaises(mix.MixError):
                plan(frames=frames)
        admitted = plan(frames=10)
        for peer, start, block in ((True, 0, bytes(4)), (3, 0, bytes(4)),
                                   (1, True, bytes(4)), (1, -1, bytes(4)),
                                   (1, 10, bytes(4)), (1, 11, b""), (1, 9, bytes(8)),
                                   (1, 0, b"abc"), (1, 0, bytearray(4)), (1, 0, "pcm"),
                                   (1, 0, bytes(257*4))):
            with self.subTest(peer=peer, start=start), self.assertRaises(mix.MixError):
                admitted.render(peer, start, block)

    def test_schema_settings_and_schedules_are_strict(self):
        invalid = [None, [], {}, {"schema": "ffw.other.v1"},
                   {"schema": mix.SCHEMA, "path": "private-input"}]
        for fields in ({"master": []}, {"master": {"role": "left"}},
                       {"members": []}, {"members": {"01": {}}}, {"members": {"3": {}}},
                       {"members": {1: {}}}, {"members": {"２": {}}},
                       {"members": {"1": {"role": "sub"}}}, {"members": {"1": {"role": []}}},
                       {"events": {}}, {"events": [None]}, {"events": [True]},
                       {"events": [{"at_frame": 0, "ramp_frames": 1}]},
                       {"events": [{"at_frame": 0, "ramp_frames": 1, "master": {}}]},
                       {"events": [{"at_frame": 0, "ramp_frames": 1, "members": {}}]},
                       {"events": [{"at_frame": 0, "ramp_frames": 1, "members": {"1": {}}}]},
                       {"events": [{"at_frame": 0, "ramp_frames": 1, "members": {"1": {"role": "left"}}}]},
                       {"events": [{"at_frame": 0, "ramp_frames": 1, "master": {"muted": True}, "extra": 1}]}):
            invalid.append({"schema": mix.SCHEMA, **fields})
        for gain in (True, False, -1, 101, 50.0, "50", None, float("nan")):
            invalid.append({"schema": mix.SCHEMA, "master": {"gain_percent": gain}})
        for muted in (0, 1, "true", None, []):
            invalid.append({"schema": mix.SCHEMA, "members": {"1": {"muted": muted}}})
        event = {"at_frame": 2, "ramp_frames": 5, "master": {"muted": True}}
        for at, duration in ((-1, 2), (True, 2), (1.0, 2), (2, True), (2, 0),
                             (2, -1), (2, 2.0), (2, 48001), (255, 1), (254, 2)):
            invalid.append({"schema": mix.SCHEMA,
                            "events": [{**event, "at_frame": at, "ramp_frames": duration}]})
        for events in ([event, event], [event, {**event, "at_frame": 1}], [event] * 129):
            invalid.append({"schema": mix.SCHEMA, "events": events})
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(mix.MixError):
                mix.parse_plan(value, frames=256, members=(1, 2))


class MixFileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "plan.json"

    def read(self):
        return mix.read_plan(self.path, members=(1, 2), frames=1000)

    def test_bounded_regular_file_normalizes_defaults(self):
        raw = json.dumps({"schema": mix.SCHEMA, "master": {"gain_percent": 50}}).encode()
        self.path.write_bytes(raw + b" " * (mix.MAX_PLAN_BYTES - len(raw)))
        admitted = self.read()
        self.assertEqual(samples(admitted.render(1, 0, pcm([(100, -100)]))), [(50, -50)])
        with self.path.open("ab") as output:
            output.write(b" ")
        with self.assertRaisesRegex(mix.MixError, "invalid_plan_file"):
            self.read()

    def test_duplicate_keys_noninteger_json_constants_and_deep_nesting_fail(self):
        invalid = [b"", b"\xff", b"{} garbage", b"[",
                   b'{"schema":"ffw.playback-mix.v1","schema":"ffw.playback-mix.v1"}',
                   b'{"schema":"ffw.playback-mix.v1","master":{"gain_percent":50,"gain_percent":100}}',
                   b'{"schema":"ffw.playback-mix.v1","members":{"1":{},"1":{}}}',
                   b'{"schema":"ffw.playback-mix.v1","master":{"gain_percent":1.0}}',
                   b'{"schema":"ffw.playback-mix.v1","master":{"gain_percent":1e1}}',
                   b"[" * 2000 + b"0" + b"]" * 2000]
        for number in (b"NaN", b"Infinity", b"-Infinity"):
            invalid.append(b'{"schema":"ffw.playback-mix.v1","master":{"gain_percent":' + number + b'}}')
        for raw in invalid:
            self.path.write_bytes(raw)
            with self.subTest(raw=raw[:100]), self.assertRaises(mix.MixError):
                self.read()

    def test_symlink_directory_fifo_and_missing_file_are_not_read(self):
        with self.assertRaises(mix.MixError):
            self.read()
        target = self.path.with_name("real.json")
        target.write_text(json.dumps({"schema": mix.SCHEMA}), encoding="utf-8")
        link = self.path.with_name("link.json")
        link.symlink_to(target)
        fifo = self.path.with_name("pipe")
        os.mkfifo(fifo)
        for source in (link, self.path.parent, fifo):
            with self.subTest(source=source.name), self.assertRaises(mix.MixError):
                mix.read_plan(source, members=(1,), frames=100)

    def test_inode_and_timestamp_changes_during_snapshot_are_rejected(self):
        self.path.write_text(json.dumps({"schema": mix.SCHEMA}), encoding="utf-8")
        before = os.stat(self.path)
        attributes = {name: getattr(before, name) for name in
                      ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")}
        for field in ("st_size", "st_mtime_ns", "st_ctime_ns"):
            changed = SimpleNamespace(**{**attributes, field: attributes[field] + 1})
            with self.subTest(field=field), mock.patch.object(mix.os, "fstat", side_effect=[before, changed]):
                with self.assertRaisesRegex(mix.MixError, "plan_changed"):
                    self.read()
        changed = SimpleNamespace(**{**attributes, "st_ino": attributes["st_ino"] + 1})
        with mock.patch.object(mix.os, "stat", return_value=changed):
            with self.assertRaisesRegex(mix.MixError, "plan_changed"):
                self.read()

    def test_errors_do_not_echo_path_or_untrusted_content(self):
        self.path.write_text(json.dumps({"schema": mix.SCHEMA,
                                         "members": {"private-identity": {}}}), encoding="utf-8")
        with self.assertRaises(mix.MixError) as caught:
            self.read()
        self.assertNotIn(str(self.path), str(caught.exception))
        self.assertNotIn("private-identity", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
