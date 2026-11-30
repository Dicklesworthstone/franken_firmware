"""Per-room PCM controls through real localhost peers and owned host decoders.

The peers independently parse/authenticate media and record the delivered samples.
Expected samples below use analytic envelopes and Fraction arithmetic, never the
production mixer. This is host transport evidence, not native or physical audio.
"""
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import wave
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group

GROUP = ROOT / "scripts/playback/group.py"
FFMPEG = shutil.which("ffmpeg")
UNITY = 65536


def nearest(value):
    """Round an exact rational to nearest integer, with ties away from zero."""
    magnitude = abs(value)
    whole, remainder = divmod(magnitude.numerator, magnitude.denominator)
    result = whole + (2 * remainder >= magnitude.denominator)
    return -result if value < 0 else result


def expected_pcm(original, role, gain_at):
    result = bytearray()
    for frame, (left, right) in enumerate(struct.iter_unpack("<hh", original)):
        if role == "left":
            right = left
        elif role == "right":
            left = right
        elif role == "mono":
            left = right = nearest(Fraction(left + right, 2))
        gain = gain_at(frame)
        result.extend(struct.pack("<hh", nearest(Fraction(left * gain, UNITY)),
                                  nearest(Fraction(right * gain, UNITY))))
    return bytes(result)


class MixGroupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.started = self.directory / "receiver-started"
        self.receiver = self.directory / "independent-mix-receiver"
        receiver_source = ROOT / "tests/playback/test_wave_group.py"
        # Only fingerprints of ephemeral test keys are retained, inside the
        # private test directory. No KEY material appears in child diagnostics.
        self.receiver.write_text(
            f"#!{sys.executable}\n" + r'''
import builtins
import hashlib
import os
from pathlib import Path
import runpy
import sys

Path(os.environ["FFW_TEST_MIX_RECEIVER_STARTED"]).touch()
flags = sys.argv[2:]
options = dict(zip(flags[::2], flags[1::2]))
original_input = builtins.input
def observe_key(*args):
    value = original_input(*args)
    words = value.split()
    if words[0] == "KEY":
        fingerprint = hashlib.sha256(bytes.fromhex(words[1])).hexdigest()
        Path(options["--output"]).with_suffix(".test-key-sha256").write_text(fingerprint)
    return value
builtins.input = observe_key
''' + f"runpy.run_path({str(receiver_source)!r}, run_name='__receiver__')\n",
            encoding="utf-8")
        self.receiver.chmod(0o700)

    def program(self, name, frames, salt=0):
        # Full-scale endpoints, both signs, unequal channels and changing values
        # expose endian errors, wrong channel routing and truncation to silence.
        original = b"".join(struct.pack("<hh", (index * 7297 + salt) % 65536 - 32768,
                                       32767 - (index * 3253 + salt * 7) % 65536)
                            for index in range(frames))
        path = self.directory / name
        with wave.open(str(path), "wb") as out:
            out.setparams((2, 2, 48000, 0, "NONE", ""))
            out.writeframes(original)
        return path, original

    def plan(self, name="mix.json", **fields):
        path = self.directory / name
        path.write_text(json.dumps({"schema": "ffw.playback-mix.v1", **fields}), encoding="utf-8")
        return path

    def environment(self, **values):
        return {**os.environ, "FFW_TEST_MIX_RECEIVER_STARTED": str(self.started),
                "FFW_TEST_WAVE_CORRUPT_CAPTURE": "0", "FFW_TEST_WAVE_STALL_PEER": "",
                "FFW_TEST_PROTECTED_FAILURE": "", **values}

    def command(self, output, plan, inputs, *options, members=2, env=None):
        return subprocess.run(
            [sys.executable, str(GROUP), "--binary", str(self.receiver), *inputs,
             "--members", str(members), "--mix", str(plan), "--output-dir", str(output), *options],
            env=self.environment(**(env or {})), capture_output=True, text=True, timeout=25)

    def assert_audio(self, path, expected, channels=2):
        with wave.open(str(path), "rb") as audio:
            frames = len(expected) // (channels * 2)
            self.assertEqual(audio.getparams()[:4], (channels, 2, 48000, frames))
            self.assertEqual(audio.readframes(frames + 1), expected)

    def assert_complete(self, command, output, original, expected):
        self.assertEqual(command.returncode, 0, command.stderr)
        result = json.loads(command.stdout)
        self.assertEqual(result, json.loads((output / "audio/session.json").read_text()))
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(result["authentication"], "per-member")
        self.assertEqual(result["mix"]["schema"], "ffw.playback-mix.v1")
        self.assertEqual(result["frames"], len(original) // 4)
        self.assertEqual(set(result["members"]), {f"member-{number}" for number in expected})
        for number, samples in expected.items():
            row = result["members"][f"member-{number}"]
            digest = hashlib.sha256(samples).hexdigest()
            self.assertEqual(row["expected_pcm_sha256"], digest)
            self.assertEqual(row["pcm_sha256"], digest)
            self.assertEqual(result["transport"][str(number)]["expected_pcm_sha256"], digest)
            self.assert_audio(output / "audio" / row["file"], samples)
        fingerprints = [(output / f"member-{number}.test-key-sha256").read_text()
                        for number in expected]
        self.assertEqual(len(set(fingerprints)), len(expected), "room keys must be distinct")
        return result

    def test_roles_and_room_mute_follow_one_sample_timed_master_envelope(self):
        source, whole = self.program("program.wav", 1155)
        original = whole[37 * 4:(37 + 1101) * 4]
        plan = self.plan(members={"1": {"role": "left"},
                                  "2": {"role": "right", "gain_percent": 50},
                                  "3": {"role": "mono"},
                                  "4": {"gain_percent": 25}}, events=[
            {"at_frame": 37, "ramp_frames": 512, "master": {"gain_percent": 50}},
            {"at_frame": 293, "ramp_frames": 128, "members": {"2": {"muted": True}}},
            {"at_frame": 601, "ramp_frames": 128, "master": {"muted": True}},
            # Unmuting a room cannot defeat the still-muted master.
            {"at_frame": 701, "ramp_frames": 64, "members": {"2": {"muted": False}}},
            {"at_frame": 877, "ramp_frames": 128,
             "master": {"muted": False, "gain_percent": 100}},
        ])

        def master(frame):
            if frame < 37:
                return UNITY
            if frame < 549:
                return UNITY - 64 * (frame - 37)
            if frame < 601:
                return UNITY // 2
            if frame < 729:
                return UNITY // 2 - 256 * (frame - 601)
            if frame < 877:
                return 0
            return min(UNITY, 512 * (frame - 877))

        def room_two(frame):
            if frame < 293:
                return master(frame) // 2
            if frame < 421:
                return 24576 - 192 * (frame - 293)
            if frame < 877:
                return 0
            return min(UNITY // 2, 256 * (frame - 877))

        expected = {1: expected_pcm(original, "left", master),
                    2: expected_pcm(original, "right", room_two),
                    3: expected_pcm(original, "mono", master),
                    4: expected_pcm(original, "stereo", lambda frame: master(frame) // 4)}
        output = self.directory / "sample-timed"
        command = self.command(output, plan, ["--input", str(source)],
                               "--wav-start-frame", "37", "--wav-frames", "1101", members=4)
        self.assert_complete(command, output, original, expected)
        self.assertEqual(expected[2][421 * 4:877 * 4], bytes((877 - 421) * 4))

    def test_identity_mix_preserves_every_source_bit_with_distinct_room_keys(self):
        source, original = self.program("identity.wav", 17 * 256 + 13)
        output = self.directory / "identity"
        command = self.command(output, self.plan(), ["--input", str(source)])
        self.assert_complete(command, output, original, {1: original, 2: original})

    def test_pipe_is_consumed_once_and_preserves_the_callers_trailing_bytes(self):
        _, original = self.program("pipe.wav", 257)
        plan = self.plan(members={"1": {"role": "left", "gain_percent": 50},
                                  "2": {"role": "right", "gain_percent": 25}})
        expected = {1: expected_pcm(original, "left", lambda _frame: UNITY // 2),
                    2: expected_pcm(original, "right", lambda _frame: UNITY // 4)}
        output = self.directory / "pipe"
        reader_fd, writer_fd = os.pipe()
        self.addCleanup(os.close, writer_fd)
        trailing = b"the next producer item must remain unread"
        self.assertEqual(os.write(writer_fd, original + trailing), len(original) + len(trailing))
        with os.fdopen(reader_fd, "rb", buffering=0) as reader, \
                mock.patch.dict(os.environ, self.environment()):
            result = group.play(self.receiver, None, 2, output, pcm_input=reader,
                                pcm_frames=257, mix_path=plan)
            self.assertEqual(reader.read(len(trailing)), trailing)
            self.assertTrue(os.get_blocking(reader.fileno()))
        command = subprocess.CompletedProcess([], 0, json.dumps(result), "")
        self.assert_complete(command, output, original, expected)

    @unittest.skipUnless(FFMPEG, "FFmpeg is required for actual decoder integration")
    def test_one_lossless_decoder_keeps_source_and_room_hashes_separate(self):
        source, whole = self.program("source.wav", 1301, 113)
        flac = self.directory / "source.flac"
        encoded = subprocess.run([FFMPEG, "-nostdin", "-hide_banner", "-loglevel", "error",
                                  "-i", str(source), "-c:a", "flac", str(flac)],
                                 capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        original = whole[37 * 4:(37 + 1027) * 4]
        plan = self.plan(members={"1": {"gain_percent": 50}, "2": {"muted": True}})
        output = self.directory / "decoded"
        command = self.command(output, plan, ["--input", str(flac)],
                               "--decode-start-frame", "37", "--decode-frames", "1027",
                               "--decoder-binary", FFMPEG)
        result = self.assert_complete(command, output, original,
                                      {1: expected_pcm(original, "stereo", lambda _frame: UNITY // 2),
                                       2: bytes(len(original))})
        self.assertIs(result["decoder"]["complete"], True)
        self.assertEqual(result["decoder"]["bytes_read"], len(original))
        self.assertEqual(result["source_sha256"], hashlib.sha256(flac.read_bytes()).hexdigest())

    @unittest.skipUnless(FFMPEG, "FFmpeg is required for actual playlist preparation")
    def test_mix_uses_the_contiguous_playlist_timeline_across_a_partial_packet(self):
        first, first_pcm = self.program("first.wav", 400, 71)
        last, last_pcm = self.program("last.wav", 350, 919)
        manifest = self.directory / "playlist.json"
        manifest.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": first.name, "start_frame": 37, "frames": 257},
            {"path": last.name, "start_frame": 11, "frames": 259},
        ]}), encoding="utf-8")
        original = first_pcm[37 * 4:294 * 4] + last_pcm[11 * 4:270 * 4]
        plan = self.plan(members={"1": {"role": "left"}, "2": {"role": "right"}},
                         events=[{"at_frame": 251, "ramp_frames": 128,
                                  "master": {"gain_percent": 50}}])
        gain = lambda frame: UNITY - min(128, max(0, frame - 251)) * 256
        expected = {1: expected_pcm(original, "left", gain),
                    2: expected_pcm(original, "right", gain)}
        output = self.directory / "playlist"
        command = self.command(output, plan, ["--playlist", str(manifest)],
                               "--decoder-binary", FFMPEG)
        result = self.assert_complete(command, output, original, expected)
        self.assertEqual(result["playlist"]["pcm_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual([(track["start_frame"], track["end_frame"])
                          for track in result["playlist"]["tracks"]], [(0, 257), (257, 516)])

    def test_stalled_room_does_not_prevent_verified_transformed_partial_recovery(self):
        source, original = self.program("stalled.wav", 20 * 256 + 13)
        plan = self.plan(members={"1": {"role": "left", "gain_percent": 50},
                                  "2": {"role": "right", "gain_percent": 25}})
        expected = expected_pcm(original, "left", lambda _frame: UNITY // 2)
        output = self.directory / "stalled"
        command = self.command(output, plan, ["--input", str(source)],
                               env={"FFW_TEST_WAVE_STALL_PEER": "2"})
        self.assertNotEqual(command.returncode, 0, command.stdout)
        self.assertFalse((output / "audio").exists())
        report = json.loads((output / "transport-failure.json").read_text())
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(original).hexdigest())
        self.assertEqual(report["mix"]["schema"], "ffw.playback-mix.v1")
        self.assertEqual(set(report["settled_members"]), {"1"})
        expected_digest = hashlib.sha256(expected).hexdigest()
        self.assertEqual(report["settled_members"]["1"]["expected_pcm_sha256"], expected_digest)
        self.assertEqual(report["peers"]["1"]["expected_pcm_sha256"], expected_digest)
        self.assertEqual(report["peers"]["2"]["failure"], "send_deadline")
        self.assert_audio(output / "partial/member-1.wav", expected)
        self.assertFalse((output / "partial/member-2.wav").exists())

    def test_differing_room_samples_still_require_each_capture_to_match_its_own_hash(self):
        source, _ = self.program("corrupt.wav", 259)
        plan = self.plan(members={"1": {"role": "left"}, "2": {"role": "right"}})
        output = self.directory / "corrupt"
        command = self.command(output, plan, ["--input", str(source)],
                               env={"FFW_TEST_WAVE_CORRUPT_CAPTURE": "1"})
        self.assertNotEqual(command.returncode, 0, command.stdout)
        self.assertFalse((output / "audio").exists())
        self.assertFalse(list(output.glob("partial/*.wav")))
        for number in (1, 2):
            events = json.loads((output / f"member-{number}.events.json").read_text())
            terminal = next(event for event in events if event["event"] == "done")
            self.assertIs(terminal["finish_permitted"], True)
            self.assertEqual(terminal["captured_frames"], 259)

    def test_source_failure_after_all_mixed_samples_prevents_any_published_audio(self):
        source, _ = self.program("decoder.wav", 257)
        decoder = self.directory / "fail-after-delivery"
        decoder.write_text(f"#!{sys.executable}\n" + r'''
import os
from pathlib import Path
import sys
import time
import wave
with wave.open(sys.stdin.buffer, "rb") as audio:
    samples = audio.readframes(audio.getnframes())
sys.stdout.buffer.write(samples)
sys.stdout.buffer.flush()
marker = Path(os.environ["FFW_TEST_MIX_CAPTURE_READY"])
deadline = time.monotonic() + 8
while not marker.exists() and time.monotonic() < deadline:
    time.sleep(0.005)
sys.exit(9)
''', encoding="utf-8")
        decoder.chmod(0o700)
        plan = self.plan(members={"1": {"gain_percent": 50}, "2": {"muted": True}})
        output = self.directory / "decoder-failed"
        command = self.command(output, plan, ["--input", str(source)],
                               "--decode-frames", "257", "--decoder-binary", str(decoder),
                               env={"FFW_TEST_MIX_CAPTURE_READY": str(output / "member-1.jsonl")})
        self.assertNotEqual(command.returncode, 0, command.stdout)
        self.assertTrue((output / "member-1.jsonl").exists(), "no complete capture reached source admission")
        self.assertFalse((output / "audio").exists())
        self.assertFalse(list(output.glob("partial/*.wav")))
        self.assertIn("decoder", command.stderr.lower())

    def test_room_processing_precedes_the_existing_protected_driver_contract(self):
        source, original = self.program("protected.wav", 257, 91)
        plan = self.plan(members={"1": {"role": "left", "gain_percent": 50},
                                  "2": {"role": "right", "gain_percent": 25},
                                  "3": {"role": "mono", "gain_percent": 50}})
        expected = {1: expected_pcm(original, "left", lambda _frame: UNITY // 2),
                    2: expected_pcm(original, "right", lambda _frame: UNITY // 4),
                    3: expected_pcm(original, "mono", lambda _frame: UNITY // 2)}
        output = self.directory / "protected"
        command = self.command(output, plan, ["--input", str(source)],
                               "--profiles", "prepared,play1,play5", members=3)
        self.assertEqual(command.returncode, 0, command.stderr)
        report = json.loads(command.stdout)
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(original).hexdigest())
        self.assert_audio(output / "audio/member-1.wav", expected[1])
        for number, channels in ((2, 2), (3, 5)):
            row = report["members"][f"member-{number}"]
            self.assertEqual(row["expected_pcm_sha256"], hashlib.sha256(expected[number]).hexdigest())
            pairs = list(struct.iter_unpack("<hh", expected[number]))
            driver = bytearray()
            for frame in range(512):
                left, right = pairs[frame] if frame < 257 else (1000 + frame - 256, -2000 - frame + 256)
                driver.extend(struct.pack("<hh", right, left))
                if channels == 5:
                    driver.extend(struct.pack("<hhh", 313, -317, 523))
            self.assert_audio(output / "audio" / row["file"], driver, channels)
            self.assertEqual((row["source_frames"], row["padding_frames"]), (257, 255))
            events = json.loads((output / f"member-{number}.events.json").read_text())
            self.assertIs(events[-1]["render"]["stop_acknowledged"], True)

    def test_invalid_mix_and_unmanaged_container_mode_start_no_receiver(self):
        source, _ = self.program("invalid.wav", 257)
        invalid = self.plan(members={"3": {"gain_percent": 50}})
        output = self.directory / "unknown-room"
        command = self.command(output, invalid, ["--input", str(source)])
        self.assertNotEqual(command.returncode, 0, command.stdout)
        self.assertFalse(self.started.exists())
        self.assertFalse((output / "audio").exists())

        valid = self.plan("valid.json")
        output = self.directory / "unmanaged-container"
        compressed = ROOT / "crates/franken-codec/tests/vectors/vorbis_48000.ogg"
        command = self.command(output, valid, ["--input", str(compressed)])
        self.assertNotEqual(command.returncode, 0, command.stdout)
        self.assertIn("decode", command.stderr.lower())
        self.assertFalse(self.started.exists())
        self.assertFalse((output / "audio").exists())


if __name__ == "__main__":
    unittest.main()
