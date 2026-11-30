"""Finite playlists across the real localhost transport and independent peers.

The peer parses authenticated packets independently and enforces one contiguous
stream. Scripted decoders exercise supervision faults; the lossless positive
also uses actual FFmpeg with WAV and FLAC sources. These are host observations,
not speaker, native-codec or retained-driver qualification.
"""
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


class PlaylistGroupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.receiver_started = self.directory / "receiver-started"
        self.decoder_started = self.directory / "decoder-started"
        self.receiver = self.directory / "independent-playlist-receiver"
        receiver_source = ROOT / "tests/playback/test_wave_group.py"
        # Log command names, never KEY material. The existing peer independently
        # checks stream/epoch, sequence, presentation times and packet geometry.
        self.receiver.write_text(
            f"#!{sys.executable}\n" + r'''
import builtins
import json
import os
from pathlib import Path
import runpy
import sys

Path(os.environ["FFW_TEST_PLAYLIST_RECEIVER_STARTED"]).touch()
flags = sys.argv[2:]
options = dict(zip(flags[::2], flags[1::2]))
commands = Path(options["--output"]).with_suffix(".commands.jsonl")
original_input = builtins.input
def record_command(*args):
    value = original_input(*args)
    parts = value.split()
    row = {"command": parts[0]}
    if parts[0] in {"START", "END"}:
        row["frames"] = int(parts[-1])
    with commands.open("a", encoding="ascii") as out:
        out.write(json.dumps(row) + "\n")
    return value
builtins.input = record_command
''' + f"runpy.run_path({str(receiver_source)!r}, run_name='__receiver__')\n",
            encoding="utf-8")
        self.receiver.chmod(0o700)
        self.decoder = self.directory / "scripted-playlist-decoder"
        # Honor the managed decoder's canonical excerpt filter. A special source
        # can emit every requested byte then fail, independently of its position
        # in the manifest. No successful byte-count observation may admit it.
        self.decoder.write_text(
            f"#!{sys.executable}\n" + r'''
import os
from pathlib import Path
import re
import struct
import sys
import wave

with wave.open(sys.stdin.buffer, "rb") as source:
    assert source.getparams()[:3] == (2, 2, 48000)
    data = source.readframes(source.getnframes())
first = struct.unpack_from("<h", data)[0]
with Path(os.environ["FFW_TEST_PLAYLIST_DECODER_STARTED"]).open("a", encoding="ascii") as out:
    out.write(str(first) + "\n")
filters = sys.argv[sys.argv.index("-af") + 1]
match = re.search(r"atrim=start_sample=(\d+):end_sample=(\d+)", filters)
assert match
start, end = map(int, match.groups())
sys.stdout.buffer.write(data[start * 4:end * 4])
sys.stdout.buffer.flush()
if os.environ.get("FFW_TEST_PLAYLIST_FAIL_LATE") == "1" and first == 123:
    sys.stderr.write("private source diagnostic\n")
    sys.exit(7)
''', encoding="utf-8")
        self.decoder.chmod(0o700)

    def program(self, name, frames, salt):
        # Distinct tracks and channels expose reordered tracks, incorrect trim,
        # byte swapping, padded boundaries and zero-filled source substitutions.
        pcm = b"".join(struct.pack("<hh", (i * 7297 + salt) % 65536 - 32768,
                                  32767 - (i * 3253 + salt * 3) % 65536)
                       for i in range(frames))
        path = self.directory / name
        with wave.open(str(path), "wb") as out:
            out.setparams((2, 2, 48000, 0, "NONE", ""))
            out.writeframes(pcm)
        return path, pcm

    def manifest(self, tracks, name="program.json"):
        path = self.directory / name
        path.write_text(json.dumps({"schema": "ffw.playlist.v1", "tracks": [
            {"path": source.name, "start_frame": start, "frames": frames}
            for source, start, frames in tracks]}, indent=2) + "\n", encoding="utf-8")
        return path

    def command(self, manifest, output, *options, env=None, members=2, decoder=None):
        return subprocess.run(
            [sys.executable, str(GROUP), "--binary", str(self.receiver),
             "--playlist", str(manifest), "--members", str(members),
             "--output-dir", str(output), "--decoder-binary", str(decoder or self.decoder),
             *options],
            env={**os.environ,
                 "FFW_TEST_PLAYLIST_RECEIVER_STARTED": str(self.receiver_started),
                 "FFW_TEST_PLAYLIST_DECODER_STARTED": str(self.decoder_started),
                 **(env or {})},
            cwd=ROOT, capture_output=True, text=True, timeout=25)

    def assert_audio(self, path, expected, *, channels=2):
        frames = len(expected) // (channels * 2)
        with wave.open(str(path), "rb") as out:
            self.assertEqual(out.getparams()[:4], (channels, 2, 48000, frames))
            self.assertEqual(out.readframes(frames + 1), expected)

    def commands(self, output, member):
        return [json.loads(line) for line in
                (output / f"member-{member}.commands.jsonl").read_text().splitlines()]

    @unittest.skipUnless(FFMPEG, "FFmpeg is required for actual playlist decoder integration")
    def test_wav_flac_excerpts_cross_packet_boundaries_without_padding_or_new_start(self):
        first, first_pcm = self.program("first source.wav", 600, 17)
        middle, middle_pcm = self.program("middle source.wav", 700, 433)
        last, last_pcm = self.program("last source.wav", 200, 1731)
        flac = self.directory / "middle source.flac"
        encoded = subprocess.run(
            [FFMPEG, "-nostdin", "-hide_banner", "-loglevel", "error", "-i", str(middle),
             "-c:a", "flac", str(flac)], capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr.decode())
        tracks = ((first, 37, 257), (flac, 19, 510), (last, 5, 133))
        clips = (first_pcm[37 * 4:294 * 4], middle_pcm[19 * 4:529 * 4], last_pcm[5 * 4:138 * 4])
        expected = b"".join(clips)
        manifest = self.manifest(tracks)
        output = self.directory / "lossless"
        result = self.command(manifest, output, decoder=FFMPEG, members=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report, json.loads((output / "audio/session.json").read_text()))
        self.assertEqual((report["input"], report["codec"], report["frames"]),
                         ("playlist", "pcm-s16le", 900))
        digest = hashlib.sha256(expected).hexdigest()
        self.assertEqual(report["source_pcm_sha256"], digest)
        playlist = report["playlist"]
        self.assertEqual((playlist["schema"], playlist["frames"], playlist["pcm_sha256"]),
                         ("ffw.playlist.v1", 900, digest))
        self.assertEqual(playlist["manifest_sha256"], hashlib.sha256(manifest.read_bytes()).hexdigest())
        self.assertEqual(len(playlist["tracks"]), 3)
        position = 0
        for index, ((source, start, frames), clip, row) in enumerate(zip(tracks, clips, playlist["tracks"])):
            self.assertEqual((row["index"], row["source_start_frame"], row["frames"],
                              row["start_frame"], row["end_frame"]),
                             (index, start, frames, position, position + frames))
            self.assertEqual(row["source_sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
            self.assertEqual(row["pcm_sha256"], hashlib.sha256(clip).hexdigest())
            self.assertEqual((row["decoder"]["frames"], row["decoder"]["bytes_read"],
                              row["decoder"]["returncode"], row["decoder"]["complete"]),
                             (frames, frames * 4, 0, True))
            position += frames
        self.assertEqual(set(report["members"]), {"member-1", "member-2", "member-3"})
        for number in (1, 2, 3):
            member = report["members"][f"member-{number}"]
            self.assert_audio(output / "audio" / member["file"], expected)
            self.assertEqual(self.commands(output, number),
                             [{"command": "KEY"}, {"command": "START", "frames": 900},
                              {"command": "END", "frames": 900}])
            capture = [json.loads(line) for line in
                       (output / f"member-{number}.jsonl").read_text().splitlines()]
            self.assertEqual([(row["start_frame"], row["frames"]) for row in capture],
                             [(0, 256), (256, 256), (512, 256), (768, 132)])

    def test_single_frame_clip_inside_a_packet_is_preserved(self):
        first, first_pcm = self.program("before.wav", 301, 23)
        tiny, tiny_pcm = self.program("one frame.wav", 2, 739)
        last, last_pcm = self.program("after.wav", 4, 1749)
        manifest = self.manifest(((first, 37, 257), (tiny, 1, 1), (last, 1, 3)))
        expected = first_pcm[37 * 4:294 * 4] + tiny_pcm[4:8] + last_pcm[4:16]
        output = self.directory / "one-frame"
        result = self.command(manifest, output)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["frames"], 261)
        self.assertEqual([(row["start_frame"], row["end_frame"]) for row in report["playlist"]["tracks"]],
                         [(0, 257), (257, 258), (258, 261)])
        for row in report["members"].values():
            self.assert_audio(output / "audio" / row["file"], expected)

    def test_later_decoder_failure_after_exact_bytes_starts_no_receivers(self):
        first, _ = self.program("good.wav", 128, 71)
        later, _ = self.program("bad exit.wav", 129, 32768 + 123)
        manifest = self.manifest(((first, 0, 128), (later, 0, 129)))
        output = self.directory / "bad-later-clip"
        result = self.command(manifest, output, env={"FFW_TEST_PLAYLIST_FAIL_LATE": "1"})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(len(self.decoder_started.read_text().splitlines()), 2)
        self.assertFalse(self.receiver_started.exists(), "a receiver started before every clip was attested")
        self.assertFalse((output / "audio").exists())
        self.assertFalse(list(output.glob("partial/*.wav")))
        self.assertFalse(list(output.glob("member-*.commands.jsonl")))
        self.assertNotIn("private source diagnostic", result.stderr)

    def test_aggregate_frame_limit_is_checked_before_decoder_or_receiver_start(self):
        first, _ = self.program("bounded.wav", 1, 29)
        manifest = self.manifest(((first, 0, 500_001), (first, 0, 500_000)))
        output = self.directory / "over-limit"
        result = self.command(manifest, output)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.decoder_started.exists())
        self.assertFalse(self.receiver_started.exists())
        self.assertFalse((output / "audio").exists())

    def test_incompatible_ranges_and_sources_are_rejected_before_children(self):
        source, _ = self.program("source.wav", 257, 19)
        manifest = self.manifest(((source, 0, 257),))
        cases = (
            (source, {}),
            (None, {"pcm_input": object(), "pcm_frames": 257}),
            (None, {"pcm_frames": 257}),
            (None, {"decode_frames": 257}),
            (None, {"decode_start_frame": 0}),
            (None, {"wav_start_frame": 0}),
            (None, {"wav_frames": 257}),
        )
        with mock.patch.object(group, "Children", side_effect=AssertionError("children started")):
            for number, (input_path, options) in enumerate(cases):
                with self.subTest(options=options, source=input_path):
                    output = self.directory / f"invalid-{number}"
                    with self.assertRaises(ValueError):
                        group.play(self.receiver, input_path, 2, output, playlist_path=manifest,
                                   decoder_binary=self.decoder, **options)
                    self.assertFalse(output.exists())

    def test_cli_playlist_is_mutually_exclusive_with_file_and_pipe_sources(self):
        source, _ = self.program("source.wav", 257, 19)
        manifest = self.manifest(((source, 0, 257),))
        for number, options in enumerate((("--input", str(source)), ("--pcm-stdin",))):
            with self.subTest(options=options):
                output = self.directory / f"conflicting-cli-{number}"
                result = self.command(manifest, output, *options)
                self.assertEqual(result.returncode, 2)
                self.assertFalse(output.exists())
        self.assertFalse(self.decoder_started.exists())
        self.assertFalse(self.receiver_started.exists())

    def test_stalled_peer_preserves_only_the_complete_contiguous_program(self):
        first, first_pcm = self.program("first.wav", 1700, 391)
        last, last_pcm = self.program("last.wav", 3800, 791)
        manifest = self.manifest(((first, 37, 1500), (last, 19, 3633)))
        expected = first_pcm[37 * 4:1537 * 4] + last_pcm[19 * 4:3652 * 4]
        output = self.directory / "isolated-stall"
        result = self.command(manifest, output, env={"FFW_TEST_WAVE_STALL_PEER": "2"})
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse((output / "audio").exists())
        report = json.loads((output / "transport-failure.json").read_text())
        self.assertEqual(report["frames"], 5133)
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual((report["playlist"]["frames"], report["playlist"]["pcm_sha256"]),
                         (5133, report["source_pcm_sha256"]))
        self.assertEqual([(row["start_frame"], row["end_frame"]) for row in report["playlist"]["tracks"]],
                         [(0, 1500), (1500, 5133)])
        self.assertEqual(set(report["settled_members"]), {"1"})
        self.assertEqual(report["peers"]["1"]["sent_frames"], 5133)
        self.assertEqual(report["peers"]["1"]["consumed_next"], 21)
        self.assertEqual(report["peers"]["2"]["failure"], "send_deadline")
        self.assert_audio(output / "partial/member-1.wav", expected)
        self.assertFalse((output / "partial/member-2.wav").exists())
        self.assertEqual([row["command"] for row in self.commands(output, 1)], ["KEY", "START", "END"])
        self.assertEqual([row["command"] for row in self.commands(output, 2)], ["KEY", "START", "STOP"])

    def test_playlist_uses_the_existing_protected_completion_and_padding_contract(self):
        first, first_pcm = self.program("first.wav", 140, 733)
        last, last_pcm = self.program("last.wav", 150, 2971)
        manifest = self.manifest(((first, 3, 128), (last, 7, 129)))
        expected = first_pcm[3 * 4:131 * 4] + last_pcm[7 * 4:136 * 4]
        output = self.directory / "protected"
        result = self.command(manifest, output, "--profiles", "prepared,play1,play5", members=3)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assert_audio(output / "audio/member-1.wav", expected)
        source_pairs = list(struct.iter_unpack("<hh", expected))
        for number, channels in ((2, 2), (3, 5)):
            row = report["members"][f"member-{number}"]
            self.assertEqual((row["source_frames"], row["padding_frames"]), (257, 255))
            routed = bytearray()
            for index in range(512):
                left, right = source_pairs[index] if index < 257 else (1000 + index - 256, -2000 - index + 256)
                routed.extend(struct.pack("<hh", right, left))
                if channels == 5:
                    routed.extend(struct.pack("<hhh", 313, -317, 523))
            self.assert_audio(output / "audio" / row["file"], routed, channels=channels)
            events = json.loads((output / f"member-{number}.events.json").read_text())
            self.assertIs(events[-1]["render"]["stop_acknowledged"], True)
            self.assertEqual([item["command"] for item in self.commands(output, number)], ["KEY", "START", "END"])


if __name__ == "__main__":
    unittest.main()
