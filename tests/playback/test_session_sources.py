"""Actual local decoder processes and immutable per-entry session sources."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import playlist
import session_sources
from session_sources import SessionSourceError, prepare_tracks
from wave_source import read_wave

FFMPEG = shutil.which("ffmpeg")


@dataclass(frozen=True)
class Selection:
    path: Path
    start_frame: int
    frames: int


def samples(frames, seed=0):
    return b"".join(struct.pack("<hh", (index * 977 + seed) % 65536 - 32768,
                                32767 - (index * 353 + seed) % 65536)
                    for index in range(frames))


def write_wave(path, data):
    with wave.open(str(path), "wb") as target:
        target.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
        target.writeframes(data)


class SessionSourceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.directory = Path(folder.name)
        self.source = self.directory / "private source.wav"
        self.other = self.directory / "private other.wav"
        self.original = samples(1200)
        self.second = samples(1100, 357)
        write_wave(self.source, self.original)
        write_wave(self.other, self.second)
        self.output = self.directory / "run"
        self.output.mkdir(mode=0o700)
        self.counter = self.directory / "decoder-count"
        self.pids = self.directory / "decoder-pids"
        self.members = {19: "prepared", 701: "prepared"}

    def selections(self):
        return (Selection(self.source, 37, 257), Selection(self.other, 29, 510),
                Selection(self.source, 9, 133))

    def expected(self):
        return (self.original[37 * 4:294 * 4], self.second[29 * 4:539 * 4],
                self.original[9 * 4:142 * 4])

    def new_output(self, name):
        result = self.directory / name
        result.mkdir(mode=0o700)
        return result

    def decoder(self, *, delay=0, fault=None):
        """A real child emitting exact WAV excerpts; faults affect track two."""
        executable = self.directory / "scripted-decoder"
        executable.write_text(
            f"#!{sys.executable}\n"
            "import os, re, sys, time, wave\nfrom pathlib import Path\n"
            f"counter = Path({str(self.counter)!r})\n"
            "index = int(counter.read_text()) + 1 if counter.exists() else 1\n"
            "counter.write_text(str(index))\n"
            f"with open({str(self.pids)!r}, 'a') as out: out.write(str(os.getpid()) + '\\n')\n"
            f"time.sleep({delay!r})\n"
            "filters = sys.argv[sys.argv.index('-af') + 1]\n"
            "start, end = map(int, re.search(r'atrim=start_sample=(\\d+):end_sample=(\\d+)', filters).groups())\n"
            "with wave.open(sys.stdin.buffer, 'rb') as source:\n"
            "    data = source.readframes(source.getnframes())[start * 4:end * 4]\n"
            f"fault = {fault!r} if index == 2 else None\n"
            "if fault == 'short': data = data[:-4]\n"
            "if fault == 'surplus': data += b'\\x00' * 4\n"
            "sys.stdout.buffer.write(data)\nsys.stdout.buffer.flush()\n"
            "if fault == 'exit': sys.exit(7)\n"
            "if fault == 'tail-hang': time.sleep(30)\n", encoding="utf-8")
        executable.chmod(0o700)
        return executable

    def assert_children_reaped(self):
        if self.pids.exists():
            for pid in map(int, self.pids.read_text().splitlines()):
                with self.assertRaises(ChildProcessError):
                    os.waitpid(pid, os.WNOHANG)

    def test_exact_ranges_become_separate_canonical_wavs_with_original_provenance(self):
        before = [hashlib.sha256(track.path.read_bytes()).hexdigest() for track in self.selections()]
        admitted, rows = prepare_tracks(self.output, self.selections(), self.members,
                                       decode=True, decoder_binary=self.decoder())
        self.assertEqual(len(admitted), 3)
        self.assertEqual([track.start_frame for track in admitted], [0, 0, 0])
        self.assertEqual([track.frames for track in admitted], [257, 510, 133])
        for index, (track, data, row) in enumerate(zip(admitted, self.expected(), rows)):
            self.assertEqual(read_wave(track.path).pcm, data)
            self.assertEqual(track.pcm_sha256, hashlib.sha256(data).hexdigest())
            self.assertEqual(track.wav_sha256, hashlib.sha256(track.path.read_bytes()).hexdigest())
            self.assertEqual(stat.S_IMODE(track.path.stat().st_mode), 0o400)
            self.assertEqual(row["index"], index)
            self.assertEqual(row["start_frame"], 0)
            self.assertEqual(row["source_start_frame"], self.selections()[index].start_frame)
            self.assertEqual(row["source_sha256"], before[index])
            self.assertEqual(row["wav_sha256"], track.wav_sha256)
            self.assertEqual(row["pcm_sha256"], track.pcm_sha256)
            self.assertEqual(row["input"], "managed-decoder")
            self.assertTrue(row["decoder"]["complete"])
            self.assertEqual(row["decoder"]["returncode"], 0)
        self.assertNotIn("private", json.dumps(rows))
        self.assertNotIn(str(self.directory), json.dumps(rows))
        self.assert_children_reaped()

    def test_all_originals_are_pinned_before_any_decoder_and_can_then_change(self):
        original_decode = playlist._decode
        observed = []

        def decode(*args):
            observed.append(len(list((self.output / "decoded-sources").iterdir())))
            if len(observed) == 1:
                write_wave(self.source, samples(1200, 911))
                write_wave(self.other, samples(1100, 722))
            return original_decode(*args)

        with mock.patch.object(playlist, "_decode", side_effect=decode):
            admitted, _ = prepare_tracks(self.output, self.selections(), self.members,
                                         decode=True, decoder_binary=self.decoder())
        self.assertEqual(observed, [3, 3, 3])
        self.assertEqual(tuple(read_wave(track.path).pcm for track in admitted), self.expected())
        self.assert_children_reaped()

    def test_source_change_during_snapshot_refuses_before_decoders(self):
        changed = False

        def checkpoint():
            nonlocal changed
            if not changed and (self.output / "decoded-sources/track-000.container").exists():
                changed = True
                write_wave(self.other, samples(1100, 999))

        with mock.patch.object(playlist, "DecodedSource") as decoder:
            with self.assertRaisesRegex(SessionSourceError, "source_changed"):
                prepare_tracks(self.output, self.selections(), self.members,
                               decode=True, checkpoint=checkpoint)
            decoder.assert_not_called()
        self.assertTrue(changed)
        self.assertFalse(list(self.output.glob("source-*.wav")))

    def test_owned_snapshot_changed_at_decoder_open_cannot_publish_old_hash(self):
        original_decode = playlist._decode

        def mutate(track, path, *args):
            path.chmod(0o600)
            with path.open("r+b") as writer:
                writer.seek(44 + track.start_frame * 4)
                writer.write(b"\x01\x02\x03\x04")
            path.chmod(0o400)
            return original_decode(track, path, *args)

        with mock.patch.object(playlist, "_decode", side_effect=mutate):
            with self.assertRaisesRegex(SessionSourceError, "snapshot_changed"):
                prepare_tracks(self.output, self.selections(), self.members,
                               decode=True, decoder_binary=self.decoder())
        self.assertFalse(list(self.output.glob("source-*.wav")))
        self.assert_children_reaped()

    def test_later_unavailable_or_unsupported_source_launches_no_decoders(self):
        unsupported = self.directory / "unsupported"
        unsupported.write_bytes(b"not an admitted media container")
        for index, bad in enumerate((self.directory / "missing", unsupported)):
            output = self.new_output(f"bad-{index}")
            tracks = (self.selections()[0], Selection(bad, 0, 10))
            with mock.patch.object(playlist, "DecodedSource") as decoder:
                with self.assertRaises(SessionSourceError) as caught:
                    prepare_tracks(output, tracks, self.members, decode=True)
                decoder.assert_not_called()
            self.assertEqual(caught.exception.track, 1)
            self.assertNotIn(str(bad), str(caught.exception))
            self.assertFalse(list(output.glob("source-*.wav")))

    def test_source_limits_are_checked_for_the_whole_queue_before_snapshot_or_decode(self):
        total = sum(track.path.stat().st_size for track in self.selections())
        for field, maximum in (("MAX_SOURCE_BYTES", self.source.stat().st_size - 1),
                               ("MAX_SNAPSHOT_BYTES", total - 1)):
            output = self.new_output(field.lower())
            with mock.patch.object(playlist, field, maximum):
                with mock.patch.object(playlist, "DecodedSource") as decoder:
                    with self.assertRaises(SessionSourceError):
                        prepare_tracks(output, self.selections(), self.members, decode=True)
                    decoder.assert_not_called()
            self.assertFalse((output / "decoded-sources").exists())
        with mock.patch.object(playlist, "MAX_SNAPSHOT_BYTES", total):
            admitted, _ = prepare_tracks(self.output, self.selections(), self.members,
                                         decode=True, decoder_binary=self.decoder())
        self.assertEqual(len(admitted), 3)
        self.assert_children_reaped()

    def test_canonical_budget_counts_all_entries_and_wav_headers(self):
        total = sum(44 + track.frames * 4 for track in self.selections())
        with mock.patch.object(session_sources, "MAX_CANONICAL_BYTES", total - 1):
            with mock.patch.object(playlist, "_open_sources") as opened:
                with self.assertRaisesRegex(SessionSourceError, "canonical_byte_limit"):
                    prepare_tracks(self.output, self.selections(), self.members, decode=True)
                opened.assert_not_called()
        with mock.patch.object(session_sources, "MAX_CANONICAL_BYTES", total):
            admitted, _ = prepare_tracks(self.output, self.selections(), self.members,
                                         decode=True, decoder_binary=self.decoder())
        self.assertEqual(sum(track.path.stat().st_size for track in admitted), total)
        self.assert_children_reaped()

    def test_queue_frame_limit_is_independent_per_entry(self):
        source = self.directory / "large.wav"
        data = b"\x01\x02\x03\x04" * session_sources.MAX_FRAMES
        write_wave(source, data)
        tracks = (Selection(source, 0, session_sources.MAX_FRAMES),) * 2
        admitted, rows = prepare_tracks(self.output, tracks, {19: "play1"},
                                       decode=True, decoder_binary=self.decoder())
        self.assertEqual(sum(track.frames for track in admitted), 2 * session_sources.MAX_FRAMES)
        self.assertEqual([row["frames"] for row in rows], [session_sources.MAX_FRAMES] * 2)
        for track in admitted:
            self.assertEqual(read_wave(track.path).pcm, data)
        self.assert_children_reaped()

    def test_every_receiver_horizon_is_validated_before_any_source_open(self):
        tracks = (self.selections()[0], Selection(self.source, 0, session_sources.MAX_FRAMES))
        with mock.patch.object(playlist, "_open_sources") as opened:
            with self.assertRaisesRegex(SessionSourceError, "receiver_frame_limit") as caught:
                prepare_tracks(self.output, tracks, self.members, decode=True)
            opened.assert_not_called()
        self.assertEqual(caught.exception.track, 1)

    def test_decoder_requires_explicit_mode(self):
        with mock.patch.object(playlist, "DecodedSource") as decoder:
            for mode in (False, None, 0, 1, "true"):
                with self.subTest(mode=mode), self.assertRaisesRegex(
                        SessionSourceError, "explicit_decode_required"):
                    prepare_tracks(self.output, self.selections(), self.members, decode=mode)
            decoder.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_invalid_tracks_and_members_are_refused_before_source_work(self):
        bad_tracks = [
            (), (self.selections()[0],) * 33, (None,),
            (Selection(self.source, -1, 10),), (Selection(self.source, True, 10),),
            (Selection(self.source, 0, True),), (Selection(self.source, 0, 0),),
            (Selection(self.source, 0, session_sources.MAX_FRAMES + 1),),
            (Selection(self.source, (1 << 63) - 1, 1),),
        ]
        with mock.patch.object(playlist, "_open_sources") as opened:
            for tracks in bad_tracks:
                with self.subTest(tracks=tracks), self.assertRaises(SessionSourceError):
                    prepare_tracks(self.output, tracks, self.members, decode=True)
            for members in ({}, {True: "prepared"}, {0: "prepared"},
                            {19: "invalid"}, {19: []}, []):
                with self.subTest(members=members), self.assertRaises(SessionSourceError):
                    prepare_tracks(self.output, self.selections(), members, decode=True)
            opened.assert_not_called()

    def test_private_directory_and_exclusive_outputs_are_preserved(self):
        public = self.new_output("public")
        public.chmod(0o755)
        with self.assertRaisesRegex(SessionSourceError, "private_session_directory_required"):
            prepare_tracks(public, self.selections(), self.members, decode=True)
        sentinel = self.output / "source-001.wav"
        sentinel.write_bytes(b"preserved")
        with mock.patch.object(playlist, "DecodedSource") as decoder:
            with self.assertRaisesRegex(SessionSourceError, "canonical_exists"):
                prepare_tracks(self.output, self.selections(), self.members, decode=True)
            decoder.assert_not_called()
        self.assertEqual(sentinel.read_bytes(), b"preserved")
        self.assertFalse((self.output / "decoded-sources").exists())

    def test_existing_source_snapshot_directory_is_never_overwritten(self):
        snapshots = self.output / "decoded-sources"
        snapshots.mkdir()
        sentinel = snapshots / "preserve"
        sentinel.write_bytes(b"prior work")
        with mock.patch.object(playlist, "DecodedSource") as decoder:
            with self.assertRaises(SessionSourceError):
                prepare_tracks(self.output, self.selections(), self.members, decode=True)
            decoder.assert_not_called()
        self.assertEqual(sentinel.read_bytes(), b"prior work")

    def test_symlink_or_fifo_source_is_not_opened_as_media(self):
        link = self.directory / "source-link"
        link.symlink_to(self.source)
        fifo = self.directory / "source-fifo"
        os.mkfifo(fifo)
        for source in (link, fifo):
            with self.subTest(source=source.name), self.assertRaises(SessionSourceError):
                prepare_tracks(self.output, (Selection(source, 0, 10),),
                               self.members, decode=True)
        self.assertFalse((self.output / "decoded-sources").exists())

    def test_later_decoder_failure_retains_diagnostics_but_returns_no_queue(self):
        for fault in ("short", "surplus", "exit"):
            output = self.new_output(f"fault-{fault}")
            self.counter.write_text("0")
            with self.subTest(fault=fault), self.assertRaises(SessionSourceError) as caught:
                prepare_tracks(output, self.selections(), self.members,
                               decode=True, decoder_binary=self.decoder(fault=fault))
            self.assertEqual(caught.exception.track, 1)
            self.assertIn(caught.exception.code, ("output_short", "output_surplus", "decoder_exit"))
            self.assertEqual(self.counter.read_text(), "2")
            self.assertTrue((output / "source-000.wav").is_file())
            self.assertFalse((output / "source-001.wav").exists())
            self.assertFalse((output / "session.json").exists())
        self.assert_children_reaped()

    def test_shared_deadline_cannot_restart_for_each_decoder(self):
        original_write = session_sources._write_wave
        real_clock = time.monotonic
        elapsed = 0.0

        def clock():
            return real_clock() + elapsed

        def age_after_first_output(path, pcm, deadline, index):
            nonlocal elapsed
            result = original_write(path, pcm, deadline, index)
            if index == 0:
                # No decoder is alive at this clock jump.
                elapsed = session_sources.MAX_PREPARE_SECONDS + 1.0
            return result

        with mock.patch.object(session_sources.time, "monotonic", side_effect=clock):
            with mock.patch.object(session_sources, "_write_wave", side_effect=age_after_first_output):
                with self.assertRaises(SessionSourceError) as caught:
                    prepare_tracks(self.output, (Selection(self.source, 0, 10),) * 4,
                                   self.members, decode=True, decoder_binary=self.decoder())
        self.assertEqual((caught.exception.code, caught.exception.track), ("preparation_timeout", 1))
        self.assertEqual(self.counter.read_text(), "1")
        self.assertTrue((self.output / "source-000.wav").is_file())
        self.assertFalse((self.output / "source-001.wav").exists())
        self.assert_children_reaped()

    def test_complete_samples_without_decoder_eof_do_not_qualify(self):
        # Use the normal whole-queue budget; finish has its own two-second bound.
        with self.assertRaises(SessionSourceError) as caught:
            prepare_tracks(self.output, self.selections(), self.members, decode=True,
                           decoder_binary=self.decoder(fault="tail-hang"))
        self.assertEqual((caught.exception.code, caught.exception.track), ("completion_timeout", 1))
        self.assertFalse((self.output / "source-001.wav").exists())
        self.assert_children_reaped()

    def test_checkpoint_cancellation_is_preserved_before_any_source_effect(self):
        class Cancelled(BaseException):
            pass

        def cancel():
            raise Cancelled()

        with self.assertRaises(Cancelled):
            prepare_tracks(self.output, self.selections(), self.members,
                           decode=True, checkpoint=cancel)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_checkpoint_remains_active_between_decoders(self):
        class Cancelled(BaseException):
            pass

        def cancel():
            if (self.output / "source-000.wav").exists():
                raise Cancelled()

        with self.assertRaises(Cancelled):
            prepare_tracks(self.output, self.selections(), self.members, decode=True,
                           decoder_binary=self.decoder(), checkpoint=cancel)
        self.assertEqual(self.counter.read_text(), "1")
        self.assertFalse((self.output / "source-001.wav").exists())
        self.assert_children_reaped()

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for real FLAC admission")
    def test_real_flac_and_wav_queue_are_exact_and_path_free(self):
        flac = self.directory / "private lossless.flac"
        encoded = subprocess.run([FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error",
                                  "-i", str(self.other), "-c:a", "flac", "-threads", "1", str(flac)],
                                 capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        tracks = (Selection(self.source, 37, 257), Selection(flac, 29, 510),
                  Selection(self.source, 9, 133))
        admitted, rows = prepare_tracks(self.output, tracks, self.members,
                                       decode=True, decoder_binary=FFMPEG)
        self.assertEqual(tuple(read_wave(track.path).pcm for track in admitted), self.expected())
        self.assertEqual([row["decoder"]["demuxer"] for row in rows], ["wav", "flac", "wav"])
        self.assertEqual(rows[1]["source_sha256"], hashlib.sha256(flac.read_bytes()).hexdigest())
        self.assertTrue(all(row["decoder"]["complete"] for row in rows))
        self.assertNotIn("private", json.dumps(rows))
        self.assertNotIn(str(self.directory), json.dumps(rows))

    @unittest.skipUnless(FFMPEG, "requires optional FFmpeg for real rate conversion")
    def test_decoded_offsets_are_on_the_converted_48khz_timeline(self):
        mono = self.directory / "mono.wav"
        raw = b"".join(struct.pack("<h", 1000 + i % 200) for i in range(4410))
        with wave.open(str(mono), "wb") as writer:
            writer.setparams((1, 2, 44100, 0, "NONE", "not compressed"))
            writer.writeframes(raw)
        reference = self.directory / "reference.wav"
        converted = subprocess.run([
            FFMPEG, "-hide_banner", "-nostdin", "-loglevel", "error", "-i", str(mono),
            "-af", "aresample=48000,aformat=sample_fmts=s16:channel_layouts=stereo",
            "-ac", "2", "-ar", "48000", "-c:a", "pcm_s16le", str(reference)],
            capture_output=True, timeout=10)
        self.assertEqual(converted.returncode, 0, converted.stderr)
        expected = read_wave(reference, start_frame=317, frame_count=777)
        admitted, rows = prepare_tracks(self.output, (Selection(mono, 317, 777),), self.members,
                                       decode=True, decoder_binary=FFMPEG)
        self.assertEqual(read_wave(admitted[0].path).pcm, expected.pcm)
        self.assertEqual(rows[0]["source_start_frame"], 317)
        self.assertEqual((rows[0]["decoder"]["rate_hz"], rows[0]["decoder"]["channels"]),
                         (48000, 2))


if __name__ == "__main__":
    unittest.main()
