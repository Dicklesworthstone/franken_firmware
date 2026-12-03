"""Bind session identity to the descriptor that supplies the admitted WAV PCM.

The source may be replaced after a session's preliminary digest check. A group
must reject those replacement bytes before provisioning a receiver. Replacing a
pathname after the WAV descriptor is open may preserve its original bytes or
invalidate the snapshot; it must never switch that descriptor to the replacement.
"""
import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import group
import session
import test_session as fixtures
import wave_source


class SourceBindingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source.wav"
        self.frames = 1000
        self.pcm = b"".join(struct.pack("<hh", (index * 1237 % 65536) - 32768,
                                        32767 - (index * 3229 % 65536))
                            for index in range(self.frames))
        self.replacement = b"\x00\x00\x01\x00" * self.frames
        self.write_wave(self.source, self.pcm)
        self.digest = hashlib.sha256(self.source.read_bytes()).hexdigest()

    @staticmethod
    def write_wave(path, data):
        with wave.open(str(path), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(data)

    def test_matching_file_identity_preserves_the_exact_nonzero_excerpt(self):
        clip = wave_source.read_wave(
            self.source, start_frame=37, frame_count=257, expected_sha256=self.digest)
        self.assertEqual((clip.start_frame, clip.frames, clip.source_frames), (37, 257, self.frames))
        self.assertEqual(clip.pcm, self.pcm[37 * 4:294 * 4])
        self.assertEqual(clip.sha256, hashlib.sha256(self.pcm[37 * 4:294 * 4]).hexdigest())
        # The existing unpinned one-shot path retains its behavior.
        self.assertEqual(wave_source.read_wave(
            self.source, start_frame=37, frame_count=257).pcm, clip.pcm)

    def test_replacement_bytes_fail_the_original_file_identity(self):
        self.write_wave(self.source, self.replacement)
        with self.assertRaises(ValueError):
            wave_source.read_wave(
                self.source, start_frame=37, frame_count=257, expected_sha256=self.digest)

    def test_changed_bytes_outside_the_excerpt_still_break_source_identity(self):
        different = self.pcm[:-4] + b"\x01\x00\x02\x00"
        self.write_wave(self.source, different)
        with self.assertRaises(ValueError):
            wave_source.read_wave(
                self.source, start_frame=37, frame_count=257, expected_sha256=self.digest)
        # These are identical sample ranges, so a selected-PCM-only comparison
        # cannot stand in for the identity of the admitted source container.
        self.assertEqual(wave_source.read_wave(
            self.source, start_frame=37, frame_count=257).pcm, self.pcm[37 * 4:294 * 4])

    def test_path_replacement_after_descriptor_open_never_substitutes_replacement_samples(self):
        inspect = wave_source._wave_data
        moved = self.root / "opened-source.wav"
        replacements = []

        def replace_path(reader, size):
            self.source.rename(moved)
            self.write_wave(self.source, self.replacement)
            replacements.append(True)
            return inspect(reader, size)

        with mock.patch.object(wave_source, "_wave_data", side_effect=replace_path):
            try:
                clip = wave_source.read_wave(
                    self.source, start_frame=37, frame_count=257, expected_sha256=self.digest)
            except ValueError:
                # Some filesystems change the opened inode's ctime on rename.
                # Refusing that changed snapshot is as safe as retaining its
                # original descriptor and original PCM.
                clip = None
        self.assertEqual(replacements, [True])
        if clip is not None:
            self.assertEqual(clip.pcm, self.pcm[37 * 4:294 * 4])
            self.assertNotEqual(clip.pcm, self.replacement[37 * 4:294 * 4])
        self.assertEqual(wave_source.read_wave(self.source).pcm, self.replacement)
        self.assertEqual(hashlib.sha256(moved.read_bytes()).hexdigest(), self.digest)

    def test_in_place_change_after_hashing_is_rejected_before_returning_a_clip(self):
        inspect = wave_source._wave_data
        original_stat = self.source.stat()
        changed = []

        def replace_bytes(reader, size):
            self.write_wave(self.source, self.replacement)
            # Make timestamp observation deterministic even on coarse filesystems.
            os.utime(self.source, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns + 1_000_000_000))
            changed.append(True)
            return inspect(reader, size)

        with mock.patch.object(wave_source, "_wave_data", side_effect=replace_bytes):
            with self.assertRaises(ValueError):
                wave_source.read_wave(
                    self.source, start_frame=37, frame_count=257, expected_sha256=self.digest)
        self.assertEqual(changed, [True])

    def test_group_refuses_mismatched_source_before_any_receiver_provisioning(self):
        self.write_wave(self.source, self.replacement)
        directory = self.root / "mismatched-group"
        with mock.patch.object(group, "provision_receivers") as provision:
            with self.assertRaises(ValueError):
                group.play(
                    Path(sys.executable), self.source, 2, directory,
                    wav_start_frame=37, wav_frames=257, expected_source_sha256=self.digest)
        provision.assert_not_called()
        self.assertFalse((directory / "audio").exists())

    def test_source_identity_option_is_not_silently_ignored_for_non_wav_sources(self):
        cases = [
            (ROOT / "crates/franken-codec/tests/vectors/vorbis_48000.ogg", {}),
            (None, {"pcm_input": io.BytesIO(b"\0" * 4), "pcm_frames": 1}),
        ]
        for index, (source, options) in enumerate(cases):
            with self.subTest(index=index), mock.patch.object(group, "provision_receivers") as provision:
                with self.assertRaises(ValueError):
                    group.play(Path(sys.executable), source, 1, self.root / f"unsupported-{index}",
                               expected_source_sha256=self.digest, **options)
                provision.assert_not_called()

    def test_session_replacement_between_precheck_and_group_read_cannot_start_a_receiver(self):
        directory = self.root / "session"
        tracks, options = session.prepare(
            directory, (session.Track(self.source, 37, 500),), members=1)
        digest = tracks[0].source_sha256
        observed = []

        class Input:
            first = True

            def read(self):
                if self.first:
                    self.first = False
                    return {"seq": 1, "command": "play"}
                # Do not let unrelated command EOF cancel before WAV admission.
                return None

            def wait(self):
                raise AssertionError("an identity mismatch must end the attempt")

        def replace_then_play(binary, source, members, run, **arguments):
            # Session.attempt_play has already checked the frozen source digest.
            observed.append(arguments.get("expected_source_sha256"))
            source.rename(directory / "retained-original.wav")
            self.write_wave(source, self.replacement)
            return group.play(binary, source, members, run, **arguments)

        events = fixtures.Output()
        owner = session.Session(
            Path(sys.executable), directory, tracks, options, Input(), events,
            fixtures.Signals(), play=replace_then_play)
        with mock.patch.object(
                group, "provision_receivers",
                side_effect=AssertionError("receiver started after source substitution")) as provision:
            self.assertEqual(owner.run(), 1)
        self.assertEqual(observed, [digest])
        provision.assert_not_called()
        self.assertFalse(any(row["event"] == "started" for row in events.rows))
        self.assertFalse((directory / "attempt-0001/audio").exists())

    def test_pinned_group_renders_identical_excerpt_through_real_authenticated_udp_peers(self):
        binary = self.root / "independent-wave-peer"
        fixture = ROOT / "tests/playback/test_wave_group.py"
        binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(fixture)!r}, run_name='__receiver__')\n", encoding="utf-8")
        binary.chmod(0o700)
        directory = self.root / "matching-group"
        result = group.play(
            binary, self.source, 2, directory, wav_start_frame=37, wav_frames=257,
            expected_source_sha256=self.digest)
        expected = self.pcm[37 * 4:294 * 4]
        self.assertEqual(result["frames"], 257)
        self.assertEqual(result["source_pcm_sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(set(result["members"]), {"member-1", "member-2"})
        for row in result["members"].values():
            with wave.open(str(directory / "audio" / row["file"]), "rb") as capture:
                self.assertEqual(capture.getparams()[:4], (2, 2, 48_000, 257))
                self.assertEqual(capture.readframes(257), expected)


if __name__ == "__main__":
    unittest.main()
