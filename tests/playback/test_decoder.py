"""Actual local decoder processes; no firmware build, service or device access."""
import json
import math
import os
from pathlib import Path
import select
import shutil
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
import decoder
from decoder import DecodedSource, DecoderError


def pcm(frames):
    return b"".join(struct.pack("<hh", (n * 13) % 60001 - 30000,
                                30000 - (n * 19) % 60001) for n in range(frames))


def write_wave(path, data, *, rate=48000, channels=2):
    with wave.open(str(path), "wb") as output:
        output.setparams((channels, 2, rate, 0, "NONE", "not compressed"))
        output.writeframes(data)


class DecoderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.source = self.directory / "private-source.wav"
        self.original = pcm(10_001)
        write_wave(self.source, self.original)
        self.producers = 0

    def producer(self, body):
        self.producers += 1
        script = self.directory / f"producer-{self.producers}"
        script.write_text(f"#!{sys.executable}\nimport os, sys, time, subprocess\n" + body,
                          encoding="utf-8")
        script.chmod(0o700)
        return script

    def read(self, source, *, service=True, timeout=5):
        expected = source.frames * 4
        result = bytearray()
        deadline = time.monotonic() + timeout
        while len(result) < expected:
            self.assertLess(time.monotonic(), deadline, "producer did not produce its finite range")
            block = source.pipe.read1(min(4096, expected - len(result)))
            if block == b"":
                break
            if block:
                result.extend(block)
            else:
                select.select([source.pipe.fileno()], [], [], 0.01)
            if service:
                source.service()
        return bytes(result)

    def test_cleanup_failure_preserves_original_cancellation_and_reports_uncertainty(self):
        from cancellation import PlaybackCancelled
        import signal

        executable = self.producer("time.sleep(30)\n")
        source = DecodedSource(self.source, frames=1, executable=executable)
        request = PlaybackCancelled(signal.SIGINT)
        try:
            with mock.patch.object(source, "close", side_effect=OSError("owned cleanup failed")):
                with self.assertRaises(PlaybackCancelled) as caught:
                    with source:
                        raise request
            self.assertIs(caught.exception, request)
            self.assertTrue(caught.exception.cleanup_failed)
            self.assertFalse(source.pipe.closed)
        finally:
            source.close()
        self.assertTrue(source.pipe.closed)

    def test_failed_child_initialization_preserves_error_and_unconfirmed_cleanup(self):
        executable = self.producer("time.sleep(30)\n")
        original_close = DecodedSource.close
        for failure in (OSError(str(self.source)), DecoderError("decoder_setup_failed")):
            with self.subTest(kind=type(failure).__name__):
                owned = []

                def failed_cleanup(source):
                    owned.append(source)
                    raise OSError("injected cleanup failure after child startup")

                try:
                    with mock.patch.object(decoder.os, "set_blocking", side_effect=failure), \
                            mock.patch.object(DecodedSource, "close", failed_cleanup):
                        with self.assertRaises(DecoderError) as caught:
                            DecodedSource(self.source, frames=1, executable=executable)
                finally:
                    for source in owned:
                        original_close(source)
                self.assertEqual(len(owned), 1)
                self.assertTrue(caught.exception.cleanup_failed)
                self.assertNotIn(str(self.source), str(caught.exception))
                if isinstance(failure, DecoderError):
                    self.assertIs(caught.exception, failure)
                else:
                    self.assertEqual(caught.exception.code, "source_or_decoder_unavailable")
                self.assertTrue(owned[0]._process.stdout.closed)
                self.assertTrue(owned[0]._process.stderr.closed)
                with self.assertRaises(ChildProcessError):
                    os.waitpid(owned[0]._process.pid, os.WNOHANG)

    def test_initialization_checkpoint_cancellation_preserves_type_when_cleanup_fails(self):
        from cancellation import PlaybackCancelled
        import signal

        executable = self.producer("time.sleep(30)\n")
        request = PlaybackCancelled(signal.SIGTERM)
        original_close = DecodedSource.close
        owned = []
        returned = None

        def cancel():
            raise request

        def failed_cleanup(source):
            owned.append(source)
            raise OSError("injected cleanup failure after cancelled initialization")

        try:
            with mock.patch.object(DecodedSource, "close", failed_cleanup):
                with self.assertRaises(PlaybackCancelled) as caught:
                    returned = DecodedSource(self.source, frames=1, executable=executable, checkpoint=cancel)
        finally:
            for source in owned:
                original_close(source)
            if returned is not None:
                original_close(returned)
        self.assertIs(caught.exception, request)
        self.assertTrue(request.cleanup_failed)
        self.assertEqual(len(owned), 1)
        with self.assertRaises(ChildProcessError):
            os.waitpid(owned[0]._process.pid, os.WNOHANG)

    def test_initialization_checkpoint_cancellation_normally_reaps_the_owned_child(self):
        from cancellation import PlaybackCancelled
        import signal

        executable = self.producer("time.sleep(30)\n")
        request = PlaybackCancelled(signal.SIGINT)
        original_spawn = decoder.subprocess.Popen
        owned = []

        def spawn(*args, **kwargs):
            process = original_spawn(*args, **kwargs)
            owned.append(process)
            return process

        def cancel():
            raise request

        with mock.patch.object(decoder.subprocess, "Popen", side_effect=spawn):
            with self.assertRaises(PlaybackCancelled) as caught:
                DecodedSource(self.source, frames=1, executable=executable, checkpoint=cancel)
        self.assertIs(caught.exception, request)
        self.assertFalse(getattr(request, "cleanup_failed", False))
        self.assertEqual(len(owned), 1)
        self.assertTrue(owned[0].stdout.closed)
        self.assertTrue(owned[0].stderr.closed)
        with self.assertRaises(ChildProcessError):
            os.waitpid(owned[0].pid, os.WNOHANG)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires the optional FFmpeg host decoder")
    def test_real_wav_excerpt_preserves_every_sample_and_source_fd_origin(self):
        with DecodedSource(self.source, start_frame=17, frames=4097) as source:
            self.assertFalse(source.metadata()["complete"])
            self.assertEqual(self.read(source), self.original[17 * 4:(17 + 4097) * 4])
            result = source.finish()
            self.assertEqual(result, source.finish())
            self.assertEqual((result["demuxer"], result["rate_hz"], result["channels"]),
                             ("wav", 48000, 2))
            self.assertEqual((result["bytes_read"], result["returncode"], result["complete"]),
                             (4097 * 4, 0, True))
            self.assertNotIn(str(self.directory), json.dumps(result))
        self.assertTrue(source.pipe.closed)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires the optional FFmpeg host decoder")
    def test_real_lossless_flac_decodes_exact_range(self):
        path = self.directory / "local.flac"
        encoded = subprocess.run([shutil.which("ffmpeg"), "-hide_banner", "-nostdin",
                                  "-loglevel", "error", "-f", "s16le", "-ar", "48000",
                                  "-ac", "2", "-i", "pipe:0", "-c:a", "flac", "-threads", "1",
                                  str(path)], input=self.original, capture_output=True, timeout=10)
        self.assertEqual(encoded.returncode, 0, encoded.stderr)
        with DecodedSource(path, start_frame=2222, frames=7777) as source:
            self.assertEqual(self.read(source), self.original[2222 * 4:9999 * 4])
            self.assertEqual(source.finish()["demuxer"], "flac")

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires the optional FFmpeg host decoder")
    def test_m4a_and_adts_excerpts_from_pinned_file(self):
        protocols = subprocess.check_output(["ffmpeg", "-hide_banner", "-protocols"], timeout=10)
        for codec, container in (("alac", "ipod"), ("aac", "ipod"), ("aac", "adts")):
            with self.subTest(codec=codec, container=container):
                if container == "ipod" and b"fd" not in protocols.split():
                    self.skipTest("M4A requires FFmpeg with the fd protocol")
                path = self.directory / f"{codec}-{container}.container"
                command = ["ffmpeg", "-nostdin", "-loglevel", "error"]
                subprocess.run([*command, "-i", str(self.source), "-c:a", codec,
                                "-f", container, str(path)], check=True, timeout=10)
                if container == "ipod":
                    content = path.read_bytes()
                    self.assertLess(content.index(b"mdat"), content.rindex(b"moov"))
                expected = self.original if codec == "alac" else subprocess.run(
                    [*command, "-i", str(path), "-f", "s16le", "-c:a", "pcm_s16le", "pipe:1"],
                    check=True, capture_output=True, timeout=10).stdout
                with DecodedSource(path, start_frame=2183, frames=7419) as source:
                    self.assertEqual(self.read(source), expected[2183 * 4:9602 * 4])
                    self.assertEqual(source.finish()["demuxer"], "aac" if container == "adts" else "mov")

    def test_unsupported_or_truncated_container_headers(self):
        for header in (b"\x00\x00\x00\x18ftypM4A ", b"\x00\x00\x00\x10ftypavif" + bytes(4),
                       bytes.fromhex("fff1fc80001ffc"), bytes.fromhex("fff15080001ffc")):
            with self.subTest(header=header), self.assertRaisesRegex(DecoderError, "unsupported_local_format"):
                decoder._demuxer(header)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires the optional FFmpeg host decoder")
    def test_real_mono_44100_is_resampled_before_canonical_frame_trim(self):
        # The independent oracle is the generated 1 kHz analytic signal. A
        # wrong source-rate trim shifts phase; relabelling the rate changes pitch.
        mono = b"".join(struct.pack("<h", round(16000 * math.sin(2 * math.pi * 1000 * n / 44100)))
                        for n in range(8820))
        write_wave(self.source, mono, rate=44100, channels=1)
        with DecodedSource(self.source, start_frame=701, frames=4000) as source:
            output = self.read(source)
            source.finish()
        self.assertEqual(len(output), 16000)
        errors = []
        for index, (left, right) in enumerate(struct.iter_unpack("<hh", output), 701):
            self.assertEqual(left, right)
            expected = 16000 / math.sqrt(2) * math.sin(2 * math.pi * 1000 * index / 48000)
            errors.append(abs(left - expected))
        self.assertLess(max(errors), 12)
        self.assertLess(math.sqrt(sum(x * x for x in errors) / len(errors)), 4)

    @unittest.skipUnless(shutil.which("ffmpeg"), "requires the optional FFmpeg host decoder")
    def test_real_short_source_cannot_satisfy_declared_output_horizon(self):
        write_wave(self.source, pcm(63))
        with DecodedSource(self.source, frames=64) as source:
            self.assertEqual(len(self.read(source)), 63 * 4)
            with self.assertRaises(DecoderError) as caught:
                source.finish()
            self.assertEqual(caught.exception.code, "output_short")
            self.assertFalse(source.metadata()["complete"])

    def test_child_receives_pinned_file_on_stdin_and_pipe_only_command(self):
        report = self.directory / "arguments.json"
        program = self.producer(
            "import json\n"
            f"assert sys.stdin.buffer.read() == {self.source.read_bytes()!r}\n"
            f"open({str(report)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
            f"os.write(1, {pcm(17)!r})\n")
        with DecodedSource(self.source, frames=17, executable=program) as source:
            self.assertEqual(self.read(source), pcm(17))
            source.finish()
        arguments = json.loads(report.read_text())
        self.assertNotIn(str(self.source), arguments)
        self.assertEqual(arguments[arguments.index("-protocol_whitelist") + 1], "pipe")
        self.assertEqual(arguments[arguments.index("-i") + 1], "pipe:0")
        self.assertEqual(arguments[arguments.index("-f") + 1], "wav")
        self.assertIn("-xerror", arguments)
        self.assertIn("-nostdin", arguments)
        self.assertEqual(arguments[-2:], ["s16le", "pipe:1"])

    def test_exact_bytes_then_nonzero_exit_cannot_complete(self):
        program = self.producer(f"os.write(1, {pcm(64)!r})\nos._exit(7)\n")
        with DecodedSource(self.source, frames=64, executable=program) as source:
            self.assertEqual(self.read(source, service=False), pcm(64))
            with self.assertRaises(DecoderError) as caught:
                source.finish()
            self.assertEqual((caught.exception.code, caught.exception.returncode), ("decoder_exit", 7))
            self.assertEqual(source.metadata()["bytes_read"], 64 * 4)
            self.assertFalse(source.metadata()["complete"])

    def test_surplus_is_not_counted_as_admitted_audio(self):
        program = self.producer(f"os.write(1, {pcm(65)!r})\n")
        with DecodedSource(self.source, frames=64, executable=program) as source:
            self.assertEqual(self.read(source), pcm(64))
            with self.assertRaises(DecoderError) as caught:
                source.finish()
            self.assertEqual(caught.exception.code, "output_surplus")
            self.assertEqual(source.metadata()["bytes_read"], 64 * 4)

    def test_flooded_stderr_is_bounded_and_never_forwarded(self):
        secret = "private-fixture-diagnostic"
        program = self.producer(f"os.write(1, {pcm(64)!r})\n"
                                f"os.write(2, {secret.encode()!r} * 10000)\ntime.sleep(30)\n")
        started = time.monotonic()
        with DecodedSource(self.source, frames=64, executable=program) as source:
            self.read(source, service=False)
            with self.assertRaises(DecoderError) as caught:
                source.finish(timeout=1)
            self.assertEqual(caught.exception.code, "stderr_limit")
            self.assertLessEqual(source.metadata()["stderr_bytes"], decoder.MAX_STDERR_BYTES + 4096)
            self.assertNotIn(secret, str(caught.exception) + json.dumps(source.metadata()))
        self.assertLess(time.monotonic() - started, 2)

    def test_no_output_process_is_observable_without_blocking_and_is_timed_out(self):
        program = self.producer("time.sleep(30)\n")
        with mock.patch.object(decoder, "MAX_RUNTIME_SECONDS", 0.08):
            with DecodedSource(self.source, frames=64, executable=program) as source:
                self.assertIsNone(source.pipe.read1(256))
                started = time.monotonic()
                with self.assertRaises(DecoderError) as caught:
                    while True:
                        source.service()
                        select.select([source.pipe.fileno()], [], [], 0.01)
                self.assertEqual(caught.exception.code, "runtime_timeout")
                self.assertLess(time.monotonic() - started, 0.5)

    def test_exact_output_but_live_producer_never_acknowledges_completion(self):
        program = self.producer(f"os.write(1, {pcm(64)!r})\ntime.sleep(30)\n")
        with DecodedSource(self.source, frames=64, executable=program) as source:
            self.read(source)
            started = time.monotonic()
            with self.assertRaises(DecoderError) as caught:
                source.finish(timeout=0.08)
            self.assertEqual(caught.exception.code, "completion_timeout")
            self.assertLess(time.monotonic() - started, 0.5)

    def test_inherited_pipe_descendant_prevents_success_and_only_owned_group_is_stopped(self):
        pidfile = self.directory / "descendant.pid"
        program = self.producer(
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            f"open({str(pidfile)!r}, 'w').write(str(child.pid))\n"
            f"os.write(1, {pcm(64)!r})\nos._exit(0)\n")
        unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                                     start_new_session=True)
        def clean_unrelated():
            if unrelated.poll() is None:
                unrelated.terminate()
            unrelated.wait(timeout=2)
        self.addCleanup(clean_unrelated)
        with DecodedSource(self.source, frames=64, executable=program) as source:
            self.read(source)
            with self.assertRaises(DecoderError) as caught:
                source.finish(timeout=0.08)
            self.assertEqual(caught.exception.code, "completion_timeout")
            self.assertEqual(source.metadata()["returncode"], 0)
            descendant = int(pidfile.read_text())
        self.assertIsNone(unrelated.poll())
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            try:
                status = Path(f"/proc/{descendant}/stat").read_text().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                break
            if status == "Z":
                break
            time.sleep(0.01)
        else:
            self.fail("owned decoder descendant survived context exit")

    def test_unread_tail_cannot_be_consumed_by_finish_to_claim_success(self):
        program = self.producer(f"os.write(1, {pcm(64)!r})\n")
        with DecodedSource(self.source, frames=64, executable=program) as source:
            with self.assertRaises(DecoderError) as caught:
                source.finish()
            self.assertEqual(caught.exception.code, "output_short")
            self.assertEqual(source.metadata()["bytes_read"], 0)

    def test_lost_child_ownership_never_signals_a_reusable_numeric_group(self):
        program = self.producer(f"os.write(1, {pcm(64)!r})\n")
        source = DecodedSource(self.source, frames=64, executable=program)
        try:
            self.read(source, service=False)
            # Simulate another component reaping the owned child. WNOWAIT no
            # longer reserves this number, regardless of the old cached state.
            source._process.wait(timeout=2)
            with mock.patch.object(decoder.os, "killpg") as signal_group:
                with self.assertRaises(DecoderError) as observed:
                    source.service()
                self.assertEqual(observed.exception.code, "process_ownership_lost")
                with self.assertRaises(DecoderError) as cleanup:
                    source.close()
                self.assertEqual(cleanup.exception.code, "process_ownership_lost")
                signal_group.assert_not_called()
            self.assertTrue(source.pipe.closed)
        finally:
            source.close()

    def test_format_and_file_kind_are_checked_before_starting_a_decoder(self):
        marker = self.directory / "started"
        program = self.producer(f"open({str(marker)!r}, 'w').write('started')\n")
        unknown = self.directory / "untrusted.m3u8"
        unknown.write_text("#EXTM3U\nhttps://example.invalid/audio\n")
        fifo = self.directory / "pipe"
        os.mkfifo(fifo)
        link = self.directory / "link"
        link.symlink_to(self.source)
        for source in (unknown, fifo, link):
            with self.subTest(source=source.name), self.assertRaises(DecoderError) as caught:
                DecodedSource(source, frames=64, executable=program)
            self.assertNotIn(str(self.directory), str(caught.exception))
        self.assertFalse(marker.exists())
        for frames, start in ((True, 0), (0, 0), (1_000_001, 0), (64, -1), (64, True),
                              (64, (1 << 63) - 1)):
            with self.subTest(frames=frames, start=start), self.assertRaises(DecoderError):
                DecodedSource(self.source, frames=frames, start_frame=start, executable=program)
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
