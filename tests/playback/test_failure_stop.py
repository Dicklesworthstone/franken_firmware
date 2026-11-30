"""Ordinary playback failures stop independent process peers before retirement.

These peers exercise the public pipe/exit contract. Their scripted capture and
delivery counters are not evidence of decoding, rendering, or physical output.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import group
from decoder import DecoderError


SOURCE = ROOT / "crates/franken-codec/tests/vectors/vorbis_48000.ogg"
FRAMES = 24_000
FAULT_ENV = "FFW_FAILURE_STOP_TEST_FAULT"


def emit(name, **fields):
    print(json.dumps({"event": name, **fields}), flush=True)


def fixture(argv):
    mode, *flags = argv
    options = dict(zip(flags[::2], flags[1::2]))
    sender = mode == "--source-loopback-send"
    member = None if sender else int(options["--peer-id"])
    name = "sender" if sender else f"member-{member}"
    directory = Path(options["--input"] if sender else options["--output"]).parent
    (directory / f"{name}.pid").write_text(str(os.getpid()), encoding="ascii")
    fault = os.environ.get(FAULT_ENV, "")

    def command():
        line = input()
        with (directory / f"{name}.commands").open("a", encoding="ascii") as output:
            output.write(line.split()[0] + "\n")
        return line

    verb, key = command().split()
    assert verb == "KEY" and len(bytes.fromhex(key)) == 32
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as media, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as control:
        media.bind(("127.0.0.1", 0))
        control.bind(("127.0.0.1", 0))
        if sender:
            ids = [int(row.split("@")[0]) for row in options["--peers"].split(",")]
            emit("ready", peer_ids=ids, control=f"127.0.0.1:{control.getsockname()[1]}")
            line = command()
            if line.startswith("GO "):
                anchor = int(line.split()[1])
                (directory / "sender.go-received").touch()
                if fault == "bad-capture":
                    blocks = (FRAMES + 255) // 256
                    views = []
                    for peer in ids:
                        counters = {f"media_dropped_{kind}_packets": 0 for kind in
                                    ("overflow", "aggregate", "late", "fenced", "send_error")}
                        counters.update(media_sent_packets=blocks, media_submitted_packets=blocks,
                                        reports_accepted=1)
                        view = dict(peer=peer, counters=counters, fence=None, queued_packets=0,
                                    queued_bytes=0, in_flight=0, sent_next=blocks, reported_next=blocks)
                        views.append(view)
                        emit("peer_drained", peer_id=peer, peer=view, anchor_ns=anchor,
                             published_frames=FRAMES)
                    emit("done", peers=views, published_frames=FRAMES, anchor_ns=anchor)
                    return
                emit("error", reason="scripted_source_waiting")
                line = command()
            assert line == "STOP"
            emit("stopped", published_frames=0)
            return

        emit("ready", peer_id=99 if fault == "bad-ready" and member == 2 else member,
             media=f"127.0.0.1:{media.getsockname()[1]}",
             control=f"127.0.0.1:{control.getsockname()[1]}")
        verb, endpoint, anchor, frames = command().split()
        assert verb == "START" and endpoint.startswith("127.0.0.1:")
        anchor, frames = int(anchor), int(frames)
        invalid_start = member == 1 and fault in {"bad-start", "stalled-stop", "malformed-stop"}
        emit("started", anchor_ns=anchor, expected_frames=frames, host_ns=time.time_ns(),
             uncertainty_ns=3_000_000 if invalid_start else 1_000_000)
        if fault == "bad-capture":
            blocks = (frames + 255) // 256
            emit("capture_state", expected_frames=frames, decided_blocks=blocks,
                 captured_frames=frames - (member == 1), real_blocks=blocks,
                 muted_blocks=0, concealed_blocks=0)
        assert command() == "STOP"
        if fault == "stalled-stop" and member == 1:
            time.sleep(20)  # Owned supervisor must retire this peer at its STOP deadline.
            raise SystemExit(9)
        emit("done", peer_id=member, expected_frames=frames + int(fault == "malformed-stop" and member == 1),
             captured_frames=0, finish_permitted=False, real_blocks=0, muted_blocks=0,
             concealed_blocks=0, playout_rejected=0)


class FailureStopTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.binary = self.root / "independent-failure-peer"
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__failure_peer__')\n",
            encoding="utf-8")
        self.binary.chmod(0o700)
        self.wave = self.root / "source.wav"
        with wave.open(str(self.wave), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(b"\x01\x00\xff\xff" * 257)

    def run_failure(self, name, *, fault="", source=SOURCE, error_type=ValueError):
        directory = self.root / name
        with mock.patch.dict(os.environ, {FAULT_ENV: fault}):
            with self.assertRaises(error_type) as caught:
                group.play(self.binary, source, 2, directory)
        self.assertFalse((directory / "audio").exists())
        self.assertFalse(list(directory.glob("partial/*.wav")))
        for pid in directory.glob("*.pid"):
            with self.subTest(process=pid.name), self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)
        report = json.loads((directory / "failure-stop.json").read_text())
        self.assertEqual(report, caught.exception.failure_report)
        self.assertEqual(report["schema"], "ffw.host-group-failure-stop.v1")
        self.assertNotIn(str(self.root), json.dumps(report))
        return directory, report, caught.exception

    def assert_commands(self, directory, name, expected):
        self.assertEqual((directory / f"{name}.commands").read_text().splitlines(), expected)

    def assert_stopped(self, directory, report, *, sender=True):
        self.assertEqual(report["started_members"], [1, 2])
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertEqual(report["member_errors"], {})
        self.assertTrue(report["stop_confirmed"])
        for member in (1, 2):
            self.assert_commands(directory, f"member-{member}", ["KEY", "START", "STOP"])
        self.assertEqual(report["sender"]["state"], "stopped" if sender else "not_started")

    def test_bad_start_stops_every_started_member_and_the_provisioned_sender(self):
        directory, report, error = self.run_failure("bad-start", fault="bad-start")
        self.assertIn("receiver did not admit the common timeline", str(error))
        self.assert_stopped(directory, report)
        self.assert_commands(directory, "sender", ["KEY", "STOP"])

    def test_unresponsive_first_member_does_not_hide_a_healthy_stop(self):
        started = time.monotonic()
        directory, report, error = self.run_failure("stalled", fault="stalled-stop")
        self.assertLess(time.monotonic() - started, 9)
        self.assertIn("receiver did not admit", str(error))
        self.assertEqual(report["stopped_members"], [2])
        self.assertEqual(report["member_errors"], {"1": "stop_deadline"})
        self.assertFalse(report["stop_confirmed"])
        for name in ("member-1", "member-2"):
            self.assert_commands(directory, name, ["KEY", "START", "STOP"])
        self.assertEqual(report["sender"]["state"], "stopped")

    def test_malformed_terminal_cannot_qualify_stop_or_hide_a_healthy_peer(self):
        directory, report, _ = self.run_failure("malformed", fault="malformed-stop")
        self.assertEqual(report["stopped_members"], [2])
        self.assertEqual(report["member_errors"], {"1": "invalid_receiver_terminal"})
        self.assertFalse(report["stop_confirmed"])
        self.assert_commands(directory, "member-1", ["KEY", "START", "STOP"])

    def test_provisioning_failure_does_not_invent_started_or_stopped_members(self):
        directory, report, error = self.run_failure("provisioning", fault="bad-ready")
        self.assertIn("invalid receiver identity", str(error))
        self.assertEqual(report["phase"], "provisioning")
        self.assertEqual(report["started_members"], [])
        self.assertEqual(report["stopped_members"], [])
        self.assertEqual(report["unstarted_members"], [1, 2])
        self.assertTrue(report["stop_confirmed"])
        for member in (1, 2):
            self.assert_commands(directory, f"member-{member}", ["KEY"])

    def test_uncertain_start_write_still_requires_both_stop_observations(self):
        original = OSError("synthetic private START failure")

        class FailedStart(group.Children):
            def command(self, child, text):
                super().command(child, text)
                if child["name"] == "member-2" and text.startswith("START "):
                    raise original

        with mock.patch.object(group, "Children", FailedStart):
            directory, report, error = self.run_failure("partial-start", error_type=OSError)
        self.assertIs(error, original)
        self.assert_stopped(directory, report)
        self.assertEqual(report["failure_kind"], "io_failed")
        self.assertNotIn("synthetic private", json.dumps(report))

    def test_running_sender_is_stopped_after_source_supervision_fails(self):
        original = OSError("synthetic private source failure")

        class FailedSource(group.Children):
            failed = False

            def pump(self):
                super().pump()
                if not self.failed and (self.artifacts / "sender.go-received").exists():
                    self.failed = True
                    raise original

        with mock.patch.object(group, "Children", FailedSource):
            directory, report, error = self.run_failure("source", error_type=OSError)
        self.assertIs(error, original)
        self.assert_stopped(directory, report)
        self.assert_commands(directory, "sender", ["KEY", "GO", "STOP"])

    def test_finishing_failure_stops_members_without_relabeling_finished_sender(self):
        directory, report, error = self.run_failure("finishing", fault="bad-capture")
        self.assertIn("did not prepare the complete source", str(error))
        self.assertEqual(report["phase"], "finishing")
        self.assertEqual(report["stopped_members"], [1, 2])
        self.assertEqual(report["sender"]["state"], "completed")
        self.assertTrue(report["stop_confirmed"])
        for member in (1, 2):
            self.assert_commands(directory, f"member-{member}", ["KEY", "START", "STOP"])

    def test_pcm_source_errors_keep_the_original_failure_and_stop_all_receivers(self):
        errors = [(OSError("synthetic private PCM failure"), "io_failed"),
                  (subprocess.SubprocessError("synthetic private subprocess failure"), "process_failed"),
                  (DecoderError("scripted_source_failure"), "decoder_failed")]
        for index, (original, kind) in enumerate(errors):
            with self.subTest(kind=kind), mock.patch.object(group, "publish", side_effect=original):
                directory, report, error = self.run_failure(
                    f"pcm-{index}", source=self.wave, error_type=type(original))
            self.assertIs(error, original)
            self.assert_stopped(directory, report, sender=False)
            self.assertEqual(report["failure_kind"], kind)
            self.assertNotIn("synthetic private", json.dumps(report))

    def test_stop_observer_error_cannot_replace_failure_or_claim_killed_members_stopped(self):
        with mock.patch.object(group, "stop_group", side_effect=RuntimeError("observer unavailable")):
            _, report, error = self.run_failure("observer", fault="bad-start")
        self.assertIn("receiver did not admit", str(error))
        self.assertFalse(report["stop_confirmed"])
        self.assertEqual(report["stopped_members"], [])
        self.assertEqual(set(report["member_errors"]), {"1", "2"})
        self.assertTrue(report["stop_observation_failed"])

    def test_failure_report_write_error_preserves_original_exception_after_cleanup(self):
        original = OSError("synthetic source failure")
        with mock.patch.dict(os.environ, {FAULT_ENV: ""}), \
                mock.patch.object(group, "publish", side_effect=original), \
                mock.patch.object(group._RunControl, "record_failure", side_effect=OSError("disk full")):
            with self.assertRaises(OSError) as caught:
                group.play(self.binary, self.wave, 2, self.root / "report-write")
        self.assertIs(caught.exception, original)
        self.assertIsNone(original.failure_report)
        for pid in (self.root / "report-write").glob("*.pid"):
            with self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)


if __name__ == "__failure_peer__":
    fixture(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
