"""Drive the coordinator through real pipes with scripted protocol peers (no Rust decoding)."""
import hashlib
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
FRAMES = 24000  # committed Vorbis vector's independent scalar reference
SOURCE = ROOT / "crates/franken-codec/tests/vectors/vorbis_48000.ogg"
BLOCKS = (FRAMES + 255) // 256


def emit(event, **kw):
    print(json.dumps(dict(event=event, **kw)), flush=True)


def credit(peer):
    counters = {f"media_dropped_{kind}_packets": 0 for kind in
                ("overflow", "aggregate", "late", "fenced", "send_error")}
    counters.update(media_sent_packets=BLOCKS, media_submitted_packets=BLOCKS, reports_accepted=1)
    return dict(peer=peer, counters=counters, fence=None, queued_packets=0, queued_bytes=0,
                in_flight=0, sent_next=BLOCKS, reported_next=BLOCKS)


def fixture_process(argv):
    mode, *flags = argv
    options = dict(zip(flags[::2], flags[1::2]))
    verb, secret = input().split()
    assert verb == "KEY" and len(bytes.fromhex(secret)) == 32
    session = options["--stream-id"] + "-" + hashlib.sha256(secret.encode()).hexdigest()
    assert secret not in " ".join(argv)
    fault = os.environ.get("FFW_COORDINATOR_TEST_FAULT")
    if mode == "--source-loopback-receive":
        member = int(options["--peer-id"])
        out = Path(options["--output"])
        emit("ready", media=f"127.0.0.1:{20000 + member}", control=f"127.0.0.1:{30000 + member}", peer_id=member)
        cmd, control, text_anchor, frames = input().split()
        assert cmd == "START" and control == "127.0.0.1:40001" and int(frames) == FRAMES
        anchor = int(text_anchor)
        (out.parent / f"test-{member}.identity").write_text(session + "-" + text_anchor)
        emit("started", anchor_ns=anchor, host_ns=time.time_ns(), uncertainty_ns=123456, expected_frames=FRAMES)
        if fault in {"stalled", "stale_credit", "contradictory_summary"} and member == 2:
            # Like a wrong-key receiver, this one never prepared any real PCM.
            out.touch(exist_ok=False)
            assert input() == "STOP"
            (out.parent / f"test-{member}.stop").touch()
            emit("done", peer_id=member, captured_frames=0, finish_permitted=False)
            return
        with out.open("x") as dst:
            for start in range(0, FRAMES, 256):
                length = min(256, FRAMES - start)
                left = 12 if fault == "different_pcm" and member == 2 else 11
                dst.write(json.dumps(dict(start_frame=start, frames=length,
                          presentation_ns=anchor + start * 10**9 // 48000,
                          pcm_be16_hex=(struct.pack(">hh", left, -9) * length).hex())) + "\n")
        captured = dict(expected_frames=FRAMES, captured_frames=FRAMES, real_blocks=BLOCKS,
                        concealed_blocks=int(fault == "concealed" and member == 2), muted_blocks=0)
        emit("capture_state", decided_blocks=BLOCKS, **captured)
        permission = input()
        if permission == "STOP":
            (out.parent / f"test-{member}.stop").touch()
            emit("done", peer_id=member, finish_permitted=False)
            return
        assert permission == f"END {FRAMES}"
        (out.parent / f"test-{member}.end").touch()
        emit("done", peer_id=member, playout_rejected=0, finish_permitted=True, **captured)
    else:
        assert mode == "--source-loopback-send"
        assert options["--codec"] == "ogg-vorbis"
        path = Path(options["--input"])
        assert path.read_bytes() == SOURCE.read_bytes()
        ids = [int(p.split("@")[0]) for p in options["--peers"].split(",")]
        emit("ready", control="127.0.0.1:40001", peer_ids=ids)
        command, text_anchor = input().split()
        assert command == "GO"
        for member in ids:
            assert (path.parent / f"test-{member}.identity").read_text() == session + "-" + text_anchor
        views = [credit(peer) for peer in ids]
        if fault in {"stalled", "stale_credit", "contradictory_summary"}:
            views[1].update(in_flight=BLOCKS, reported_next=0)
            views[1]["counters"]["reports_accepted"] = 0
            emit("peer_drained", peer_id=1, peer=views[0],
                 anchor_ns=int(text_anchor) - int(fault == "stale_credit"), published_frames=FRAMES)
            if fault == "contradictory_summary":
                views[0]["in_flight"] = 1
            emit("summary", peers=views, anchor_ns=int(text_anchor), published_frames=FRAMES)
            raise SystemExit(2)
        for view in reversed(views):
            if fault == "in_flight" and view["peer"] == 2:
                view["in_flight"] = 1
            emit("peer_drained", peer_id=view["peer"], peer=view, anchor_ns=int(text_anchor), published_frames=FRAMES)
        emit("done", peers=views, anchor_ns=int(text_anchor), published_frames=FRAMES)


class GroupCoordinatorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.binary = self.root / "protocol-peer"
        self.binary.write_text(f"#!{sys.executable}\nimport runpy\n"
                               f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__fixture__')\n")
        self.binary.chmod(0o700)

    def run_cli(self, out, count, fault=None):
        env = os.environ.copy()
        env["FFW_COORDINATOR_TEST_FAULT"] = fault or ""
        return subprocess.run([sys.executable, str(ROOT / "scripts/playback/group.py"),
                               "--binary", str(self.binary), "--input", str(SOURCE),
                               "--members", str(count), "--output-dir", str(out)],
                              capture_output=True, text=True, timeout=30, env=env)

    def test_complete_eight_and_one_member_group_use_fresh_credentials(self):
        identities = []
        for count in (8, 1):
            run = self.root / str(count)
            cmd = self.run_cli(run, count)
            self.assertEqual(cmd.returncode, 0, cmd.stderr)
            result = json.loads(cmd.stdout)
            audio = run / "audio"
            self.assertEqual(result, json.loads((audio / "session.json").read_text()))
            self.assertEqual(len(result["members"]), count)
            self.assertEqual(result["frames"], FRAMES)
            identities.append((run / "test-1.identity").read_text().split("-")[:2])
            for peer in range(1, count + 1):
                member = result["members"][f"member-{peer}"]
                with wave.open(str(audio / member["file"]), "rb") as wav:
                    self.assertEqual(wav.getframerate(), 48000)
                    self.assertEqual(wav.getnframes(), FRAMES)
                    self.assertEqual(wav.readframes(FRAMES), struct.pack("<hh", 11, -9) * FRAMES)
        self.assertNotEqual(identities[0][0], identities[1][0])
        self.assertNotEqual(identities[0][1], identities[1][1])

    def test_missing_credit_and_concealment_withhold_group_end(self):
        for fault in ("in_flight", "concealed"):
            with self.subTest(fault=fault):
                run = self.root / fault
                cmd = self.run_cli(run, 3, fault)
                self.assertNotEqual(cmd.returncode, 0)
                self.assertFalse((run / "audio").exists())
                self.assertEqual(list(run.glob("test-*.end")), [])
                self.assertTrue((run / "sender.events.json").exists())

    def test_failed_sender_settles_only_independently_drained_member(self):
        run = self.root / "stalled"
        cmd = self.run_cli(run, 2, "stalled")
        self.assertNotEqual(cmd.returncode, 0)
        self.assertIn("compressed source group did not drain", cmd.stderr)
        self.assertFalse((run / "audio").exists())
        self.assertTrue((run / "test-1.end").exists())
        self.assertTrue((run / "test-2.stop").exists())
        self.assertFalse((run / "partial/member-2.wav").exists())
        with wave.open(str(run / "partial/member-1.wav"), "rb") as src:
            self.assertEqual(src.readframes(FRAMES), struct.pack("<hh", 11, -9) * FRAMES)
        diagnostic = json.loads((run / "transport-failure.json").read_text())
        self.assertEqual(diagnostic["sender_exit"], 2)
        self.assertEqual(set(diagnostic["settled_members"]), {"1"})

    def test_stale_credit_or_contradictory_terminal_view_cannot_grant_end(self):
        for fault in ("stale_credit", "contradictory_summary"):
            with self.subTest(fault=fault):
                run = self.root / fault
                cmd = self.run_cli(run, 2, fault)
                self.assertNotEqual(cmd.returncode, 0)
                self.assertFalse((run / "audio").exists())
                self.assertEqual(list(run.glob("test-*.end")), [])
                self.assertEqual(len(list(run.glob("test-*.stop"))), 2)
                self.assertFalse((run / "partial/member-1.wav").exists())

    def test_complete_but_different_captures_cannot_publish_group(self):
        run = self.root / "mixed"
        cmd = self.run_cli(run, 2, "different_pcm")
        self.assertNotEqual(cmd.returncode, 0)
        self.assertIn("different samples", cmd.stderr)
        self.assertFalse((run / "audio").exists())
        self.assertEqual(len(list(run.glob("test-*.end"))), 2)

    def test_existing_directory_preserved_and_invalid_member_count_refused(self):
        path = self.root / "existing"
        path.mkdir()
        marker = path / "keep"
        marker.write_text("kept")
        self.assertNotEqual(self.run_cli(path, 1).returncode, 0)
        self.assertEqual(marker.read_text(), "kept")
        self.assertNotEqual(self.run_cli(self.root / "oversize", 9).returncode, 0)
        self.assertFalse((self.root / "oversize").exists())

    def test_redundancy_rejects_native_sender_and_protected_profiles_before_starting(self):
        for profile, input_file, message in (
                ("prepared", SOURCE, "requires a WAV source"),
                ("play5", self.root / "unopened.wav", "requires prepared receivers")):
            with self.subTest(profile=profile):
                output = self.root / f"copies-{profile}"
                result = subprocess.run(
                    [sys.executable, str(ROOT / "scripts/playback/group.py"),
                     "--binary", str(self.binary), "--input", str(input_file),
                     "--profiles", profile, "--pcm-copies", "2", "--output-dir", str(output)],
                    capture_output=True, text=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertFalse(output.exists())


if __name__ == "__fixture__":
    fixture_process(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
