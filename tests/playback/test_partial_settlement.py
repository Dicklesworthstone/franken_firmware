"""Recover a complete receiver independently of other process diagnostics.

The peers write exact synthetic capture samples and follow the pipe protocol;
they are not evidence of a Rust renderer, network delivery, or physical audio.
"""
import json
import os
from pathlib import Path
import select
import struct
import sys
import time


ROOT = Path(__file__).resolve().parents[2]


FRAMES = 257
SOURCE_PCM = struct.pack("<hh", 2400, -1600) * FRAMES
MIXED_PCM = struct.pack("<hh", -800, -800) * FRAMES


def emit(event, **fields):
    print(json.dumps({"event": event, **fields}), flush=True)


def fixture(directory, member, malformed, mixed):
    directory = Path(directory)
    member = int(member)
    name = f"member-{member}"
    (directory / f"{name}.pid").write_text(str(os.getpid()), encoding="ascii")
    command_buffer = bytearray()

    def command():
        # No buffered text read-ahead hidden from the explicit control waits.
        while b"\n" not in command_buffer:
            chunk = os.read(sys.stdin.fileno(), 256)
            assert chunk, "controller retired before the requested terminal"
            command_buffer.extend(chunk)
        line, _, tail = command_buffer.partition(b"\n")
        command_buffer[:] = tail
        text = line.decode("ascii")
        with (directory / f"{name}.commands").open("a", encoding="ascii") as out:
            out.write(text.split()[0] + "\n")
        return text

    assert command() == "KEY " + "07" * 32
    emit("ready", peer_id=member)
    verb, address, raw_anchor, raw_frames = command().split()
    assert verb == "START" and address == "127.0.0.1:1"
    anchor, frames = int(raw_anchor), int(raw_frames)
    assert frames == FRAMES
    emit("started", expected_frames=frames, anchor_ns=anchor, host_ns=time.time_ns(),
         uncertainty_ns=1_000_000)
    decision = command()

    def stopped():
        emit("done", peer_id=member, expected_frames=frames, captured_frames=0,
             finish_permitted=False, real_blocks=0, concealed_blocks=0, muted_blocks=0,
             playout_rejected=0)

    if member == 1:
        assert decision == f"END {frames}", "eligible member was stopped before its finish window"
        assert command() == "STOP"
        stopped()
        return
    if member == 3:
        assert decision == "STOP"
        if malformed == "yes":
            # Two real parser failures are enough to poison two sequential
            # member waits. The valid tail cannot erase those earlier failures.
            os.write(sys.stdout.fileno(), b'{"event":\n{"event":\n')
        stopped()
        return

    assert member == 2 and decision == f"END {frames}"
    if malformed == "yes":
        # The parent test announces actual parser failures, not elapsed time.
        # Keep STOP responsive so the pre-fix regression cannot hang cleanup.
        deadline = time.monotonic() + 10
        while not (directory / "bad-diagnostic-2-observed").exists():
            assert time.monotonic() < deadline, "both invalid diagnostics were not observed"
            if select.select([sys.stdin], [], [], 0.005)[0]:
                assert command() == "STOP"
                stopped()
                return
    pcm = MIXED_PCM if mixed == "yes" else SOURCE_PCM
    with (directory / f"{name}.jsonl").open("x", encoding="utf-8") as output:
        for start in range(0, frames, 256):
            count = min(256, frames - start)
            little = pcm[start * 4:(start + count) * 4]
            big = b"".join(struct.pack(">h", value) for value, in struct.iter_unpack("<h", little))
            output.write(json.dumps({"start_frame": start, "presentation_ns": anchor + start * 10**9 // 48000,
                                     "frames": count, "pcm_be16_hex": big.hex()}) + "\n")
    emit("capture_state", expected_frames=frames, decided_blocks=2, captured_frames=frames,
         real_blocks=2, concealed_blocks=0, muted_blocks=0)
    emit("done", peer_id=member, expected_frames=frames, captured_frames=frames,
         finish_permitted=True, real_blocks=2, concealed_blocks=0, muted_blocks=0,
         playout_rejected=0)


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--fixture":
    # A protocol peer does not load the coordinator or test framework. Besides
    # keeping the oracle independent, this avoids charging three redundant
    # import graphs against the coordinator's real process deadline.
    fixture(*sys.argv[2:])
    raise SystemExit(0)


import hashlib
import tempfile
import unittest
from unittest import mock
import wave

sys.path.insert(0, str(ROOT / "scripts/playback"))
import group


class ObservedChildren(group.Children):
    """Announce real parser failures without changing their behavior or timing."""
    failures = 0

    def pump(self):
        try:
            super().pump()
        except ValueError as error:
            if str(error).startswith("member-3 "):
                self.failures += 1
                (self.artifacts / f"bad-diagnostic-{self.failures}-observed").touch()
            raise


class PartialSettlementTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def settle(self, *, malformed=False, mixed=False, wrong_hash=False):
        session = group._RunControl(None)
        session.directory = self.directory
        session.frames = FRAMES
        session.anchor_ns = time.time_ns() + 2_000_000_000
        session.profiles = dict.fromkeys((1, 2, 3), "prepared")
        original = ValueError("independent third-member transport failure")
        previous_deadline = restored_deadline = None
        with mock.patch.object(group, "Children", ObservedChildren):
            with self.assertRaises(ValueError) as caught:
                with session.children(self.directory) as children:
                    session.phase = "playback"
                    for member in (1, 2, 3):
                        receiver = children.spawn(f"member-{member}",
                            [sys.executable, str(Path(__file__).resolve()), "--fixture", str(self.directory),
                             str(member), "yes" if malformed else "no", "yes" if mixed else "no"])
                        session.receivers[member] = receiver
                        children.command(receiver, "KEY " + "07" * 32 + "\n")
                        children.event(receiver, "ready")
                        session.started_members.add(member)
                        children.command(receiver, f"START 127.0.0.1:1 {session.anchor_ns} {FRAMES}\n")
                        children.event(receiver, "started")
                    expected = None
                    if mixed or wrong_hash:
                        expected = {1: hashlib.sha256(SOURCE_PCM).hexdigest(),
                                    2: hashlib.sha256(MIXED_PCM if mixed else SOURCE_PCM).hexdigest()}
                        if wrong_hash:
                            expected[2] = "0" * 64
                    previous_deadline = children.deadline
                    group.settle_partial(children, session.receivers, session.profiles, FRAMES,
                        session.anchor_ns, self.directory, {1, 2}, {"reason": "failed member 3"},
                        hashlib.sha256(SOURCE_PCM).hexdigest(), session=session,
                        member_pcm_sha256=expected)
                    restored_deadline = children.deadline
                    raise original
        self.assertIs(caught.exception, original)
        self.assertFalse((self.directory / "audio").exists())
        for pid in self.directory.glob("*.pid"):
            with self.subTest(process=pid.name), self.assertRaises(ProcessLookupError):
                os.kill(int(pid.read_text()), 0)
        report = json.loads((self.directory / "transport-failure.json").read_text())
        return report, previous_deadline, restored_deadline

    def assert_recovered(self, report, pcm):
        self.assertEqual(set(report["settled_members"]), {"2"}, json.dumps(report, sort_keys=True))
        record = report["settled_members"]["2"]
        self.assertEqual(record["pcm_sha256"], hashlib.sha256(pcm).hexdigest())
        with wave.open(str(self.directory / "partial/member-2.wav"), "rb") as output:
            self.assertEqual(output.getnframes(), FRAMES)
            self.assertEqual(output.readframes(FRAMES), pcm)
        self.assertFalse((self.directory / "partial/member-1.wav").exists())
        self.assertFalse((self.directory / "partial/member-3.wav").exists())
        # An eligible, independently completed member never receives premature
        # STOP; the hung first member gets its eventual outer failure teardown.
        self.assertEqual((self.directory / "member-2.commands").read_text().splitlines(),
                         ["KEY", "START", "END"])
        self.assertEqual((self.directory / "member-1.commands").read_text().splitlines(),
                         ["KEY", "START", "END", "STOP"])

    def test_bad_third_diagnostics_cannot_discard_the_healthy_second_member(self):
        report, previous, restored = self.settle(malformed=True)
        self.assertTrue((self.directory / "bad-diagnostic-2-observed").exists())
        self.assert_recovered(report, SOURCE_PCM)
        self.assertEqual(set(report["member_errors"]), {"1", "3"})
        self.assertEqual(report["stopped_members"], [])
        self.assertEqual(restored, previous)

    def test_hung_first_member_preserves_good_recovery_and_the_supervisor_deadline(self):
        report, previous, restored = self.settle()
        self.assert_recovered(report, SOURCE_PCM)
        self.assertEqual(set(report["member_errors"]), {"1"})
        self.assertEqual(report["stopped_members"], [3])
        self.assertEqual(restored, previous)

    def test_mixed_member_is_checked_against_its_own_complete_expected_samples(self):
        report, previous, restored = self.settle(malformed=True, mixed=True)
        self.assert_recovered(report, MIXED_PCM)
        self.assertEqual(report["source_pcm_sha256"], hashlib.sha256(SOURCE_PCM).hexdigest())
        self.assertEqual(report["settled_members"]["2"]["expected_pcm_sha256"],
                         hashlib.sha256(MIXED_PCM).hexdigest())
        self.assertEqual(restored, previous)

    def test_valid_completion_with_wrong_expected_pcm_never_publishes(self):
        report, previous, restored = self.settle(wrong_hash=True)
        self.assertEqual(report["settled_members"], {})
        self.assertEqual(set(report["member_errors"]), {"1", "2"})
        self.assertFalse(list((self.directory / "partial").glob("*.wav")))
        self.assertEqual(restored, previous)


if __name__ == "__main__":
    unittest.main()
