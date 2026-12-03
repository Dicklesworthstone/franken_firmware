"""Session mix intent, callback acknowledgments, and independent PCM effects."""
from collections import deque
from fractions import Fraction
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import wave

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import test_session as fixtures
import test_session_process as process_fixture
from cancellation import PlaybackCancelled
from live_mix import LiveMix, control_pipe
from mix import read_plan


MEMBERS = (19, 701)


def command(seq, kind, **fields):
    return {"seq": seq, "command": kind, **fields}


def results(rows, seq):
    return [row for row in rows if row.get("seq") == seq
            and row["event"] in {"completed", "rejected"}]


class MixPlayback:
    """Use the actual FIFO consumer while scripting group admission and STOP."""
    def __init__(self, steps, positions=None):
        self.steps = deque(steps)
        self.positions = deque(positions or [256] * len(steps))
        self.plans, self.receipts, self.calls = [], [], []

    def __call__(self, binary, source, members, directory, **options):
        self.calls.append(options)
        self.plans.append(json.loads(Path(options["mix_path"]).read_text()))
        frames = options["wav_frames"]
        plan = read_plan(options["mix_path"], members=MEMBERS, frames=frames)
        live = LiveMix(
            options["mix_control_fd"], plan, MEMBERS, frames,
            on_applied=options["on_mix_applied"], on_rejected=options["on_mix_rejected"])
        control = options["cancellation"]
        options["on_started"]({
            "event": "started", "stream_id": len(self.calls), "epoch": 1,
            "frames": frames, "anchor_ns": 123456789,
            "members": [{"id": member, "profile": "prepared"} for member in MEMBERS]})
        try:
            with control_pipe(options["mix_control_fd"], None):
                self.steps.popleft()(control, live, options)
            raise AssertionError("script did not reach an observed STOP")
        except PlaybackCancelled as error:
            self.receipts.append(live.receipt())
            control.suspend()
            error.report = {"stop_confirmed": True, "resume_position": {
                "status": "exact", "source_frame": self.positions.popleft(),
                "reason": "clean_prepared_prefix"}}
            raise


class SessionMixTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        source = self.root / "source.wav"
        pcm = b"".join(struct.pack("<hh", index * 13, -index * 17) for index in range(1000))
        with wave.open(str(source), "wb") as output:
            output.setparams((2, 2, 48_000, 0, "NONE", ""))
            output.writeframes(pcm)
        catalog = self.root / "rooms.json"
        catalog.write_text(json.dumps({
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": member, "label": f"Room {index}", "profile": "prepared"}
                      for index, member in enumerate(MEMBERS)],
            "groups": [{"id": "pair", "label": "Pair", "rooms": list(MEMBERS)}]}))
        self.directory = self.root / "session"
        self.tracks, self.options = session.prepare(
            self.directory, (session.Track(source, 37, 800),),
            room_catalog=catalog, group_id="pair")

    def run_owner(self, commands, steps, *, positions=None):
        output, playback = fixtures.Output(), MixPlayback(steps, positions)
        owner = session.Session(
            Path(sys.executable), self.directory, self.tracks, self.options,
            fixtures.Input(commands), output, fixtures.Signals(), play=playback)
        code = owner.run()
        return code, output.rows, playback, owner

    def test_paused_mix_is_stored_for_next_start_with_stable_room_identity(self):
        commands = [
            command(1, "mix", ramp_frames=32, master={"gain_percent": 70},
                    members={"701": {"muted": True}}),
            command(2, "play"), command(3, "stop")]
        code, rows, playback, _ = self.run_owner(
            commands, [lambda control, live, options: control.check()])
        self.assertEqual(code, 0)
        stored = results(rows, 1)[-1]
        self.assertEqual((stored["event"], stored["effect"]), ("completed", "stored_for_next_start"))
        self.assertNotIn("applied_frame", stored)
        self.assertEqual(playback.plans[0]["master"]["gain_percent"], 70)
        self.assertTrue(playback.plans[0]["members"]["701"]["muted"])
        self.assertFalse(playback.plans[0]["members"]["19"]["muted"])
        self.assertEqual(playback.plans[0]["events"], [])

    def test_active_mix_remains_pending_until_common_plan_callback_and_result_is_queryable(self):
        output = fixtures.Output()

        def run(control, live, options):
            control.check()
            self.assertFalse(results(output.rows, 2))
            control.check()
            pending = results(output.rows, 3)[-1]["result"]
            self.assertEqual(pending["event"], "accepted")
            live.before_block(128)
            applied = results(output.rows, 2)[-1]
            self.assertEqual((applied["effect"], applied["applied_frame"], applied["ramp_frames"]),
                             ("source_mix", 128, 32))
            control.check()
            result = results(output.rows, 4)[-1]["result"]
            self.assertEqual((result["event"], result["effect"], result["applied_frame"]),
                             ("completed", "source_mix", 128))
            control.check()

        playback = MixPlayback([run])
        owner = session.Session(
            Path(sys.executable), self.directory, self.tracks, self.options,
            fixtures.Input([
                command(1, "play"),
                command(2, "mix", ramp_frames=32, master={"gain_percent": 50}),
                command(3, "result", result_seq=2), command(4, "result", result_seq=2),
                command(5, "stop")]),
            output, fixtures.Signals(), play=playback)
        self.assertEqual(owner.run(), 0)
        self.assertEqual(playback.receipts[0]["applied"], [{"seq": 2, "at_frame": 128}])

    def test_applied_targets_persist_on_resume_without_replaying_the_old_ramp(self):
        def first(control, live, options):
            control.check()
            live.before_block(128)
            control.check()

        code, rows, playback, _ = self.run_owner([
            command(1, "mix", ramp_frames=32, master={"gain_percent": 70},
                    members={"701": {"muted": True}}),
            command(2, "play"),
            command(3, "mix", ramp_frames=32, master={"gain_percent": 20},
                    members={"701": {"muted": False}}),
            command(4, "pause"), command(5, "resume"), command(6, "stop")],
            [first, lambda control, live, options: control.check()])
        self.assertEqual(code, 0)
        self.assertEqual(playback.plans[0]["master"]["gain_percent"], 70)
        self.assertTrue(playback.plans[0]["members"]["701"]["muted"])
        self.assertEqual(playback.plans[1]["master"]["gain_percent"], 20)
        self.assertFalse(playback.plans[1]["members"]["701"]["muted"])
        self.assertEqual(playback.plans[1]["events"], [])
        self.assertEqual(playback.calls[1]["wav_start_frame"], 37 + 256)
        self.assertEqual(results(rows, 3)[-1]["effect"], "source_mix")

    def test_unapplied_command_is_rejected_on_pause_and_does_not_change_resume_intent(self):
        def first(control, live, options):
            control.check()
            control.check()

        code, rows, playback, _ = self.run_owner([
            command(1, "play"),
            command(2, "mix", ramp_frames=32, master={"gain_percent": 40}),
            command(3, "pause"), command(4, "resume"), command(5, "stop")],
            [first, lambda control, live, options: control.check()])
        self.assertEqual(code, 0)
        rejected = results(rows, 2)[-1]
        self.assertEqual((rejected["event"], rejected["reason"]), ("rejected", "mix_not_applied"))
        self.assertTrue(rejected["stop_confirmed"])
        self.assertEqual(playback.plans[1]["master"]["gain_percent"], 100)
        self.assertEqual(playback.receipts[0]["applied"], [])

    def test_duplicate_pending_mix_is_written_once_and_has_only_one_effect(self):
        update = command(2, "mix", ramp_frames=32, master={"gain_percent": 60})

        def run(control, live, options):
            control.check()
            control.check()
            live.before_block(128)
            live.before_block(256)
            control.check()

        code, rows, playback, _ = self.run_owner(
            [command(1, "play"), update, dict(update), command(3, "stop")], [run])
        self.assertEqual(code, 0)
        accepted = [row for row in rows if row.get("seq") == 2 and row["event"] == "accepted"]
        self.assertEqual(len(accepted), 2)
        self.assertTrue(accepted[-1]["replayed"])
        self.assertEqual(playback.receipts[0]["applied"], [{"seq": 2, "at_frame": 128}])
        self.assertEqual(playback.receipts[0]["rejected"], {})
        self.assertEqual(len(results(rows, 2)), 1)

    def test_a_late_rejected_transform_never_changes_retained_targets(self):
        def first(control, live, options):
            control.check()
            live.before_block(options["wav_frames"] - 1)
            control.check()

        code, rows, playback, _ = self.run_owner([
            command(1, "play"),
            command(2, "mix", ramp_frames=32, master={"gain_percent": 25}),
            command(3, "pause"), command(4, "resume"), command(5, "stop")],
            [first, lambda control, live, options: control.check()])
        self.assertEqual(code, 0)
        self.assertEqual(results(rows, 2)[-1]["event"], "rejected")
        self.assertEqual(playback.receipts[0]["rejected"], {"invalid_event_range": 1})
        self.assertEqual(playback.plans[1]["master"]["gain_percent"], 100)

    def test_applied_frame_uses_the_session_excerpt_cursor_after_an_explicit_seek(self):
        def run(control, live, options):
            control.check()
            live.before_block(128)
            control.check()

        code, rows, _, _ = self.run_owner([
            command(1, "seek", frame=100), command(2, "play"),
            command(3, "mix", ramp_frames=32, master={"muted": True}),
            command(4, "stop")], [run])
        self.assertEqual(code, 0)
        self.assertEqual(results(rows, 3)[-1]["applied_frame"], 228)

    def test_invalid_updates_do_not_change_settings_or_admit_an_unknown_room(self):
        bad = [
            {"master": {"gain_percent": 101}},
            {"master": {"gain_percent": True}},
            {"members": {"702": {"muted": True}}},
            {"members": {"701": {"role": "mono"}}},
            {"master": {}},
            {"master": {"gain_percent": 50}, "ramp_frames": 0},
            {"master": {"gain_percent": 50}, "ramp_frames": 48_001},
            {},
        ]
        commands = [command(index, "mix", **{"ramp_frames": 32, **fields})
                    for index, fields in enumerate(bad, 1)]
        commands += [command(9, "play"), command(10, "stop")]
        code, rows, playback, _ = self.run_owner(
            commands, [lambda control, live, options: control.check()])
        self.assertEqual(code, 0)
        for seq in range(1, 9):
            with self.subTest(seq=seq):
                self.assertEqual(results(rows, seq)[-1]["event"], "rejected")
        self.assertEqual(playback.plans[0]["master"]["gain_percent"], 100)
        self.assertFalse(playback.plans[0]["members"]["701"]["muted"])


def nearest(value):
    """Independent rational oracle: round exact halves away from zero."""
    sign = -1 if value < 0 else 1
    value = abs(value)
    return sign * ((2 * value.numerator + value.denominator) // (2 * value.denominator))


class SessionMixProcessTests(unittest.TestCase):
    setUp = process_fixture.SessionProcessTests.setUp
    write_wave = staticmethod(process_fixture.SessionProcessTests.write_wave)
    retire = process_fixture.SessionProcessTests.retire
    start = process_fixture.SessionProcessTests.start
    send = process_fixture.SessionProcessTests.send
    wait_event = process_fixture.SessionProcessTests.wait_event
    stop = process_fixture.SessionProcessTests.stop

    def test_live_room_gain_ramps_match_every_independent_receiver_sample(self):
        self.start(fault="no-hold")
        self.send(1, "play")
        self.wait_event("completed", seq=1)
        update = {"ramp_frames": 512, "master": {"gain_percent": 50},
                  "members": {"701": {"gain_percent": 80}}}
        self.send(2, "mix", **update)
        applied = self.wait_event("completed", seq=2)
        self.assertEqual(applied["effect"], "source_mix")
        start = applied["applied_frame"]
        self.assertGreaterEqual(start, 0)
        self.assertLess(start + 512, process_fixture.FRAMES)
        self.wait_event("queue_ended")
        pairs = list(struct.iter_unpack("<hh", self.pcm))
        for member, room_gain in ((19, 100), (701, 80)):
            target = nearest(Fraction(50 * room_gain * 65536, 10_000))
            expected = bytearray()
            for frame, pair in enumerate(pairs):
                elapsed = max(0, min(512, frame - start))
                gain = 65536 + nearest(Fraction((target - 65536) * elapsed, 512))
                expected.extend(struct.pack(
                    "<hh", *(nearest(Fraction(sample * gain, 65536)) for sample in pair)))
            path = self.run / "attempt-0001" / "audio" / f"member-{member}.wav"
            with wave.open(str(path), "rb") as capture:
                self.assertEqual(capture.getparams()[:4], (2, 2, 48_000, process_fixture.FRAMES))
                self.assertEqual(capture.readframes(process_fixture.FRAMES), bytes(expected))
        self.send(2, "mix", **update)
        replay = self.wait_event("completed", seq=2)
        self.assertTrue(replay["replayed"])
        self.assertEqual(replay["applied_frame"], start)
        self.send(3, "result", result_seq=2)
        result = self.wait_event("completed", seq=3)["result"]
        self.assertEqual((result["effect"], result["applied_frame"], result["ramp_frames"]),
                         ("source_mix", start, 512))
        self.stop(4)


if __name__ == "__main__":
    unittest.main()
