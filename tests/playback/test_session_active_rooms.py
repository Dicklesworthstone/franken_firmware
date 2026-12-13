"""Atomic, retry-safe changes to the rooms receiving live program audio."""
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
from session_mix import SessionMix, SessionMixError
import test_session_mix as fixtures
from test_session_mix import command, results


class ActiveSessionTests(unittest.TestCase):
    setUp = fixtures.SessionMixTests.setUp
    run_owner = fixtures.SessionMixTests.run_owner

    def test_pipelined_deltas_apply_once_and_standby_does_not_restart(self):
        def play(control, live, options):
            for _ in range(4):
                control.check()
            live.before_block(0)
            live.before_block(256)
            plan = live.before_block(512)
            pcm = struct.pack("<hh", 10000, -10000)
            self.assertEqual(plan.render(19, 600, pcm), bytes(4))
            self.assertEqual(plan.render(701, 600, pcm), struct.pack("<hh", 4000, -4000))
            control.check()
            control.check()
            control.check()

        first = command(2, "mix", ramp_frames=32, active_rooms=[701],
                        master={"gain_delta_percent": -15},
                        members={"701": {"gain_delta_percent": -50}})
        second = command(3, "mix", ramp_frames=32, master={"gain_delta_percent": -5})
        code, rows, playback, owner = self.run_owner([
            command(1, "play"), first, first, second,
            command(4, "mix", ramp_frames=32, active_rooms=[900], master={"gain_percent": 0}),
            second, command(5, "status"), command(6, "stop")], [play])
        self.assertEqual(code, 0)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(playback.receipts[0]["applied"],
                         [{"seq": 2, "at_frame": 0}, {"seq": 3, "at_frame": 256}])
        self.assertTrue(results(rows, 3)[-1]["replayed"])
        self.assertEqual(results(rows, 4)[0]["reason"], "invalid_active_rooms")
        saved = results(rows, 5)[0]["mix"]
        self.assertEqual(saved["active_rooms"], [701])
        self.assertEqual(saved["master"], {"muted": False, "gain_percent": 80})
        self.assertEqual(saved["members"]["701"]["gain_percent"], 50)
        self.assertEqual(saved, owner.mixer.metadata())

    def test_failed_live_update_does_not_bias_next_relative_target(self):
        def play(control, live, options):
            control.check()
            control.check()
            live.before_block(0)
            live.before_block(256)
            control.check()

        code, rows, _, owner = self.run_owner([
            command(1, "play"),
            command(2, "mix", ramp_frames=800, active_rooms=[], master={"gain_delta_percent": -90}),
            command(3, "mix", ramp_frames=4, master={"gain_delta_percent": -10}),
            command(4, "stop")], [play])
        self.assertEqual(code, 0)
        self.assertEqual(results(rows, 2)[0]["reason"], "invalid_event_range")
        self.assertEqual(owner.mixer.metadata()["master"]["gain_percent"], 90)
        self.assertNotIn("active_rooms", owner.mixer.metadata())

    def test_paused_standby_and_mute_survive_removal_restore_and_rejoin(self):
        change = command(1, "mix", ramp_frames=8, active_rooms=[19],
                         members={"701": {"muted": True, "gain_delta_percent": -42}})
        code, rows, _, owner = self.run_owner([change, change, command(2, "stop")], [])
        self.assertEqual(code, 0)
        self.assertTrue(results(rows, 1)[-1]["replayed"])
        owner.mixer.select_members((19, 900))
        saved = owner.mixer.export_state()
        self.assertEqual(saved["absent_standby"], [701])
        for invalid in ([19], [True], [701, 701], [99], "701"):
            with self.assertRaises(SessionMixError):
                SessionMix.restore_state({**saved, "absent_standby": invalid})
        restored = SessionMix.restore_state(saved)
        restored.select_members((701,))
        self.assertEqual(restored.metadata()["active_rooms"], [])
        restored = SessionMix.restore_state(restored.export_state())
        restored.select_members((19, 701, 900))
        self.assertEqual(restored.metadata()["active_rooms"], [19, 900])
        self.assertEqual(restored.metadata()["members"]["701"],
                         {"role": "stereo", "gain_percent": 58, "muted": True})


if __name__ == "__main__":
    unittest.main()
