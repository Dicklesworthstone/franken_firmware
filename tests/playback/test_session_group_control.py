"""Named group handoffs through the session's shared command/output owner."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
from session_groups import SessionGroups
from mix import SCHEMA as MIX_SCHEMA, parse_plan
import test_session as fixtures
from test_session_results import DelayedStart, terminal


command = fixtures.command
PROFILES = {"downstairs": {19: "prepared", 701: "prepared"},
            "upstairs": {701: "prepared", 900: "prepared"},
            "protected": {81: "play5"}}


class Playback(fixtures.Playback):
    def __call__(self, *args, **options):
        observed = options["on_started"]
        members = [{"id": member, "profile": profile}
                   for member, profile in PROFILES[options["group_id"]].items()]
        options["on_started"] = lambda row: observed({**row, "members": members})
        return super().__call__(*args, **options)


class GroupControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.owners = 0
        self.catalog = self.directory / "rooms.json"
        self.catalog.write_text(json.dumps({"schema": "ffw.room-catalog.v1", "rooms": [
            {"id": member, "label": f"Room {member}", "profile": profile}
            for member, profile in {**PROFILES["downstairs"], **PROFILES["upstairs"],
                                    **PROFILES["protected"]}.items()],
            "groups": [{"id": name, "label": name, "rooms": list(members)}
                       for name, members in PROFILES.items()]}))

    def owner(self, commands, stops=(), *, group_id="downstairs", frames=1000, play=None):
        groups = SessionGroups(self.catalog, (frames,))
        groups.commit(groups.prepare(group_id))
        members = tuple(PROFILES[group_id])
        mix = parse_plan({"schema": MIX_SCHEMA, "master": {"gain_percent": 80},
                          "members": {str(members[0]): {"gain_percent": 50, "role": "left"}}},
                         members=members, frames=frames)
        output = fixtures.Output()
        playback = Playback(stops) if play is None else play
        self.owners += 1
        directory = self.directory / f"session-{self.owners}"
        directory.mkdir()
        owner = session.Session(
            Path("speaker"), directory, (session.Track(Path("source.wav"), 37, frames),),
            {"room_catalog": self.catalog, "group_id": group_id, "_groups": groups,
             "_live_mix": {"members": members, "plan": mix.metadata()}},
            fixtures.Input(commands), output, fixtures.Signals(), play=playback)
        return owner, output, playback

    def test_paused_selection_and_same_group_preserve_cursor_without_receiver_work(self):
        owner, output, playback = self.owner([
            command(1, "seek", frame=127), command(2, "group", group_id="upstairs"),
            command(3, "group", group_id="upstairs"), command(4, "status"), command(5, "stop")])
        self.assertEqual(owner.run(), 0)
        self.assertFalse(playback.calls)
        switched = terminal(output.rows, 2)[-1]
        self.assertEqual((switched["group_id"], switched["frame"], switched["state"]),
                         ("upstairs", 127, "paused"))
        self.assertEqual(terminal(output.rows, 3)[-1]["effect"], "group_unchanged")
        status = terminal(output.rows, 4)[-1]
        self.assertEqual(status["group"]["members"],
                         [{"id": 701, "profile": "prepared"}, {"id": 900, "profile": "prepared"}])

    def test_active_switch_uses_confirmed_common_suffix_and_fresh_group(self):
        owner, output, playback = self.owner([
            command(1, "play"), command(2, "group", group_id="upstairs"), command(3, "stop")], [257, 0])
        self.assertEqual(owner.run(), 0)
        self.assertEqual(playback.order, ["start", "observed_stop"] * 2)
        self.assertEqual([(call[1], call[2], call[3]["group_id"]) for call in playback.calls],
                         [(37, 1000, "downstairs"), (294, 743, "upstairs")])
        switched = terminal(output.rows, 2)[-1]
        self.assertEqual((switched["state"], switched["group_id"]), ("playing", "upstairs"))
        self.assertTrue(switched["stop_confirmed"])
        started = [row for row in output.rows if row["event"] == "started"]
        self.assertEqual([row["group_id"] for row in started], ["downstairs", "upstairs"])

    def test_unknown_cursor_stays_paused_until_explicit_seek_and_play(self):
        owner, output, playback = self.owner([
            command(1, "play"), command(2, "group", group_id="upstairs"),
            command(3, "resume"), command(4, "seek", frame=700),
            command(5, "play"), command(6, "stop")], ["unknown", 0])
        self.assertEqual(owner.run(), 0)
        switched = terminal(output.rows, 2)[-1]
        self.assertEqual((switched["outcome"], switched["state"], switched["group_id"]),
                         ("position_unknown", "paused", "upstairs"))
        self.assertIsNone(switched["frame"])
        self.assertFalse(switched["resume_available"])
        self.assertEqual(terminal(output.rows, 3)[-1]["reason"], "resume_position_unknown")
        self.assertEqual(playback.calls[1][1:3], (737, 300))

    def test_unconfirmed_old_stop_does_not_commit_group_or_room_selection(self):
        for stop in ("missing", "unconfirmed"):
            with self.subTest(stop=stop):
                owner, output, playback = self.owner([
                    command(1, "play"), command(2, "group", group_id="upstairs")], [stop])
                self.assertEqual(owner.run(), 1)
                self.assertEqual(len(playback.calls), 1)
                self.assertEqual(owner.options["group_id"], "downstairs")
                self.assertEqual(owner.groups.current.group_id, "downstairs")
                self.assertEqual(owner.mixer.members, (19, 701))
                self.assertEqual(terminal(output.rows, 2)[-1]["reason"], "stop_unconfirmed")

    def test_invalid_group_and_same_group_do_not_interrupt_active_audio(self):
        owner, output, playback = self.owner([
            command(1, "play"), command(2, "group", group_id="missing"),
            command(3, "group", group_id=True), command(4, "group", group_id="downstairs"),
            command(5, "group"), command(6, "stop")], [0])
        self.assertEqual(owner.run(), 0)
        self.assertEqual(playback.order, ["start", "observed_stop"])
        for seq in (2, 3, 5):
            self.assertEqual(terminal(output.rows, seq)[-1]["event"], "rejected")
        self.assertEqual(terminal(output.rows, 4)[-1]["effect"], "group_unchanged")

    def test_larger_receiver_horizon_is_refused_before_stopping_current_group(self):
        owner, output, playback = self.owner([
            command(1, "play"), command(2, "group", group_id="upstairs"), command(3, "stop")], [0],
            group_id="protected", frames=session.MAX_FRAMES)
        self.assertEqual(owner.run(), 0)
        self.assertEqual(playback.order, ["start", "observed_stop"])
        self.assertEqual(terminal(output.rows, 2)[-1]["reason"], "receiver_frame_limit")
        self.assertEqual(owner.groups.current.group_id, "protected")

    def test_identical_group_retry_and_result_lookup_do_not_start_another_attempt(self):
        owner, output, playback = self.owner([
            command(1, "play"), command(2, "group", group_id="upstairs"),
            command(2, "group", group_id="upstairs"), command(3, "result", result_seq=2),
            command(4, "stop")], [257, 0])
        self.assertEqual(owner.run(), 0)
        original, replay = terminal(output.rows, 2)
        self.assertEqual({key: value for key, value in replay.items() if key != "replayed"}, original)
        self.assertEqual(terminal(output.rows, 3)[-1]["result"]["group_id"], "upstairs")
        self.assertEqual(len(playback.calls), 2)

    def test_room_targets_survive_leave_and_rejoin_and_unknown_rooms_use_defaults(self):
        owner, output, _ = self.owner([
            command(1, "mix", ramp_frames=32, members={"19": {"muted": True}, "701": {"gain_percent": 25}}),
            command(2, "group", group_id="upstairs"), command(3, "status"),
            command(4, "mix", ramp_frames=32, master={"gain_percent": 60}, members={"900": {"muted": True}}),
            command(5, "group", group_id="downstairs"), command(6, "status"),
            command(7, "group", group_id="upstairs"), command(8, "status"), command(9, "stop")])
        self.assertEqual(owner.run(), 0)
        upstairs = terminal(output.rows, 3)[-1]["mix"]
        self.assertEqual(upstairs["members"]["701"]["gain_percent"], 25)
        self.assertEqual(upstairs["members"]["900"], {"gain_percent": 100, "muted": False, "role": "stereo"})
        downstairs = terminal(output.rows, 6)[-1]["mix"]
        self.assertEqual(downstairs["master"]["gain_percent"], 60)
        self.assertEqual(downstairs["members"]["19"], {"gain_percent": 50, "muted": True, "role": "left"})
        self.assertTrue(terminal(output.rows, 8)[-1]["mix"]["members"]["900"]["muted"])

    def test_changed_catalog_refuses_successor_after_confirmed_old_stop(self):
        playback = Playback([0])

        def mutate_catalog(*args, **kwargs):
            self.catalog.write_text("{}")
            return playback(*args, **kwargs)

        owner, output, _ = self.owner([
            command(1, "play"), command(2, "group", group_id="upstairs"), command(3, "stop")], play=mutate_catalog)
        self.assertEqual(owner.run(), 1)
        self.assertEqual(playback.order, ["start", "observed_stop"])
        self.assertEqual(terminal(output.rows, 2)[-1]["reason"], "group_catalog_changed")
        self.assertTrue(terminal(output.rows, 2)[-1]["stop_confirmed"])
        self.assertEqual(owner.groups.current.group_id, "downstairs")

    def test_same_count_wrong_started_members_cannot_complete_group_handoff(self):
        playback = fixtures.Playback([])

        def wrong_members(*args, **options):
            observed = options["on_started"]
            options["on_started"] = lambda row: observed({**row, "members": [
                {"id": 19, "profile": "prepared"}, {"id": 900, "profile": "prepared"}]})
            return playback(*args, **options)

        owner, output, _ = self.owner([command(1, "play")], play=wrong_members)
        self.assertEqual(owner.run(), 1)
        self.assertEqual(terminal(output.rows, 1)[-1]["reason"], "invalid_start_observation")
        self.assertFalse(any(row["event"] == "started" for row in output.rows))

    def test_group_command_requires_catalog_and_cannot_be_smuggled_into_another_action(self):
        output = fixtures.Output()
        owner = session.Session(Path("speaker"), self.directory,
                                (session.Track(Path("source.wav"), 0, 100),), {},
                                fixtures.Input([command(1, "group", group_id="upstairs"),
                                                command(2, "play", group_id="upstairs"), command(3, "stop")]),
                                output, fixtures.Signals(), play=fixtures.Playback([]))
        self.assertEqual(owner.run(), 0)
        self.assertEqual(terminal(output.rows, 1)[-1]["reason"], "group_catalog_required")
        self.assertEqual(terminal(output.rows, 2)[-1]["reason"], "invalid_command")


if __name__ == "__main__":
    unittest.main()
