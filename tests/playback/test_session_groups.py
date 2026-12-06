"""Group admission and stable room intent before a session output handoff."""
from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from mix import SCHEMA as MIX_SCHEMA, parse_plan
from pcm import MAX_FRAMES
from session_groups import SessionGroupError, SessionGroups
from session_mix import SessionMix, SessionMixError


def catalog():
    return {"schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 701, "label": "Room A", "profile": "prepared"},
                      {"id": 19, "label": "Room B", "profile": "prepared"},
                      {"id": 83, "label": "Room C", "profile": "play5"}],
            "groups": [{"id": "pair", "label": "Pair", "rooms": [701, 19]},
                       {"id": "mixed", "label": "Mixed", "rooms": [83, 701]},
                       {"id": "protected", "label": "Protected", "rooms": [83]}]}


class SessionGroupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "rooms.json"
        self.path.write_text(json.dumps(catalog()))

    def test_prepare_is_not_a_membership_commit_and_uses_stable_sorted_ids(self):
        owner = SessionGroups(self.path, (256, 1000))
        first = owner.prepare("pair")
        self.assertIsNone(owner.current)
        self.assertIsNone(owner.metadata())
        self.assertEqual(first.member_ids, (19, 701))
        self.assertEqual(first.profiles, {19: "prepared", 701: "prepared"})
        owner.commit(first)
        second = owner.prepare("mixed")
        self.assertIs(owner.current, first)
        self.assertEqual(owner.metadata()["id"], "pair")
        owner.commit(second)
        self.assertEqual(owner.metadata(), {
            "id": "mixed", "label": "Mixed", "members": [
                {"id": 83, "profile": "play5"}, {"id": 701, "profile": "prepared"}]})

    def test_all_source_horizons_are_checked_before_selection_changes(self):
        owner = SessionGroups(self.path, (256, MAX_FRAMES))
        owner.commit(owner.prepare("protected"))
        original = owner.current
        # The later source exceeds prepared capture, although the first source
        # and the currently selected protected-only group fit.
        with self.assertRaises(SessionGroupError) as failed:
            owner.prepare("mixed")
        self.assertEqual(failed.exception.code, "receiver_frame_limit")
        self.assertIs(owner.current, original)

    def test_missing_and_invalid_groups_cannot_mutate_selection(self):
        owner = SessionGroups(self.path, [1000])
        owner.commit(owner.prepare("pair"))
        original = owner.current
        for name, code in (("missing", "group_unavailable"), ("Pair name", "invalid_group_id"),
                           ([], "invalid_group_id"), (True, "invalid_group_id")):
            with self.subTest(name=name):
                with self.assertRaises(SessionGroupError) as failed:
                    owner.prepare(name)
                self.assertEqual(failed.exception.code, code)
                self.assertIs(owner.current, original)

    def test_malformed_unselected_definition_prevents_catalog_admission(self):
        value = catalog()
        value["groups"][-1]["rooms"] = [999]
        self.path.write_text(json.dumps(value))
        with self.assertRaises(SessionGroupError) as failed:
            SessionGroups(self.path, (1000,))
        self.assertEqual(failed.exception.code, "invalid_group_catalog")

    def test_proposals_are_immutable_and_views_cannot_change_a_later_commit(self):
        owner = SessionGroups(self.path, (1000,))
        selected = owner.prepare("pair")
        selected.profiles[19] = "play5"
        selected.metadata()["members"].clear()
        with self.assertRaises(FrozenInstanceError):
            selected._revision = 100
        owner.commit(selected)
        self.assertEqual(owner.current.profiles, {19: "prepared", 701: "prepared"})
        owner.metadata()["members"].clear()
        self.assertEqual(len(owner.metadata()["members"]), 2)

    def test_frozen_catalog_pages_bound_group_and_room_records(self):
        # Worst-case JSON escaping of four-byte labels, with 64 rooms and presets.
        rooms = [{"id": n, "profile": "prepared", "label": "🎵" * 80} for n in range(1, 65)]
        groups = [{"id": f"g{n}", "label": "🎵" * 80, "rooms": list(range(1, 9))}
                  for n in range(64)]
        self.path.write_text(json.dumps({"schema": "ffw.room-catalog.v1", "rooms": rooms,
                                        "groups": groups}, ensure_ascii=False))
        owner = SessionGroups(self.path, (257,))
        self.path.write_text("changed")
        actual_rooms, actual_groups = [], []
        for offset in range(0, 64, 4):
            page = owner.catalog_page(offset)
            self.assertLess(len(json.dumps(page)) + 256, 16 * 1024)
            self.assertEqual(page["next_offset"], offset + 4 if offset < 60 else None)
            actual_rooms.extend(page["rooms"])
            actual_groups.extend(page["groups"])
        self.assertEqual((actual_rooms, actual_groups), (rooms, groups))
        with self.assertRaisesRegex(SessionGroupError, "invalid_catalog_offset"):
            owner.catalog_page(False)

    def test_custom_rooms_are_unique_bounded_and_admitted_against_all_sources(self):
        owner = SessionGroups(self.path, (MAX_FRAMES,))
        for ids in ([], [True], [999], [19, 19], list(range(9)), ["19"], [[]]):
            with self.subTest(ids=ids), self.assertRaisesRegex(SessionGroupError, "invalid_group_rooms"):
                owner.prepare("pair", ids)
        with self.assertRaisesRegex(SessionGroupError, "receiver_frame_limit"):
            owner.prepare("pair", [19])

    def test_foreign_or_superseded_proposal_cannot_rewrite_the_current_group(self):
        owner = SessionGroups(self.path, (1000,))
        foreign = SessionGroups(self.path, (1000,))
        first, stale = owner.prepare("pair"), owner.prepare("mixed")
        owner.commit(first)
        for candidate, code in ((foreign.prepare("mixed"), "invalid_group_selection"),
                                (stale, "stale_group_selection"),
                                ({"group_id": "mixed"}, "invalid_group_selection")):
            with self.subTest(code=code):
                with self.assertRaises(SessionGroupError) as failed:
                    owner.commit(candidate)
                self.assertEqual(failed.exception.code, code)
                self.assertIs(owner.current, first)

    def test_preparation_never_reads_catalog_from_an_active_media_checkpoint(self):
        owner = SessionGroups(self.path, (256, 1000))
        owner.commit(owner.prepare("pair"))
        original = owner.current
        with mock.patch("session_groups._read_catalog", side_effect=AssertionError("disk access")):
            selected = owner.prepare("mixed")
            self.assertEqual(selected.member_ids, (83, 701))
            with self.assertRaises(SessionGroupError) as failed:
                owner.prepare("missing")
            self.assertEqual(failed.exception.code, "group_unavailable")
        self.assertIs(owner.current, original)

    def test_snapshot_changes_allow_frozen_preparation_but_prevent_commit(self):
        owner = SessionGroups(self.path, (1000,))
        original = owner.prepare("pair")
        owner.commit(original)
        pending = owner.prepare("mixed")
        changed = catalog()
        changed["groups"][1]["rooms"] = [19]
        self.path.write_text(json.dumps(changed))
        prepared_after_change = owner.prepare("mixed")
        self.assertEqual(prepared_after_change.member_ids, (83, 701))
        for selected in (pending, prepared_after_change):
            with self.assertRaises(SessionGroupError) as failed:
                owner.commit(selected)
            self.assertEqual(failed.exception.code, "group_catalog_changed")
            self.assertIs(owner.current, original)

    def test_missing_snapshot_allows_preparation_but_prevents_commit(self):
        owner = SessionGroups(self.path, (1000,))
        original = owner.prepare("pair")
        owner.commit(original)
        self.path.rename(self.root / "retained.json")
        selected = owner.prepare("mixed")
        self.assertEqual(selected.member_ids, (83, 701))
        with self.assertRaises(SessionGroupError) as failed:
            owner.commit(selected)
        self.assertEqual(failed.exception.code, "group_catalog_unavailable")
        self.assertNotIn(str(self.root), str(failed.exception))
        self.assertIs(owner.current, original)

    def test_file_and_json_bounds_reject_nonordinary_or_ambiguous_catalogs(self):
        for raw in (b" " * 65537, b'{"schema":1,"schema":2}',
                    b"[" * 2000, b'{"schema":NaN}', b"{}"):
            with self.subTest(raw=raw[:32]):
                self.path.write_bytes(raw)
                with self.assertRaises(SessionGroupError):
                    SessionGroups(self.path, (1000,))
        self.path.write_text(json.dumps(catalog()))
        link = self.root / "link.json"
        link.symlink_to(self.path)
        with self.assertRaises(SessionGroupError):
            SessionGroups(link, (1000,))
        with self.assertRaises(SessionGroupError):
            SessionGroups(self.root, (1000,))

    def test_queue_horizons_are_bounded_and_boolean_is_not_a_frame_count(self):
        for frames in ((), [1000] * 33, [True], [0], [MAX_FRAMES + 1], ["1000"], 1000):
            with self.subTest(frames=frames):
                with self.assertRaises(SessionGroupError) as failed:
                    SessionGroups(self.path, frames)
                self.assertEqual(failed.exception.code, "invalid_group_track_horizons")

    def test_source_admission_keeps_current_group_and_invalidates_old_selections(self):
        owner = SessionGroups(self.path, (256,))
        owner.commit(owner.prepare("protected"))
        current = owner.current
        old_pair = owner.prepare("pair")
        before = owner.frames, owner.metadata()
        source = owner.prepare_source(MAX_FRAMES)
        self.assertEqual((owner.frames, owner.metadata()), before)
        self.assertEqual(source.horizons, (256, MAX_FRAMES))
        owner.commit_source(source)
        self.assertIs(owner.current, current)
        self.assertEqual(owner.frames, (256, MAX_FRAMES))
        with self.assertRaises(SessionGroupError) as failed:
            owner.commit(old_pair)
        self.assertEqual(failed.exception.code, "stale_group_selection")
        with self.assertRaises(SessionGroupError) as failed:
            owner.prepare("pair")
        self.assertEqual(failed.exception.code, "receiver_frame_limit")
        owner.commit(owner.prepare("protected"))
        self.assertEqual(owner.metadata()["id"], "protected")

    def test_source_admission_and_commit_never_read_the_catalog(self):
        owner = SessionGroups(self.path, (256,))
        owner.commit(owner.prepare("pair"))
        before = owner.current
        with mock.patch("session_groups._read_catalog", side_effect=AssertionError("disk access")):
            plan = owner.prepare_source(1000)
            owner.commit_source(plan)
            self.assertEqual(owner.prepare("mixed").member_ids, (83, 701))
        self.assertEqual(owner.frames, (256, 1000))
        self.assertIs(owner.current, before)

    def test_source_geometry_failures_preserve_horizons_and_pending_selections(self):
        owner = SessionGroups(self.path, (256,))
        owner.commit(owner.prepare("pair"))
        selected = owner.prepare("mixed")
        before = owner.frames, owner.current
        for count, code in ((MAX_FRAMES, "receiver_frame_limit"),
                            (True, "invalid_group_track_horizons"),
                            (0, "invalid_group_track_horizons"),
                            (MAX_FRAMES + 1, "invalid_group_track_horizons"),
                            (1000.0, "invalid_group_track_horizons"),
                            ("1000", "invalid_group_track_horizons"),
                            (None, "invalid_group_track_horizons")):
            with self.subTest(count=count), self.assertRaises(SessionGroupError) as failed:
                owner.prepare_source(count)
            self.assertEqual(failed.exception.code, code)
            self.assertEqual((owner.frames, owner.current), before)
        owner.commit(selected)
        self.assertEqual(owner.metadata()["id"], "mixed")

    def test_source_count_limit_and_selection_before_first_commit(self):
        owner = SessionGroups(self.path, (256,) * 31)
        plan = owner.prepare_source(MAX_FRAMES)
        owner.commit_source(plan)
        self.assertIsNone(owner.current)
        self.assertEqual(len(owner.frames), 32)
        with self.assertRaises(SessionGroupError) as failed:
            owner.prepare_source(256)
        self.assertEqual(failed.exception.code, "group_source_limit")
        self.assertEqual(len(owner.frames), 32)
        with self.assertRaises(SessionGroupError) as failed:
            owner.prepare("mixed")
        self.assertEqual(failed.exception.code, "receiver_frame_limit")
        owner.commit(owner.prepare("protected"))
        self.assertEqual(owner.metadata()["id"], "protected")

    def test_source_plans_are_immutable_and_forgery_is_rejected_before_mutation(self):
        owner = SessionGroups(self.path, (256,))
        owner.commit(owner.prepare("pair"))
        valid = owner.prepare_source(1000)
        foreign = SessionGroups(self.path, (256,))
        before = owner.frames, owner.current
        with self.assertRaises(FrozenInstanceError):
            valid.frames = 500
        for forged in (None, foreign.prepare_source(1000), owner.prepare("mixed"),
                       replace(valid, frames=999), replace(valid, horizons=(256, 999)),
                       replace(valid, frames=True), replace(valid, horizons=()),
                       replace(valid, _revision=True), replace(valid, horizons=(256, 1000.0))):
            with self.subTest(forged=forged), self.assertRaises(SessionGroupError) as failed:
                owner.commit_source(forged)
            self.assertEqual(failed.exception.code, "invalid_group_source_plan")
            self.assertEqual((owner.frames, owner.current), before)
        owner.commit_source(valid)
        self.assertEqual(owner.frames, (256, 1000))

    def test_group_handoffs_and_source_imports_invalidate_pending_source_plans(self):
        for next_action in ("group", "source"):
            with self.subTest(next_action=next_action):
                owner = SessionGroups(self.path, (256,))
                owner.commit(owner.prepare("pair"))
                pending = owner.prepare_source(1000)
                if next_action == "group":
                    owner.commit(owner.prepare("mixed"))
                else:
                    owner.commit_source(owner.prepare_source(500))
                before = owner.frames, owner.current
                with self.assertRaises(SessionGroupError) as failed:
                    owner.commit_source(pending)
                self.assertEqual(failed.exception.code, "stale_group_source_plan")
                self.assertEqual((owner.frames, owner.current), before)


class SessionMembershipMixTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    @staticmethod
    def mixer():
        return SessionMix((19, 701), {
            "schema": MIX_SCHEMA, "master": {"gain_percent": 70},
            "members": {"19": {"gain_percent": 33, "muted": True, "role": "left"},
                        "701": {"gain_percent": 80, "role": "right"}}})

    def test_leave_and_rejoin_preserve_observed_room_gain_mute_and_routing(self):
        mixer = self.mixer()
        mixer.update(mixer.normalize({"ramp_frames": 32, "master": {"muted": True},
                                     "members": {"19": {"gain_percent": 45}}}))
        before = mixer.metadata()
        mixer.select_members((83, 701))
        selected = mixer.metadata()
        self.assertEqual(mixer.members, (83, 701))
        self.assertEqual(selected["master"], before["master"])
        self.assertEqual(selected["members"]["701"], before["members"]["701"])
        self.assertEqual(selected["members"]["83"],
                         {"gain_percent": 100, "muted": False, "role": "stereo"})
        self.assertNotIn("19", selected["members"])
        mixer.update(mixer.normalize({"ramp_frames": 32, "members": {"83": {"muted": True}}}))
        mixer.select_members((19, 83))
        returned = mixer.metadata()
        self.assertEqual(returned["members"]["19"], before["members"]["19"])
        self.assertTrue(returned["members"]["83"]["muted"])
        self.assertEqual(returned["events"], [])

    def test_new_membership_compiles_to_the_expected_distinct_pcm_routes(self):
        mixer = self.mixer()
        mixer.select_members((19, 83))
        renderer = parse_plan(mixer.metadata(), members=mixer.members, frames=1000)
        pcm = bytes.fromhex("e80330f8")  # left +1000, right -2000
        self.assertEqual(renderer.render(19, 0, pcm), bytes(4))
        self.assertEqual(renderer.render(83, 0, pcm), bytes.fromhex("bc0288fa"))
        # The retained 70% master applies to the new stereo room. The old
        # right-only route cannot move to room 83 because its index changed.

    def test_active_mix_pipe_blocks_membership_even_without_pending_commands(self):
        mixer = self.mixer()
        before = mixer.metadata()
        with mixer.attempt(self.root, 1, 1000):
            with self.assertRaises(SessionMixError) as failed:
                mixer.select_members((83,))
            self.assertEqual(failed.exception.code, "mix_attempt_still_active")
            self.assertEqual(mixer.metadata(), before)
        mixer.select_members((83,))
        self.assertEqual(mixer.members, (83,))

    def test_unapplied_command_must_be_settled_and_never_becomes_retained_intent(self):
        mixer = self.mixer()
        command = mixer.normalize({"ramp_frames": 32, "members": {"19": {"gain_percent": 99}}})
        with mixer.attempt(self.root, 1, 1000):
            mixer.queue(7, command)
        with self.assertRaises(SessionMixError) as failed:
            mixer.select_members((83,))
        self.assertEqual(failed.exception.code, "mix_attempt_still_active")
        self.assertEqual(mixer.unfinished(), (7,))
        mixer.select_members((83,))
        mixer.select_members((19,))
        self.assertEqual(mixer.metadata()["members"]["19"]["gain_percent"], 33)

    def test_applied_command_is_retained_across_room_absence(self):
        mixer = self.mixer()
        record = mixer.normalize({"ramp_frames": 32, "members": {"19": {"gain_percent": 44}}})
        with mixer.attempt(self.root, 1, 1000):
            mixer.queue(11, record)
            mixer.applied({"seq": 11, **record, "at_frame": 128})
        mixer.select_members((83,))
        mixer.select_members((19,))
        self.assertEqual(mixer.metadata()["members"]["19"]["gain_percent"], 44)

    def test_bad_membership_is_transactional_and_preserves_retained_settings(self):
        mixer = self.mixer()
        before = mixer.metadata()
        for members in ((), (19, 19), (True,), (0,), tuple(range(1, 10)), (1 << 24,)):
            with self.subTest(members=members):
                with self.assertRaises(SessionMixError):
                    mixer.select_members(members)
                self.assertEqual(mixer.metadata(), before)
                self.assertEqual(mixer.members, (19, 701))

    def test_history_is_bounded_without_evicting_a_returning_rooms_targets(self):
        mixer = SessionMix((1,), {"schema": MIX_SCHEMA,
                                 "members": {"1": {"gain_percent": 27, "muted": True}}})
        for member in range(2, 65):
            mixer.select_members((member,))
        before = mixer.metadata()
        with self.assertRaises(SessionMixError) as failed:
            mixer.select_members((65,))
        self.assertEqual(failed.exception.code, "mix_member_limit")
        self.assertEqual(mixer.metadata(), before)
        mixer.select_members((1,))
        self.assertEqual(mixer.metadata()["members"]["1"],
                         {"gain_percent": 27, "muted": True, "role": "stereo"})


if __name__ == "__main__":
    unittest.main()
