"""Prepared album group proposals preserve the old selection until commit."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from album import MAX_ALBUM_SEGMENTS, SEGMENT_FRAMES
from album_groups import AlbumGroups
import group
from program_output import ProgramGroup
from rooms import Group, Room
from session_groups import GroupSelection, SessionGroupError
from session_sources import PreparedTrack


def catalog():
    return {"schema": "ffw.room-catalog.v1",
            "rooms": [{"id": 701, "label": "Room A", "profile": "prepared"},
                      {"id": 19, "label": "Room B", "profile": "prepared"},
                      {"id": 83, "label": "Room C", "profile": "play5"},
                      {"id": 407, "label": "Room D", "profile": "prepared"}],
            "groups": [{"id": "pair", "label": "Pair", "rooms": [701, 19]},
                       {"id": "solo", "label": "Solo", "rooms": [407]},
                       {"id": "mixed", "label": "Mixed", "rooms": [83, 701]},
                       {"id": "protected", "label": "Protected", "rooms": [83]}]}


def tracks(*counts):
    return tuple(PreparedTrack(Path("already-admitted.wav"), count, "a" * 64, "b" * 64)
                 for count in counts)


class AlbumGroupsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.path = self.directory / "rooms.json"
        self.data = json.dumps(catalog()).encode()
        self.path.write_bytes(self.data)

    def owner(self, *counts, group_id="pair"):
        return AlbumGroups(self.path, tracks(*(counts or (SEGMENT_FRAMES, 257))), group_id)

    def test_maximum_album_has_at_most_three_distinct_admission_horizons(self):
        counts = (257,) + (SEGMENT_FRAMES,) * (MAX_ALBUM_SEGMENTS - 2) + (256,)
        owner = self.owner(*counts)
        self.assertEqual(owner._groups.frames, (256, 257, SEGMENT_FRAMES))
        self.assertEqual(owner.member_ids, (19, 701))
        self.assertIsInstance(owner.current, ProgramGroup)
        self.assertIs(owner.current.selection, owner._groups.current._group)
        self.assertEqual(owner.current.path, self.path.absolute())
        self.assertEqual(owner.current.digest, hashlib.sha256(self.data).hexdigest())
        self.assertIsNone(owner.current.room_ids)
        owner.metadata()["rooms"].clear()
        self.assertEqual(set(owner.metadata()["rooms"]), {"19", "701"})
        self.assertEqual(self.owner(257)._groups.frames, (257,))

    def test_invalid_window_geometry_is_rejected_before_any_catalog_read(self):
        invalid = ((), tracks(*([SEGMENT_FRAMES] * (MAX_ALBUM_SEGMENTS + 1))),
                   tracks(True), tracks(0), tracks(SEGMENT_FRAMES + 1),
                   tracks(257, 256, SEGMENT_FRAMES), tracks("257"), [object()], None)
        with mock.patch("session_groups._read_catalog", side_effect=AssertionError("disk access")):
            for value in invalid:
                with self.subTest(value=value), self.assertRaises(SessionGroupError) as failed:
                    AlbumGroups(self.path, value, "pair")
                self.assertEqual(failed.exception.code, "invalid_group_track_horizons")

    def test_preparation_uses_only_frozen_catalog_and_all_unique_horizons(self):
        owner = self.owner(257, SEGMENT_FRAMES, 256)
        original = owner.current
        with mock.patch("session_groups._read_catalog", side_effect=AssertionError("disk access")), \
                mock.patch("group.play", side_effect=AssertionError("receiver launch")), \
                mock.patch("group.validate_session", wraps=group.validate_session) as validate:
            proposed = owner.prepare("pair", [407, 19])
            page = owner.catalog_page()
        self.assertEqual([call.args[0] for call in validate.call_args_list],
                         [256, 257, SEGMENT_FRAMES])
        self.assertTrue(all(call.args[2] == {19: "prepared", 407: "prepared"}
                            for call in validate.call_args_list))
        self.assertIsInstance(proposed, GroupSelection)
        self.assertEqual(proposed.member_ids, (19, 407))
        self.assertEqual(page["groups"][0]["rooms"], [19, 701])
        self.assertIs(owner.current, original)
        self.assertFalse(owner.is_current(proposed))
        self.assertTrue(owner.is_current(owner.prepare("pair")))

    def test_every_initial_and_future_selection_requires_prepared_rooms(self):
        for name in ("mixed", "protected"):
            with self.subTest(initial=name), self.assertRaises(SessionGroupError) as failed:
                self.owner(257, group_id=name)
            self.assertEqual(failed.exception.code, "continuous_album_requires_prepared")
        owner = self.owner()
        original = owner.current
        for name, members in (("mixed", None), ("protected", None), ("pair", [19, 83])):
            with self.subTest(group=name, members=members), self.assertRaises(SessionGroupError) as failed:
                owner.prepare(name, members)
            self.assertEqual(failed.exception.code, "continuous_album_requires_prepared")
            self.assertIs(owner.current, original)
        # A saved mixed preset may still name a prepared-only custom selection.
        selected = owner.prepare("mixed", [407, 19])
        owner.commit(selected)
        self.assertEqual(owner.member_ids, (19, 407))
        self.assertEqual(owner.current.room_ids, (19, 407))

    def test_invalid_future_groups_and_custom_rooms_preserve_selection(self):
        owner = self.owner()
        original = owner.current
        for name, ids, code in (("missing", None, "group_unavailable"),
                                ("Invalid group", None, "invalid_group_id"),
                                (True, None, "invalid_group_id")):
            with self.subTest(name=name), self.assertRaises(SessionGroupError) as failed:
                owner.prepare(name, ids)
            self.assertEqual(failed.exception.code, code)
            self.assertIs(owner.current, original)
        for ids in ([], [True], [19, 19], [999], ["19"], [[19]], list(range(1, 10))):
            with self.subTest(ids=ids), self.assertRaises(SessionGroupError) as failed:
                owner.prepare("pair", ids)
            self.assertEqual(failed.exception.code, "invalid_group_rooms")
            self.assertIs(owner.current, original)

    def test_custom_commit_preserves_exact_selection_and_restores_saved_members(self):
        owner = self.owner()
        selected = owner.prepare("pair", [407, 19])
        selected.profiles[19] = "play5"
        selected.metadata()["members"].clear()
        with self.assertRaises(FrozenInstanceError):
            selected._revision = 100
        current = owner.commit(selected)
        self.assertIs(current, owner.current)
        self.assertIs(current.selection, selected._group)
        self.assertEqual(current.room_ids, (19, 407))
        self.assertEqual(current.member_ids, (19, 407))
        self.assertTrue(owner.is_current(owner.prepare("pair", [19, 407])))
        self.assertFalse(owner.is_current(owner.prepare("pair")))
        saved = owner.prepare("pair", [19, 701])
        owner.commit(saved)
        self.assertEqual(owner.member_ids, (19, 701))
        self.assertIsNone(owner.current.room_ids)

    def test_changed_or_missing_catalog_blocks_commit_without_losing_original(self):
        for change in ("replace", "missing"):
            with self.subTest(change=change):
                self.path.write_bytes(self.data)
                owner = self.owner()
                original, committed = owner.current, owner._groups.current
                proposed = owner.prepare("solo")
                if change == "replace":
                    modified = catalog()
                    modified["groups"][1]["rooms"] = [19]
                    self.path.write_text(json.dumps(modified))
                    expected = "group_catalog_changed"
                else:
                    self.path.rename(self.directory / "retained.json")
                    expected = "group_catalog_unavailable"
                with mock.patch("session_groups._read_catalog", side_effect=AssertionError("disk access")):
                    self.assertEqual(owner.prepare("solo").member_ids, (407,))
                    self.assertEqual(owner.catalog_page()["groups"][1]["rooms"], [407])
                with self.assertRaises(SessionGroupError) as failed:
                    owner.commit(proposed)
                self.assertEqual(failed.exception.code, expected)
                self.assertNotIn(str(self.directory), str(failed.exception))
                self.assertIs(owner.current, original)
                self.assertIs(owner._groups.current, committed)

    def test_foreign_stale_and_forged_proposals_cannot_change_the_committed_group(self):
        owner, foreign = self.owner(), self.owner()
        stale = owner.prepare("solo")
        owner.commit(owner.prepare("pair", [407, 19]))
        original, committed = owner.current, owner._groups.current
        valid = owner.prepare("solo")
        forged = replace(valid, _group=Group("solo", "Changed label", valid._group.rooms))
        invalid_profile = replace(valid, _group=Group("solo", "Solo", (Room(407, "Room D", "play5"),)))
        for selected, code in ((foreign.prepare("solo"), "invalid_group_selection"),
                               (stale, "stale_group_selection"),
                               (forged, "invalid_group_selection"),
                               (invalid_profile, "invalid_group_selection"),
                               (None, "invalid_group_selection")):
            with self.subTest(selection=selected), self.assertRaises(SessionGroupError) as failed:
                owner.commit(selected)
            self.assertEqual(failed.exception.code, code)
            self.assertIs(owner.current, original)
            self.assertIs(owner._groups.current, committed)
        self.assertFalse(owner.is_current(foreign.prepare("pair", [407, 19])))
        self.assertFalse(owner.is_current(None))

    def test_program_group_construction_failure_cannot_advance_commit_revision(self):
        owner = self.owner()
        original, committed = owner.current, owner._groups.current
        proposed = owner.prepare("solo")
        with mock.patch("album_groups.ProgramGroup", side_effect=ValueError("transport selection invalid")), \
                mock.patch("session_groups._read_catalog", side_effect=AssertionError("premature commit")):
            with self.assertRaisesRegex(ValueError, "transport selection invalid"):
                owner.commit(proposed)
        self.assertIs(owner.current, original)
        self.assertIs(owner._groups.current, committed)
        owner.commit(proposed)
        self.assertEqual(owner.member_ids, (407,))


if __name__ == "__main__":
    unittest.main()
