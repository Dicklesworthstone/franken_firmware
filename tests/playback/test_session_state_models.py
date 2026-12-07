"""Saved queue identity and observed room intent survive a fresh owner.

These are bounded state-model checks. They do not start a receiver or claim
that file publication, process retirement or physical output has completed.
"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
from mix import SCHEMA as MIX_SCHEMA
from session_mix import MAX_RETAINED_MEMBERS, SessionMix, SessionMixError
from session_queue import MAX_ENTRY_ID, MAX_REVISION, PlaybackQueue, QueueError


class QueueStateTests(unittest.TestCase):
    def edited_queue(self):
        queue = PlaybackQueue(3)
        for command in (
                {"command": "enqueue", "track": 1},
                {"command": "remove", "entry": 4},
                {"command": "move", "entry": 3, "before": 1},
                {"command": "select", "entry": 2}):
            queue.commit(queue.prepare(command))
        return queue

    def test_round_trip_preserves_order_current_and_removed_id_high_water(self):
        original = self.edited_queue()
        encoded = json.dumps(original.export_state())
        restored = PlaybackQueue.restore_state(json.loads(encoded), track_count=3)
        self.assertEqual(restored.metadata(), {
            "revision": 4, "current_entry": 2,
            "entries": [{"entry": 3, "track": 2}, {"entry": 1, "track": 0},
                        {"entry": 2, "track": 1}]})
        self.assertEqual((restored.current_index, restored.current_track), (2, 1))
        plan = restored.prepare({"command": "enqueue", "track": 0})
        restored.commit(plan)
        self.assertEqual(plan.entry, 5)
        self.assertEqual(restored.metadata()["revision"], 5)
        self.assertEqual(original.metadata()["revision"], 4)

    def test_restored_owner_rejects_prepared_edit_and_import_from_previous_owner(self):
        original = self.edited_queue()
        edit = original.prepare({"command": "select", "entry": 1})
        imported = original.prepare_import({"command": "import"})
        restored = PlaybackQueue.restore_state(original.export_state(), track_count=3)
        before = restored.export_state()
        for operation, plan in ((restored.commit, edit), (restored.commit_import, imported)):
            with self.subTest(operation=operation.__name__):
                with self.assertRaisesRegex(QueueError, "invalid_queue_plan"):
                    operation(plan)
                self.assertEqual(restored.export_state(), before)

    def test_imported_source_inventory_is_bound_and_next_import_continues_ids(self):
        original = PlaybackQueue(1)
        original.commit_import(original.prepare_import({"command": "import"}))
        restored = PlaybackQueue.restore_state(original.export_state(), track_count=2)
        imported = restored.prepare_import({"command": "import", "after": 1})
        restored.commit_import(imported)
        self.assertEqual((imported.imported_track, imported.entry), (2, 3))
        self.assertEqual(restored.metadata()["entries"], [
            {"entry": 1, "track": 0}, {"entry": 3, "track": 2}, {"entry": 2, "track": 1}])
        with self.assertRaisesRegex(QueueError, "invalid_queue_state"):
            PlaybackQueue.restore_state(original.export_state(), track_count=1)

    def test_export_and_input_mutation_cannot_alias_live_queue(self):
        queue = self.edited_queue()
        saved = queue.export_state()
        restored = PlaybackQueue.restore_state(saved, track_count=3)
        saved["entries"][0]["track"] = 0
        saved["entries"].clear()
        saved["current_entry"] = 99
        self.assertEqual(restored.metadata(), queue.metadata())
        self.assertEqual(queue.current_track, 1)

    def test_full_queue_round_trips_without_truncation(self):
        queue = PlaybackQueue(32)
        restored = PlaybackQueue.restore_state(queue.export_state(), track_count=32)
        self.assertEqual(restored.metadata(), queue.metadata())
        self.assertEqual(len(restored.metadata()["entries"]), 32)
        with self.assertRaisesRegex(QueueError, "queue_full"):
            restored.prepare({"command": "enqueue", "track": 0})

    def test_exhausted_id_and_revision_counters_stay_exhausted(self):
        saved = PlaybackQueue(1).export_state()
        saved["next_entry"] = MAX_ENTRY_ID + 1
        restored = PlaybackQueue.restore_state(saved, track_count=1)
        with self.assertRaisesRegex(QueueError, "queue_entry_id_limit"):
            restored.prepare({"command": "enqueue", "track": 0})
        self.assertEqual(restored.export_state()["next_entry"], MAX_ENTRY_ID + 1)

        saved = PlaybackQueue(2).export_state()
        saved["revision"] = MAX_REVISION
        restored = PlaybackQueue.restore_state(saved, track_count=2)
        with self.assertRaisesRegex(QueueError, "queue_revision_limit"):
            restored.prepare({"command": "select", "entry": 2})
        restored.commit(restored.prepare({"command": "select", "entry": 1}))
        self.assertEqual(restored.revision, MAX_REVISION)

    def test_invalid_types_shapes_counters_and_membership_are_refused(self):
        base = PlaybackQueue(2).export_state()
        changes = [
            {"schema": "ffw.playback-queue-state.v2"}, {"extra": True},
            {"track_count": True}, {"track_count": 1}, {"track_count": 2.0},
            {"revision": True}, {"revision": -1}, {"revision": MAX_REVISION + 1},
            {"current_entry": True}, {"current_entry": 0}, {"current_entry": 3},
            {"next_entry": True}, {"next_entry": 2}, {"next_entry": MAX_ENTRY_ID + 2},
            {"next_entry": 3.0}, {"entries": ()}, {"entries": []},
            {"entries": [{"entry": 1, "track": 0}] * 33},
            {"entries": [{"entry": 1, "track": 0}, {"entry": 1, "track": 1}]},
            {"entries": [{"entry": True, "track": 0}]},
            {"entries": [{"entry": 1, "track": False}]},
            {"entries": [{"entry": 1, "track": 2}]},
            {"entries": [{"entry": 1, "track": -1}]},
            {"entries": [{"entry": 3, "track": 0}]},
            {"entries": [{"entry": 1, "track": 0, "extra": 0}]},
        ]
        for change in changes:
            with self.subTest(change=change):
                with self.assertRaisesRegex(QueueError, "invalid_queue_state"):
                    PlaybackQueue.restore_state({**deepcopy(base), **change}, track_count=2)
        for missing in base:
            with self.subTest(missing=missing):
                value = deepcopy(base)
                value.pop(missing)
                with self.assertRaisesRegex(QueueError, "invalid_queue_state"):
                    PlaybackQueue.restore_state(value, track_count=2)
        for track_count in (False, -1, 33, 2.0, "2"):
            with self.subTest(track_count=track_count):
                with self.assertRaisesRegex(QueueError, "invalid_track_count"):
                    PlaybackQueue.restore_state(base, track_count=track_count)


class MixStateTests(unittest.TestCase):
    def selected_mix(self):
        mixer = SessionMix((19, 701), {
            "schema": MIX_SCHEMA, "master": {"gain_percent": 80},
            "members": {"19": {"role": "left", "gain_percent": 25},
                        "701": {"role": "right", "muted": True}}})
        mixer.update(mixer.normalize({"ramp_frames": 32, "master": {"gain_percent": 60}}))
        mixer.select_members((3, 19))
        mixer.update(mixer.normalize({"ramp_frames": 16, "members": {"3": {"muted": True}}}))
        return mixer

    def test_round_trip_preserves_departed_rooms_mute_gain_and_channel_role(self):
        original = self.selected_mix()
        restored = SessionMix.restore_state(json.loads(json.dumps(original.export_state())))
        self.assertEqual(restored.metadata(), original.metadata())
        self.assertEqual(restored.members, (3, 19))
        self.assertEqual(restored.state["master"], {"gain_percent": 60, "muted": False})
        restored.select_members((19, 701))
        self.assertEqual(restored.state["members"], {
            "19": {"gain_percent": 25, "muted": False, "role": "left"},
            "701": {"gain_percent": 100, "muted": True, "role": "right"}})
        restored.select_members((3, 701))
        self.assertTrue(restored.state["members"]["3"]["muted"])
        self.assertEqual(restored.state["events"], [])
        self.assertEqual((restored.reader, restored.writer, restored.frames, restored.pending),
                         (None, None, None, {}))

    def test_active_or_unobserved_intent_cannot_be_exported(self):
        for field, value in (("reader", 0), ("writer", 1), ("frames", 10),
                             ("pending", {7: {"master": {"muted": False}}})):
            with self.subTest(field=field):
                mixer = self.selected_mix()
                setattr(mixer, field, value)
                before = mixer.metadata()
                with self.assertRaisesRegex(SessionMixError, "mix_attempt_still_active"):
                    mixer.export_state()
                self.assertEqual(mixer.metadata(), before)

    def test_export_and_restored_state_are_independent_copies(self):
        original = self.selected_mix()
        saved = original.export_state()
        restored = SessionMix.restore_state(saved)
        saved["retained"]["701"]["muted"] = False
        saved["plan"]["master"]["gain_percent"] = 100
        saved["members"].clear()
        restored.select_members((701,))
        self.assertTrue(restored.state["members"]["701"]["muted"])
        self.assertEqual(restored.state["master"]["gain_percent"], 60)
        self.assertEqual(original.members, (3, 19))

    def test_full_retained_capacity_survives_and_still_blocks_a_new_room(self):
        mixer = SessionMix((1,), {"schema": MIX_SCHEMA})
        for member in range(2, MAX_RETAINED_MEMBERS + 1):
            mixer.select_members((member,))
            mixer.update(mixer.normalize({"ramp_frames": 1, "master": {"muted": True}}))
        restored = SessionMix.restore_state(mixer.export_state())
        self.assertEqual(len(restored.export_state()["retained"]), MAX_RETAINED_MEMBERS)
        restored.select_members((1,))
        self.assertTrue(restored.state["master"]["muted"])
        with self.assertRaisesRegex(SessionMixError, "mix_member_limit"):
            restored.select_members((MAX_RETAINED_MEMBERS + 1,))
        invalid = mixer.export_state()
        invalid["retained"][str(MAX_RETAINED_MEMBERS + 1)] = {
            "gain_percent": 100, "muted": False, "role": "stereo"}
        with self.assertRaisesRegex(SessionMixError, "invalid_mix_state"):
            SessionMix.restore_state(invalid)

    def test_missing_mute_or_current_retained_conflict_cannot_reset_intent(self):
        base = self.selected_mix().export_state()
        edits = (
            lambda row: row["plan"]["master"].pop("muted"),
            lambda row: row["plan"]["members"]["3"].pop("muted"),
            lambda row: row["retained"]["701"].pop("muted"),
            lambda row: row["retained"].pop("19"),
            lambda row: row["retained"]["3"].update(muted=False),
        )
        for edit in edits:
            invalid = deepcopy(base)
            edit(invalid)
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(SessionMixError, "invalid_mix_state"):
                    SessionMix.restore_state(invalid)

    def test_scheduled_ramp_pending_command_and_unknown_fields_are_not_restored(self):
        base = self.selected_mix().export_state()
        edits = (
            lambda row: row.update(pending={"1": {"muted": False}}),
            lambda row: row.update(reader=3),
            lambda row: row["plan"].update(ramp_frames=32),
            lambda row: row["plan"]["events"].append({
                "at_frame": 0, "ramp_frames": 32, "master": {"muted": False}}),
            lambda row: row["retained"]["701"].update(ramp_frames=32),
        )
        for edit in edits:
            invalid = deepcopy(base)
            edit(invalid)
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(SessionMixError, "invalid_mix_state"):
                    SessionMix.restore_state(invalid)

    def test_malformed_ids_shapes_gains_mutes_and_roles_are_rejected(self):
        base = self.selected_mix().export_state()
        edits = [
            lambda row: row.update(schema="unknown"),
            lambda row: row.update(members=[]),
            lambda row: row.update(members=(3, 19)),
            lambda row: row.update(members=[19, 3]),
            lambda row: row.update(members=[3, 3]),
            lambda row: row.update(members=[False, 19]),
            lambda row: row.update(members=[0, 19]),
            lambda row: row.update(members=list(range(1, 10))),
            lambda row: row.update(members=[1 << 24]),
            lambda row: row.update(retained=[]),
            lambda row: row.update(retained={}),
            lambda row: row["plan"].update(events={}),
        ]
        for invalid_key in (701, "0701", "0", "16777216", "-1", "1.0", "1 ", "١"):
            edits.append(lambda row, key=invalid_key: row["retained"].update({
                key: row["retained"].pop("701")}))
        for field, value in (("gain_percent", True), ("gain_percent", -1),
                             ("gain_percent", 101), ("gain_percent", 1.0),
                             ("muted", 0), ("muted", "true"), ("role", "sub"),
                             ("role", None)):
            edits.append(lambda row, field=field, value=value:
                         row["retained"]["701"].update({field: value}))
        for edit in edits:
            invalid = deepcopy(base)
            edit(invalid)
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(SessionMixError, "invalid_mix_state"):
                    SessionMix.restore_state(invalid)
        for missing in base:
            invalid = deepcopy(base)
            invalid.pop(missing)
            with self.subTest(missing=missing):
                with self.assertRaisesRegex(SessionMixError, "invalid_mix_state"):
                    SessionMix.restore_state(invalid)


if __name__ == "__main__":
    unittest.main()
