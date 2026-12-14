"""Room handoffs preserve old ownership across gated STOP and catalog changes."""
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import album_session
from album_groups import AlbumGroups
from mix import SCHEMA as MIX_SCHEMA
import session
from session_groups import SessionGroupError
from session_mix import SessionMix
import test_album_session as helpers


def catalog():
    return {"schema": "ffw.room-catalog.v1",
            "rooms": [{"id": number, "label": f"Room {number}", "profile": "prepared"}
                      for number in (1, 2, 3)],
            "groups": [{"id": "selected", "label": "Selected", "rooms": [1, 2]},
                       {"id": "replacement", "label": "Replacement", "rooms": [1, 3]}]}


def write_catalog(path, value):
    if path.exists():
        path.chmod(0o600)
    path.write_text(json.dumps(value))
    path.chmod(0o400)


class AlbumGroupOwnerTests(unittest.TestCase):
    # Alias fixture helpers without inheriting or re-exporting its TestCase.
    # Discovery therefore runs only these three owner regressions here.
    setUp = helpers.AlbumSessionTests.setUp
    cleanup_workers = helpers.AlbumSessionTests.cleanup_workers
    playback = helpers.AlbumSessionTests.playback
    issue = helpers.AlbumSessionTests.issue
    pump = helpers.AlbumSessionTests.pump
    playing = helpers.AlbumSessionTests.playing
    result = helpers.AlbumSessionTests.result
    stop = helpers.AlbumSessionTests.stop

    def owner(self):
        directory = self.root / f"group-owner-{len(self.owners)}"
        directory.mkdir(mode=0o700)
        path = directory / "rooms.json"
        write_catalog(path, catalog())
        with mock.patch("album_groups.SEGMENT_FRAMES", 1024):
            groups = AlbumGroups(path, self.album.tracks, "selected")
        owner = album_session.AlbumSession(
            Path(sys.executable), directory, self.album, helpers.MEMBERS, groups.current,
            SessionMix(helpers.MEMBERS, {"schema": MIX_SCHEMA}),
            helpers.Input(), helpers.Output(), helpers.Signals(), groups=groups)
        self.owners.append(owner)
        return owner

    def test_catalog_mutation_after_stop_request_preserves_old_group_and_mix(self):
        run = helpers.Run(256, delayed_stop=True)
        playback = self.playback(run)
        owner = self.owner()
        self.issue(owner, 1, "mix", ramp_frames=32, master={"gain_percent": 70},
                   members={"2": {"gain_percent": 37, "muted": True, "role": "right"}})
        before_mix = owner.mixer.export_state()
        old_mixer, old_group = owner.mixer, owner.room_group
        self.playing(owner, 2)
        old_thread = owner.job.thread
        with mock.patch.object(owner.groups, "commit", wraps=owner.groups.commit) as commit:
            self.issue(owner, 3, "group", group_id="replacement")
            self.assertEqual(self.result(owner, 3)["event"], "accepted")
            self.assertTrue(run.stopping.wait(1))
            owner.service_job()
            self.assertTrue(old_thread.is_alive())
            self.assertIs(owner.groups.current, old_group)
            self.assertIs(owner.mixer, old_mixer)
            commit.assert_not_called()
            changed = catalog()
            changed["groups"][1]["rooms"] = [3]
            write_catalog(old_group.path, changed)
            run.release.set()
            self.pump(owner, lambda: owner.job is None)
            self.assertEqual(commit.call_count, 1)
        result = self.result(owner, 3)
        self.assertEqual((result["event"], result["reason"], result["group_id"]),
                         ("rejected", "group_catalog_changed", "selected"))
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual((owner.state, owner.cursor, owner.attempt), ("paused", 256, 1))
        self.assertFalse(old_thread.is_alive())
        self.assertIs(owner.groups.current, old_group)
        self.assertIs(owner.room_group, old_group)
        self.assertEqual(owner.members, helpers.MEMBERS)
        self.assertIs(owner.mixer, old_mixer)
        self.assertEqual(owner.mixer.export_state(), before_mix)
        self.assertIsNone(owner.pending_group)
        self.assertIsNone(owner.transition)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(playback.order, [("start", 1), ("retired", 1)])
        self.stop(owner, 4)

    def test_explicit_stop_supersedes_pending_group_before_retirement(self):
        run = helpers.Run(256, delayed_stop=True)
        playback = self.playback(run)
        owner = self.owner()
        old_mixer, old_group = owner.mixer, owner.room_group
        self.playing(owner)
        old_thread = owner.job.thread
        with mock.patch.object(owner.groups, "commit", wraps=owner.groups.commit) as commit:
            self.issue(owner, 2, "group", group_id="replacement")
            self.assertTrue(run.stopping.wait(1))
            self.assertIsNotNone(owner.pending_group)
            self.issue(owner, 3, "stop")
            rejected = self.result(owner, 2)
            self.assertEqual((rejected["event"], rejected["reason"]),
                             ("rejected", "superseded_by_stop"))
            self.assertEqual(self.result(owner, 3)["event"], "accepted")
            self.assertIsNone(owner.pending_group)
            owner.service_job()
            self.assertTrue(old_thread.is_alive())
            self.assertFalse(owner.done)
            commit.assert_not_called()
            run.release.set()
            self.pump(owner, lambda: owner.done)
            commit.assert_not_called()
        result = self.result(owner, 3)
        self.assertEqual((result["event"], result["state"], result["group_id"]),
                         ("completed", "stopped", "selected"))
        self.assertTrue(result["stop_confirmed"])
        self.assertEqual((owner.cursor, owner.attempt, owner.exit_code), (256, 1, 0))
        self.assertFalse(old_thread.is_alive())
        self.assertIs(owner.groups.current, old_group)
        self.assertIs(owner.room_group, old_group)
        self.assertEqual(owner.members, helpers.MEMBERS)
        self.assertIs(owner.mixer, old_mixer)
        self.assertIsNone(owner.mixer.reader)
        self.assertIsNone(owner.mixer.writer)
        self.assertIsNone(owner.transition)
        self.assertEqual(len(playback.calls), 1)
        self.assertEqual(playback.order, [("start", 1), ("retired", 1)])

    def test_catalog_change_during_real_album_preparation_is_rejected(self):
        source_catalog = self.root / "source-rooms.json"
        write_catalog(source_catalog, catalog())
        original_catalog = source_catalog.read_bytes()
        manifest = self.root / "album.json"
        manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1",
                                        "tracks": [{"path": self.album.tracks[0].path.name}]}))
        output = self.root / "prepared-owner"
        args = session.argument_parser().parse_args([
            "--binary", sys.executable, "--album", str(manifest),
            "--room-catalog", str(source_catalog), "--group", "selected",
            "--output-dir", str(output)])
        real_prepare = album_session.prepare_album
        observed = []

        def prepare_then_change(*positional, **keywords):
            prepared = real_prepare(*positional, **keywords)
            observed.extend(prepared[0])
            changed = catalog()
            changed["groups"][0]["rooms"] = [1, 3]
            write_catalog(output / "rooms.json", changed)
            return prepared

        with mock.patch("album_groups.SEGMENT_FRAMES", 1024), \
                mock.patch.object(album_session, "prepare_album", side_effect=prepare_then_change), \
                mock.patch.object(album_session.continuous, "schedule") as launch:
            with self.assertRaises(SessionGroupError) as failed:
                album_session.prepare(args, helpers.Signals())
        self.assertEqual(failed.exception.code, "group_catalog_changed")
        self.assertEqual(sum(track.frames for track in observed), 1024)
        self.assertTrue(all(track.path.is_file() for track in observed))
        self.assertEqual(source_catalog.read_bytes(), original_catalog)
        self.assertNotEqual((output / "rooms.json").read_bytes(), original_catalog)
        self.assertEqual(self.owners, [])
        launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
