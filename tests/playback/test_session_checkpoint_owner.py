"""Owner checkpoints preserve history, cleanup, storage and catalog boundaries.

Frozen files and persistence are real. The renderer is explicitly inert; one
case owns a real preparation child to follow a cancelled reservation through
checkpoint publication and the next owner's admission limit.
"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
sys.path.insert(0, str(ROOT / "tests/playback"))
import session
import session_checkpoint as checkpoint
from session_import_worker import SourceImportWorker
from session_imports import MAX_SOURCE_BYTES, SourceImportError
import test_session as owner_fixture
import test_session_import_worker as worker_fixture
from test_session_checkpoint import samples, write_wave


class SettledStorage:
    """A final storage observation; this fixture never launches a decoder."""

    def __init__(self, source_bytes, canonical_bytes, *, closed=True, **_options):
        self.value = {"source_bytes": source_bytes, "canonical_bytes": canonical_bytes}
        self.closed = closed
        self.observations = 0

    def storage_state(self):
        self.observations += 1
        if not self.closed:
            raise SourceImportError("source_import_cleanup_unconfirmed")
        return dict(self.value)


class CheckpointOwnerTests(unittest.TestCase):
    decoder = worker_fixture.ImportWorkerTests.decoder
    wait_pids = worker_fixture.ImportWorkerTests.wait_pids
    assert_not_live = worker_fixture.ImportWorkerTests.assert_not_live

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = self.directory = Path(temporary.name)
        self.pids = self.root / "decoder-pids"
        self.binary = self.root / "no-renderer"
        self.binary.write_text("#!/bin/sh\nexit 99\n")
        self.binary.chmod(0o700)
        self.source = self.root / "source.wav"
        write_wave(self.source, samples(1200))
        self.catalog = self.root / "catalog.json"
        self.catalog.write_text(json.dumps({
            "schema": "ffw.room-catalog.v1",
            "rooms": [{"id": member, "label": f"Room {member}", "profile": "prepared"}
                      for member in (19, 701)],
            "groups": [{"id": "saved", "label": "Saved", "rooms": [19, 701]},
                       {"id": "solo", "label": "Solo", "rooms": [701]}]}))
        self.play = mock.Mock(side_effect=AssertionError("unexpected renderer start"))

    def owner(self, directory, tracks, options):
        storage = SettledStorage(**options["_import_options"])
        owner = session.Session(self.binary, directory, tracks, options,
                                owner_fixture.Input([]), owner_fixture.Output(),
                                owner_fixture.Signals(), source_importer=storage, play=self.play)
        return owner, storage

    def fresh(self, name="initial"):
        directory = self.root / name
        tracks, options = session.prepare(directory, (session.Track(self.source, 37, 900),),
                                          room_catalog=self.catalog, group_id="saved")
        return self.owner(directory, tracks, options)

    def restore(self, original, name):
        args = session.argument_parser().parse_args([
            "--binary", str(self.binary), "--restore-session", str(original),
            "--output-dir", str(self.root / name)])
        tracks, options = session.prepare_arguments(args)
        return self.owner(args.output_dir, tracks, options)

    def test_prior_failure_survives_repeated_checkpointing_without_poisoning_new_exit(self):
        owner, storage = self.fresh()
        last = {"attempt": 4, "failure_kind": "transport_failed", "phase": "playback"}
        owner.frame, owner.failure_count, owner.last_failure, owner.exit_code = 257, 2, last, 1
        self.assertEqual(owner.run(), 1)
        owner.save_stopped(storage)
        original = owner.directory

        for name, previous_code in (("restored", 1), ("restored-again", 0)):
            with self.subTest(name=name):
                restored, restored_storage = self.restore(original, name)
                state = restored.snapshot()
                self.assertEqual((state["state"], state["frame"], state["failure_count"]),
                                 ("paused", 257, 2))
                self.assertEqual(state["last_failure"], last)
                self.assertEqual((state["previous_exit_code"], state["exit_code"]),
                                 (previous_code, 0))
                self.assertEqual((state["attempt"], state["sequence"]), (0, 0))
                self.assertEqual(restored.results, {})
                self.assertFalse(restored.want_play)
                self.assertEqual(restored.run(), 0)
                restored.save_stopped(restored_storage)
                self.assertEqual(checkpoint.load_checkpoint(restored.directory)["history"],
                                 {"failure_count": 2, "last_failure": last, "exit_code": 0})
                original = restored.directory
        self.play.assert_not_called()

    def test_checkpoint_requires_both_settled_owner_and_confirmed_producer_cleanup(self):
        owner, storage = self.fresh()
        with self.assertRaisesRegex(session.SessionError, "checkpoint_stop_unconfirmed"):
            owner.save_stopped(storage)
        self.assertEqual(storage.observations, 0)
        owner.finish({"command": "stop"}, stop_confirmed=False)
        with self.assertRaisesRegex(session.SessionError, "checkpoint_stop_unconfirmed"):
            owner.save_stopped(storage)
        self.assertEqual(storage.observations, 0)
        owner.finish({"command": "stop"}, stop_confirmed=True)
        storage.closed = False
        with self.assertRaisesRegex(SourceImportError, "source_import_cleanup_unconfirmed"):
            owner.save_stopped(storage)
        self.assertFalse((owner.directory / checkpoint.CHECKPOINT_NAME).exists())
        storage.closed = True
        owner.save_stopped(storage)
        self.assertEqual(checkpoint.load_checkpoint(owner.directory)["frame"], 0)
        self.play.assert_not_called()

    def test_catalog_cannot_change_between_verified_copy_and_group_construction(self):
        owner, storage = self.fresh()
        self.assertEqual(owner.run(), 0)
        owner.save_stopped(storage)
        original_restore = checkpoint.restore_checkpoint

        def replace_copied_catalog(source, target, **options):
            state = original_restore(source, target, **options)
            path = Path(target) / state["selection"]["catalog"]["path"]
            catalog = json.loads(path.read_text())
            # This remains a valid catalog. The saved digest still has to bind
            # the bytes even when its selected numeric IDs remain present.
            catalog["groups"][0]["label"] = "Changed after verification"
            path.chmod(0o600)
            path.write_text(json.dumps(catalog))
            return state

        with mock.patch.object(checkpoint, "restore_checkpoint", side_effect=replace_copied_catalog):
            with self.assertRaisesRegex(session.SessionError, "group_catalog_changed"):
                self.restore(owner.directory, "replaced-copy")
        self.assertFalse((self.root / "replaced-copy/attempt-0001").exists())
        self.assertFalse((self.root / "replaced-copy" / checkpoint.CHECKPOINT_NAME).exists())
        self.play.assert_not_called()

    def test_admitted_catalog_remains_bound_until_the_first_restored_start(self):
        owner, storage = self.fresh()
        self.assertEqual(owner.run(), 0)
        owner.save_stopped(storage)
        saved = checkpoint.load_checkpoint(owner.directory)
        restored, _ = self.restore(owner.directory, "restored")
        self.assertEqual(restored.groups.catalog_sha256, saved["selection"]["catalog"]["sha256"])
        self.assertEqual(restored.groups.metadata()["id"], "saved")
        self.assertEqual(restored.groups.metadata()["members"],
                         [{"id": 19, "profile": "prepared"}, {"id": 701, "profile": "prepared"}])
        copied = restored.directory / "rooms.json"
        catalog = deepcopy(json.loads(copied.read_text()))
        catalog["groups"][0]["rooms"] = [701]
        copied.chmod(0o600)
        copied.write_text(json.dumps(catalog))
        with self.assertRaisesRegex(session.SessionError, "snapshot_changed"):
            restored.attempt_play()
        self.assertFalse((restored.directory / "attempt-0001").exists())
        self.play.assert_not_called()

    def test_cancelled_import_keeps_its_storage_charge_through_owner_restart(self):
        owner, storage = self.fresh()
        size = self.source.stat().st_size
        # Include earlier retained reservations in the owner's starting budget.
        # The one remaining source-sized slot is consumed by this cancellation.
        baseline = MAX_SOURCE_BYTES - size
        worker = SourceImportWorker(owner.directory, source_bytes=baseline,
                                    decoder_binary=self.decoder(delay=30, descendant=True))
        self.addCleanup(worker.close)
        owner.importer = worker
        owner.commands = owner_fixture.Input([{
            "seq": 1, "command": "import", "path": str(self.source),
            "start_frame": 37, "frames": 257, "decode": True}])
        owner.poll()
        pids = self.wait_pids(2)
        self.assertEqual(owner.import_status(), {"seq": 1, "state": "preparing"})
        self.assertEqual(len(owner.tracks), 1)
        owner.finish({"command": "stop"}, stop_confirmed=True)
        worker.close()
        owner.save_stopped(worker)
        saved = checkpoint.load_checkpoint(owner.directory)
        self.assertEqual(saved["storage"], {"source_bytes": MAX_SOURCE_BYTES,
                                            "canonical_bytes": 44 + 257 * 4})
        self.assertEqual(len(saved["tracks"]), 1)
        self.assertEqual(saved["queue"]["entries"], [{"entry": 1, "track": 0}])
        for pid in pids:
            self.assert_not_live(pid)

        restored, restored_storage = self.restore(owner.directory, "restored")
        self.assertIsNone(restored.import_status())
        self.assertEqual(len(restored.tracks), 1)
        self.assertEqual(restored_storage.storage_state(), saved["storage"])
        next_worker = SourceImportWorker(restored.directory, **saved["storage"])
        self.addCleanup(next_worker.close)
        next_worker.submit({"seq": 1, "command": "import", "path": str(self.source),
                            "start_frame": 0, "frames": 100}, restored.source_profiles())
        result = None
        deadline = time.monotonic() + 5
        while result is None and time.monotonic() < deadline:
            result = next_worker.poll()
            if result is None:
                time.sleep(0.005)
        self.assertIsNotNone(result, "restored importer did not return its capacity decision")
        self.assertEqual(result.error.code, "snapshot_byte_limit")
        self.assertFalse(result.error.cleanup_failed)
        next_worker.close()
        self.assertEqual(next_worker.storage_state(), saved["storage"])
        self.assertEqual(list((restored.directory / "imports").iterdir()), [])
        self.play.assert_not_called()


if __name__ == "__main__":
    unittest.main()
