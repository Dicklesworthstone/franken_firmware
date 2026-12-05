"""Durable snapshots preserve actual WAV ranges, queue identity and room intent."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock
import wave


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session_checkpoint as checkpoint
from mix import SCHEMA as MIX_SCHEMA
from session_mix import SessionMix
from session_queue import PlaybackQueue
from wave_source import read_wave


def samples(frames, seed=0):
    return b"".join(struct.pack("<hh", (index * 997 + seed) % 65536 - 32768,
                                32767 - (index * 277 + seed) % 65536)
                    for index in range(frames))


def write_wave(path, pcm):
    with wave.open(str(path), "wb") as writer:
        writer.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
        writer.writeframes(pcm)
    path.chmod(0o400)


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.old = self.directory / "old"
        self.old.mkdir(mode=0o700)
        self.new = self.directory / "new"
        self.pcm = samples(600)
        self.other_pcm = samples(700, 1234)
        self.source = self.old / "source-000.wav"
        self.imported = self.old / "imports/attempt-0001/sources/track-000.container"
        self.imported.parent.mkdir(mode=0o700, parents=True)
        write_wave(self.source, self.pcm)
        write_wave(self.imported, self.other_pcm)
        queue = PlaybackQueue(2)
        queue.commit(queue.prepare({"command": "enqueue", "track": 0}))
        queue.commit(queue.prepare({"command": "remove", "entry": 3}))
        queue.commit(queue.prepare({"command": "move", "entry": 2, "before": 1}))
        queue.commit(queue.prepare({"command": "select", "entry": 2}))
        mixer = SessionMix((1, 2), {"schema": MIX_SCHEMA})
        mixer.update(mixer.normalize({"ramp_frames": 32, "master": {"gain_percent": 70},
                                      "members": {"1": {"gain_percent": 40}, "2": {"muted": True}}}))
        self.state = {
            "schema": checkpoint.SCHEMA,
            "tracks": [self.track(self.source, 37, 257), self.track(self.imported, 29, 512)],
            "queue": queue.export_state(), "mix": mixer.export_state(),
            "selection": {"members": 2, "profiles": ["prepared", "prepared"],
                          "group_id": None, "catalog": None},
            "frame": 257,
            "storage": {"source_bytes": self.source.stat().st_size + self.imported.stat().st_size,
                        "canonical_bytes": 0},
            "history": {"failure_count": 0, "last_failure": None, "exit_code": 0},
        }

    def track(self, path, start, frames):
        return {"path": str(path.relative_to(self.old)), "start_frame": start, "frames": frames,
                "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "pcm_sha256": read_wave(path, start_frame=start, frame_count=frames).sha256}

    def save(self, state=None):
        return checkpoint.save_checkpoint(self.old, self.state if state is None else state)

    def failure(self, operation, code):
        with self.assertRaises(checkpoint.CheckpointError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(str(self.directory), str(caught.exception))
        return caught.exception

    def write_checkpoint(self, data):
        (self.old / checkpoint.CHECKPOINT_NAME).write_bytes(data)

    def with_catalog(self):
        catalog = {"schema": "ffw.room-catalog.v1",
                   "rooms": [{"id": 19, "label": "Room A", "profile": "prepared"},
                             {"id": 701, "label": "Room B", "profile": "prepared"}],
                   "groups": [{"id": "duo", "label": "Both", "rooms": [19, 701]},
                              {"id": "solo", "label": "One", "rooms": [701]}]}
        path = self.old / "rooms.json"
        data = json.dumps(catalog).encode()
        path.write_bytes(data)
        path.chmod(0o400)
        self.state["selection"] = {"members": None, "profiles": None, "group_id": "solo",
                                   "catalog": {"path": "rooms.json", "sha256": hashlib.sha256(data).hexdigest()}}
        mixer = SessionMix((19, 701), {"schema": MIX_SCHEMA})
        mixer.update(mixer.normalize({"ramp_frames": 32,
                                     "members": {"19": {"muted": True}, "701": {"gain_percent": 38}}}))
        mixer.select_members((701,))
        self.state["mix"] = mixer.export_state()
        return path, catalog

    def test_save_load_preserves_models_sources_and_checkpoint_digest(self):
        digest = self.save()
        final = self.old / checkpoint.CHECKPOINT_NAME
        self.assertEqual(digest, hashlib.sha256(final.read_bytes()).hexdigest())
        self.assertEqual(stat.S_IMODE(final.stat().st_mode), 0o400)
        restored = checkpoint.load_checkpoint(self.old)
        self.assertEqual(restored, self.state)
        restored["tracks"][0]["frames"] = 1
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)
        queue = PlaybackQueue.restore_state(self.state["queue"], track_count=2)
        queue.commit(queue.prepare({"command": "enqueue", "track": 1}))
        self.assertEqual(queue.metadata()["entries"][-1]["entry"], 4)
        self.assertNotIn(str(self.directory).encode(), final.read_bytes())
        self.assertEqual(len(list(self.old.glob("checkpoint-pending-*.json"))), 1)

    def test_restore_copies_nested_import_with_exact_ranges_and_independent_files(self):
        self.save()
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertEqual([track["path"] for track in restored["tracks"]],
                         ["source-000.wav", "source-001.wav"])
        self.assertEqual(restored["queue"], self.state["queue"])
        self.assertEqual(restored["frame"], 257)
        self.assertEqual(restored["mix"], self.state["mix"])
        self.assertEqual(restored["storage"], self.state["storage"])
        self.assertEqual(stat.S_IMODE(self.new.stat().st_mode), 0o700)
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())
        expected = (self.pcm[37 * 4:294 * 4], self.other_pcm[29 * 4:541 * 4])
        for track, pcm in zip(restored["tracks"], expected):
            target = self.new / track["path"]
            self.assertEqual(read_wave(target, start_frame=track["start_frame"],
                                      frame_count=track["frames"]).pcm, pcm)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        self.source.chmod(0o600)
        self.source.write_bytes(b"original was replaced")
        # The copied program remains usable after the old run is modified.
        self.assertEqual(read_wave(self.new / "source-000.wav", start_frame=37, frame_count=257).pcm, expected[0])
        checkpoint.save_checkpoint(self.new, restored)
        self.assertEqual(checkpoint.load_checkpoint(self.new), restored)

    def test_catalog_and_retired_room_mute_survive_restoration(self):
        original, _ = self.with_catalog()
        self.state["frame"] = None
        self.save()
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertIsNone(restored["frame"])
        self.assertEqual(restored["selection"]["group_id"], "solo")
        self.assertEqual((self.new / "rooms.json").read_bytes(), original.read_bytes())
        mixer = SessionMix.restore_state(restored["mix"])
        mixer.select_members((19, 701))
        self.assertTrue(mixer.metadata()["members"]["19"]["muted"])
        self.assertEqual(mixer.metadata()["members"]["701"]["gain_percent"], 38)

    def test_original_checkpoint_never_overwritten(self):
        self.save()
        before = (self.old / checkpoint.CHECKPOINT_NAME).read_bytes()
        state = deepcopy(self.state)
        state["frame"] = 1
        self.failure(lambda: self.save(state), "checkpoint_exists")
        self.assertEqual((self.old / checkpoint.CHECKPOINT_NAME).read_bytes(), before)

    def test_restore_does_not_overwrite_existing_directory(self):
        self.save()
        self.new.mkdir(mode=0o700)
        marker = self.new / "existing.txt"
        marker.write_text("keep")
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "restore_directory_exists")
        self.assertEqual(marker.read_text(), "keep")

    def test_invalid_json_duplicate_fields_nonfinite_and_excessive_depth(self):
        for data in (b'{', b'{"schema":1,"schema":2}', b'{"frame":NaN}', b'\xff',
                     b'[' * 1100 + b']' * 1100):
            with self.subTest(data=data[:32]):
                self.write_checkpoint(data)
                self.failure(lambda: checkpoint.load_checkpoint(self.old), "invalid_checkpoint_json")

    def test_oversized_checkpoint_rejected_before_parsing(self):
        self.write_checkpoint(b" " * (checkpoint.MAX_CHECKPOINT_BYTES + 1))
        self.failure(lambda: checkpoint.load_checkpoint(self.old), "invalid_artifact_file")

    def test_invalid_state_cannot_publish_or_create_restore_directory(self):
        variants = []
        wrong_schema = deepcopy(self.state)
        wrong_schema["schema"] = "other"
        variants.append(wrong_schema)
        extra = deepcopy(self.state)
        extra["decoder_binary"] = "/untrusted/executable"
        variants.append(extra)
        for state in variants:
            with self.subTest(state=list(state)):
                self.failure(lambda: self.save(state), "invalid_checkpoint_state")
                self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        self.write_checkpoint(json.dumps(variants[-1]).encode())
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "invalid_checkpoint_state")
        self.assertFalse(self.new.exists())

    def test_path_escape_and_ambiguous_components_refused(self):
        for path in ("../outside.wav", "/outside.wav", "imports/../source-000.wav", "./source-000.wav",
                     "imports//file.wav", "imports/", "bad\\path.wav", "bad\0path.wav", ""):
            with self.subTest(path=path):
                state = deepcopy(self.state)
                state["tracks"][0]["path"] = path
                self.failure(lambda: self.save(state), "invalid_artifact_path")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_symlink_source_and_intermediate_components_refused(self):
        self.source.rename(self.old / "original.wav")
        self.source.symlink_to("original.wav")
        self.failure(self.save, "checkpoint_io_failed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        state = deepcopy(self.state)
        state["tracks"] = [state["tracks"][1]]
        state["queue"] = PlaybackQueue(1).export_state()
        (self.old / "imports").rename(self.old / "retained-imports")
        (self.old / "imports").symlink_to("retained-imports", target_is_directory=True)
        self.failure(lambda: self.save(state), "checkpoint_io_failed")

    def test_checkpoint_symlink_and_fifo_refused_without_blocking(self):
        other = self.old / "other.json"
        other.write_text(json.dumps(self.state))
        (self.old / checkpoint.CHECKPOINT_NAME).symlink_to("other.json")
        self.failure(lambda: checkpoint.load_checkpoint(self.old), "checkpoint_io_failed")
        fifo_dir = self.directory / "fifo"
        fifo_dir.mkdir(mode=0o700)
        os.mkfifo(fifo_dir / checkpoint.CHECKPOINT_NAME)
        self.failure(lambda: checkpoint.load_checkpoint(fifo_dir), "invalid_artifact_file")

    def test_root_and_parent_symlinks_refused(self):
        link = self.directory / "linked"
        link.symlink_to(self.old, target_is_directory=True)
        self.failure(lambda: checkpoint.save_checkpoint(link, self.state), "checkpoint_io_failed")
        parent = self.directory / "linked-parent"
        parent.symlink_to(self.directory, target_is_directory=True)
        self.failure(lambda: checkpoint.save_checkpoint(parent / "old", self.state), "checkpoint_io_failed")

    def test_private_directory_and_source_size_requirements(self):
        self.old.chmod(0o750)
        self.failure(self.save, "private_directory_required")
        self.old.chmod(0o700)
        self.source.chmod(0o600)
        with self.source.open("r+b") as source:
            source.truncate(checkpoint.MAX_SOURCE_BYTES + 1)
        self.failure(self.save, "invalid_artifact_file")

    def test_bad_source_digest_and_pcm_digest_cannot_publish(self):
        bad_source = deepcopy(self.state)
        bad_source["tracks"][0]["source_sha256"] = "0" * 64
        self.failure(lambda: self.save(bad_source), "artifact_digest_mismatch")
        bad_pcm = deepcopy(self.state)
        bad_pcm["tracks"][0]["pcm_sha256"] = "0" * 64
        self.failure(lambda: self.save(bad_pcm), "source_pcm_mismatch")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_invalid_wave_with_matching_hash_is_not_an_admitted_source(self):
        self.source.chmod(0o600)
        self.source.write_bytes(b"this is not a waveform")
        self.state["tracks"][0]["source_sha256"] = hashlib.sha256(self.source.read_bytes()).hexdigest()
        self.failure(self.save, "invalid_checkpoint_source")

    def test_short_source_and_boolean_frame_refused(self):
        short = deepcopy(self.state)
        short["tracks"][0]["start_frame"] = 590
        self.failure(lambda: self.save(short), "invalid_checkpoint_source")
        for field in ("frame",):
            bad = deepcopy(self.state)
            bad[field] = True
            self.failure(lambda: self.save(bad), "invalid_checkpoint_frame")
        bad = deepcopy(self.state)
        bad["frame"] = 513
        self.failure(lambda: self.save(bad), "invalid_checkpoint_frame")

    def test_duplicate_sources_and_catalog_source_alias_rejected(self):
        duplicate = deepcopy(self.state)
        duplicate["tracks"][1]["path"] = duplicate["tracks"][0]["path"]
        self.failure(lambda: self.save(duplicate), "invalid_checkpoint_track")
        self.with_catalog()
        self.state["selection"]["catalog"]["path"] = self.state["tracks"][0]["path"]
        self.failure(self.save, "invalid_checkpoint_selection")

    def test_storage_counters_remain_conservative_and_are_bounded(self):
        uncharged = deepcopy(self.state)
        uncharged["storage"]["source_bytes"] = self.source.stat().st_size
        self.failure(lambda: self.save(uncharged), "checkpoint_storage_mismatch")
        excessive = deepcopy(self.state)
        excessive["storage"]["canonical_bytes"] = checkpoint.MAX_STORAGE_BYTES + 1
        self.failure(lambda: self.save(excessive), "invalid_checkpoint_storage")
        self.state["storage"] = {"source_bytes": checkpoint.MAX_STORAGE_BYTES,
                                 "canonical_bytes": checkpoint.MAX_STORAGE_BYTES}
        self.save()
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertEqual(restored["storage"], self.state["storage"], "failed preparation charges survive")

    def test_mix_selection_and_catalog_definition_must_agree(self):
        bad = deepcopy(self.state)
        bad["mix"] = SessionMix((1,), {"schema": MIX_SCHEMA}).export_state()
        self.failure(lambda: self.save(bad), "checkpoint_mix_selection_mismatch")
        self.with_catalog()
        self.state["selection"]["group_id"] = "absent"
        self.failure(self.save, "invalid_checkpoint_catalog")

    def test_corrupt_model_or_unavailable_source_cannot_restore(self):
        bad = deepcopy(self.state)
        bad["queue"]["next_entry"] = 2
        self.failure(lambda: self.save(bad), "invalid_checkpoint_models")
        self.save()
        self.source.rename(self.old / "source-moved.wav")
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "checkpoint_io_failed")
        self.assertFalse(self.new.exists())

    def test_history_keeps_previous_failure_and_current_clean_exit_separate(self):
        self.state["history"] = {"failure_count": 1, "last_failure": {
            "attempt": 1, "failure_kind": "transport_failed", "phase": "playback"}, "exit_code": 0}
        self.save()
        self.assertEqual(checkpoint.load_checkpoint(self.old)["history"], self.state["history"])

    def test_invalid_history_never_echoes_private_error_text(self):
        self.state["history"] = {"failure_count": 1, "last_failure": {
            "attempt": 1, "failure_kind": "private source failure", "phase": "playback"}, "exit_code": 1}
        error = self.failure(self.save, "invalid_checkpoint_history")
        self.assertNotIn("private source", str(error))

    def test_input_mutation_during_hashing_is_detected(self):
        changed = False
        def mutate():
            nonlocal changed
            if not changed:
                changed = True
                self.source.chmod(0o600)
                with self.source.open("r+b") as target:
                    target.seek(80)
                    target.write(b"changed")
        self.failure(lambda: checkpoint.save_checkpoint(self.old, self.state, checkpoint=mutate), "artifact_changed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_final_checkpoint_replacement_during_load_is_detected(self):
        self.save()
        calls = 0
        def replace():
            nonlocal calls
            calls += 1
            if calls == 2:
                final = self.old / checkpoint.CHECKPOINT_NAME
                final.rename(self.old / "earlier-checkpoint.json")
                final.write_text(json.dumps(self.state))
        self.failure(lambda: checkpoint.load_checkpoint(self.old, checkpoint=replace), "artifact_changed")

    def test_later_source_read_cannot_change_an_earlier_verified_source(self):
        calls = 0
        def mutate_earlier():
            nonlocal calls
            calls += 1
            if calls == 4:
                self.source.chmod(0o600)
                self.source.write_bytes(b"changed after its own verification")
        self.failure(lambda: checkpoint.save_checkpoint(self.old, self.state, checkpoint=mutate_earlier),
                     "artifact_changed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_source_change_during_checkpoint_preparation_cannot_publish(self):
        changed = False
        def mutate_earlier():
            nonlocal changed
            if not changed and list(self.old.glob("checkpoint-pending-*.json")):
                changed = True
                self.source.chmod(0o600)
                self.source.write_bytes(b"changed during manifest preparation")
        self.failure(lambda: checkpoint.save_checkpoint(self.old, self.state, checkpoint=mutate_earlier),
                     "artifact_changed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_changed_pending_manifest_is_never_published(self):
        changed = False
        def replace_pending():
            nonlocal changed
            pending = list(self.old.glob("checkpoint-pending-*.json"))
            if not changed and pending and pending[0].stat().st_size:
                changed = True
                pending[0].chmod(0o600)
                pending[0].write_text("{}")
        self.failure(lambda: checkpoint.save_checkpoint(self.old, self.state, checkpoint=replace_pending),
                     "checkpoint_preparation_changed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_interrupted_preparation_is_unpublished_and_can_retry(self):
        class Interrupted(Exception):
            pass
        def stop_after_preparation():
            if list(self.old.glob("checkpoint-pending-*.json")):
                raise Interrupted()
        with self.assertRaises(Interrupted):
            checkpoint.save_checkpoint(self.old, self.state, checkpoint=stop_after_preparation)
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        self.assertEqual(len(list(self.old.glob("checkpoint-pending-*.json"))), 1)
        self.save()
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)

    def test_fsync_failure_before_publication_leaves_no_final_checkpoint(self):
        with mock.patch.object(checkpoint.os, "fsync", side_effect=OSError("private disk failure")):
            self.failure(self.save, "checkpoint_io_failed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_copy_failure_does_not_produce_a_new_checkpoint_or_change_original(self):
        self.save()
        digest = hashlib.sha256((self.old / checkpoint.CHECKPOINT_NAME).read_bytes()).hexdigest()
        original_write = checkpoint._write
        def fail_copy(descriptor, data, callback):
            original_write(descriptor, data[:7], callback)
            raise OSError("private copy failure")
        with mock.patch.object(checkpoint, "_write", side_effect=fail_copy):
            self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "checkpoint_io_failed")
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())
        self.assertEqual(hashlib.sha256((self.old / checkpoint.CHECKPOINT_NAME).read_bytes()).hexdigest(), digest)
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)


if __name__ == "__main__":
    unittest.main()
