"""Album checkpoints retain exact canonical PCM and settled room intent.

These host tests exercise actual private directories, files, hashes, copies,
fsync calls and exclusive publication. No receiver or decoder is started.
"""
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
import album
import album_checkpoint as checkpoint
import session_checkpoint as custody
from mix import SCHEMA as MIX_SCHEMA
from session_mix import SessionMix
from wave_source import read_wave


def samples(frames, seed=0):
    return b"".join(struct.pack("<hh", (index * 997 + seed) % 65536 - 32768,
                                32767 - (index * 277 + seed) % 65536)
                    for index in range(frames))


def rewrite(path, data):
    if path.exists():
        path.chmod(0o600)
    path.write_bytes(data)
    path.chmod(0o400)


class AlbumCheckpointTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.old, self.state, self.pcm = self.make_run("old")
        self.new = self.directory / "new"

    def make_run(self, name, counts=(303, 257), programs=None, cursor=230, current=2):
        directory = self.directory / name
        directory.mkdir(mode=0o700)
        source_dir = directory / "sources"
        source_dir.mkdir(mode=0o700)
        tracks, pcms = [], []
        for index, frames in enumerate(counts):
            pcm = samples(frames, 123 * index)
            path = source_dir / f"window-{index:03}.wav"
            with wave.open(str(path), "wb") as writer:
                writer.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
                writer.writeframes(pcm)
            path.chmod(0o400)
            tracks.append({"path": str(path.relative_to(directory)), "start_frame": 0,
                           "frames": frames, "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                           "pcm_sha256": hashlib.sha256(pcm).hexdigest()})
            pcms.append(pcm)
        mixer = SessionMix((1, 2), {"schema": MIX_SCHEMA})
        mixer.update(mixer.normalize({"ramp_frames": 32, "master": {"gain_percent": 70},
                                      "members": {"2": {"gain_percent": 38, "muted": True}},
                                      "active_rooms": [1]}))
        return directory, {
            "schema": checkpoint.SCHEMA, "tracks": tracks,
            "playlist": {"manifest_sha256": "a" * 64, "programs": programs or [
                {"start_frame": 0, "frames": 200}, {"start_frame": 200, "frames": 360}]},
            "selection": {"members": 2, "profiles": ["prepared", "prepared"],
                          "group_id": None, "catalog": None},
            "mix": mixer.export_state(), "cursor": cursor, "current_program": current,
            "history": {"failure_count": 1,
                        "last_failure": {"reason": "transport_failed", "attempt": 3}, "exit_code": 1},
        }, pcms

    def save(self, state=None):
        return checkpoint.save_checkpoint(self.old, self.state if state is None else state)

    def failure(self, operation, code):
        with self.assertRaises(checkpoint.CheckpointError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(str(self.directory), str(caught.exception))
        return caught.exception

    def with_catalog(self):
        value = {"schema": "ffw.room-catalog.v1",
                 "rooms": [{"id": 19, "label": "Room A", "profile": "prepared"},
                           {"id": 701, "label": "Room B", "profile": "prepared"},
                           {"id": 407, "label": "Room C", "profile": "prepared"},
                           {"id": 83, "label": "Room D", "profile": "play5"}],
                 "groups": [{"id": "pair", "label": "Pair", "rooms": [19, 701]},
                            {"id": "mixed", "label": "Mixed", "rooms": [83, 701]}]}
        data = json.dumps(value).encode()
        path = self.old / "rooms.json"
        rewrite(path, data)
        mixer = SessionMix((19, 701), {"schema": MIX_SCHEMA})
        mixer.update(mixer.normalize({"ramp_frames": 32, "master": {"gain_percent": 70},
                                      "members": {"19": {"muted": True, "gain_percent": 21},
                                                  "701": {"gain_percent": 38}},
                                      "active_rooms": [701]}))
        mixer.select_members((407, 701))
        self.state["mix"] = mixer.export_state()
        self.state["selection"] = {
            "members": None, "profiles": None, "group_id": "mixed", "room_ids": [407, 701],
            "catalog": {"path": "rooms.json", "sha256": hashlib.sha256(data).hexdigest()}}
        return path

    def test_save_load_is_detached_and_publishes_exact_canonical_metadata(self):
        digest = self.save()
        final = self.old / checkpoint.CHECKPOINT_NAME
        self.assertEqual(digest, hashlib.sha256(final.read_bytes()).hexdigest())
        self.assertEqual(stat.S_IMODE(final.stat().st_mode), 0o400)
        restored = checkpoint.load_checkpoint(self.old)
        self.assertEqual(restored, self.state)
        restored["playlist"]["programs"][0]["frames"] = 1
        restored["mix"]["retained"].clear()
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)
        self.assertNotIn(str(self.directory).encode(), final.read_bytes())
        self.assertEqual(len(list(self.old.glob("checkpoint-pending-*.json"))), 1)
        self.assertLess(final.stat().st_size, checkpoint.MAX_CHECKPOINT_BYTES)
        self.assertEqual(custody.MAX_TRACKS, 32)
        self.assertEqual(custody.MAX_STORAGE_BYTES, 64 * 1024 * 1024)

    def test_restore_copies_only_canonical_windows_and_survives_old_file_changes(self):
        (self.old / "original.container").write_bytes(b"not a checkpoint artifact")
        attempts = self.old / "attempt-0001"
        attempts.mkdir(mode=0o700)
        (attempts / "transport.json").write_text("old authority must not be restored")
        self.save()
        original_state = deepcopy(self.state)
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertEqual([row["path"] for row in restored["tracks"]],
                         ["source-000.wav", "source-001.wav"])
        self.assertEqual(self.state, original_state)
        for field in ("playlist", "selection", "mix", "cursor", "current_program", "history"):
            self.assertEqual(restored[field], self.state[field])
        self.assertEqual(stat.S_IMODE(self.new.stat().st_mode), 0o700)
        self.assertEqual({path.name for path in self.new.iterdir()}, {"source-000.wav", "source-001.wav"})
        for index, row in enumerate(restored["tracks"]):
            path = self.new / row["path"]
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
            self.assertEqual(read_wave(path).pcm, self.pcm[index])
            self.assertNotEqual(path.stat().st_ino,
                                (self.old / self.state["tracks"][index]["path"]).stat().st_ino)
        rewrite(self.old / self.state["tracks"][0]["path"], b"old run changed")
        self.assertEqual(read_wave(self.new / "source-000.wav").pcm, self.pcm[0])
        checkpoint.save_checkpoint(self.new, restored)
        self.assertEqual(checkpoint.load_checkpoint(self.new), restored)

    def test_custom_prepared_override_unknown_cursor_and_absent_room_intent_survive(self):
        catalog_path = self.with_catalog()
        self.state["cursor"], self.state["current_program"] = None, 2
        self.save()
        restored = checkpoint.restore_checkpoint(self.old, self.new)
        self.assertIsNone(restored["cursor"])
        self.assertEqual(restored["current_program"], 2)
        self.assertEqual(restored["selection"]["room_ids"], [407, 701])
        self.assertEqual((self.new / "rooms.json").read_bytes(), catalog_path.read_bytes())
        mixer = SessionMix.restore_state(restored["mix"])
        self.assertEqual(mixer.members, (407, 701))
        mixer.select_members((19, 701))
        plan = mixer.metadata()
        self.assertTrue(plan["members"]["19"]["muted"])
        self.assertEqual(plan["members"]["19"]["gain_percent"], 21)
        self.assertEqual(plan["members"]["701"]["gain_percent"], 38)
        self.assertEqual(plan["active_rooms"], [701])

    def test_actual_copy_exceeds_finite_track_count_and_preserves_128_songs(self):
        programs = [{"start_frame": index * 160, "frames": 160} for index in range(128)]
        with mock.patch.object(album, "SEGMENT_FRAMES", 512):
            original, state, pcms = self.make_run(
                "many", counts=(512,) * 40, programs=programs, cursor=10112, current=64)
            checkpoint.save_checkpoint(original, state)
            target = self.directory / "many-restored"
            restored = checkpoint.restore_checkpoint(original, target)
            self.assertEqual(len(restored["tracks"]), 40)
            self.assertEqual(len(restored["playlist"]["programs"]), 128)
            self.assertEqual(restored["cursor"], 10112)
            self.assertEqual(b"".join(read_wave(target / track["path"]).pcm
                                     for track in restored["tracks"]), b"".join(pcms))
        self.assertEqual(custody.MAX_TRACKS, 32)

    def test_two_hour_metadata_bounds_do_not_require_allocating_two_hour_audio(self):
        state = deepcopy(self.state)
        state["tracks"] = [{"path": f"source-{index:03}.wav", "start_frame": 0,
                            "frames": album.SEGMENT_FRAMES,
                            "source_sha256": "b" * 64, "pcm_sha256": "c" * 64}
                           for index in range(album.MAX_ALBUM_SEGMENTS)]
        song_frames = album.MAX_ALBUM_FRAMES // 128
        state["playlist"]["programs"] = [
            {"start_frame": index * song_frames, "frames": song_frames} for index in range(128)]
        state["cursor"], state["current_program"] = album.MAX_ALBUM_FRAMES, 128
        self.assertEqual(checkpoint._state(state), state)
        self.assertLess(len(custody._encoded(state)), checkpoint.MAX_CHECKPOINT_BYTES)
        self.assertEqual(checkpoint.MAX_CANONICAL_BYTES,
                         album.MAX_ALBUM_FRAMES * 4 + album.MAX_ALBUM_SEGMENTS * 44)
        self.assertEqual(checkpoint.MAX_ARTIFACT_BYTES,
                         checkpoint.MAX_CANONICAL_BYTES + checkpoint.MAX_CATALOG_BYTES)
        state["tracks"].append({**state["tracks"][-1], "path": "extra.wav"})
        self.failure(lambda: checkpoint._state(state), "invalid_checkpoint_state")
        state["tracks"].pop()
        state["playlist"]["programs"].append({"start_frame": album.MAX_ALBUM_FRAMES, "frames": 1})
        self.failure(lambda: checkpoint._state(state), "invalid_checkpoint_album")

    def test_strict_state_rejects_authority_partial_selection_and_inconsistent_positions(self):
        variants = []
        for key, value, code in (
                ("schema", custody.SCHEMA, "invalid_checkpoint_state"),
                ("lease", {"token": "old"}, "invalid_checkpoint_state"),
                ("cursor", True, "invalid_checkpoint_frame"),
                ("cursor", 561, "invalid_checkpoint_frame"),
                ("current_program", True, "invalid_checkpoint_frame"),
                ("current_program", 1, "invalid_checkpoint_frame"),
                ("mix", None, "invalid_checkpoint_models")):
            value_state = deepcopy(self.state)
            value_state[key] = value
            variants.append((value_state, code))
        for key, value in (("start_frame", 1), ("start_frame", False), ("frames", True),
                           ("frames", 0), ("source_sha256", "not-a-digest")):
            value_state = deepcopy(self.state)
            value_state["tracks"][0][key] = value
            variants.append((value_state, "invalid_checkpoint_track"))
        selected = deepcopy(self.state)
        selected["playlist"].update(first_song=1, last_song=2, first_song_offset_frames=0)
        variants.append((selected, "complete_album_required"))
        partial = deepcopy(self.state)
        partial["playlist"].update(first_song=2, last_song=3, first_song_offset_frames=0)
        variants.append((partial, "complete_album_required"))
        offset = deepcopy(self.state)
        offset["playlist"].update(first_song=1, last_song=2, first_song_offset_frames=17)
        variants.append((offset, "complete_album_required"))
        broken = deepcopy(self.state)
        broken["playlist"]["programs"][1]["start_frame"] += 1
        variants.append((broken, "invalid_checkpoint_album"))
        duplicate = deepcopy(self.state)
        duplicate["tracks"][1]["path"] = duplicate["tracks"][0]["path"]
        variants.append((duplicate, "invalid_checkpoint_track"))
        for state, code in variants:
            with self.subTest(code=code, keys=list(state)):
                self.failure(lambda: self.save(state), code)
                self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        rewrite(self.old / checkpoint.CHECKPOINT_NAME, json.dumps(partial).encode())
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "complete_album_required")
        self.assertFalse(self.new.exists())

    def test_history_is_bounded_and_never_preserves_private_diagnostics(self):
        for history in (
                {"failure_count": True, "last_failure": None, "exit_code": 0},
                {"failure_count": checkpoint.MAX_COUNTER + 1, "last_failure": None, "exit_code": 0},
                {"failure_count": 0, "last_failure": {"reason": "transport_failed", "attempt": 1}, "exit_code": 0},
                {"failure_count": 1, "last_failure": {"reason": str(self.directory), "attempt": 1}, "exit_code": 1},
                {"failure_count": 1, "last_failure": {"reason": "x" * 65, "attempt": 1}, "exit_code": 1},
                {"failure_count": 1, "last_failure": {"reason": "transport_failed", "attempt": True}, "exit_code": 1},
                {"failure_count": 1, "last_failure": {"reason": "transport_failed", "attempt": 257}, "exit_code": 1},
                {"failure_count": 1, "last_failure": {"reason": "transport_failed", "attempt": 1}, "exit_code": True}):
            state = deepcopy(self.state)
            state["history"] = history
            self.failure(lambda: self.save(state), "invalid_checkpoint_history")
        state = deepcopy(self.state)
        state["history"]["failure_count"] = checkpoint.MAX_COUNTER
        self.assertEqual(checkpoint._state(state)["history"]["failure_count"], checkpoint.MAX_COUNTER)

    def test_catalog_selection_and_retained_mix_are_bound_to_the_same_rooms(self):
        self.with_catalog()
        state = deepcopy(self.state)
        state["selection"]["catalog"]["sha256"] = "f" * 64
        self.failure(lambda: self.save(state), "artifact_digest_mismatch")
        state = deepcopy(self.state)
        state["selection"].pop("room_ids")
        self.failure(lambda: self.save(state), "continuous_album_requires_prepared")
        state = deepcopy(self.state)
        state["selection"]["room_ids"] = [701, 407]
        self.failure(lambda: self.save(state), "invalid_checkpoint_selection")
        state = deepcopy(self.state)
        state["selection"]["room_ids"] = [407]
        self.failure(lambda: self.save(state), "checkpoint_mix_selection_mismatch")
        state = deepcopy(self.state)
        mixer = SessionMix.restore_state(state["mix"])
        mixer.select_members((407, 701, 999))
        mixer.select_members((407, 701))
        state["mix"] = mixer.export_state()
        self.failure(lambda: self.save(state), "checkpoint_mix_selection_mismatch")
        state = deepcopy(self.state)
        state["selection"]["catalog"]["path"] = state["tracks"][0]["path"]
        self.failure(lambda: self.save(state), "invalid_checkpoint_selection")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_json_and_relative_paths_are_bounded_before_restore_creates_files(self):
        for path in ("../escape.wav", "/escape.wav", "sources/../file.wav",
                     "./file.wav", "sources//file.wav", "bad\\path.wav", "bad\0path.wav", ""):
            state = deepcopy(self.state)
            state["tracks"][0]["path"] = path
            self.failure(lambda: self.save(state), "invalid_artifact_path")
        for data in (b"{", b'{"schema":1,"schema":2}', b'{"cursor":NaN}', b"\xff",
                     b"[" * 20 + b"]" * 20):
            rewrite(self.old / checkpoint.CHECKPOINT_NAME, data)
            self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "invalid_checkpoint_json")
            self.assertFalse(self.new.exists())
        rewrite(self.old / checkpoint.CHECKPOINT_NAME, b" " * (checkpoint.MAX_CHECKPOINT_BYTES + 1))
        self.failure(lambda: checkpoint.load_checkpoint(self.old), "invalid_artifact_file")

    def test_nonprivate_roots_symlinks_and_nonregular_artifacts_are_refused(self):
        self.old.chmod(0o750)
        self.failure(self.save, "private_directory_required")
        self.old.chmod(0o700)
        link = self.directory / "linked"
        link.symlink_to(self.old, target_is_directory=True)
        self.failure(lambda: checkpoint.save_checkpoint(link, self.state), "checkpoint_io_failed")
        source = self.old / self.state["tracks"][0]["path"]
        source.rename(source.with_name("retained.wav"))
        source.symlink_to("retained.wav")
        self.failure(self.save, "checkpoint_io_failed")
        fifo = self.directory / "fifo"
        fifo.mkdir(mode=0o700)
        os.mkfifo(fifo / checkpoint.CHECKPOINT_NAME)
        self.failure(lambda: checkpoint.load_checkpoint(fifo), "invalid_artifact_file")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_wav_hash_pcm_hash_and_exact_canonical_size_are_independent_checks(self):
        state = deepcopy(self.state)
        state["tracks"][0]["source_sha256"] = "f" * 64
        self.failure(lambda: self.save(state), "artifact_digest_mismatch")
        state = deepcopy(self.state)
        state["tracks"][0]["pcm_sha256"] = "f" * 64
        self.failure(lambda: self.save(state), "source_pcm_mismatch")
        source = self.old / self.state["tracks"][0]["path"]
        original = source.read_bytes()
        rewrite(source, original + b"x")
        state = deepcopy(self.state)
        state["tracks"][0]["source_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
        self.failure(lambda: self.save(state), "invalid_checkpoint_source_size")
        rewrite(source, b"BAD!" + original[4:])
        state["tracks"][0]["source_sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
        self.failure(lambda: self.save(state), "invalid_checkpoint_source")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())

    def test_final_checkpoint_and_existing_restore_destination_are_never_replaced(self):
        self.save()
        final = self.old / checkpoint.CHECKPOINT_NAME
        before = final.read_bytes()
        changed = deepcopy(self.state)
        changed["cursor"] += 1
        self.failure(lambda: self.save(changed), "checkpoint_exists")
        self.assertEqual(final.read_bytes(), before)
        self.new.mkdir(mode=0o700)
        marker = self.new / "retained.txt"
        marker.write_text("keep")
        self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "restore_directory_exists")
        self.assertEqual(marker.read_text(), "keep")

    def test_interrupted_write_stays_unpublished_and_can_be_retried(self):
        original_write = os.write
        calls = 0

        def interrupted(descriptor, data):
            nonlocal calls
            calls += 1
            if calls == 1:
                return original_write(descriptor, data[:7])
            raise OSError("injected interrupted write")

        with mock.patch("session_checkpoint.os.write", side_effect=interrupted):
            self.failure(self.save, "checkpoint_io_failed")
        self.assertFalse((self.old / checkpoint.CHECKPOINT_NAME).exists())
        self.save()
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)
        self.assertEqual(len(list(self.old.glob("checkpoint-pending-*.json"))), 2)

    def test_each_fsync_failure_leaves_no_final_or_one_fully_verified_value(self):
        original_fsync = os.fsync
        with mock.patch("album_checkpoint.os.fsync", wraps=original_fsync) as observed:
            self.save()
        sync_count = observed.call_count
        self.assertGreater(sync_count, 4)
        saw_unpublished = saw_published = False
        for fail_at in range(1, sync_count + 1):
            directory, state, _ = self.make_run(f"sync-fault-{fail_at}")
            calls = 0

            def interrupted(descriptor):
                nonlocal calls
                calls += 1
                if calls == fail_at:
                    raise OSError("injected fsync failure")
                return original_fsync(descriptor)

            with self.subTest(fail_at=fail_at), mock.patch(
                    "album_checkpoint.os.fsync", side_effect=interrupted):
                self.failure(lambda: checkpoint.save_checkpoint(directory, state), "checkpoint_io_failed")
            final = directory / checkpoint.CHECKPOINT_NAME
            if final.exists():
                saw_published = True
                self.assertEqual(checkpoint.load_checkpoint(directory), state)
            else:
                saw_unpublished = True
        self.assertTrue(saw_unpublished)
        self.assertTrue(saw_published)

    def test_link_faults_before_and_after_publication_never_expose_partial_state(self):
        original_link = os.link
        for after_link in (False, True):
            directory, state, _ = self.make_run(f"link-fault-{after_link}")

            def interrupted(*args, **kwargs):
                if after_link:
                    original_link(*args, **kwargs)
                raise OSError("injected publication interruption")

            with mock.patch("album_checkpoint.os.link", side_effect=interrupted):
                self.failure(lambda: checkpoint.save_checkpoint(directory, state), "checkpoint_io_failed")
            final = directory / checkpoint.CHECKPOINT_NAME
            self.assertEqual(final.exists(), after_link)
            if after_link:
                self.assertEqual(checkpoint.load_checkpoint(directory), state)

    def test_pending_manifest_or_previously_verified_source_change_cannot_publish(self):
        for mutation in ("manifest", "source"):
            directory, state, _ = self.make_run(f"mutation-{mutation}")
            changed = False

            def mutate():
                nonlocal changed
                pending = list(directory.glob("checkpoint-pending-*.json"))
                if not changed and pending and pending[0].stat().st_size:
                    changed = True
                    target = pending[0] if mutation == "manifest" else directory / state["tracks"][0]["path"]
                    data = bytearray(target.read_bytes())
                    data[-1] ^= 1
                    rewrite(target, data)

            code = "checkpoint_preparation_changed" if mutation == "manifest" else "artifact_changed"
            self.failure(lambda: checkpoint.save_checkpoint(directory, state, checkpoint=mutate), code)
            self.assertTrue(changed)
            self.assertFalse((directory / checkpoint.CHECKPOINT_NAME).exists())

    def test_restore_copy_failure_keeps_original_and_publishes_nothing(self):
        self.save()
        before = (self.old / checkpoint.CHECKPOINT_NAME).read_bytes()
        with mock.patch("session_checkpoint._write", side_effect=OSError("injected copy failure")):
            self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "checkpoint_io_failed")
        self.assertEqual((self.old / checkpoint.CHECKPOINT_NAME).read_bytes(), before)
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())
        self.assertEqual(checkpoint.load_checkpoint(self.old), self.state)

    def test_restore_holds_original_manifest_custody_until_all_copies_are_verified(self):
        self.save()
        original_copy = custody._Artifact.hash_or_copy
        changed = False

        def copy_then_replace_manifest(source, *args, **kwargs):
            nonlocal changed
            result = original_copy(source, *args, **kwargs)
            if not changed and source.root.path == self.old and kwargs.get("destination") is not None:
                changed = True
                replacement = deepcopy(self.state)
                replacement["cursor"] += 1
                rewrite(self.old / checkpoint.CHECKPOINT_NAME, custody._encoded(replacement))
            return result

        with mock.patch.object(custody._Artifact, "hash_or_copy", new=copy_then_replace_manifest):
            self.failure(lambda: checkpoint.restore_checkpoint(self.old, self.new), "artifact_changed")
        self.assertTrue(changed)
        self.assertFalse((self.new / checkpoint.CHECKPOINT_NAME).exists())


if __name__ == "__main__":
    unittest.main()
