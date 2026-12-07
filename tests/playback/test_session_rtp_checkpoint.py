"""Captured source provenance coexists with persisted logical program identity."""
from copy import deepcopy
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/playback"))
import session
import session_checkpoint as checkpoint
import test_session_import_async as owner_fixture
import test_session_program_checkpoint as checkpoint_fixture
from test_session_rtp_control import metadata


class RtpCheckpointTests(unittest.TestCase):
    def state(self):
        state = checkpoint_fixture.ProgramCheckpointState().state()
        state["programs"] = [[0, 1], [2]]
        state["tracks"][2]["rtp"] = metadata(state["tracks"][2]["frames"])
        return state

    def test_program_partition_and_capture_provenance_are_both_detached(self):
        original = self.state()
        restored = checkpoint._state(original)
        self.assertEqual(restored, original)
        restored["programs"][0].append(2)
        restored["tracks"][2]["rtp"]["sender_clock"]["reference_ntp64"] = "f" * 16
        self.assertEqual(original["programs"], [[0, 1], [2]])
        self.assertEqual(original["tracks"][2]["rtp"], metadata(259))

    def test_capture_binding_and_program_partition_fail_independently(self):
        for field, value in (("start_frame", 1), ("frames", 258), ("pcm_sha256", "d" * 64)):
            with self.subTest(field=field):
                state = self.state()
                state["tracks"][2][field] = value
                with self.assertRaises(checkpoint.CheckpointError) as caught:
                    checkpoint._state(state)
                self.assertEqual(caught.exception.code, "invalid_checkpoint_track")
        state = self.state()
        state["programs"] = [[0, 1]]
        with self.assertRaises(checkpoint.CheckpointError) as caught:
            checkpoint._state(state)
        self.assertEqual(caught.exception.code, "invalid_checkpoint_models")
        legacy = self.state()
        del legacy["programs"]
        self.assertEqual(checkpoint._state(legacy), legacy)

    def test_restored_owner_keeps_program_boundaries_and_capture_navigation(self):
        saved = checkpoint._state(self.state())
        arguments = SimpleNamespace(binary=Path(sys.executable), restore_session=Path("saved"),
                                    output_dir=Path("restored"), frames=None, start_frame=0,
                                    decode=False, members=None, profiles=None, room_catalog=None,
                                    group=None, mix=None, decoder_binary=None)
        with mock.patch.object(checkpoint, "restore_checkpoint", return_value=deepcopy(saved)):
            tracks, options = session.prepare_arguments(arguments)
        output = owner_fixture.Output()
        owner = session.Session(Path("speaker"), arguments.output_dir, tracks, options,
                                owner_fixture.Input(), output, owner_fixture.Signals(),
                                source_importer=object())
        self.assertEqual(owner.programs.export_state(), [[0, 1], [2]])
        self.assertEqual(owner.programs.neighbor(owner.queue, "next"), 3)
        self.assertEqual(owner.programs.locate(owner.queue, 3, 123), (3, 123))
        self.assertEqual(owner.tracks[2].rtp, metadata(259))
        self.assertEqual(owner.tracks[2].path, arguments.output_dir.absolute() / "source-002.wav")
        self.assertEqual(owner.programs.current(owner.queue)["frames"], 515)
        owner.commands.rows.append({"seq": 1, "command": "next_program"})
        owner.poll()
        self.assertEqual((output.rows[-1]["event"], owner.queue.current_id), ("completed", 3))
        self.assertEqual(owner.tracks[2].rtp, metadata(259))


if __name__ == "__main__":
    unittest.main()
