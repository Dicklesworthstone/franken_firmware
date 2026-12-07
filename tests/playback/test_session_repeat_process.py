"""Repeat policy across actual owner, worker, UDP transport and restart.

Independent peers authenticate PCM and gate a repeated attempt so policy
changes are observed during playback without wall-clock cursor guesses.
"""

import json
from pathlib import Path
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests/playback"))
import test_session_empty_process as empty_fixture
import test_session_process as peer


def receiver(argv):
    options = dict(zip(argv[1::2], argv[2::2]))
    directory = Path(options["--output"]).parent
    original = peer.emit

    def emit(name, **fields):
        original(name, **fields)
        if name == "started" and directory.name == "attempt-0003":
            (directory / f"member-{options['--peer-id']}.repeat-held").touch()
            deadline = time.monotonic() + 10
            while not (directory.parent / "release-repeat").exists():
                if time.monotonic() >= deadline:
                    raise AssertionError("repeat peer gate deadline")
                time.sleep(0.005)

    peer.emit = emit
    try:
        peer.receiver(argv)
    finally:
        peer.emit = original


class RepeatProcessTests(unittest.TestCase):
    fixture = empty_fixture.EmptySessionProcessTests
    write_wave = staticmethod(fixture.write_wave)
    retire = fixture.retire
    send = fixture.send
    wait_event = fixture.wait_event
    assert_capture = fixture.assert_capture
    new_source = fixture.new_source
    wait_path = fixture.wait_path
    assert_decoder_retired = fixture.assert_decoder_retired
    complete = fixture.complete
    stop_saving = fixture.stop_saving
    restore_saving = fixture.restore_saving
    owned_worker = fixture.owned_worker
    start_empty = fixture.start_empty
    assert_empty = fixture.assert_empty

    def setUp(self):
        self.fixture.setUp(self)
        self.sequence = 0
        self.binary.write_text(
            f"#!{sys.executable}\nimport runpy\n"
            f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__repeat_peer__')\n")
        self.addCleanup(self.release_gates)

    def release_gates(self):
        for directory in (self.root / "run", self.root / "restored"):
            if directory.exists():
                (directory / "release-repeat").touch()

    def command(self, name, **fields):
        self.sequence += 1
        return self.complete(self.sequence, name, **fields)

    def repeated_attempt(self):
        self.wait_event("started", attempt=3)
        for member in peer.MEMBERS:
            self.wait_path(self.run / "attempt-0003" / f"member-{member}.repeat-held")
        self.assertFalse(any(row["event"] == "queue_ended" for row in self.events))

    def test_queue_repeat_and_restored_program_repeat_transport_exact_retained_media(self):
        worker = self.start_empty(save=True, fault="no-hold")
        changed = self.command("set_repeat", mode="queue")
        self.assert_empty(changed)
        self.assertEqual((changed["repeat"], changed["changed"]), ("queue", True))
        first, first_pcm = self.new_source("repeat-first.wav", frames=529)
        second, second_pcm = self.new_source("repeat-second.wav", frames=377)
        manifest = self.root / "repeat-selection.json"
        manifest.write_text(json.dumps({"schema": "ffw.program-playlist.v1", "tracks": [
            {"path": first.name}, {"path": second.name},
        ]}))
        imported = self.command("import_playlist", path=str(manifest))
        self.assertEqual(imported["imported_programs"], [1, 2])
        before = self.command("queue")["queue"]
        sources = self.command("sources")["sources"]
        for original in (first, second, manifest):
            original.rename(original.with_suffix(original.suffix + ".offline"))

        self.command("play")
        self.repeated_attempt()
        completed = [row["track"] for row in self.events if row["event"] == "track_completed"]
        self.assertEqual(completed, [0, 1])
        changed = self.command("set_repeat", mode="off")
        self.assertEqual((changed["state"], changed["repeat"], changed["entry"]), ("playing", "off", 1))
        current = self.command("queue")["queue"]
        # Natural advance and wrap each select a different existing entry,
        # following ordinary queue revision rules; changing policy adds none.
        self.assertEqual((current["entries"], current["revision"]),
                         (before["entries"], before["revision"] + 2))
        self.assertEqual(changed["queue_revision"], current["revision"])
        for member in peer.MEMBERS:
            commands = (self.run / "attempt-0003" / f"member-{member}.commands").read_text().splitlines()
            self.assertEqual(commands, ["KEY", "START"])
        (self.run / "release-repeat").touch()
        self.wait_event("queue_ended")
        for attempt, samples in enumerate((first_pcm, second_pcm, first_pcm, second_pcm), 1):
            self.assert_capture(attempt, samples)
        identities = [json.loads((self.run / f"attempt-{attempt:04}" /
                                 f"member-{peer.MEMBERS[0]}.identity.json").read_text())
                      for attempt in range(1, 5)]
        self.assertEqual(len({(row["stream_id"], row["epoch"]) for row in identities}), 4)
        self.assertEqual(self.command("sources")["sources"], sources)

        # Changing policy at end cannot start audio. Save the next selected
        # program paused, then demonstrate that restore retains that policy.
        changed = self.command("set_repeat", mode="program")
        self.assertEqual((changed["state"], changed["repeat"]), ("ended", "program"))
        self.assertFalse((self.run / "attempt-0005").exists())
        halted = self.command("halt")
        self.assertEqual((halted["state"], halted["program"], halted["frame"]), ("paused", 2, 0))
        previous = self.run
        saved = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(worker)
        self.assertEqual(saved["repeat"], "program")
        self.assertEqual(saved["programs"], [[0], [1]])

        ready = self.restore_saving(previous)
        self.sequence = 0
        restored_worker = self.owned_worker()
        self.assertEqual((ready["state"], ready["repeat"], ready["program"]), ("paused", "program", 2))
        self.assertEqual(self.command("sources")["sources"], sources)
        self.command("play")
        self.repeated_attempt()
        completed = [row["track"] for row in self.events if row["event"] == "track_completed"]
        self.assertEqual(completed, [1, 1])
        self.assertEqual(self.command("set_repeat", mode="off")["state"], "playing")
        (self.run / "release-repeat").touch()
        self.wait_event("queue_ended")
        for attempt in range(1, 4):
            self.assert_capture(attempt, second_pcm)
        restored = self.stop_saving(self.sequence + 1)
        self.assert_decoder_retired(restored_worker)
        self.assertEqual(restored["repeat"], "off")
        self.assertEqual((restored["programs"], restored["storage"]), (saved["programs"], saved["storage"]))
        self.assertEqual(restored["queue"]["revision"], saved["queue"]["revision"])


if __name__ == "__repeat_peer__":
    receiver(sys.argv[1:])
elif __name__ == "__main__":
    unittest.main()
