#!/usr/bin/env python3
"""Send a whole local program on one timestamped, prepared PCM timeline."""
import argparse
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
import json
from pathlib import Path
import subprocess
import threading
import time

import group
from album import MAX_ALBUM_SEGMENTS, admit_capture, prepare_album
from album_restart import AlbumAttempt, read_restart
from cancellation import Cancellation, PlaybackCancelled
from live_mix import control_pipe
from mix import program_window, read_program_plan
from pcm import RATE
from program_control import ProgramControl, ProgramLiveWindow
from program_output import ProgramGroup, assemble
from program_playlist import prepare_playlist
from program_progress import ProgramProgress, progress_pipe
from session_program import prepare_program
from session_sources import MAX_TRACKS

LEAD_NS = 2_000_000_000
CLOCK_TOLERANCE_NS = 2_000_000
LAUNCH_SPACING_NS = 100_000_000
READY_BUDGET_NS = 1_000_000_000


class ProgramClockError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


class _SiblingFailure(ValueError):
    """This sender stopped because the overlapping sender already failed."""


class _SegmentControl:
    """A worker may suspend its own checks only while stopping its receivers."""

    def __init__(self, signals, abort):
        self.signals, self.abort = signals, abort
        self.suspended = False

    def check(self):
        if self.suspended:
            return
        self.signals.check()
        if self.abort.is_set():
            raise _SiblingFailure("another program segment failed")

    def suspend(self):
        self.suspended = True
        self.abort.set()

    def export_checkpoint(self):
        # A retired group can parse 15,000 JSON records while the sender
        # for eight rooms competes for the interpreter on every socket call.
        # Yield only from the old capture's validation thread. At 16 blocks
        # per batch this budgets 117 one-ms pauses per full room window.
        self.check()
        time.sleep(0.001)

    def launch_pacer(self, anchor):
        """Spread successor startup over at most 700 ms of the two-second lead."""
        previous = None

        def before_launch():
            nonlocal previous
            if previous is not None:
                # Starting eight processes together can starve the active
                # sender. Charge actual spawn time against the spacing and
                # reserve the last second for READY and START acknowledgments.
                delay = min(previous + LAUNCH_SPACING_NS - time.monotonic_ns(),
                            anchor - time.time_ns() - READY_BUDGET_NS)
                if delay > 0:
                    self.abort.wait(delay / 1_000_000_000)
            self.check()
            previous = time.monotonic_ns()

        return before_launch


def _clock_offset():
    # A thread switch between these reads widens the uncertainty interval
    # without implying a wall-clock step. Discard only imprecise samples.
    # The first precise measurement must still match the original mapping.
    for _ in range(3):
        before = time.monotonic_ns()
        wall = time.time_ns()
        after = time.monotonic_ns()
        if 0 <= after - before <= 1_000_000:
            return wall - (before + after) // 2
    raise ProgramClockError("program_clock_uncertain")


def schedule(binary, directory, tracks, members, signals, *, mix=None, playlist=None, room_group=None,
             pcm_copies=1, album=False, progress=None, attempt=None):
    """Pre-roll one successor while its predecessor finishes.

    Each receiver has its own finite identity, key, capture and STOP path.
    Only the lead windows overlap. START times reference one program clock.
    """
    limit = MAX_ALBUM_SEGMENTS if album else MAX_TRACKS
    if (type(album) is not bool or not 1 <= len(tracks) <= limit
            or type(members) is not int or not 1 <= members <= 8
            or type(pcm_copies) is not int or pcm_copies not in (1, 2)):
        raise ValueError("invalid program selection")
    signals.check()
    if album:
        admit_capture(directory, tracks, playlist, members)
        signals.check()
    offset = _clock_offset()
    first = time.monotonic_ns() + offset + LEAD_NS
    abort = threading.Event()

    member_ids = tuple(range(1, members + 1)) if room_group is None else room_group.member_ids
    if len(member_ids) != members:
        raise ValueError("group size differs from program selection")
    hashes = [None] * len(tracks)
    duplicates = [None] * len(tracks)
    origin = 0 if attempt is None else attempt.origin
    if mix is not None and (mix.members != member_ids or mix.frames != origin + sum(t.frames for t in tracks)):
        raise ValueError("mix does not cover this program")

    def send(index, track, anchor, start):
        control = _SegmentControl(signals, abort)
        try:
            control.check()
            options = {}
            if index > 0 and members >= 4:
                options["program_before_launch"] = control.launch_pacer(anchor)
            if index + 1 < len(tracks):
                options["program_export_checkpoint"] = control.export_checkpoint
            if progress is not None:
                options["on_progress"] = lambda frames: progress.credit(index, frames)
                if hasattr(progress, "started"):
                    options["on_started"] = lambda detail: progress.started(index, detail)
            if mix is not None:
                window = ProgramLiveWindow if isinstance(mix, ProgramControl) else program_window
                options["program_mix"] = window(mix, origin + start, track.frames)
            if room_group is not None:
                options.update(room_catalog=room_group.path, group_id=room_group.selection.id,
                               expected_catalog_sha256=room_group.digest)
                if room_group.room_ids is not None:
                    options["room_ids"] = room_group.room_ids
            if attempt is not None:
                attempt.begin(index)
            result = group.play(binary, track.path, members if room_group is None else None,
                                directory / f"segment-{index:04}",
                                wav_start_frame=0, wav_frames=track.frames,
                                expected_source_sha256=track.wav_sha256,
                                target_anchor_ns=anchor, cancellation=control, pcm_copies=pcm_copies,
                                **options)
            if pcm_copies == 2:
                duplicates[index] = tuple(result["transport"][member]["duplicate_packets"]
                                          for member in member_ids)
            if mix is not None:
                # Keep the sender's in-memory expectations independent of
                # the receipts we will reopen for whole-program publication.
                hashes[index] = group._member_pcm_hashes(result["transport"], track.frames)
                if set(hashes[index]) != set(member_ids):
                    raise ValueError("incomplete program mix expectations")
            if result["anchor_ns"] != anchor:
                raise ValueError("segment changed the program timeline")
            if attempt is not None:
                attempt.complete(index)
            if progress is not None:
                progress.complete(index)
            return result
        except BaseException as error:
            abort.set()
            if attempt is not None:
                attempt.failed(index, error)
            raise

    pending = set()
    next_index = start = 0
    with ThreadPoolExecutor(max_workers=2) as pool:
        try:
            while pending or next_index < len(tracks):
                signals.check()
                if abs(_clock_offset() - offset) > CLOCK_TOLERANCE_NS:
                    raise ProgramClockError("program_clock_changed")
                for future in tuple(pending):
                    if future.done():
                        pending.remove(future)
                        # The primary failure may still be observing STOP.
                        # Surface its precise error once the worker retires.
                        if pending and isinstance(future.exception(), _SiblingFailure):
                            continue
                        future.result()
                delay = 0.025
                if next_index < len(tracks) and len(pending) < 2 and not abort.is_set():
                    anchor = first + start * 10**9 // RATE
                    remaining = anchor - offset - time.monotonic_ns()
                    if remaining <= LEAD_NS:
                        track = tracks[next_index]
                        pending.add(pool.submit(send, next_index, track, anchor, start))
                        start += track.frames
                        next_index += 1
                        continue
                    delay = min(delay, (remaining - LEAD_NS) / 10**9)
                if pending:
                    wait(pending, timeout=delay, return_when=FIRST_COMPLETED)
                elif next_index < len(tracks):
                    if abort.is_set():
                        raise ValueError("program stopped before completion")
                    time.sleep(delay)
        except BaseException:
            abort.set()
            # Wait for both supervisors, including their independent STOP
            # observations. Never publish a whole program on a partial result.
            raise
    signals.check()
    options = {} if mix is None else {"mix": mix.metadata(), "expected": tuple(hashes)}
    if isinstance(mix, ProgramControl):
        options["mix_control"] = mix.receipt()
    if pcm_copies == 2:
        options["duplicates"] = tuple(duplicates)
    if origin:
        options["origin_frame"] = origin
    return assemble(directory, tracks, member_ids, first, checkpoint=signals.check,
                    playlist=playlist, room_group=room_group, album=album, **options)


def play_program(binary, source, directory, *, members=None, decoder=None, mix_path=None,
                 program_playlist=None, room_catalog=None, group_id=None, mix_control_fd=None,
                 pcm_copies=1, album_path=None, start_song=None, end_song=None, song_offset_frames=None,
                 progress_fd=None, restart_path=None, signals):
    if type(pcm_copies) is not int or pcm_copies not in (1, 2):
        raise ValueError("expected one or two PCM copies")
    if sum(path is not None for path in (source, program_playlist, album_path)) != 1:
        raise ValueError("select one local program, playlist or album")
    if album_path is None and any(x is not None for x in (start_song, end_song, song_offset_frames)):
        raise ValueError("song selection requires an album")
    selection = dict(start_song=start_song, end_song=end_song, song_offset_frames=song_offset_frames)
    restart = None
    if restart_path is not None:
        if album_path is None or mix_path is not None or any(x is not None for x in selection.values()):
            raise ValueError("--resume-from requires --album and restores its own selection and mix")
        restart = read_restart(restart_path)
        if mix_control_fd is not None and restart["mix"] is not None and "last_sequence" not in restart:
            raise ValueError("missing live command sequence, resume without --mix-control-fd")
        selection = restart["selection"]
    signals.check()
    room_group = None
    if room_catalog is not None or group_id is not None:
        if room_catalog is None or group_id is None or members is not None:
            raise ValueError("--room-catalog and --group together replace --members")
        room_group = ProgramGroup.read(room_catalog, group_id)
        members = len(room_group.member_ids)
        profiles = dict.fromkeys(room_group.member_ids, "prepared")
    else:
        members = 2 if members is None else members
        if type(members) is not int or not 1 <= members <= 8:
            raise ValueError("expected one to eight prepared receivers")
        profiles = dict.fromkeys(range(1, members + 1), "prepared")
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    playlist = None
    attempt = None
    if album_path is not None:
        tracks, playlist = prepare_album(directory, album_path, profiles, decoder, signals.check, **selection)
        attempt = AlbumAttempt(tracks, playlist, profiles, room_group, decoder is not None,
                               selection, restart)
    elif program_playlist is not None:
        tracks, playlist = prepare_playlist(directory, program_playlist, profiles, decoder, signals.check)
    else:
        tracks, _ = prepare_program(directory, source, profiles, decoder=decoder, checkpoint=signals.check)
    frames = sum(t.frames for t in tracks)
    mix = None if mix_path is None else read_program_plan(mix_path, members=profiles, frames=frames)
    if attempt is not None:
        tracks, playlist = attempt.tracks, attempt.playlist
        if restart is not None:
            mix = attempt.mix
    # One reader owns all commands, including records split over a rollover.
    with control_pipe(mix_control_fd, None), progress_pipe(progress_fd, mix_control_fd) as stream:
        if mix_control_fd is not None:
            mix = ProgramControl(mix_control_fd, mix, profiles, frames,
                                 last_sequence=0 if attempt is None else attempt.last_sequence)
        monitor = None if stream is None else ProgramProgress(stream, tracks, playlist)
        success = False
        try:
            result = schedule(Path(binary), directory, tracks, members, signals, mix=mix,
                              playlist=playlist, room_group=room_group, pcm_copies=pcm_copies,
                              album=album_path is not None, progress=monitor, attempt=attempt)
            success = True
            return result
        except (PlaybackCancelled, ValueError, OSError, subprocess.SubprocessError):
            # The pool has joined, including any overlapping STOP observations.
            if attempt is not None:
                try:
                    attempt.save(directory, mix)
                except OSError:
                    pass  # Preserve the original failure even on a full disk.
            raise
        finally:
            if monitor is not None:
                monitor.finish(success)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--program", type=Path)
    source.add_argument("--program-playlist", type=Path, help="ffw.program-playlist.v1 whole local files")
    source.add_argument("--album", type=Path, help="whole-file manifest with up to 128 songs and two hours")
    parser.add_argument("--start-song", type=int, help="first album entry to play, numbered from one")
    parser.add_argument("--end-song", type=int, help="last album entry to play, inclusive")
    parser.add_argument("--song-offset-frames", type=int, help="48 kHz frames to skip in the first chosen song")
    parser.add_argument("--resume-from", type=Path, help="restart an interrupted album from restart.json")
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--mix", type=Path, help="one gain, routing and active-room plan for the whole program")
    parser.add_argument("--mix-control-fd", type=int, help="read live room changes from an inherited pipe")
    parser.add_argument("--progress-fd", type=int, help="write song position and capture progress to a pipe")
    parser.add_argument("--members", type=int, help="number of prepared receivers (default two)")
    parser.add_argument("--room-catalog", type=Path, help="local catalog of stable rooms and groups")
    parser.add_argument("--group", help="prepared group ID to select from --room-catalog")
    parser.add_argument("--pcm-copies", type=int, choices=(1, 2), default=1,
                        help="send one or two paced copies of each PCM packet")
    parser.add_argument("--decode", action="store_true", help="decode the entire program once with FFmpeg")
    args = parser.parse_args(argv)
    try:
        with Cancellation() as signals:
            result = play_program(args.binary, args.program, args.output_dir, members=args.members,
                                  room_catalog=args.room_catalog, group_id=args.group,
                                  decoder="ffmpeg" if args.decode else None, mix_path=args.mix,
                                  program_playlist=args.program_playlist, mix_control_fd=args.mix_control_fd,
                                  pcm_copies=args.pcm_copies, album_path=args.album, signals=signals,
                                  start_song=args.start_song, end_song=args.end_song,
                                  song_offset_frames=args.song_offset_frames, progress_fd=args.progress_fd,
                                  restart_path=args.resume_from)
    except PlaybackCancelled as error:
        return 128 + error.signum
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"program failed ({getattr(error, 'code', type(error).__name__)})\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
