#!/usr/bin/env python3
"""Run one finite local source through the speaker's localhost group transport."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import subprocess
import sys
import time

# The development coordinator and the existing source-runtime process suites use
# the same owned-child supervisor and the same per-member final-credit contract.
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "tests/source_runtime"))
from run_group import good_receiver, require_peer_drained, sender_views
from run_loopback import Children, loopback_address
from pcm import export_capture, validate_horizon
from source import MAX_SOURCE_BYTES, inspect_source
from wave_source import WaveTransferError, publish, read_wave

CHILD_TIMEOUT_MS = 60_000


def snapshot(source: Path, target: Path) -> None:
    """Bound the owned input before exposing it to the inspector and sender."""
    flags = os.O_RDONLY | os.O_NONBLOCK
    with os.fdopen(os.open(source, flags), "rb") as reader:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_SOURCE_BYTES:
            raise ValueError("expected a nonempty regular source of at most 32 MiB")
        left = before.st_size
        with target.open("xb") as writer:
            while left:
                chunk = reader.read(min(left, 64 * 1024))
                if not chunk:
                    raise ValueError("source shortened during snapshot")
                writer.write(chunk)
                left -= len(chunk)
        after = os.fstat(reader.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("source changed during snapshot")
    target.chmod(0o400)


def endpoint(value):
    host, port = loopback_address(value).split(":")
    if host != "127.0.0.1":
        raise ValueError("receiver must bind the IPv4 localhost address")
    return host, int(port)


def provision_receivers(children, binary, members, run, key, options):
    peers, receivers, endpoints = {}, {}, set()
    for member in members:
        receiver = children.spawn(f"member-{member}", [
            str(binary), "--source-loopback-receive", "--output", str(run / f"member-{member}.jsonl"),
            "--peer-id", str(member), *options])
        children.command(receiver, f"KEY {key.hex()}\n")
        ready = children.event(receiver, "ready")
        if type(ready.get("peer_id")) is not int or ready["peer_id"] != member:
            raise ValueError("invalid receiver identity")
        media, control = (endpoint(ready.get(field)) for field in ("media", "control"))
        if media == control or media in endpoints or control in endpoints:
            raise ValueError("receiver endpoints alias")
        endpoints.update((media, control))
        peers[member] = media, control
        receivers[member] = receiver
    return peers, receivers


def start_timeline(children, receivers, control, frames):
    anchor = time.time_ns() + 2_000_000_000
    validate_horizon(frames, anchor)
    for receiver in receivers.values():
        children.command(receiver, f"START {control[0]}:{control[1]} {anchor} {frames}\n")
    for receiver in receivers.values():
        started = children.event(receiver, "started")
        if (started.get("expected_frames") != frames or started.get("anchor_ns") != anchor
                or type(started.get("host_ns")) is not int or not 0 < started["host_ns"] < anchor
                or type(started.get("uncertainty_ns")) is not int
                or not 0 < started["uncertainty_ns"] <= 2_000_000):
            raise ValueError("receiver did not admit the common timeline")
    return anchor


def send_container(children, binary, source, info, receivers, peers, key, options):
    routes = [f"{member}@{media[0]}:{media[1]}@{control[0]}:{control[1]}"
              for member, (media, control) in peers.items()]
    sender = children.spawn("sender", [str(binary), "--source-loopback-send", "--input", str(source),
                            "--codec", info.codec, "--peers", ",".join(routes), *options])
    children.command(sender, f"KEY {key.hex()}\n")
    ready = children.event(sender, "ready")
    control = endpoint(ready.get("control"))
    if ready.get("peer_ids") != list(peers) or any(control in pair for pair in peers.values()):
        raise ValueError("sender did not admit the provisioned group")
    anchor = start_timeline(children, receivers, control, info.frames)
    children.command(sender, f"GO {anchor}\n")
    sent = children.event(sender, "done")
    children.completed(sender)
    sender_views(sent, tuple(peers), info.frames, anchor)
    for member in peers:
        require_peer_drained(children.event(sender, "peer_drained", member), member, info.frames, anchor)
    return anchor


def finish_receivers(children, receivers, frames):
    blocks = (frames + 255) // 256
    for member, receiver in receivers.items():
        captured = children.event(receiver, "capture_state")
        expected = {"expected_frames": frames, "decided_blocks": blocks, "captured_frames": frames,
                    "real_blocks": blocks, "muted_blocks": 0, "concealed_blocks": 0}
        if any(type(captured.get(k)) is not int or captured[k] != v for k, v in expected.items()):
            raise ValueError(f"member {member} did not prepare the complete source")
    for receiver in receivers.values():
        children.command(receiver, f"END {frames}\n")
    for member, receiver in receivers.items():
        final = good_receiver(children, receiver, member, frames)
        if final.get("finish_permitted") is not True or final.get("muted_blocks") != 0:
            raise ValueError(f"member {member} did not acknowledge the complete program")


def play(binary: Path, source: Path, members: int, directory: Path, *,
         wav_start_frame=None, wav_frames=None) -> dict:
    if not 1 <= members <= 8:
        raise ValueError("member count must be between 1 and 8")
    binary = binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError("expected an executable franken-speaker binary")
    directory = directory.absolute()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    wave_input = (source.suffix.lower() in {".wav", ".wave"} or
                  wav_start_frame is not None or wav_frames is not None)
    if wave_input:
        clip = read_wave(source, start_frame=0 if wav_start_frame is None else wav_start_frame,
                         frame_count=wav_frames)
        frames = clip.frames
        details = {"codec": "pcm-s16le", "source_pcm_sha256": clip.sha256,
                   "source_start_frame": clip.start_frame, "source_frames": clip.source_frames}
    else:
        owned = directory / "source.container"
        snapshot(source, owned)
        info = inspect_source(owned)
        frames = info.frames
        details = {"codec": info.codec, "source_sha256": info.sha256}
    validate_horizon(frames, time.time_ns() + 2_000_000_000)
    ids = tuple(range(1, members + 1))
    stream = secrets.randbelow(2**64 - 1) + 1
    key = secrets.token_bytes(32)
    options = ["--timeout-ms", str(CHILD_TIMEOUT_MS), "--stream-id", str(stream), "--epoch", "1"]
    with Children(directory, CHILD_TIMEOUT_MS / 1000 + 5) as children:
        peers, receivers = provision_receivers(children, binary, ids, directory, key, options)
        if wave_input:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 0))
                anchor = start_timeline(children, receivers, sock.getsockname(), frames)
                try:
                    details["transport"] = publish(sock, clip, peers, key=key, stream=stream,
                                                   epoch=1, anchor_ns=anchor)
                except WaveTransferError as error:
                    with (directory / "transport-failure.json").open("x", encoding="utf-8") as report:
                        json.dump({"reason": str(error), "peers": error.peers}, report, sort_keys=True)
                        report.write("\n")
                    raise
        else:
            anchor = send_container(children, binary, owned, info, receivers, peers, key, options)
        finish_receivers(children, receivers, frames)
    if not wave_input:
        with owned.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != info.sha256:
                raise ValueError("owned input changed during playback")

    # A whole group becomes visible together. Failed runs retain private
    # diagnostics and partial staging data but never publish a completed group.
    staged = directory / "preparing"
    staged.mkdir(mode=0o700)
    outputs = {}
    for member in ids:
        name = f"member-{member}"
        output = export_capture(directory / f"{name}.jsonl", staged / f"{name}.wav",
                                frames=frames, anchor_ns=anchor)
        outputs[name] = {"file": f"{name}.wav", **output}
    hashes = {row["pcm_sha256"] for row in outputs.values()}
    if wave_input and hashes != {clip.sha256}:
        raise ValueError("receiver samples differ from the source PCM")
    if len(hashes) != 1:
        raise ValueError("group members prepared different samples")
    result = {"schema": "ffw.host-group.v1", **details, "frames": frames, "anchor_ns": anchor, "members": outputs}
    with (staged / "session.json").open("x", encoding="utf-8") as out:
        json.dump(result, out, sort_keys=True)
        out.write("\n")
    staged.rename(directory / "audio")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--members", default=2, type=int)
    parser.add_argument("--output-dir", required=True, type=Path, help="new private run directory")
    parser.add_argument("--wav-start-frame", type=int, help="first stereo frame of a PCM WAV excerpt")
    parser.add_argument("--wav-frames", type=int, help="number of stereo frames in the WAV excerpt")
    args = parser.parse_args(argv)
    try:
        result = play(args.binary, args.input, args.members, args.output_dir,
                      wav_start_frame=args.wav_start_frame, wav_frames=args.wav_frames)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"group playback failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
