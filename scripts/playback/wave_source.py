"""Lossless, explicitly provisioned finite PCM source for localhost N01 receivers."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import hashlib
import hmac
import math
import os
import select
import socket
import stat
import struct
import time

from pcm import BLOCK_FRAMES, FRAME_BYTES, MAX_FRAMES, RATE


MEDIA = struct.Struct(">4sBBBBQQQQQQHBBHH")
WINDOW = 16                         # CarrierLimits::baseline().window_packets
LOOKAHEAD_NS = 250_000_000          # Matches source_runtime_cli's MUSIC source
MARGIN_NS = 50_000_000             # Receiver work + lead = 40 ms, plus clock/transport margin
PCM_GUID = bytes.fromhex("0100000000001000800000aa00389b71")


@dataclass(frozen=True)
class WaveClip:
    pcm: bytes = field(repr=False)
    start_frame: int
    source_frames: int

    @property
    def frames(self):
        return len(self.pcm) // FRAME_BYTES

    @property
    def sha256(self):
        return hashlib.sha256(self.pcm).hexdigest()


def _wave_data(reader, size):
    header = reader.read(12)
    if len(header) != 12 or header[:4] != b"RIFF" or header[8:] != b"WAVE":
        raise ValueError("expected a little-endian RIFF/WAVE source")
    end = 8 + int.from_bytes(header[4:8], "little")
    if not 12 <= end <= size:
        raise ValueError("truncated RIFF/WAVE source")
    have_format = False
    audio = None
    # Seek over metadata and sample bytes; allocate only the requested excerpt.
    for _ in range(512):
        if reader.tell() == end:
            if audio is None:
                raise ValueError("missing WAVE data chunk")
            return audio
        chunk = reader.read(8)
        if len(chunk) != 8:
            raise ValueError("truncated WAVE chunk header")
        kind, length = struct.unpack("<4sI", chunk)
        offset = reader.tell()
        following = offset + length + (length % 2)
        if following > end:
            raise ValueError("truncated WAVE chunk")
        if kind == b"fmt ":
            if have_format or length < 16:
                raise ValueError("invalid WAVE format chunk")
            fmt = reader.read(min(length, 40))
            if len(fmt) < 16:
                raise ValueError("truncated WAVE format")
            code, channels, rate, byte_rate, align, bits = struct.unpack_from("<HHIIHH", fmt)
            if (channels, rate, byte_rate, align, bits) != (2, RATE, RATE * 4, 4, 16):
                raise ValueError("expected 48 kHz stereo PCM16")
            if code == 0xfffe:
                if (length != 40 or len(fmt) != 40 or struct.unpack_from("<HH", fmt, 16) != (22, 16)
                        or int.from_bytes(fmt[20:24], "little") not in (0, 3) or fmt[24:40] != PCM_GUID):
                    raise ValueError("unsupported extensible PCM layout")
            elif code != 1 or (length != 16 and not (length == 18 and fmt[16:18] == b"\x00\x00")):
                raise ValueError("expected uncompressed integer PCM")
            have_format = True
        elif kind == b"data":
            if not have_format or audio is not None or length % FRAME_BYTES:
                raise ValueError("invalid WAVE data geometry")
            audio = offset, length // FRAME_BYTES
        reader.seek(following)
    raise ValueError("excessive WAVE chunk count")


def read_wave(path, *, start_frame=0, frame_count=None) -> WaveClip:
    """Snapshot an exact finite range. Hashes identify the unmodified LE16 samples."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as reader:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("expected a regular WAV source")
        offset, total = _wave_data(reader, before.st_size)
        if type(start_frame) is not int or not 0 <= start_frame < total:
            raise ValueError("WAV start outside source")
        count = total - start_frame if frame_count is None else frame_count
        if type(count) is not int or not 1 <= count <= min(MAX_FRAMES, total - start_frame):
            raise ValueError("WAV range outside source or finite frame limit")
        reader.seek(offset + start_frame * FRAME_BYTES)
        data = reader.read(count * FRAME_BYTES)
        after = os.fstat(reader.fileno())
        if (len(data) != count * FRAME_BYTES or
                (before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("WAV source changed while reading")
    return WaveClip(data, start_frame, total)


def _packet(pcm, seq, stream, epoch, anchor, key):
    start = seq * BLOCK_FRAMES
    little = pcm[start * FRAME_BYTES:(start + BLOCK_FRAMES) * FRAME_BYTES]
    big = bytearray(len(little))
    big[::2], big[1::2] = little[1::2], little[::2]
    stamp = anchor + start * 1_000_000_000 // RATE
    header = MEDIA.pack(b"FFWS", 1, 1, 0, 1, stream, epoch, seq, start, stamp,
                        stamp - MARGIN_NS, 0, 0, 0, len(big) // FRAME_BYTES, len(big))
    body = header + big
    return body + hmac.digest(key, b"FFWS-v1-auth" + body, "sha256")[:16]


@dataclass
class _Peer:
    number: int
    media: tuple[str, int]
    sent_packets: int = 0
    sent_frames: int = 0
    consumed_next: int = 0
    accepted_reports: int = 0
    rejected_reports: int = 0
    failure: str | None = None

    def credit(self, report, key, stream, epoch):
        if (len(report) == 48 and report[:5] == b"FFWR\x01"
                and int.from_bytes(report[5:8], "big") == self.number
                and hmac.compare_digest(report[32:], hmac.digest(key, b"FFWR-v1-auth" + report[:32], "sha256")[:16])):
            report_stream, report_epoch, consumed = struct.unpack_from(">QQQ", report, 8)
            if (report_stream, report_epoch) == (stream, epoch) and consumed <= self.sent_packets:
                self.consumed_next = max(self.consumed_next, consumed)
                self.accepted_reports += 1
                return
        self.rejected_reports += 1

    def counts(self):
        return {"sent_packets": self.sent_packets, "sent_frames": self.sent_frames,
                "consumed_next": self.consumed_next, "accepted_reports": self.accepted_reports,
                "rejected_reports": self.rejected_reports, "failure": self.failure}


def _states(sock, peers):
    if (sock.family != socket.AF_INET or sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_DGRAM
            or sock.getsockname()[0] != "127.0.0.1" or not sock.getsockname()[1]):
        raise ValueError("expected a prebound IPv4 localhost UDP socket")
    if not 1 <= len(peers) <= 8:
        raise ValueError("one to eight recipients required")
    addresses = {sock.getsockname()}
    controls = {}
    for number, (media, control) in peers.items():
        if type(number) is not int or not 1 <= number <= 0xffffff:
            raise ValueError("invalid peer id")
        for addr in (media, control):
            ip, port = addr
            if ip != "127.0.0.1" or type(port) is not int or not 1 <= port <= 65535 or addr in addresses:
                raise ValueError("invalid or aliased peer address")
            addresses.add(addr)
        controls[control] = _Peer(number, media)
    return controls


class WaveTransferError(ValueError):
    def __init__(self, reason, states):
        super().__init__(reason)
        self.peers = {state.number: state.counts() for state in states}


def publish(sock, clip, peers, *, key, stream, epoch, anchor_ns, timeout=20.0):
    """Publish through the supplied socket; return only after final addressed N01 credit.

    The receiver capture separately proves N04 actually prepared each block. Time
    and allocation bounds apply even when a member never reports or sends noise.
    """
    if not isinstance(clip.pcm, bytes) or len(clip.pcm) % FRAME_BYTES:
        raise ValueError("invalid PCM sample geometry")
    if (not 1 <= clip.frames <= MAX_FRAMES or type(anchor_ns) is not int or anchor_ns < MARGIN_NS
            or anchor_ns + (clip.frames - 1) * 1_000_000_000 // RATE > 1 << 62):
        raise ValueError("frame count or presentation timeline outside the finite transport limits")
    if (not isinstance(key, bytes) or len(key) != 32 or type(stream) is not int
            or not 1 <= stream < 1 << 64 or type(epoch) is not int or not 0 <= epoch < 1 << 64
            or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 60):
        raise ValueError("invalid source key, stream, epoch or timeout")
    controls = _states(sock, peers)
    states = controls.values()
    # Convert the host-wall anchor to a monotonic deadline once, just as the
    # receivers do. Reject an uncertain mapping rather than following wall jumps.
    before = time.monotonic_ns()
    wall = time.time_ns()
    after = time.monotonic_ns()
    if after - before > 1_000_000:
        raise ValueError("cannot map presentation clock")
    anchor = (after + before) // 2 + anchor_ns - wall
    end = after + int(timeout * 1_000_000_000)
    blocks = (clip.frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES
    @lru_cache(maxsize=WINDOW)
    def packet(seq):
        return _packet(clip.pcm, seq, stream, epoch, anchor_ns, key)

    previous = sock.gettimeout()
    sock.setblocking(False)
    try:
        while True:
            now = time.monotonic_ns()
            if now >= end:
                for state in states:
                    if state.consumed_next != blocks and state.failure is None:
                        state.failure = "transfer_timeout"
                raise WaveTransferError("timed out before all peers returned final credit", states)
            for _ in range(64):
                try:
                    report, addr = sock.recvfrom(49)
                except BlockingIOError:
                    break
                if addr in controls:
                    controls[addr].credit(report, key, stream, epoch)
            if all(s.consumed_next == blocks or s.failure is not None for s in states):
                if any(s.failure is not None for s in states):
                    raise WaveTransferError("incomplete WAV group transfer", states)
                return {s.number: s.counts() for s in states}
            wake = end
            progress = False
            for state in states:
                seq = state.sent_packets
                if seq == blocks or state.failure is not None:
                    continue
                stamp = anchor + seq * BLOCK_FRAMES * 1_000_000_000 // RATE
                now = time.monotonic_ns()
                cutoff = stamp - MARGIN_NS
                if now >= cutoff:
                    state.failure = "send_deadline"
                    progress = True
                    continue
                if seq - state.consumed_next >= WINDOW:
                    wake = min(wake, cutoff)
                    continue
                due = stamp - LOOKAHEAD_NS
                if now < due:
                    wake = min(wake, due)
                    continue
                wire = packet(seq)
                try:
                    wrote = sock.sendto(wire, state.media)
                except BlockingIOError:
                    wake = min(wake, now + 1_000_000)
                    continue
                except OSError:
                    state.failure = "media_send_error"
                    progress = True
                    continue
                if wrote != len(wire):
                    state.failure = "short_media_datagram"
                    progress = True
                    continue
                state.sent_packets += 1
                state.sent_frames += min(BLOCK_FRAMES, clip.frames - seq * BLOCK_FRAMES)
                progress = True
            if not progress:
                select.select([sock], [], [], max(0, wake - time.monotonic_ns()) / 1_000_000_000)
    finally:
        sock.settimeout(previous)
