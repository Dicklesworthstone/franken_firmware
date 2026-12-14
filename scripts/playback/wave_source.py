"""Lossless, explicitly provisioned finite PCM source for localhost N01 receivers."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import hashlib
import hmac
import io
import math
import os
import select
import socket
import stat
import struct
import time

from pcm import BLOCK_FRAMES, FRAME_BYTES, MAX_FRAMES, RATE
from live_mix import LiveMix
from mix import MixPlan
from program_control import ProgramLiveWindow


MEDIA = struct.Struct(">4sBBBBQQQQQQHBBHH")
WINDOW = 16                         # CarrierLimits::baseline().window_packets
LOOKAHEAD_NS = 250_000_000          # Matches source_runtime_cli's MUSIC source
MARGIN_NS = 50_000_000             # Receiver work + lead = 40 ms, plus clock/transport margin
DUPLICATE_DELAY_NS = 10_000_000     # Optional second copy, independent of high-water credit
SERVICE_INTERVAL_NS = 10_000_000    # A publisher never sleeps longer while servicing children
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


def read_wave(path, *, start_frame=0, frame_count=None, expected_sha256=None) -> WaveClip:
    """Snapshot a range, optionally binding it to an admitted complete WAV digest.

    Hash and parse the same open descriptor. A path replacement after a caller's
    earlier check cannot silently substitute a different program before START.
    The final file stamp still rejects in-place changes during hashing or reads.
    """
    if expected_sha256 is not None and (
            not isinstance(expected_sha256, str) or len(expected_sha256) != 64
            or any(character not in "0123456789abcdef" for character in expected_sha256)):
        raise ValueError("invalid admitted WAV digest")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as reader:
        before = os.fstat(reader.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("expected a regular WAV source")
        if expected_sha256 is not None:
            observed = hashlib.file_digest(reader, "sha256").hexdigest()
            if observed != expected_sha256:
                raise ValueError("WAV source does not match admitted digest")
            reader.seek(0)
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


def _packet(little, seq, stream, epoch, anchor, key):
    start = seq * BLOCK_FRAMES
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
    waiting_input: bool = False
    sent_copies: int = 0
    duplicate_packets: int = 0
    expired_duplicates: int = 0
    duplicates: deque = field(default_factory=deque, repr=False)
    pcm_digest: object = field(default=None, repr=False)
    pcm_frames: int = 0
    pcm_horizon: int = 0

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
        result = {"sent_packets": self.sent_packets, "sent_frames": self.sent_frames,
                  "consumed_next": self.consumed_next, "accepted_reports": self.accepted_reports,
                  "rejected_reports": self.rejected_reports, "failure": self.failure,
                  "sent_copies": self.sent_copies, "duplicate_packets": self.duplicate_packets,
                  "expired_duplicates": self.expired_duplicates}
        if self.pcm_digest is not None:
            result.update(mixed_frames=self.pcm_frames,
                          expected_pcm_sha256=(self.pcm_digest.hexdigest()
                                               if self.pcm_frames == self.pcm_horizon else None))
        return result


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


def _keys(key, peers, plan):
    """Snapshot member credentials before source ingestion or network effects.

    N01 has no recipient field. Differing room samples therefore require distinct
    authentication keys, even though all members share a stream and timeline.
    """
    if isinstance(key, bytes) and len(key) == 32 and plan is None:
        return {member: key for member in peers}
    if (not isinstance(key, dict) or any(type(member) is not int for member in key)
            or set(key) != set(peers)
            or any(not isinstance(value, bytes) or len(value) != 32 for value in key.values())
            or len(set(key.values())) != len(key)):
        raise ValueError("PCM mixing requires a distinct 32-byte key per member")
    return key.copy()


class WaveTransferError(ValueError):
    def __init__(self, reason, states):
        super().__init__(reason)
        self.peers = {state.number: state.counts() for state in states}


class _PipeSource:
    """Nonblocking reads of exactly one N01 payload at a time from a binary pipe."""
    def __init__(self, fileobj):
        self.fd = fileobj.fileno()
        if isinstance(fileobj, io.TextIOBase) or not stat.S_ISFIFO(os.fstat(self.fd).st_mode):
            raise ValueError("expected a binary pipe for raw PCM")
        # BufferedReader.read1 never requests more than n bytes from the underlying
        # pipe. It also preserves bytes already buffered by a caller before entry.
        self.read = getattr(fileobj, "read1", fileobj.read)
        self.poll = select.poll()
        self.poll.register(self.fd, select.POLLIN)
        self.partial = bytearray()
        self.digest = hashlib.sha256()
        self.next_seq = 0

    def block(self, seq, size):
        if seq != self.next_seq:
            raise ValueError("streaming source was asked for a nonsequential block")
        interruptions = 0
        while len(self.partial) < size:
            try:
                data = self.read(size - len(self.partial))
            except InterruptedError:
                interruptions += 1
                if interruptions > 16:
                    raise OSError("repeated interruptions reading PCM pipe")
                continue
            except BlockingIOError:
                return None
            if data is None:
                return None
            if not isinstance(data, bytes):
                raise ValueError("expected binary PCM pipe data")
            if not data:
                # BufferedReader.read1 may return b"" on EAGAIN. A hung-up pipe
                # can still contain the producer's final bytes; drain those first.
                events = self.poll.poll(0)
                if not events:
                    return None
                if events[0][1] & select.POLLIN:
                    continue
                raise EOFError("PCM pipe ended before the declared frame count")
            self.partial.extend(data)
        block = bytes(self.partial)
        self.partial.clear()
        self.digest.update(block)
        self.next_seq += 1
        return block


def publish_stream(sock, fileobj, frames, peers, *, key, stream, epoch, anchor_ns, timeout=20.0,
                   copies=1, service=None, mix=None, on_progress=None):
    """Read exactly frames of raw stereo 48 kHz signed LE16 PCM while publishing.

    The caller retains the pipe, its blocking mode, and any data after the
    declared horizon. Return the source PCM SHA-256 and per-peer credit counters.
    copies=2 adds one paced, deadline-bounded identical copy of each datagram.
    service, when supplied, is a bounded nonblocking callback for child supervision.
    on_progress observes the same group transport credit as publish().
    mix applies one admitted per-member plan after reading each original block
    once. Its per-member PCM hashes are distinct from the returned source hash.
    """
    source = _PipeSource(fileobj)
    previous = os.get_blocking(source.fd)
    os.set_blocking(source.fd, False)
    try:
        counts = _publish(sock, frames, source.block, peers, key=key, stream=stream, epoch=epoch,
                          anchor_ns=anchor_ns, timeout=timeout, input_fd=source.fd,
                          copies=copies, service=service, mix=mix, on_progress=on_progress)
        return source.digest.hexdigest(), counts
    except WaveTransferError as error:
        # A healthy peer can complete even when a different peer stalls.
        # Let the controller compare its capture with the complete source.
        if source.next_seq == (frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES and not source.partial:
            error.source_pcm_sha256 = source.digest.hexdigest()
        raise
    finally:
        os.set_blocking(source.fd, previous)


def publish(sock, clip, peers, *, key, stream, epoch, anchor_ns, timeout=20.0, copies=1,
            service=None, mix=None, on_progress=None):
    """Publish cached PCM and await final N01 credit, with optional two-copy redundancy.

    Credit is the highest authenticated sequence consumed, not proof of every
    earlier packet or of playout. The controller must still verify capture PCM.
    on_progress must be nonblocking. It receives the minimum credit across
    every original peer in source frames, only when that minimum advances.
    With a nonblocking service callback, each poll wait is limited to 10 ms.
    """
    if not isinstance(clip.pcm, bytes) or len(clip.pcm) % FRAME_BYTES:
        raise ValueError("invalid PCM sample geometry")

    def block(seq, size):
        start = seq * BLOCK_FRAMES * FRAME_BYTES
        return clip.pcm[start:start + size]

    return _publish(sock, clip.frames, block, peers, key=key, stream=stream, epoch=epoch,
                    anchor_ns=anchor_ns, timeout=timeout, input_fd=None, copies=copies,
                    service=service, mix=mix, on_progress=on_progress)


def _publish(sock, frames, read_block, peers, *, key, stream, epoch, anchor_ns, timeout, input_fd,
             copies=1, service=None, mix=None, on_progress=None):
    # The receiver capture separately proves N04 actually prepared each block.
    if (type(frames) is not int or not 1 <= frames <= MAX_FRAMES or type(anchor_ns) is not int or anchor_ns < MARGIN_NS
            or anchor_ns + (frames - 1) * 1_000_000_000 // RATE > 1 << 62):
        raise ValueError("frame count or presentation timeline outside the finite transport limits")
    if (type(stream) is not int
            or not 1 <= stream < 1 << 64 or type(epoch) is not int or not 0 <= epoch < 1 << 64
            or type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 60):
        raise ValueError("invalid source key, stream, epoch or timeout")
    if type(copies) is not int or copies not in (1, 2) or (service is not None and not callable(service)):
        raise ValueError("copies must be 1 or 2 and service must be callable")
    if on_progress is not None and not callable(on_progress):
        raise ValueError("progress observer must be callable")
    controls = _states(sock, peers)
    states = controls.values()
    if mix is not None and (not isinstance(mix, (MixPlan, LiveMix, ProgramLiveWindow)) or mix.frames != frames
                            or mix.members != tuple(sorted(peers))):
        raise ValueError("mix must match the admitted members and source horizon")
    keys = _keys(key, peers, mix)
    shared = isinstance(key, bytes)
    if mix is not None:
        for state in states:
            state.pcm_digest = hashlib.sha256()
            state.pcm_horizon = frames
    # Convert the host-wall anchor to a monotonic deadline once, just as the
    # receivers do. Reject an uncertain mapping rather than following wall jumps.
    before = time.monotonic_ns()
    wall = time.time_ns()
    after = time.monotonic_ns()
    if after - before > 1_000_000:
        raise ValueError("cannot map presentation clock")
    anchor = (after + before) // 2 + anchor_ns - wall
    end = after + int(timeout * 1_000_000_000)
    blocks = (frames + BLOCK_FRAMES - 1) // BLOCK_FRAMES
    # A peer can be at most (250 - 50) ms behind another and still meet its
    # send cutoff: fewer than 38 blocks. Keep 64 sequence positions regardless
    # of duration: one shared datagram, or at most eight member datagrams, per
    # position. Stalled members cannot delay a healthy peer's source.
    packets = {}
    next_seq = 0
    observed_credit = 0

    def cached_packet(seq, member):
        return packets[seq] if shared else packets[seq][member]

    def next_packet(seq, member):
        nonlocal next_seq
        if seq not in packets:
            if seq != next_seq:
                raise ValueError("source packet requested outside the bounded sequential window")
            count = min(BLOCK_FRAMES, frames - seq * BLOCK_FRAMES)
            little = read_block(seq, count * FRAME_BYTES)
            if little is None:
                return None
            if not isinstance(little, bytes) or len(little) != count * FRAME_BYTES:
                raise ValueError("source block does not match the admitted frame count")
            if shared:
                packets[seq] = _packet(little, seq, stream, epoch, anchor_ns, key)
            else:
                start = seq * BLOCK_FRAMES
                snapshot = mix.before_block(start) if isinstance(mix, (LiveMix, ProgramLiveWindow)) else mix
                sealed = {}
                for state in states:
                    samples = little if snapshot is None else snapshot.render(state.number, start, little)
                    if mix is not None:
                        state.pcm_digest.update(samples)
                        state.pcm_frames += count
                    sealed[state.number] = _packet(samples, seq, stream, epoch, anchor_ns, keys[state.number])
                packets[seq] = sealed
            next_seq += 1
            if len(packets) > 64:
                del packets[seq - 64]
        return cached_packet(seq, member)

    previous = sock.gettimeout()
    sock.setblocking(False)
    try:
        while True:
            if service is not None:
                service()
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
                    state = controls[addr]
                    state.credit(report, keys[state.number], stream, epoch)
            if on_progress is not None:
                # Even failed members remain in the original denominator.
                # FFWR can skip holes, so this cannot establish a resume point.
                credit = min(state.consumed_next for state in states)
                if credit > observed_credit:
                    observed_credit = credit
                    on_progress(min(frames, credit * BLOCK_FRAMES))
            if all((s.consumed_next == blocks and not s.duplicates) or s.failure is not None
                   for s in states):
                if any(s.failure is not None for s in states):
                    raise WaveTransferError("incomplete WAV group transfer", states)
                return {s.number: s.counts() for s in states}
            wake = end
            progress = False
            waiting_for_pipe = False
            for state in states:
                if state.failure is not None:
                    continue
                # FFWR retires through the highest consumed sequence. It cannot
                # identify a hole, so even credit beyond this sequence must not
                # cancel its proactive second copy. Duplicate admission and
                # sample completeness remain the receiver's responsibilities.
                if state.duplicates:
                    repeated, due = state.duplicates[0]
                    cutoff = anchor + repeated * BLOCK_FRAMES * 1_000_000_000 // RATE - MARGIN_NS
                    now = time.monotonic_ns()
                    if now >= cutoff:
                        state.duplicates.popleft()
                        state.expired_duplicates += 1
                        progress = True
                    elif now < due:
                        wake = min(wake, due, cutoff)
                    else:
                        if service is not None:
                            service()
                        now = time.monotonic_ns()
                        if now >= cutoff:
                            state.duplicates.popleft()
                            state.expired_duplicates += 1
                            progress = True
                        elif now < end:
                            # The oldest admissible retry is at most 200 ms
                            # behind the next original, well inside 64 packets.
                            wire = cached_packet(repeated, state.number)
                            try:
                                wrote = sock.sendto(wire, state.media)
                            except BlockingIOError:
                                wake = min(wake, now + 1_000_000, cutoff)
                            except OSError:
                                state.failure = "media_send_error"
                                progress = True
                            else:
                                state.duplicates.popleft()
                                if wrote != len(wire):
                                    state.failure = "short_media_datagram"
                                else:
                                    state.sent_copies += 1
                                    state.duplicate_packets += 1
                                progress = True
                        else:
                            wake = end
                seq = state.sent_packets
                if seq == blocks or state.failure is not None:
                    continue
                stamp = anchor + seq * BLOCK_FRAMES * 1_000_000_000 // RATE
                now = time.monotonic_ns()
                cutoff = stamp - MARGIN_NS
                if now >= cutoff:
                    state.failure = "source_starved" if state.waiting_input else "send_deadline"
                    progress = True
                    continue
                if seq - state.consumed_next >= WINDOW or len(state.duplicates) >= WINDOW:
                    wake = min(wake, cutoff)
                    continue
                due = stamp - LOOKAHEAD_NS
                if now < due:
                    wake = min(wake, due)
                    continue
                if seq < next_seq - 64:
                    state.failure = "source_window_expired"
                    progress = True
                    continue
                if service is not None:
                    service()
                try:
                    wire = next_packet(seq, state.number)
                except EOFError as error:
                    for member in states:
                        if member.failure is None and member.sent_packets < blocks:
                            member.failure = "source_eof"
                    raise WaveTransferError(str(error), states) from error
                state.waiting_input = wire is None
                if wire is None:
                    waiting_for_pipe = True
                    wake = min(wake, cutoff)
                    continue
                # Time may have elapsed while ingesting fragmented PCM and sealing
                # the datagram. Recheck admission at the actual send boundary.
                if service is not None:
                    service()
                if time.monotonic_ns() >= min(end, cutoff):
                    state.failure = "send_deadline"
                    progress = True
                    continue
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
                if copies == 2:
                    state.duplicates.append((seq, time.monotonic_ns() + DUPLICATE_DELAY_NS))
                state.sent_copies += 1
                state.sent_packets += 1
                state.sent_frames += min(BLOCK_FRAMES, frames - seq * BLOCK_FRAMES)
                progress = True
            if not progress:
                if service is not None:
                    service()
                    wake = min(wake, time.monotonic_ns() + SERVICE_INTERVAL_NS)
                poll = select.poll()
                poll.register(sock, select.POLLIN)
                if waiting_for_pipe:
                    poll.register(input_fd, select.POLLIN)
                try:
                    poll.poll(max(0, wake - time.monotonic_ns() + 999_999) // 1_000_000)
                except InterruptedError:
                    continue
    finally:
        sock.settimeout(previous)
