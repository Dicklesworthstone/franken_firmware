"""Read a finite, clear stereo L16 RTP stream from an offline rtpdump 1.0 file."""
from __future__ import annotations

import os
import re
import stat
import struct

from pcm import FRAME_BYTES, MAX_FRAMES
from wave_source import WaveClip


MAX_DUMP_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 16_384  # Less than half a 16-bit sequence cycle.
REORDER_WINDOW = 16


def _snapshot(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_DUMP_BYTES:
            raise ValueError("expected a bounded regular rtpdump file")
        data = source.read(before.st_size + 1)
        after = os.fstat(source.fileno())
        if (len(data) != before.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("rtpdump changed during capture admission")
        return data


def _audio(packet, payload_type):
    if len(packet) < 12:
        raise ValueError("truncated RTP header")
    flags, kind, sequence, timestamp, ssrc = struct.unpack_from(">BBHII", packet)
    if flags >> 6 != 2 or kind & 127 != payload_type:
        raise ValueError("unexpected RTP version or payload type")
    start = 12 + 4 * (flags & 15)
    if flags & 16:
        if start + 4 > len(packet):
            raise ValueError("truncated RTP extension header")
        words = struct.unpack_from(">H", packet, start + 2)[0]
        start += 4 + 4 * words
    end = len(packet)
    if flags & 32:
        padding = packet[-1]
        if padding == 0:
            raise ValueError("invalid RTP padding")
        end -= padding
    if end <= start or (end - start) % FRAME_BYTES:
        raise ValueError("invalid RTP stereo L16 payload length")
    return sequence, timestamp, ssrc, packet[start:end]


def read_l16(path, *, rate, payload_type, checkpoint=None):
    """Validate the complete finite timeline before any renderer starts."""
    if type(rate) is not int or rate != 48_000:
        raise ValueError("select a 48000 Hz stereo L16 capture")
    if type(payload_type) is not int or not 96 <= payload_type <= 127:
        raise ValueError("48 kHz L16 requires a negotiated dynamic RTP payload type")
    data = _snapshot(path)
    line = data.find(b"\n", 0, 256)
    if (line < 0 or not re.fullmatch(rb"#!rtpplay1\.0 [!-~]+/[0-9]{1,5}\r?", data[:line])
            or len(data) < line + 1 + 16):
        raise ValueError("invalid rtpdump 1.0 file header")
    offset = line + 1 + 16
    view = memoryview(data)
    packets = {}
    origin = ssrc = None
    highest = count = duplicates = reordered = frames = 0
    while offset < len(data):
        if checkpoint:
            checkpoint()
        if len(data) - offset < 8 or count == MAX_PACKETS:
            raise ValueError("truncated record or excessive rtpdump packet count")
        length, plen, _arrival_ms = struct.unpack_from(">HHI", data, offset)
        if plen == 0 or length != plen + 8 or length > len(data) - offset:
            raise ValueError("expected a complete RTP data record")
        packet = view[offset + 8:offset + length]
        offset += length
        seq, stamp, source, payload = _audio(packet, payload_type)
        if origin is None:
            origin, ssrc = seq, source
        if source != ssrc:
            raise ValueError("RTP source changed within capture")
        index = ((seq - origin + 32768) & 65535) - 32768
        if index < highest - REORDER_WINDOW:
            raise ValueError("RTP packet outside reorder window")
        count += 1
        if index in packets:
            if packets[index][0] != packet:
                raise ValueError("conflicting duplicate RTP sequence")
            duplicates += 1
            continue
        reordered += int(index < highest)
        highest = max(highest, index)
        frames += len(payload) // FRAME_BYTES
        if frames > MAX_FRAMES:
            raise ValueError("RTP capture exceeds finite frame limit")
        packets[index] = (packet, stamp, payload)

    if not packets or highest - min(packets) + 1 != len(packets):
        raise ValueError("empty or discontinuous RTP sequence")
    first = min(packets)
    first_stamp = packets[first][1]
    big = bytearray()
    for index in range(first, highest + 1):
        _, stamp, payload = packets[index]
        if stamp != (first_stamp + len(big) // FRAME_BYTES) & 0xffffffff:
            raise ValueError("RTP timestamp discontinuity")
        big.extend(payload)
    little = bytearray(len(big))
    little[0::2], little[1::2] = big[1::2], big[0::2]
    clock = {"clock_rate_hz": rate, "first_timestamp": first_stamp, "source_frames": frames,
             "first_sequence": (origin + first) & 65535, "unique_packets": len(packets),
             "reordered_packets": reordered, "duplicate_packets": duplicates,
             "payload_type": payload_type}
    return WaveClip(bytes(little), 0, frames), clock
