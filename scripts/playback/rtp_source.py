"""Read a finite, clear stereo L16 RTP stream from an offline rtpdump 1.0 file."""
from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import struct
import wave

from pcm import FRAME_BYTES, MAX_FRAMES
from wave_source import WaveClip


MAX_DUMP_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 16_384  # Less than half a 16-bit sequence cycle.
REORDER_WINDOW = 16
MAX_CLOCK_REPORTS = 128
NTP_SCALE = 1 << 32
NTP_WRAP = 1 << 64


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


def _sender_reports(record, reports):
    """Read sender timing pairs. Other compound members are length-delimited and skipped."""
    offset = 0
    members = 0
    while offset < len(record):
        members += 1
        if members > 64:
            raise ValueError("excessive RTCP compound members")
        if offset + 4 > len(record):
            raise ValueError("truncated RTCP header")
        flags, kind, words = struct.unpack_from(">BBH", record, offset)
        end = offset + 4 * (words + 1)
        if flags >> 6 != 2 or not 192 <= kind <= 223 or end > len(record):
            raise ValueError("invalid RTCP compound member")
        payload_end = end
        if flags & 32:
            padding = record[end - 1]
            if end != len(record) or not padding or padding % 4 or padding > end - offset - 4:
                raise ValueError("invalid RTCP compound padding")
            payload_end -= padding
        if kind == 200:
            if payload_end - offset != 28 + (flags & 31) * 24:
                raise ValueError("invalid RTCP sender report length")
            if len(reports) == MAX_CLOCK_REPORTS:
                raise ValueError("excessive RTCP sender reports")
            source, ntp, stamp = struct.unpack_from(">IQI", record, offset + 4)
            reports.append((source, ntp, stamp))
        offset = end


def _clock_mapping(reports, ssrc, first_stamp, rate, frames):
    """Map source sample zero to the sender clock, separately from the new render anchor."""
    by_frame = {}
    for source, ntp, stamp in reports:
        if source != ssrc:
            continue
        # An all-zero NTP field explicitly means the sender has no timestamp.
        if not ntp:
            continue
        frame = ((stamp - first_stamp + (1 << 31)) % (1 << 32)) - (1 << 31)
        if not -60 * rate <= frame <= frames + 60 * rate:
            raise ValueError("RTCP timing outside finite replay horizon")
        if frame in by_frame and by_frame[frame] != ntp:
            raise ValueError("conflicting RTCP sender clock anchors")
        by_frame[frame] = ntp
    if not by_frame:
        return None
    positions = sorted(by_frame)
    first, last = positions[0], positions[-1]
    previous = first
    for frame in positions[1:]:
        ticks = (by_frame[frame] - by_frame[previous]) % NTP_WRAP
        nominal = (frame - previous) * NTP_SCALE
        # A reset/reversed clock is not a basis to extrapolate a presentation
        # time. Include one fixed-point tick of sender timestamp quantization.
        if abs(ticks * rate - nominal) > nominal // 100 + rate:
            raise ValueError("discontinuous RTCP sender clock")
        previous = frame
    # Use adjacent reports around frame zero when available. At the edges,
    # extrapolate only from the nearest observed segment.
    left = max((index for index, frame in enumerate(positions) if frame <= 0), default=0)
    left = min(left, max(0, len(positions) - 2))
    reference = positions[left]
    end = positions[min(left + 1, len(positions) - 1)]
    ticks = NTP_SCALE if reference == end else (by_frame[end] - by_frame[reference]) % NTP_WRAP
    samples = rate if reference == end else end - reference
    elapsed = (2 * reference * ticks + samples) // (2 * samples)
    sample_zero = (by_frame[reference] - elapsed) % NTP_WRAP
    return {"basis": "single_report_nominal_rate" if first == last else "observed_sender_rate",
            "unique_anchors": len(by_frame), "reference_frame": reference,
            "reference_ntp64": f"{by_frame[reference]:016x}",
            "first_frame_ntp64": f"{sample_zero:016x}",
            "span_frames": end - reference,
            "span_ntp_ticks": str(ticks) if reference != end else "0"}


def read_l16(path, *, rate, payload_type, checkpoint=None):
    """Validate the complete finite timeline before any renderer starts."""
    if type(rate) is not int or rate not in (44_100, 48_000):
        raise ValueError("select a 44100 or 48000 Hz stereo L16 capture")
    if type(payload_type) is not int or not (
            96 <= payload_type <= 127 or (rate == 44_100 and payload_type == 10)):
        raise ValueError("invalid RTP payload type for the stereo L16 clock rate")
    data = _snapshot(path)
    line = data.find(b"\n", 0, 256)
    if (line < 0 or not re.fullmatch(rb"#!rtpplay1\.0 [!-~]+/[0-9]{1,5}\r?", data[:line])
            or len(data) < line + 1 + 16):
        raise ValueError("invalid rtpdump 1.0 file header")
    offset = line + 1 + 16
    view = memoryview(data)
    packets = {}
    reports = []
    origin = ssrc = None
    highest = count = duplicates = reordered = frames = 0
    while offset < len(data):
        if checkpoint:
            checkpoint()
        if len(data) - offset < 8 or count == MAX_PACKETS:
            raise ValueError("truncated record or excessive rtpdump packet count")
        length, plen, _arrival_ms = struct.unpack_from(">HHI", data, offset)
        if length <= 8 or length > len(data) - offset or (plen and length != plen + 8):
            raise ValueError("expected a complete RTP or RTCP record")
        packet = view[offset + 8:offset + length]
        offset += length
        count += 1
        if plen == 0:
            _sender_reports(packet, reports)
            continue
        seq, stamp, source, payload = _audio(packet, payload_type)
        if origin is None:
            origin, ssrc = seq, source
        if source != ssrc:
            raise ValueError("RTP source changed within capture")
        index = ((seq - origin + 32768) & 65535) - 32768
        if index < highest - REORDER_WINDOW:
            raise ValueError("RTP packet outside reorder window")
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
    mapping = _clock_mapping(reports, ssrc, first_stamp, rate, frames)
    if mapping is not None:
        clock["sender_clock"] = mapping
    return WaveClip(bytes(little), 0, frames), clock


def stage_rate_conversion(path, clip, rate):
    """Create the supervised converter's private input from the already admitted samples."""
    with io.BytesIO() as image:
        with wave.open(image, "wb") as writer:
            writer.setparams((2, 2, rate, 0, "NONE", ""))
            writer.writeframesraw(clip.pcm)
            # Give the resampling filter right-side context even for one-frame
            # captures. The output horizon includes only the original duration.
            writer.writeframesraw(bytes(64 * FRAME_BYTES))
        with image.getbuffer() as data, path.open("xb") as output:
            output.write(data)
            return hashlib.sha256(data).hexdigest()
