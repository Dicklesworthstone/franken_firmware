"""Read a finite, clear stereo L16 RTP stream from an offline rtpdump 1.0 file."""
from __future__ import annotations

from copy import deepcopy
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
CONVERSION_PADDING_FRAMES = 64
METADATA_SCHEMA = "ffw.host-rtp-source.v1"
NTP_SCALE = 1 << 32
NTP_WRAP = 1 << 64


def _snapshot(path, checkpoint=None):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_DUMP_BYTES:
            raise ValueError("expected a bounded regular rtpdump file")
        data = bytearray()
        while len(data) < before.st_size:
            if checkpoint:
                checkpoint()
            block = source.read(min(64 * 1024, before.st_size - len(data)))
            if not block:
                raise ValueError("rtpdump changed during capture admission")
            data.extend(block)
        after = os.fstat(source.fileno())
        if (before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise ValueError("rtpdump changed during capture admission")
        if checkpoint:
            checkpoint()
        return bytes(data)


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
    data = _snapshot(path, checkpoint)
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
        if checkpoint:
            checkpoint()
        _, stamp, payload = packets[index]
        if stamp != (first_stamp + len(big) // FRAME_BYTES) & 0xffffffff:
            raise ValueError("RTP timestamp discontinuity")
        big.extend(payload)
    little = bytearray(len(big))
    little[0::2], little[1::2] = big[1::2], big[0::2]
    clock = {"clock_rate_hz": rate, "first_timestamp": first_stamp, "source_frames": frames,
             "first_sequence": (origin + first) & 65535, "unique_packets": len(packets),
             "reordered_packets": reordered, "duplicate_packets": duplicates,
             "payload_type": payload_type, "capture_bytes": len(data),
             "capture_sha256": hashlib.sha256(data).hexdigest()}
    mapping = _clock_mapping(reports, ssrc, first_stamp, rate, frames)
    if mapping is not None:
        clock["sender_clock"] = mapping
    return WaveClip(bytes(little), 0, frames), clock


def stage_rate_conversion(path, clip, rate, *, checkpoint=None):
    """Create the supervised converter's private input from the already admitted samples."""
    with io.BytesIO() as image:
        with wave.open(image, "wb") as writer:
            writer.setparams((2, 2, rate, 0, "NONE", ""))
            writer.writeframesraw(clip.pcm)
            # Give the resampling filter right-side context even for one-frame
            # captures. The output horizon includes only the original duration.
            writer.writeframesraw(bytes(CONVERSION_PADDING_FRAMES * FRAME_BYTES))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with image.getbuffer() as data, os.fdopen(os.open(path, flags, 0o600), "wb", buffering=0) as output:
            position = 0
            while position < len(data):
                if checkpoint:
                    checkpoint()
                written = output.write(data[position:position + 64 * 1024])
                if not written:
                    raise ValueError("conversion input write failed")
                position += written
            os.fchmod(output.fileno(), 0o400)
            os.fsync(output.fileno())
            if checkpoint:
                checkpoint()
            return hashlib.sha256(data).hexdigest()


def validate_rtp_metadata(value):
    """Validate a bounded, path-free source receipt without reading media.

    Both the background-worker protocol and durable session state consume this
    shape. Sender NTP is retained as source provenance; it does not authorize a
    local renderer deadline. The new playback owner chooses that independently.
    """
    def integer(number, low, high):
        return type(number) is int and low <= number <= high

    def hex_string(text, length):
        return type(text) is str and len(text) == length and re.fullmatch(r"[0-9a-f]+", text) is not None

    fields = {"schema", "capture_sha256", "capture_bytes", "native_pcm_sha256", "canonical_pcm_sha256",
              "clock_rate_hz", "canonical_rate_hz", "source_frames", "canonical_frames",
              "first_timestamp", "first_sequence", "unique_packets", "reordered_packets",
              "duplicate_packets", "payload_type"}
    if (type(value) is not dict or not fields <= value.keys()
            or value.keys() - fields - {"sender_clock", "conversion"}
            or value["schema"] != METADATA_SCHEMA
            or not integer(value["clock_rate_hz"], 44_100, 48_000)
            or value["clock_rate_hz"] not in {44_100, 48_000}
            or not integer(value["canonical_rate_hz"], 48_000, 48_000)
            or not integer(value["source_frames"], 1, MAX_FRAMES)
            or not integer(value["canonical_frames"], 1, MAX_FRAMES)
            or not integer(value["payload_type"], 0, 127)
            or not integer(value["capture_bytes"], 1, MAX_DUMP_BYTES)
            or not integer(value["first_timestamp"], 0, (1 << 32) - 1)
            or not integer(value["first_sequence"], 0, (1 << 16) - 1)
            or not integer(value["unique_packets"], 1, MAX_PACKETS)
            or not integer(value["duplicate_packets"], 0, MAX_PACKETS)
            or not integer(value["reordered_packets"], 0, MAX_PACKETS)
            or not all(hex_string(value[key], 64) for key in (
                "capture_sha256", "native_pcm_sha256", "canonical_pcm_sha256"))):
        raise ValueError("invalid RTP source metadata")
    rate, source_frames, frames = value["clock_rate_hz"], value["source_frames"], value["canonical_frames"]
    if (not (96 <= value["payload_type"] <= 127 or rate == 44_100 and value["payload_type"] == 10)
            or frames != (source_frames * 48_000 + rate - 1) // rate
            or value["unique_packets"] > source_frames
            or value["unique_packets"] + value["duplicate_packets"] > MAX_PACKETS
            or value["reordered_packets"] >= value["unique_packets"]
            or value["capture_bytes"] < len(b"#!rtpplay1.0 a/0\n") + 16
               + 20 * value["unique_packets"] + FRAME_BYTES * source_frames
               + 24 * value["duplicate_packets"]):
        raise ValueError("inconsistent RTP source metadata")

    if "sender_clock" in value:
        clock = value["sender_clock"]
        if (type(clock) is not dict or set(clock) != {
                "basis", "unique_anchors", "reference_frame", "reference_ntp64",
                "first_frame_ntp64", "span_frames", "span_ntp_ticks"}
                or type(clock["basis"]) is not str
                or not integer(clock["unique_anchors"], 1, MAX_CLOCK_REPORTS)
                or not integer(clock["reference_frame"], -60 * rate, source_frames + 60 * rate)
                or not integer(clock["span_frames"], 0, source_frames + 120 * rate)
                or not all(hex_string(clock[key], 16) for key in ("reference_ntp64", "first_frame_ntp64"))
                or type(clock["span_ntp_ticks"]) is not str
                or re.fullmatch(r"0|[1-9][0-9]{0,19}", clock["span_ntp_ticks"]) is None):
            raise ValueError("invalid RTP sender clock metadata")
        reference, reference_ntp = clock["reference_frame"], int(clock["reference_ntp64"], 16)
        span, ticks = clock["span_frames"], int(clock["span_ntp_ticks"])
        if reference_ntp == 0 or ticks >= NTP_WRAP:
            raise ValueError("invalid RTP sender clock metadata")
        if clock["unique_anchors"] == 1:
            if clock["basis"] != "single_report_nominal_rate" or span != 0 or ticks != 0:
                raise ValueError("inconsistent RTP sender clock metadata")
            ticks, samples = NTP_SCALE, rate
        else:
            nominal = span * NTP_SCALE
            if (clock["basis"] != "observed_sender_rate" or span == 0
                    or reference + span > source_frames + 60 * rate
                    or abs(ticks * rate - nominal) > nominal // 100 + rate):
                raise ValueError("inconsistent RTP sender clock metadata")
            samples = span
        elapsed = (2 * reference * ticks + samples) // (2 * samples)
        if int(clock["first_frame_ntp64"], 16) != (reference_ntp - elapsed) % NTP_WRAP:
            raise ValueError("inconsistent RTP sender clock projection")

    if rate == 48_000:
        if "conversion" in value or value["native_pcm_sha256"] != value["canonical_pcm_sha256"]:
            raise ValueError("unexpected RTP rate conversion")
    else:
        conversion = value.get("conversion")
        if (type(conversion) is not dict or set(conversion) != {"input_sha256", "padding_frames", "decoder"}
                or not hex_string(conversion["input_sha256"], 64)
                or not integer(conversion["padding_frames"], CONVERSION_PADDING_FRAMES, CONVERSION_PADDING_FRAMES)):
            raise ValueError("invalid RTP rate conversion metadata")
        decoder = conversion["decoder"]
        literals = {"placement": "host_external", "decoder": "ffmpeg", "demuxer": "wav",
                    "codec": "pcm-s16le", "rate_hz": 48_000, "channels": 2,
                    "start_frame": 0, "frames": frames, "bytes_read": frames * FRAME_BYTES,
                    "returncode": 0, "complete": True}
        if (type(decoder) is not dict or set(decoder) != set(literals) | {"stderr_bytes"}
                or any(type(decoder[key]) is not type(wanted) or decoder[key] != wanted
                       for key, wanted in literals.items())
                or not integer(decoder["stderr_bytes"], 0, 64 * 1024)):
            raise ValueError("unconfirmed RTP rate conversion")
    return deepcopy(value)
