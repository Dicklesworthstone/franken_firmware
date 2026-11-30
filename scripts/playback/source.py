"""Inspect the finite source formats supported by the loopback group sender.

The declared presentation horizon goes to the receivers before playback. The
sender's published count and each receiver's actual PCM count must still match.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
import stat
import struct
import zlib


MAX_SOURCE_BYTES = 32 * 1024 * 1024  # ContainerDecoder's default cap.
MAX_FRAMES = 1_000_000  # FiniteCapture in source_runtime_cli.
_BITRATES_KBPS = (0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320)
_REVERSE_BITS = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


@dataclass(frozen=True)
class SourceInfo:
    codec: str
    frames: int  # Canonical 48 kHz stereo frames, including any bridge tail.
    sha256: str
    size: int
    rate: int
    channels: int
    native_frames: int


def _ogg_crc(page: bytes) -> int:
    # Ogg uses the non-reflected CRC-32 polynomial, all-zero initial and
    # final values. Reflect octets to use zlib's fast reflected CRC.
    reflected = zlib.crc32(page.translate(_REVERSE_BITS), 0xffffffff) ^ 0xffffffff
    return int.from_bytes(reflected.to_bytes(4, "little").translate(_REVERSE_BITS), "big")


def _ogg(data):
    pos = sequence = packets = 0
    last_granule = 0
    continued = False
    serial = rate = channels = max_block = None
    while pos < len(data):
        if len(data) - pos < 27 or data[pos:pos + 5] != b"OggS\x00":
            raise ValueError("incomplete or invalid Ogg page")
        flags, granule, here, number, crc, segments = struct.unpack_from("<BqIIIB", data, pos + 5)
        laces = data[pos + 27:pos + 27 + segments]
        body = pos + 27 + segments
        end = body + sum(laces)
        if len(laces) != segments or end > len(data):
            raise ValueError("truncated Ogg segment data")
        if ((flags & ~7) or number != sequence or bool(flags & 1) != continued
                or bool(flags & 2) != (sequence == 0) or (sequence and here != serial)):
            raise ValueError("only one complete, sequenced Ogg logical stream is supported")
        if _ogg_crc(data[pos:pos + 22] + bytes(4) + data[pos + 26:end]) != crc:
            raise ValueError("Ogg checksum mismatch")
        if sequence == 0:
            ident = data[body:end]
            if (flags != 2 or granule != 0 or laces != b"\x1e"
                    or ident[:11] != b"\x01vorbis\0\0\0\0" or ident[29] != 1
                    or not 6 <= (ident[28] & 15) <= (ident[28] >> 4) <= 13):
                raise ValueError("invalid Vorbis identification header")
            channels, rate = struct.unpack_from("<BI", ident, 11)
            serial = here
            max_block = 1 << (ident[28] >> 4)
        start_packets = packets
        for size in laces:
            if not continued:
                if packets < 3:
                    if data[body:body + min(7, size)] != (bytes([2 * packets + 1]) + b"vorbis"):
                        raise ValueError("invalid Vorbis header sequence")
                elif not size or data[body] & 1:
                    raise ValueError("invalid Vorbis audio packet")
            continued = size == 255
            packets += not continued
            body += size
        if granule < -1 or (granule >= 0 and granule < last_granule):
            raise ValueError("invalid Vorbis granule sequence")
        if (packets == start_packets) != (granule == -1) or (packets <= 3 and granule > 0):
            raise ValueError("Vorbis granule disagrees with completed packets")
        # The first audio packet primes the overlap. Subsequent packet
        # transitions contribute at most half the largest transform block.
        # This excludes impossible lengths and unsupported offset streams.
        audio_transitions = max(0, packets - 4) - max(0, start_packets - 4)
        if granule - last_granule > audio_transitions * (max_block // 2):
            raise ValueError("Vorbis granule exceeds packet overlap bound")
        if granule >= 0:
            last_granule = granule
        if flags & 4:
            if end != len(data) or continued or granule <= 0 or packets < 5:
                raise ValueError("expected one complete nonempty Vorbis stream")
            return rate, channels, granule
        pos = end
        sequence += 1
    raise ValueError("missing Ogg end-of-stream page")


def _mp3_tag(frame, channels):
    # CRC-protected first frames are outside the profile; the offset below
    # follows an MPEG-1 header and its mono or stereo side information.
    at = 4 + (17 if channels == 1 else 32)
    if any(frame[4:at]) or frame[at:at + 4] not in (b"Info", b"Xing"):
        raise ValueError("MP3 needs an initial Xing/Info frame with gapless length")
    if len(frame) < at + 12:
        raise ValueError("short Xing header")
    flags, frames = struct.unpack_from(">II", frame, at + 4)
    if flags & ~15 or not flags & 1 or not frames:
        raise ValueError("invalid Xing flags or frame count")
    at += 12
    byte_count = None
    if flags & 2:
        if at + 4 > len(frame):
            raise ValueError("short Xing byte count")
        byte_count = int.from_bytes(frame[at:at + 4], "big")
        at += 4
    at += 100 * bool(flags & 4) + 4 * bool(flags & 8)
    encoder = frame[at:at + 4]
    if len(frame) < at + 24 or encoder not in (b"LAME", b"Lavf", b"Lavc"):
        raise ValueError("missing supported MP3 gapless fields")
    if encoder == b"LAME" and len(frame) >= at + 36:
        expected_crc = int.from_bytes(frame[at + 34:at + 36], "big")
        if expected_crc:
            # Symphonia ignores the entire extension if the nonzero LAME
            # CRC is wrong. Its untrimmed horizon would then differ.
            crc = 0
            for byte in frame[:at + 34]:
                crc ^= byte
                for _ in range(8):
                    crc = (crc >> 1) ^ (0xa001 if crc & 1 else 0)
            if crc != expected_crc:
                raise ValueError("MP3 gapless tag checksum mismatch")
    trim = int.from_bytes(frame[at + 21:at + 24], "big")
    delay, padding = trim >> 12, trim & 4095
    # The MPEG synthesis filter adds 529 leading frames. Symphonia adds
    # these to the front trim and subtracts them from the encoded padding
    # with saturation (including encoders declaring less than 529).
    return frames, byte_count, delay + max(529, padding)


def _mp3(data):
    start = 0
    if data.startswith(b"ID3"):
        if (len(data) < 10 or data[3] not in (2, 3, 4) or data[4] == 255
                or data[5] & 0x1f or any(b & 128 for b in data[6:10])):
            raise ValueError("unsupported ID3 header")
        for byte in data[6:10]:
            start = (start << 7) | byte
        start += 10
    pos, count = start, 0
    tag = rate = channels = None
    while pos < len(data):
        if len(data) - pos == 128 and data[pos:pos + 3] == b"TAG":
            break
        header = int.from_bytes(data[pos:pos + 4], "big")
        if header >> 17 != 0x7ffd:
            raise ValueError("expected a complete MPEG-1 Layer III stream")
        br, sr = (header >> 12) & 15, (header >> 10) & 3
        if not 1 <= br <= 14 or sr > 1:
            raise ValueError("unsupported MP3 bitrate or sample rate")
        hz, nch = (44100, 48000)[sr], (1 if (header >> 6) & 3 == 3 else 2)
        length = 144000 * _BITRATES_KBPS[br] // hz + ((header >> 9) & 1)
        if pos + length > len(data):
            raise ValueError("truncated MP3 frame")
        if count == 0:
            if not header & (1 << 16):
                raise ValueError("unsupported CRC-protected Xing frame")
            tag = _mp3_tag(data[pos:pos + length], nch)
            rate, channels = hz, nch
        elif (hz, nch) != (rate, channels):
            raise ValueError("MP3 changes format")
        else:
            # Symphonia discards embedded metadata frames; counting one as
            # another 1152 samples would lengthen the presentation horizon.
            side = pos + (4 if header & (1 << 16) else 6)
            xing = pos + 4 + (17 if nch == 1 else 32)
            vbri = pos + 36
            if ((data[xing:xing + 4] in (b"Xing", b"Info") and not any(data[side:xing]))
                    or (data[vbri:vbri + 4] == b"VBRI" and not any(data[side:vbri]))):
                raise ValueError("embedded MP3 stream header")
        count += 1
        pos += length
    if tag is None:
        raise ValueError("missing MP3 stream")
    declared, size, trim = tag
    if count - 1 != declared or (size is not None and pos - start != size):
        raise ValueError("Xing count disagrees with physical MP3 stream")
    return rate, channels, declared * 1152 - trim


def inspect_source(path) -> SourceInfo:
    """Read the bounded regular input once; infer type from its contents."""
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as file:
            before = os.fstat(file.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_SOURCE_BYTES:
                raise ValueError("expected a finite regular container of 1 byte to 32 MiB")
            data = file.read(before.st_size + 1)
            after = os.fstat(file.fileno())
    except OSError as exc:
        raise ValueError("source file unavailable") from exc
    if (len(data) != before.st_size or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns or after.st_ctime_ns != before.st_ctime_ns):
        raise ValueError("source changed during inspection")
    codec, inspect = ("ogg-vorbis", _ogg) if data.startswith(b"OggS") else ("mp3", _mp3)
    rate, channels, native = inspect(data)
    if channels not in (1, 2) or rate not in (44100, 48000) or native <= 0:
        raise ValueError("expected positive mono/stereo audio at 44.1 or 48 kHz")
    # franken-codec RateBridge::flush pushes 64 zero input frames; the direct
    # 48 kHz path has no filter tail. Count the same 160/147 output phase.
    frames = native if rate == 48000 else ((native + 64) * 160 + 146) // 147
    if frames > MAX_FRAMES:
        raise ValueError("source exceeds the 1,000,000-frame group playback horizon")
    return SourceInfo(codec, frames, hashlib.sha256(data).hexdigest(), len(data), rate, channels, native)
