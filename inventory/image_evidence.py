#!/usr/bin/env python3
"""Build one E01 image-evidence registry record from an extracted image (bead ffw-xdi).  Offline.

    python3 inventory/image_evidence.py --image PATH --internal-model-id 16 --build 57.23-74170 \\
        --image-name anacapad --provenance-source "..." --provenance-basis "..." \\
        [--join-model S5 --join-basis owner-attested --revision 1.16.4.1-1.0] \\
        [--expect-sha256 HEX] [--expect-isa powerpc] --out .local-real/ev.local.json

What it measures, from the image bytes: the SHA-256, and ISA / endianness / word size (and the ABI
only where the ELF header states it) through ``identity.normalize_elf_header``. Explicit ARM
executable float flags, MIPS ABI-flags sections/segments and GNU file attributes for MIPS or
PowerPC supply the floating-point ABI. An absent or unspecified float ABI stays unknown.
It never infers a SoC or a PowerPC ABI.

What it will NOT do: decide which product an image belongs to.  The ``modelNumber`` join is an
explicit operator assertion (``--join-model`` with ``--join-basis image-verified|owner-attested`` and
at least one ``--revision``), recorded as such.  Without it the record is written ``unmapped``.  A
record that asserts a join may only be written to a git-ignored location (``.local-real/`` or a
``*.local.*`` name), so an attestation is never published by accident.  The image is only read.

Exit codes: 0 ok, 2 usage/input error, 5 output refused.  Messages never echo image content.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
import struct
import sys
from pathlib import Path

MAX_IMAGE_BYTES = 512 * 1024 * 1024
CHUNK = 1024 * 1024
MAX_ELF_TABLE_ENTRIES = 65536
MAX_MIPS_ABI_RECORDS = 16
MIPS_ABIFLAGS_SIZE = 24
SHT_MIPS_ABIFLAGS = 0x7000002A
PT_MIPS_ABIFLAGS = 0x70000003
SHT_GNU_ATTRIBUTES = 0x6FFFFFF5
MAX_GNU_ATTRIBUTE_SECTIONS = 16
MAX_GNU_ATTRIBUTE_BYTES = 64 * 1024
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,63}$")


class ToolError(Exception):
    def __init__(self, code, message, exit_code=2):
        super().__init__(message)
        self.code, self.message, self.exit_code = code, message, exit_code


def _reconcile():
    path = Path(__file__).resolve().with_name("reconcile.py")
    if not path.is_file():
        raise ToolError("shared_module_missing", "reconcile.py is required beside this tool")
    spec = importlib.util.spec_from_file_location("ffw_shared_reconcile", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ffw_shared_reconcile"] = mod
    spec.loader.exec_module(mod)
    return mod


def _file_identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode, st.st_nlink)


def _read_image(path: Path, inspect=None):
    """Hash and inspect one open regular file, with bounded reads and change detection.

    Nonblocking open makes a named pipe an immediate refusal, not an unbounded wait.
    Parsing uses the same descriptor as hashing, so replacing the pathname cannot
    splice one file's ABI into another file's digest.
    """
    h, head, total = hashlib.sha256(), b"", 0
    try:
        named = os.stat(path, follow_symlinks=False)
        if not stat.S_ISREG(named.st_mode):
            raise ToolError("image_not_regular", "image must be a regular file, not a symlink or special file")
        flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as fh:
            before = os.fstat(fh.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise ToolError("image_not_regular", "image must be a regular file")
            if _file_identity(named) != _file_identity(before):
                raise ToolError("image_changed", "image changed while it was being opened")
            if before.st_size > MAX_IMAGE_BYTES:
                raise ToolError("image_too_large", f"image exceeds {MAX_IMAGE_BYTES} bytes")
            while True:
                chunk = fh.read(CHUNK)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_IMAGE_BYTES:
                    raise ToolError("image_too_large", f"image exceeds {MAX_IMAGE_BYTES} bytes")
                if len(head) < 64:
                    head += chunk[: 64 - len(head)]
                h.update(chunk)
            if total != before.st_size:
                raise ToolError("image_changed", "image changed while it was being measured")
            measured = inspect(fh, head, total, h.hexdigest()) if inspect else None
            try:
                named_after = os.stat(path, follow_symlinks=False)
            except OSError:
                raise ToolError("image_changed", "image pathname changed while it was being measured") from None
            if (_file_identity(before) != _file_identity(os.fstat(fh.fileno()))
                    or _file_identity(before) != _file_identity(named_after)):
                raise ToolError("image_changed", "image changed while it was being measured")
    except OSError as e:
        raise ToolError("image_unreadable", f"image cannot be read ({type(e).__name__})")
    return h.hexdigest(), head, measured


def digest_and_header(path: Path):
    """-> (sha256 hex, first 64 bytes). Bounded streaming read of a regular file."""
    digest, header, _ = _read_image(path)
    return digest, header


def _read_at(fh, size, offset, length):
    if offset < 0 or length < 0 or offset > size or length > size - offset:
        raise ToolError("elf_layout_rejected", "ELF metadata extends outside the image")
    fh.seek(offset)
    data = fh.read(length)
    if len(data) != length:
        raise ToolError("image_changed", "image changed while its ELF metadata was read")
    return data


def _read_table(fh, size, offset, count, entry_size, expected_size, header_size):
    if count > MAX_ELF_TABLE_ENTRIES:
        raise ToolError("elf_table_too_large", "ELF metadata table exceeds the entry limit")
    if count == 0:
        if offset != 0:
            raise ToolError("elf_layout_rejected", "empty ELF metadata table has a nonzero offset")
        return b""
    if entry_size != expected_size or offset < header_size:
        raise ToolError("elf_layout_rejected", "ELF metadata table has an invalid location or entry size")
    return _read_at(fh, size, offset, count * entry_size)


def _elf_tables(fh, header, size, end, fields):
    """Read bounded metadata tables, including ELF's section-zero escapes."""
    cls = header[4]
    _, _, _, _, phoff, shoff, _, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = fields
    phfmt = end + ("IIIIIIII" if cls == 1 else "IIQQQQQQ")
    shfmt = end + ("IIIIIIIIII" if cls == 1 else "IIQQQQIIQQ")
    phsize, shsize = struct.calcsize(phfmt), struct.calcsize(shfmt)
    if shnum >= 0xFF00 or 0xFF00 <= shstrndx < 0xFFFF:
        raise ToolError("elf_layout_rejected", "ELF reserved section indices require extended encoding")
    if shoff:
        if shentsize != shsize or shoff < ehsize:
            raise ToolError("elf_layout_rejected", "ELF section table has an invalid location or entry size")
        first = struct.unpack(shfmt, _read_at(fh, size, shoff, shsize))
        if first[1] != 0:
            raise ToolError("elf_layout_rejected", "ELF section zero is not SHT_NULL")
        if shnum == 0:
            shnum = first[5]  # Extended section count lives in sh_size of section zero.
        if shstrndx == 0xFFFF:
            shstrndx = first[6]
        if phnum == 0xFFFF:
            phnum = first[7]
        if shnum == 0 or shstrndx >= shnum:
            raise ToolError("elf_layout_rejected", "ELF section count or string-table index is invalid")
    elif shnum or shstrndx or phnum == 0xFFFF:
        raise ToolError("elf_layout_rejected", "ELF extended metadata requires a section table")
    sections = _read_table(fh, size, shoff, shnum, shentsize, shsize, ehsize)
    programs = _read_table(fh, size, phoff, phnum, phentsize, phsize, ehsize)
    if sections and programs and max(shoff, phoff) < min(shoff + len(sections), phoff + len(programs)):
        raise ToolError("elf_layout_rejected", "ELF section and program tables overlap")
    if shstrndx and struct.unpack_from(shfmt, sections, shstrndx * shsize)[1] != 3:
        raise ToolError("elf_layout_rejected", "ELF section-name table does not have string-table type")
    return sections, programs, shfmt, phfmt


def _attribute_parser():
    """Load the bounded object-attributes reader only when the image needs it."""
    path = Path(__file__).resolve().with_name("elf_attributes.py")
    if not path.is_file():
        raise ToolError("shared_module_missing", "elf_attributes.py is required beside this tool")
    spec = importlib.util.spec_from_file_location("ffw_image_elf_attributes", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ffw_image_elf_attributes"] = mod
    spec.loader.exec_module(mod)
    return mod


def _gnu_float_abi(fh, header, size, end, fields, tables):
    """Read typed GNU sections individually; one span cannot borrow from another."""
    sections, programs, shfmt, _ = tables
    shsize = struct.calcsize(shfmt)
    phoff, shoff, ehsize = fields[4], fields[5], fields[7]
    parser, floating, raw_tag = None, None, None
    count = total = 0
    for off in range(shsize, len(sections), shsize):
        sh = struct.unpack_from(shfmt, sections, off)
        if sh[1] != SHT_GNU_ATTRIBUTES:
            continue
        count += 1
        offset, length = sh[4:6]
        total += length
        if count > MAX_GNU_ATTRIBUTE_SECTIONS or total > MAX_GNU_ATTRIBUTE_BYTES:
            raise ToolError("elf_attribute_too_large", "GNU attribute sections exceed the metadata budget")
        if sh[2] & 0x800 or sh[9] != 0:
            raise ToolError("elf_attribute_unsupported", "GNU attribute section has unsupported encoding")
        if offset < ehsize or any(
            table and max(offset, start) < min(offset + length, start + len(table))
            for start, table in ((phoff, programs), (shoff, sections))
        ):
            raise ToolError("elf_attribute_malformed", "GNU attributes overlap an ELF header or metadata table")
        data = _read_at(fh, size, offset, length)
        if parser is None:
            parser = _attribute_parser()
        try:
            value, tag = parser.gnu_float_abi(data, "little" if end == "<" else "big", fields[1])
        except parser.ElfAttributeError as error:
            raise ToolError(error.code, error.message) from None
        if tag is not None:
            if raw_tag is not None and tag != raw_tag:
                raise ToolError("elf_attribute_conflict", "GNU floating-point declarations disagree across sections")
            floating, raw_tag = value, tag
    return floating, raw_tag


def _mips_float_abi(fh, header, size, end, fields, abi, gnu_fp=None, tables=None):
    """Reconcile explicit GNU FP tags with typed MIPS v0 ABI-flags metadata.

    Layout and numeric tags: Linux arch/mips/include/asm/elf.h and LLVM
    llvm/include/llvm/Object/ELFTypes.h (Elf_Mips_ABIFlags). The u8 fp_abi
    follows the u16 version and five u8 fields: it is byte 7, not byte 8.
    https://sourceware.org/binutils/docs/as/MIPS-FP-ABI-Variants.html
    """
    if tables is None:
        tables = _elf_tables(fh, header, size, end, fields)
    sections, programs, shfmt, phfmt = tables
    cls, flags, ehsize = header[4], fields[6], fields[7]
    phoff, shoff = fields[4:6]
    shsize, phsize = struct.calcsize(shfmt), struct.calcsize(phfmt)
    records = []

    def add_record(offset, length):
        if len(records) >= MAX_MIPS_ABI_RECORDS:
            raise ToolError("elf_abi_too_many", "too many MIPS ABI-flags records")
        if length != MIPS_ABIFLAGS_SIZE:
            raise ToolError("elf_abi_malformed", "MIPS ABI-flags v0 record must contain exactly 24 bytes")
        if offset < ehsize or any(
            table and max(offset, start) < min(offset + length, start + len(table))
            for start, table in ((phoff, programs), (shoff, sections))
        ):
            raise ToolError("elf_abi_malformed", "MIPS ABI-flags record overlaps an ELF header or metadata table")
        records.append(_read_at(fh, size, offset, length))

    for off in range(shsize, len(sections), shsize):
        sh = struct.unpack_from(shfmt, sections, off)
        if sh[1] == SHT_MIPS_ABIFLAGS:
            if sh[2] & 0x800 or sh[9] not in (0, MIPS_ABIFLAGS_SIZE):
                raise ToolError("elf_abi_malformed", "MIPS ABI-flags section has unsupported encoding")
            add_record(sh[4], sh[5])
    for off in range(0, len(programs), phsize):
        ph = struct.unpack_from(phfmt, programs, off)
        if ph[0] == PT_MIPS_ABIFLAGS:
            offset, length, memsize = (ph[1], ph[4], ph[5]) if cls == 1 else (ph[2], ph[5], ph[6])
            if memsize < length:
                raise ToolError("elf_abi_malformed", "MIPS ABI-flags segment is smaller in memory than in the file")
            add_record(offset, length)
    legacy_fp64 = bool(flags & 0x200)
    # EF_MIPS_FP64 describes the deprecated O32 FP64 calling convention;
    # newer FP64/FP64A attributes deliberately do not require this bit.
    if legacy_fp64 and (cls != 1 or flags & 0x20 or flags & 0xF000 not in (0, 0x1000)):
        raise ToolError("elf_abi_conflict", "legacy MIPS FP64 flags require a compatible O32 header")
    header_float = "hard" if legacy_fp64 else None
    fp = gpr = 0
    if records:
        if any(record != records[0] for record in records[1:]):
            raise ToolError("elf_abi_conflict", "MIPS section and segment ABI-flags records disagree")
        version, level, revision, gpr, cpr1, cpr2, fp, _, _, _, _ = struct.unpack(end + "H6B4I", records[0])
        if version != 0 or fp > 7 or gpr > 2 or any(width > 3 for width in (cpr1, cpr2)):
            raise ToolError("elf_abi_unsupported", "MIPS ABI-flags record has an unsupported version or value")
        # e_flags represents revisions 3/5 with the revision-2 code. Keep the
        # full distinction when cross-checking rather than rejecting valid objects.
        arch = {0: (1, (0,)), 1: (2, (0,)), 2: (3, (0,)), 3: (4, (0,)), 4: (5, (0,)),
                5: (32, (1,)), 6: (64, (1,)), 7: (32, (2, 3, 5)), 8: (64, (2, 3, 5)),
                9: (32, (6,)), 10: (64, (6,))}.get(flags >> 28)
        if arch is None:
            raise ToolError("elf_abi_unsupported", "MIPS ELF ISA flags are unsupported")
        if level != arch[0] or revision not in arch[1]:
            raise ToolError("elf_abi_conflict", "MIPS ABI-flags ISA disagrees with the ELF header")
    if fp and gnu_fp and fp != gnu_fp:
        # Different nonzero FP variants can both say "hard" but still use
        # incompatible register conventions. Compare the explicit numeric tags.
        raise ToolError("elf_abi_conflict", "GNU and MIPS ABI-flags floating-point declarations disagree")
    fp = fp or gnu_fp or 0
    if gpr == 1 and abi in ("n32", "n64", "o64", "eabi64"):
        raise ToolError("elf_abi_conflict", "MIPS register width disagrees with the ELF ABI")
    if fp > 3 and (gpr == 2 or abi not in (None, "o32") or flags & 0xF000 not in (0, 0x1000)):
        raise ToolError("elf_abi_conflict", "MIPS extended float ABI variants require the O32 ABI")
    if legacy_fp64 and gpr == 2:
        raise ToolError("elf_abi_conflict", "legacy MIPS FP64 flags conflict with 64-bit general registers")
    # GNU as sets EF_MIPS_FP64 specifically for Val_GNU_MIPS_ABI_FP_OLD_64
    # (4); modern FP64 (6/7) differs in its callee-saved register convention.
    # Compare this explicit header declaration before reducing tags to hard/soft.
    # Absent/ANY metadata remains compatible with a header-only legacy image.
    if legacy_fp64 and fp not in (0, 4):
        raise ToolError("elf_abi_conflict", "legacy MIPS FP64 flags conflict with the declared floating-point ABI")
    measured = None if fp == 0 else "soft" if fp == 3 else "hard"
    return measured or header_float


def measure_image(path: Path, idm, *, internal_model_id=None, software_build=None):
    """Return (digest, header, claims) measured from one bounded regular file.

    This extracts ABI metadata; it neither loads the image nor qualifies a board.
    Missing MIPS attributes stay unknown, even when no FPU opcode is apparent.
    """
    def inspect(fh, header, size, digest):
        try:
            image = idm.ImageRef(sha256=digest, internal_model_id=internal_model_id, software_build=software_build)
            norm = idm.normalize_elf_header(header, image, idm.Source("local:elf-header", "elf_header"))
        except idm.IdentityError as e:
            raise ToolError("elf_header_rejected", f"image header rejected by identity.py ({e.code})")
        claims = {c.field: c.value for c in norm.claims}
        cls = header[4]
        end = "<" if header[5] == 1 else ">"
        fmt = end + ("HHIIIIIHHHHHH" if cls == 1 else "HHIQQQIHHHHHH")
        fields = struct.unpack_from(fmt, header, 16)
        floating = claims.get("arch.float_abi")
        if fields[1] in (8, 20, 21):
            tables = _elf_tables(fh, header, size, end, fields)
            gnu_float, gnu_tag = _gnu_float_abi(fh, header, size, end, fields, tables)
            if fields[1] == 8:
                floating = _mips_float_abi(
                    fh, header, size, end, fields, claims.get("arch.abi"), gnu_tag, tables)
            else:
                floating = gnu_float
        claims["arch.float_abi"] = floating
        return claims

    return _read_image(path, inspect)


def build_record(args, rc):
    idm = rc._sibling("identity")
    digest, _, claims = measure_image(Path(args.image), idm, internal_model_id=args.internal_model_id,
                                      software_build=args.build)
    if args.expect_sha256 and args.expect_sha256.lower() != digest:
        raise ToolError("digest_mismatch", "the image's SHA-256 differs from --expect-sha256")
    for needed in ("arch.isa", "arch.endianness", "arch.word_bits"):
        if needed not in claims:
            raise ToolError("elf_header_incomplete", f"header does not state {needed}")
    if args.expect_isa and args.expect_isa != claims["arch.isa"]:
        raise ToolError("isa_mismatch", "the header's ISA differs from --expect-isa")
    for attr, field in (("expect_abi", "arch.abi"), ("expect_float_abi", "arch.float_abi")):
        expected = getattr(args, attr, None)
        if expected is not None and expected != claims.get(field):
            raise ToolError("abi_mismatch", f"measured {field} is unknown or differs from --{attr.replace('_', '-')}")
    line = args.firmware_line or ".".join(idm_build_line(idm, args.build))
    if args.join_model:
        join = {"model_number": args.join_model, "join_basis": args.join_basis}
    else:
        join = {"model_number": None, "join_basis": "unmapped"}
    rec = {
        "evidence_id": args.evidence_id or f"ev-local-model{args.internal_model_id}-{args.build}-{args.image_name}".lower(),
        "join": join,
        "firmware_lines": [line],
        "claim": {"machine": claims["arch.isa"], "elf_class": claims["arch.word_bits"], "endianness": claims["arch.endianness"],
                  "abi": claims.get("arch.abi"), "float_abi": claims.get("arch.float_abi"), "atomic_widths": None},
        "image": {"name": args.image_name, "digest": "sha256:" + digest},
        "provenance": {"source": args.provenance_source, "basis": args.provenance_basis},
    }
    if args.revision:
        rec["hardware_revisions"] = list(args.revision)
    try:
        rc._validate_evidence(rec, 0)
    except rc.E01Error as e:
        raise ToolError("record_invalid", f"the record fails registry validation ({e.code})")
    return rec


def idm_build_line(idm, build):
    m = re.match(r"^(\d+)\.(\d+)-\d+$", build or "")
    if not m:
        raise ToolError("usage", "--build must look like <major>.<minor>-<build>")
    return m.group(1), m.group(2)


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # same convention as reconcile.py: usage problems go through error[usage]
        raise ToolError("usage", message)


def _parser():
    p = _Parser(prog="image_evidence.py", allow_abbrev=False, description=__doc__.split("\n\n")[0],
                             epilog="For Linux module target evidence use: image_evidence.py module-kernel --help")
    p.add_argument("--image", required=True, metavar="PATH", help="extracted image to measure (only read)")
    p.add_argument("--internal-model-id", required=True, type=int)
    p.add_argument("--build", required=True, help="<major>.<minor>-<build>, e.g. 57.23-74170")
    p.add_argument("--image-name", required=True)
    p.add_argument("--provenance-source", required=True, help="relative reference, no URL or absolute path")
    p.add_argument("--provenance-basis", required=True, help="what the claim rests on")
    p.add_argument("--out", required=True, metavar="PATH")
    p.add_argument("--evidence-id")
    p.add_argument("--firmware-line", help="default: derived from --build")
    p.add_argument("--expect-sha256", help="refuse unless the image has exactly this SHA-256")
    p.add_argument("--expect-isa", choices=("mips", "powerpc", "arm", "aarch64", "x86", "x86_64", "riscv"), help="refuse unless the header says this")
    p.add_argument("--expect-abi", help="refuse unless the ELF header states this ABI (e.g. o32 or n32)")
    p.add_argument("--expect-float-abi", choices=("hard", "soft", "softfp"), help="refuse unless ELF metadata states this float ABI")
    p.add_argument("--join-model", help="ASSERT that this image belongs to this modelNumber (explicit operator attestation)")
    p.add_argument("--join-basis", choices=("image-verified", "owner-attested"), help="required with --join-model")
    p.add_argument("--revision", action="append", default=[], help="hardwareVersion(s) the join covers; required with --join-model")
    p.add_argument("--overwrite", action="store_true")
    return p


def _inspect_module(fh, head, size, digest, idm):
    try:
        image = idm.ImageRef(sha256=digest)
        norm = idm.normalize_elf_header(head, image, idm.Source("local:elf-header", "elf_header"))
    except idm.IdentityError:
        raise ToolError("elf_header_rejected", "invalid ELF header") from None
    claims = {c.field: c.value for c in norm.claims}
    end = "<" if head[5] == 1 else ">"
    fmt = end + ("HHIIIIIHHHHHH" if head[4] == 1 else "HHIQQQIHHHHHH")
    fields = struct.unpack_from(fmt, head, 16)
    if fields[0] != 1 or "arch.isa" not in claims:
        raise ToolError("not_module", "expected a relocatable ELF for a recognized ISA")
    sections, programs, shfmt, _ = _elf_tables(fh, head, size, end, fields)
    headers = list(struct.iter_unpack(shfmt, sections))
    index = fields[12]
    if index == 0xffff:
        index = headers[0][6]
    if not index:
        raise ToolError("target_absent", "no section names to locate .modinfo")

    def section_bytes(sh, bound):
        offset, length = sh[4:6]
        if length > bound or sh[2] & 0x800 or sh[9]:  # SHF_COMPRESSED or fixed-size elements
            raise ToolError("module_layout_rejected", "unsupported or oversized module metadata")
        if offset < fields[7] or any(
            table and max(offset, start) < min(offset + length, start + len(table))
            for start, table in ((fields[4], programs), (fields[5], sections))
        ):
            raise ToolError("module_layout_rejected", "module metadata overlaps ELF headers")
        for other in headers[1:]:
            if other is not sh and other[1] not in (0, 8):  # NULL and NOBITS have no file payload
                if max(offset, other[4]) < min(offset + length, other[4] + other[5]):
                    raise ToolError("module_layout_rejected", "module metadata overlaps another section")
        return _read_at(fh, size, offset, length)

    names = section_bytes(headers[index], 1024 * 1024)
    if not names.startswith(b"\0") or not names.endswith(b"\0"):
        raise ToolError("module_layout_rejected", "invalid section-name table")
    modinfo = None
    for sh in headers[1:]:
        if sh[0] >= len(names):
            raise ToolError("module_layout_rejected", "section name outside the string table")
        if names.startswith(b".modinfo\0", sh[0]):
            if modinfo is not None or sh[1] != 1:  # SHT_PROGBITS
                raise ToolError("module_layout_rejected", "ambiguous or unsupported .modinfo section")
            modinfo = sh
    if modinfo is None:
        raise ToolError("target_absent", "no .modinfo section")
    raw = section_bytes(modinfo, 256 * 1024)
    if raw and not raw.endswith(b"\0"):
        raise ToolError("module_layout_rejected", "unterminated module metadata")
    release = None
    tags = set()
    for row in raw.split(b"\0"):
        key, sep, value = row.partition(b"=")
        if key not in (b"vermagic", b"kernel_version"):
            continue
        # The Linux 2.4 module.h kernel_version record is just UTS_RELEASE.
        # In vermagic.h it precedes a space and configuration/architecture data.
        token = value.partition(b" ")[0] if key == b"vermagic" else value
        if not sep or len(token) > 64 or not re.fullmatch(rb"[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9._+~-]*", token):
            raise ToolError("target_malformed", "invalid module kernel release declaration")
        if release is not None and release != token:
            raise ToolError("target_conflict", "module kernel release declarations disagree")
        release = token
        tags.add(key.decode("ascii"))
    if release is None:
        raise ToolError("target_absent", "no kernel release declaration in .modinfo")
    return {
        "schema": "ffw.module-kernel-target.v1",
        "sha256": digest,
        "isa": claims["arch.isa"],
        "endianness": claims["arch.endianness"],
        "word_bits": claims["arch.word_bits"],
        "module_target_release": release.decode("ascii"),
        "source": {"section": ".modinfo", "file_offset": modinfo[4], "size": modinfo[5], "tags": sorted(tags)},
    }


def _module_kernel_command(argv, rc):
    parser = _Parser(prog="image_evidence.py module-kernel", allow_abbrev=False,
                     description="Measure the target kernel declared by an offline relocatable Linux module.")
    parser.add_argument("--module", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="private report under .local-real/ or *.local.*")
    parser.add_argument("--expect-sha256", help="require this exact module digest")
    parser.add_argument("--expect-release", help="require this exact release, including its suffix")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)
    out = args.out.resolve()
    if not rc._is_private_location(out) or out == args.module.resolve():
        raise ToolError("invalid_output", "use a separate private report path", 5)
    if not out.parent.is_dir():
        raise ToolError("invalid_output", "output parent directory does not exist", 5)
    idm = rc._sibling("identity")
    digest, _, report = _read_image(args.module, lambda *args: _inspect_module(*args, idm))
    if args.expect_sha256 is not None and digest != args.expect_sha256.lower():
        raise ToolError("digest_mismatch", "module digest differs from expected SHA-256")
    if args.expect_release is not None and report["module_target_release"] != args.expect_release:
        raise ToolError("target_mismatch", "module release differs from expected release")
    data = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("ascii")
    try:
        rc.write_atomic(out, data, args.overwrite, 0o600)
    except rc.E01Error as exc:
        raise ToolError(exc.code, exc.message, 5) from None
    except OSError:
        raise ToolError("output_unwritable", "could not write private module report", 5) from None
    return 0


def main(argv=None, stdout=None, stderr=None) -> int:
    stdout, stderr = stdout or sys.stdout, stderr or sys.stderr
    try:
        try:
            argv = sys.argv[1:] if argv is None else argv
            if argv[:1] == ["module-kernel"]:
                return _module_kernel_command(argv[1:], _reconcile())
            args = _parser().parse_args(argv)
        except SystemExit as e:
            return e.code if isinstance(e.code, int) else 2
        if not _TOKEN.match(args.image_name):
            raise ToolError("usage", "--image-name must be a short token")
        if args.join_model and (not args.join_basis or not args.revision):
            raise ToolError("usage", "--join-model needs --join-basis and at least one --revision (no blanket joins)")
        if (args.join_basis or args.revision) and not args.join_model:
            raise ToolError("usage", "--join-basis/--revision only apply with --join-model")
        rc = _reconcile()
        out = Path(args.out).resolve()
        if out == Path(args.image).resolve():
            raise ToolError("output_collides_with_input", "--out would overwrite the image", 5)
        if args.join_model and not rc._is_private_location(out):
            raise ToolError("private_out_not_ignored", "a record that asserts a join must be written under .local-real/ or to a *.local.* file", 5)
        if not out.parent.is_dir():
            raise ToolError("output_parent_missing", "--out parent directory does not exist", 5)
        if out.exists() and not args.overwrite:
            raise ToolError("output_exists", "output exists; pass --overwrite to replace it", 5)
        rec = build_record(args, rc)
        text = json.dumps({"schema": rc.EVIDENCE_SCHEMA, "records": [rec]}, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        try:
            rc.write_atomic(out, text.encode("ascii"), args.overwrite, 0o600 if args.join_model else 0o644)
        except rc.E01Error as e:
            raise ToolError(e.code, e.message, 5)
        c = rec["claim"]
        stdout.write(f"wrote 1 record: isa={c['machine']} class={c['elf_class']} endianness={c['endianness']} abi={c['abi']} "
                     f"float_abi={c['float_abi']} "
                     f"digest=sha256:{rec['image']['digest'][7:23]}... join={rec['join']['model_number'] or 'unmapped'}\n")
        return 0
    except ToolError as e:
        stderr.write(f"error[{e.code}]: {e.message}\n")
        return e.exit_code
    except KeyboardInterrupt:
        stderr.write("error[interrupted]: interrupted; no partial output file was left behind\n")
        return 130
    except Exception as e:  # never echo exception text
        stderr.write(f"error[internal]: unexpected {type(e).__name__}; nothing was written\n")
        return 70


if __name__ == "__main__":
    sys.exit(main())
