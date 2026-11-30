"""Independent offline ELF ABI measurement and registry integration tests.

The small ELF writers below use the published ELF32/ELF64 layouts, never the
reader's constants or helpers. Fixtures are synthetic except for the existing
D02 object compiled from public test C; no compiler or device is invoked.
Temporary fixtures are retained for inspection.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ie = load_module("ffw_elf_measurement_test_tool", HERE / "image_evidence.py")
rc = load_module("ffw_elf_measurement_test_reconcile", HERE / "reconcile.py")
idm = rc._sibling("identity")

SHT_MIPS_ABIFLAGS = 0x7000002A
PT_MIPS_ABIFLAGS = 0x70000003
MIPS32R2_O32 = 0x70001000
MIPS64R2 = 0x80000000


def abi_record(*, endian="big", fp=3, isa=32, revision=2, gpr=1,
               cpr1=None, cpr2=0, version=0, isa_ext=0, ases=0,
               flags1=0, flags2=0):
    """Elf_MIPS_ABIFlags_v0: fp_abi is byte 7, not byte 8 (isa_ext)."""
    if cpr1 is None:
        cpr1 = 0 if fp in (0, 3) else 2 if fp in (4, 6, 7) else 1
    order = ">" if endian == "big" else "<"
    return struct.pack(
        order + "HBBBBBBIIII", version, isa, revision, gpr, cpr1, cpr2,
        fp, isa_ext, ases, flags1, flags2,
    )


def elf_image(*, bits=32, endian="big", machine=8, kind=2, flags=None,
              sections=(), segments=(), extended_sections=False,
              extended_programs=False, extended_names=False, names=False):
    """Return an independent ELF fixture and offsets for precise fault planting.

    Section and segment inputs are (type, data) pairs. Typed ABI sections get
    the deliberately uninformative name '.note'; a plain PROGBITS decoy gets
    '.MIPS.abiflags'. Identification must therefore use types, not names.
    """
    order = ">" if endian == "big" else "<"
    header_size, ph_size, sh_size = (52, 32, 40) if bits == 32 else (64, 56, 64)
    if flags is None:
        flags = (MIPS32R2_O32 if bits == 32 else MIPS64R2) if machine == 8 else 0
    names = names or extended_names
    phnum = len(segments)
    has_sections = bool(sections or names or extended_sections or extended_programs)
    shnum = 1 + len(sections) + int(names) if has_sections else 0
    string_index = shnum - 1 if names else 0
    phoff = header_size if phnum else 0
    blob = bytearray(header_size + ph_size * phnum)

    def append_data(data):
        blob.extend(bytes((-len(blob)) % 8))
        offset = len(blob)
        blob.extend(data)
        return offset

    section_data = [append_data(data) for _, data in sections]
    segment_data = [append_data(data) for _, data in segments]
    strings = b"\0.note\0.MIPS.abiflags\0.shstrtab\0"
    string_offset = append_data(strings) if names else 0
    blob.extend(bytes((-len(blob)) % 8))
    shoff = len(blob) if has_sections else 0
    section_headers = []

    def section(name, typ, offset, size, *, link=0, info=0, align=8, entsize=0):
        section_headers.append(len(blob))
        values = (name, typ, 0, 0, offset, size, link, info, align, entsize)
        blob.extend(struct.pack(order + ("IIIIIIIIII" if bits == 32 else "IIQQQQIIQQ"), *values))

    if has_sections:
        section(
            0, 0, 0, shnum if extended_sections else 0,
            link=string_index if extended_names else 0,
            info=phnum if extended_programs else 0, align=0,
        )
        for index, (typ, data) in enumerate(sections):
            name = (1 if typ == SHT_MIPS_ABIFLAGS else 7) if names else 0
            section(
                name, typ, section_data[index], len(data),
                entsize=24 if typ == SHT_MIPS_ABIFLAGS else 0,
            )
        if names:
            section(strings.index(b".shstrtab"), 3, string_offset, len(strings), align=1)

    program_headers = []
    for index, (typ, data) in enumerate(segments):
        location = phoff + index * ph_size
        program_headers.append(location)
        if bits == 32:
            values = (typ, segment_data[index], 0, 0, len(data), len(data), 4, 8)
            struct.pack_into(order + "IIIIIIII", blob, location, *values)
        else:
            values = (typ, 4, segment_data[index], 0, 0, len(data), len(data), 8)
            struct.pack_into(order + "IIQQQQQQ", blob, location, *values)

    ident = b"\x7fELF" + bytes((1 if bits == 32 else 2, 2 if endian == "big" else 1, 1)) + bytes(9)
    fields = (
        kind, machine, 1, 0, phoff, shoff, flags, header_size,
        ph_size if phnum or extended_programs else 0,
        0xFFFF if extended_programs else phnum,
        sh_size if shnum else 0,
        0 if extended_sections else shnum,
        0xFFFF if extended_names else string_index,
    )
    header = ident + struct.pack(
        order + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH"), *fields,
    )
    blob[:header_size] = header
    return bytes(blob), {
        "bits": bits, "order": order, "phoff": phoff, "shoff": shoff,
        "ph_size": ph_size, "sh_size": sh_size,
        "program_headers": program_headers, "section_headers": section_headers,
        "program_data": segment_data, "section_data": section_data,
    }


def replace_number(raw, layout, offset, value, width=4):
    result = bytearray(raw)
    struct.pack_into(layout["order"] + {2: "H", 4: "I", 8: "Q"}[width], result, offset, value)
    return bytes(result)


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp(prefix="ffw-elf-measurement-"))
        self.sequence = 0

    def image(self, raw, name=None):
        self.sequence += 1
        path = self.directory / (name or f"fixture-{self.sequence}.elf")
        path.write_bytes(raw)
        return path

    def measure(self, raw):
        digest, header, claims = ie.measure_image(
            self.image(raw), idm, internal_model_id=16, software_build="57.23-74170",
        )
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(header, raw[:64])
        return claims

    def refuses(self, code, raw):
        with self.assertRaises(ie.ToolError) as caught:
            ie.measure_image(self.image(raw), idm)
        self.assertEqual(caught.exception.code, code)
        return caught.exception


class MeasurementCases(FixtureCase):
    def test_typed_sections_in_both_classes_and_byte_orders(self):
        for bits in (32, 64):
            for endian in ("big", "little"):
                modes = ((1, "hard"), (3, "soft"))
                if bits == 32:
                    modes += ((2, "hard"), (4, "hard"), (5, "hard"), (6, "hard"), (7, "hard"))
                for fp, expected in modes:
                    with self.subTest(bits=bits, endian=endian, fp=fp):
                        record = abi_record(
                            endian=endian, fp=fp, isa=bits, gpr=1 if bits == 32 else 2,
                            cpr1=2 if bits == 64 and fp == 1 else None,
                        )
                        raw, _ = elf_image(
                            bits=bits, endian=endian, sections=[(SHT_MIPS_ABIFLAGS, record)],
                            names=True,
                        )
                        claims = self.measure(raw)
                        self.assertEqual(claims["arch.isa"], "mips")
                        self.assertEqual(claims["arch.endianness"], endian)
                        self.assertEqual(claims["arch.word_bits"], bits)
                        self.assertEqual(claims["arch.abi"], "o32" if bits == 32 else "n64")
                        self.assertEqual(claims["arch.float_abi"], expected)

    def test_stripped_images_with_only_program_headers(self):
        for bits in (32, 64):
            for endian in ("big", "little"):
                with self.subTest(bits=bits, endian=endian):
                    record = abi_record(endian=endian, isa=bits, gpr=1 if bits == 32 else 2)
                    raw, layout = elf_image(
                        bits=bits, endian=endian, segments=[(PT_MIPS_ABIFLAGS, record)],
                    )
                    self.assertEqual(layout["shoff"], 0)
                    self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")

    def test_register_width_is_not_confused_with_elf_class(self):
        cases = (
            (32, 0x70001000, 32, 1, "o32"),
            (32, 0x80000020, 64, 2, "n32"),
            (32, 0x80002000, 64, 2, "o64"),
            (32, 0x70003000, 32, 1, "eabi32"),
            (32, 0x80004000, 64, 2, "eabi64"),
            (64, 0x80000000, 64, 2, "n64"),
        )
        for bits, flags, isa, gpr, abi in cases:
            for endian in ("big", "little"):
                with self.subTest(abi=abi, endian=endian):
                    raw, _ = elf_image(
                        bits=bits, endian=endian, flags=flags,
                        sections=[(SHT_MIPS_ABIFLAGS, abi_record(endian=endian, isa=isa, gpr=gpr))],
                    )
                    claims = self.measure(raw)
                    self.assertEqual(claims["arch.word_bits"], bits)
                    self.assertEqual(claims["arch.abi"], abi)
                    self.assertEqual(claims["arch.float_abi"], "soft")

    def test_extended_table_counts_and_name_index(self):
        for bits in (32, 64):
            for endian in ("big", "little"):
                with self.subTest(bits=bits, endian=endian):
                    record = abi_record(endian=endian, isa=bits, gpr=1 if bits == 32 else 2)
                    raw, _ = elf_image(
                        bits=bits, endian=endian,
                        sections=[(SHT_MIPS_ABIFLAGS, record)],
                        segments=[(PT_MIPS_ABIFLAGS, record)],
                        extended_sections=True, extended_programs=True, extended_names=True,
                    )
                    self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")

    def test_matching_section_and_segment_declarations(self):
        record = abi_record(fp=6)
        raw, _ = elf_image(
            sections=[(SHT_MIPS_ABIFLAGS, record), (SHT_MIPS_ABIFLAGS, record)],
            segments=[(PT_MIPS_ABIFLAGS, record)],
        )
        self.assertEqual(self.measure(raw)["arch.float_abi"], "hard")

    def test_conflicting_section_and_segment_declarations(self):
        first = abi_record(fp=3)
        for second in (abi_record(fp=1), abi_record(fp=3, flags1=1)):
            with self.subTest(second=second.hex()):
                raw, _ = elf_image(
                    sections=[(SHT_MIPS_ABIFLAGS, first)],
                    segments=[(PT_MIPS_ABIFLAGS, second)],
                )
                self.refuses("elf_abi_conflict", raw)

    def test_names_and_instruction_looking_bytes_do_not_establish_float_abi(self):
        # Both names and COP1-looking words can occur as unrelated image data.
        raw, _ = elf_image(
            sections=[(1, abi_record(fp=3) + bytes.fromhex("44000000"))], names=True,
        )
        self.assertIsNone(self.measure(raw)["arch.float_abi"])

    def test_absent_and_any_attributes_leave_float_abi_unknown(self):
        raw, _ = elf_image()
        self.assertIsNone(self.measure(raw)["arch.float_abi"])
        for cpr1 in (0, 2):
            with self.subTest(cpr1=cpr1):
                raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(fp=0, cpr1=cpr1))])
                self.assertIsNone(self.measure(raw)["arch.float_abi"])

    def test_explicit_fp64_flag_and_soft_attribute_cannot_disagree(self):
        raw, _ = elf_image(flags=MIPS32R2_O32 | 0x200)
        self.assertEqual(self.measure(raw)["arch.float_abi"], "hard")
        raw, _ = elf_image(
            flags=MIPS32R2_O32 | 0x200,
            sections=[(SHT_MIPS_ABIFLAGS, abi_record(fp=3))],
        )
        self.refuses("elf_abi_conflict", raw)

    def test_existing_d02_object_has_the_published_fp_field_offset(self):
        fixture = ROOT / "tests/d02/fixtures/softfloat/realfix-mips-be-softfloat.o.hex"
        raw = bytes.fromhex("".join(
            line.strip() for line in fixture.read_text(encoding="ascii").splitlines()
            if line.strip() and not line.startswith("#")
        ))
        self.assertEqual(len(raw), 3532)
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "43805620b763ac9498ed15cad2a57be71ed580d12c00c5adb26eda13e55b80ee",
        )
        self.assertEqual(
            raw[1024:1048].hex(), "000020020100000300000000000000000000000100000000",
        )
        self.assertEqual((raw[1031], raw[1032]), (3, 0))
        claims = self.measure(raw)
        self.assertEqual((claims["arch.abi"], claims["arch.float_abi"]), ("o32", "soft"))


class ObservedReader:
    """Observe the real descriptor's reads and inject a single controlled race."""

    def __init__(self, wrapped, reads, callback=None):
        self.wrapped, self.reads, self.callback = wrapped, reads, callback

    def __getattr__(self, name):
        return getattr(self.wrapped, name)

    def __enter__(self):
        self.wrapped.__enter__()
        return self

    def __exit__(self, *args):
        return self.wrapped.__exit__(*args)

    def read(self, *args):
        result = self.wrapped.read(*args)
        self.reads.append(self.wrapped.fileno())
        if result and self.callback is not None:
            callback, self.callback = self.callback, None
            callback()
        return result


class FileBindingCases(FixtureCase):
    def observed_measure(self, path, callback=None):
        real_fdopen = os.fdopen
        opened, reads = [], []

        def wrap(fd, *args, **kwargs):
            opened.append(fd)
            return ObservedReader(real_fdopen(fd, *args, **kwargs), reads, callback)

        with mock.patch.object(ie.os, "fdopen", side_effect=wrap):
            result = ie.measure_image(path, idm)
        self.assertEqual(len(opened), 1)
        self.assertTrue(reads)
        self.assertEqual(set(reads), {opened[0]})
        return result

    def test_digest_header_and_attributes_share_one_real_descriptor(self):
        raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])
        # Bytes outside the ELF tables belong in the digest too.
        raw += b"opaque image tail\0" * 100000
        path = self.image(raw)
        before = path.stat()
        digest, header, claims = self.observed_measure(path)
        self.assertEqual(digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(header, raw[:64])
        self.assertEqual(claims["arch.float_abi"], "soft")
        self.assertEqual((path.read_bytes(), path.stat().st_mtime_ns), (raw, before.st_mtime_ns))
        self.assertEqual(ie.digest_and_header(path), (digest, header))

    def test_replacing_the_named_path_during_a_read_is_detected(self):
        first, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(fp=3))])
        second, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(fp=1))])
        path = self.image(first)
        retained = self.directory / "original-retained.elf"

        def replace():
            path.rename(retained)
            path.write_bytes(second)

        with self.assertRaises(ie.ToolError) as caught:
            self.observed_measure(path, replace)
        self.assertEqual(caught.exception.code, "image_changed")
        self.assertEqual(retained.read_bytes(), first)
        self.assertEqual(path.read_bytes(), second)

    def test_mutating_an_open_image_is_detected_before_evidence_returns(self):
        raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])
        raw += b"uninterpreted tail"
        path = self.image(raw)
        before = path.stat()

        def mutate():
            with open(path, "r+b") as target:
                target.seek(-1, os.SEEK_END)
                target.write(bytes((raw[-1] ^ 1,)))
            os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1000000000))

        with self.assertRaises(ie.ToolError) as caught:
            self.observed_measure(path, mutate)
        self.assertEqual(caught.exception.code, "image_changed")

    def test_regular_hardlinked_images_remain_measurable(self):
        raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])
        path = self.image(raw)
        alias = self.directory / "alias.elf"
        os.link(path, alias)
        self.assertEqual(ie.measure_image(path, idm), ie.measure_image(alias, idm))
        self.assertEqual(ie.measure_image(alias, idm)[0], hashlib.sha256(raw).hexdigest())

    def test_symlinks_and_directories_are_not_image_files(self):
        raw, _ = elf_image()
        regular = self.image(raw)
        link = self.directory / "image-link.elf"
        link.symlink_to(regular)
        for path in (link, self.directory):
            with self.subTest(kind=path.name):
                with self.assertRaises(ie.ToolError) as caught:
                    ie.measure_image(path, idm)
                self.assertEqual(caught.exception.code, "image_not_regular")
        self.assertEqual(regular.read_bytes(), raw)

    def test_fifo_is_refused_without_waiting_for_a_writer(self):
        fifo = self.directory / "image-pipe"
        os.mkfifo(fifo)
        output = self.directory / "fifo-evidence.json"
        run = subprocess.run(
            [sys.executable, "-B", "-I", str(HERE / "image_evidence.py"),
             "--image", str(fifo), "--internal-model-id", "16", "--build", "57.23-74170",
             "--image-name", "fixture", "--provenance-source", "synthetic fixture",
             "--provenance-basis", "offline test", "--out", str(output)],
            capture_output=True, text=True, timeout=5, check=False,
        )
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn("error[image_not_regular]", run.stderr)
        self.assertEqual(run.stdout, "")
        self.assertFalse(output.exists())

    def test_image_byte_limit_is_checked_with_a_permitted_control(self):
        raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])
        with mock.patch.object(ie, "MAX_IMAGE_BYTES", len(raw)):
            self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
        with mock.patch.object(ie, "MAX_IMAGE_BYTES", len(raw) - 1):
            self.refuses("image_too_large", raw)


class MalformedMetadataCases(FixtureCase):
    def test_abi_record_length_version_and_numeric_tag_bounds(self):
        self.assertEqual(self.measure(elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])[0])["arch.float_abi"], "soft")
        for payload in (abi_record()[:-1], abi_record() + b"\0", b""):
            with self.subTest(length=len(payload)):
                self.refuses("elf_abi_malformed", elf_image(sections=[(SHT_MIPS_ABIFLAGS, payload)])[0])
        for changed in ({"version": 1}, {"fp": 8}, {"gpr": 3}, {"cpr1": 4}, {"cpr2": 4}):
            with self.subTest(fields=changed):
                self.refuses(
                    "elf_abi_unsupported",
                    elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(**changed))])[0],
                )

    def test_mips_revision_three_and_five_use_the_revision_two_header_code(self):
        for revision in (2, 3, 5):
            with self.subTest(revision=revision):
                raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(revision=revision))])
                self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
        for fields in ({"isa": 64, "gpr": 2}, {"revision": 1}, {"revision": 6}):
            with self.subTest(conflict=fields):
                self.refuses(
                    "elf_abi_conflict",
                    elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(**fields))])[0],
                )

    def test_known_64_bit_register_abis_refuse_explicit_32_bit_registers(self):
        for bits, flags in ((32, 0x80000020), (32, 0x80002000),
                            (32, 0x80004000), (64, 0x80000000)):
            with self.subTest(bits=bits, flags=hex(flags)):
                for gpr in (0, 2):
                    raw, _ = elf_image(
                        bits=bits, flags=flags,
                        sections=[(SHT_MIPS_ABIFLAGS, abi_record(isa=64, gpr=gpr))],
                    )
                    self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
                bad, _ = elf_image(
                    bits=bits, flags=flags,
                    sections=[(SHT_MIPS_ABIFLAGS, abi_record(isa=64, gpr=1))],
                )
                self.refuses("elf_abi_conflict", bad)

    def test_o32_specific_fp_variants_are_not_n32_or_n64(self):
        for fp in (4, 5, 6, 7):
            with self.subTest(fp=fp):
                good, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record(fp=fp))])
                self.assertEqual(self.measure(good)["arch.float_abi"], "hard")
                for bits, flags in ((32, 0x80000020), (32, 0x80002000),
                                    (32, 0x80004000), (64, 0x80000000)):
                    with self.subTest(bits=bits, flags=hex(flags)):
                        bad, _ = elf_image(
                            bits=bits, flags=flags,
                            sections=[(SHT_MIPS_ABIFLAGS, abi_record(fp=fp, isa=64, gpr=2))],
                        )
                        self.refuses("elf_abi_conflict", bad)

    def test_legacy_fp64_flag_cannot_override_a_different_or_unknown_abi(self):
        for bits, flags in ((32, 0x80000020), (32, 0x80002000), (32, 0x80004000),
                            (64, 0x80000000), (32, 0x70005000)):
            with self.subTest(bits=bits, flags=hex(flags)):
                self.refuses("elf_abi_conflict", elf_image(bits=bits, flags=flags | 0x200)[0])

    def test_record_count_limit_has_a_positive_boundary_control(self):
        record = abi_record()
        allowed, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, record)] * 16)
        self.assertEqual(self.measure(allowed)["arch.float_abi"], "soft")
        refused, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, record)] * 17)
        self.refuses("elf_abi_too_many", refused)

    def test_section_table_extents_entry_sizes_and_reserved_counts(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                record = abi_record(isa=bits, gpr=1 if bits == 32 else 2)
                raw, layout = elf_image(bits=bits, sections=[(SHT_MIPS_ABIFLAGS, record)])
                self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
                shoff_at, shentsize_at, shnum_at = (32, 46, 48) if bits == 32 else (40, 58, 60)
                width = bits // 8
                for at, value, size in (
                    (shoff_at, len(raw) + 8, width),
                    (shoff_at, (1 << bits) - 8, width),
                    (shoff_at, 0, width),
                    (shentsize_at, layout["sh_size"] - 1, 2),
                    (shnum_at, 3, 2),
                    (shnum_at, 0xFF00, 2),
                ):
                    with self.subTest(field_offset=at, value=value):
                        self.refuses("elf_layout_rejected", replace_number(raw, layout, at, value, size))

    def test_section_payloads_cannot_read_outside_or_alias_metadata(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                record = abi_record(isa=bits, gpr=1 if bits == 32 else 2)
                raw, layout = elf_image(bits=bits, sections=[(SHT_MIPS_ABIFLAGS, record)])
                sh = layout["section_headers"][1]
                offset_at = sh + (16 if bits == 32 else 24)
                for offset, code in (
                    (len(raw) + 8, "elf_layout_rejected"),
                    (0, "elf_abi_malformed"),
                    (layout["shoff"], "elf_abi_malformed"),
                ):
                    with self.subTest(offset=offset):
                        self.refuses(code, replace_number(raw, layout, offset_at, offset, bits // 8))
                compressed = replace_number(raw, layout, sh + 8, 0x800, bits // 8)
                self.refuses("elf_abi_malformed", compressed)
                bad_entsize = replace_number(raw, layout, sh + (36 if bits == 32 else 56), 23, bits // 8)
                self.refuses("elf_abi_malformed", bad_entsize)

    def test_program_table_and_typed_segment_extents(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                record = abi_record(isa=bits, gpr=1 if bits == 32 else 2)
                raw, layout = elf_image(bits=bits, segments=[(PT_MIPS_ABIFLAGS, record)])
                self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
                ph = layout["program_headers"][0]
                phoff_at, phentsize_at, phnum_at = (28, 42, 44) if bits == 32 else (32, 54, 56)
                for at, value, width in (
                    (phoff_at, len(raw) + 8, bits // 8),
                    (phentsize_at, layout["ph_size"] - 1, 2),
                    (phnum_at, 2, 2),
                ):
                    with self.subTest(field_offset=at):
                        self.refuses("elf_layout_rejected", replace_number(raw, layout, at, value, width))
                offset_at = ph + (4 if bits == 32 else 8)
                self.refuses(
                    "elf_layout_rejected",
                    replace_number(raw, layout, offset_at, len(raw) + 1, bits // 8),
                )
                self.refuses(
                    "elf_abi_malformed",
                    replace_number(raw, layout, offset_at, layout["phoff"], bits // 8),
                )
                size_at, memory_at = (ph + 16, ph + 20) if bits == 32 else (ph + 32, ph + 40)
                for at in (size_at, memory_at):
                    self.refuses("elf_abi_malformed", replace_number(raw, layout, at, 23, bits // 8))

    def test_overlapping_program_and_section_tables_are_refused(self):
        record = abi_record()
        raw, layout = elf_image(
            sections=[(SHT_MIPS_ABIFLAGS, record)], segments=[(PT_MIPS_ABIFLAGS, record)],
        )
        self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
        self.refuses("elf_layout_rejected", replace_number(raw, layout, 28, layout["shoff"]))

    def test_extended_counts_require_a_valid_null_section_and_bounded_indices(self):
        raw, layout = elf_image(
            sections=[(SHT_MIPS_ABIFLAGS, abi_record())],
            segments=[(PT_MIPS_ABIFLAGS, abi_record())],
            extended_sections=True, extended_programs=True, extended_names=True,
        )
        self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
        first = layout["section_headers"][0]
        for at, value, code in (
            (first + 4, 1, "elf_layout_rejected"),
            (first + 20, 0, "elf_layout_rejected"),
            (first + 20, 65537, "elf_table_too_large"),
            (first + 24, 3, "elf_layout_rejected"),
            (first + 24, 1, "elf_layout_rejected"),
            (first + 28, 65537, "elf_table_too_large"),
        ):
            with self.subTest(field_offset=at, value=value):
                self.refuses(code, replace_number(raw, layout, at, value))
        stripped, stripped_layout = elf_image(segments=[(PT_MIPS_ABIFLAGS, abi_record())])
        self.refuses(
            "elf_layout_rejected", replace_number(stripped, stripped_layout, 44, 0xFFFF, 2),
        )


class RegistryIntegrationCases(FixtureCase):
    def run_tool(self, raw, *extra):
        image = self.image(raw)
        out = self.directory / f"record-{self.sequence}.local.json"
        argv = [
            "--image", str(image), "--internal-model-id", "16", "--build", "57.23-74170",
            "--image-name", "fixture", "--provenance-source", "synthetic fixture",
            "--provenance-basis", "offline ABI test", "--out", str(out), *extra,
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        status = ie.main(argv, stdout=stdout, stderr=stderr)
        return status, stdout.getvalue(), stderr.getvalue(), out

    def test_cli_expected_abi_and_float_are_checks_of_measured_bytes(self):
        raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])
        status, _, err, out = self.run_tool(
            raw, "--expect-abi", "o32", "--expect-float-abi", "soft",
        )
        self.assertEqual(status, 0, err)
        record = json.loads(out.read_text(encoding="ascii"))["records"][0]
        self.assertEqual((record["claim"]["abi"], record["claim"]["float_abi"]), ("o32", "soft"))
        for flag, value, code in (
            ("--expect-abi", "n32", "abi_mismatch"),
            ("--expect-float-abi", "hard", "abi_mismatch"),
        ):
            with self.subTest(flag=flag):
                status, stdout, err, out = self.run_tool(raw, flag, value)
                self.assertEqual(status, 2, err)
                self.assertEqual(stdout, "")
                self.assertIn(f"error[{code}]", err)
                self.assertIn(flag, err)
                self.assertFalse(out.exists())
        unknown, _ = elf_image()
        status, _, err, out = self.run_tool(unknown, "--expect-float-abi", "soft")
        self.assertEqual(status, 2, err)
        self.assertIn("error[abi_mismatch]", err)
        self.assertIn("--expect-float-abi", err)
        self.assertFalse(out.exists(), "an expectation must not turn absent evidence into a claim")

    def test_measured_abi_and_float_propagate_through_real_reconcile(self):
        raw, _ = elf_image(sections=[(SHT_MIPS_ABIFLAGS, abi_record())])
        status, _, err, registry = self.run_tool(
            raw, "--join-model", "S1", "--join-basis", "owner-attested",
            "--revision", "1.8.3.7-1", "--expect-abi", "o32", "--expect-float-abi", "soft",
        )
        self.assertEqual(status, 0, err)
        self.assertEqual(registry.stat().st_mode & 0o777, 0o600)
        capture = self.directory / "capture.json"
        capture.write_text(json.dumps({"devices": [{"fields": {
            "serialNum": "00-00-5E-00-53-05:1", "modelNumber": "S1", "modelName": "Sonos Play:1",
            "hardwareVersion": "1.8.3.7-1", "softwareVersion": "57.23-74170", "swGen": "1",
            "memory": "64", "flash": "64", "seriesid": "A100", "variant": "0",
        }}]}), encoding="ascii")
        stdout, stderr = io.StringIO(), io.StringIO()
        status = rc.main(
            ["--input", str(capture), "--evidence", str(registry), "--nominal-unit", "MB"],
            stdout=stdout, stderr=stderr,
        )
        self.assertEqual(status, 0, stderr.getvalue())
        profile = json.loads(stdout.getvalue())["profiles"][0]
        self.assertEqual(profile["target"]["isa"], {
            "machine": "mips", "elf_class": 32, "endianness": "big",
        })
        self.assertEqual((profile["target"]["abi"], profile["target"]["float_abi"]), ("o32", "soft"))
        self.assertEqual(profile["target"]["images"], [{
            "name": "fixture", "digest": hashlib.sha256(raw).hexdigest(), "digest_algorithm": "sha256",
        }])
        self.assertIsNone(profile["target"]["atomic_widths"])
        self.assertEqual(profile["provenance"]["target"]["join_bases"], ["owner-attested"])
        codes = {reason["code"] for reason in profile["reason_codes"]}
        self.assertNotIn("abi_not_recorded", codes)
        self.assertNotIn("float_abi_not_recorded", codes)
        self.assertIn("atomic_widths_not_recorded", codes)

    def test_arm_header_float_flags_apply_only_to_linked_eabi5_images(self):
        for endian in ("big", "little"):
            for kind in (1, 2, 3):
                for fp, declared in ((0, None), (0x200, "soft"), (0x400, "hard")):
                    with self.subTest(endian=endian, kind=kind, flags=hex(fp)):
                        raw, _ = elf_image(
                            machine=40, kind=kind, endian=endian, flags=0x05000000 | fp,
                        )
                        claims = self.measure(raw)
                        self.assertEqual(claims["arch.abi"], "eabi")
                        self.assertEqual(claims["arch.float_abi"], None if kind == 1 else declared)
            rel, _ = elf_image(machine=40, kind=1, endian=endian, flags=0x05000600)
            self.assertIsNone(self.measure(rel)["arch.float_abi"])
            for kind in (2, 3):
                bad, _ = elf_image(machine=40, kind=kind, endian=endian, flags=0x05000600)
                self.refuses("elf_header_rejected", bad)
            legacy, _ = elf_image(machine=40, endian=endian, flags=0x04000400)
            claims = self.measure(legacy)
            self.assertIsNone(claims.get("arch.abi"))
            self.assertIsNone(claims["arch.float_abi"])

    def test_processor_specific_types_do_not_claim_another_isa_float_abi(self):
        raw, _ = elf_image(
            machine=20, flags=0x200,
            sections=[(SHT_MIPS_ABIFLAGS, abi_record())],
        )
        claims = self.measure(raw)
        self.assertEqual(claims["arch.isa"], "powerpc")
        self.assertIsNone(claims.get("arch.abi"))
        self.assertIsNone(claims["arch.float_abi"])


# GNU Object Attributes use an independent OAv1 envelope. These fixtures do
# not import the production attribute parser or its constants.
SHT_GNU_ATTRIBUTES = 0x6FFFFFF5


def unsigned_leb(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)


def gnu_attribute_section(fp=None, *, endian="big", vendor=b"gnu", scope=1, payload=None):
    if payload is None:
        payload = b"" if fp is None else unsigned_leb(4) + unsigned_leb(fp)
    scope_tag = unsigned_leb(scope)
    subsection = scope_tag + (len(scope_tag) + 4 + len(payload)).to_bytes(4, endian) + payload
    span = 4 + len(vendor) + 1 + len(subsection)
    return b"A" + span.to_bytes(4, endian) + vendor + b"\0" + subsection


def padded_gnu_section(size, *, fp=3, endian="big"):
    """Fill an exact bounded size using an opaque, unknown vendor span."""
    section = gnu_attribute_section(fp, endian=endian)
    name = b"opaque\0"
    padding = size - len(section) - 4 - len(name)
    if padding < 0:
        raise ValueError("fixture size is too small")
    return section + (4 + len(name) + padding).to_bytes(4, endian) + name + bytes(padding)


class LegacyFP64Cases(FixtureCase):
    """The header flag denotes the deprecated ABI, not every hard-float ABI.

    GNU as sets EF_MIPS_FP64 only for Val_GNU_MIPS_ABI_FP_OLD_64 (4):
    https://gnu.googlesource.com/binutils-gdb/+/3fb6f5457e5b53fdb73a98a24b3764e821e8ccc5/gas/config/tc-mips.c
    See mips_elf_final_processing, after reading Tag_GNU_MIPS_ABI_FP.
    """

    def tagged_image(self, fp, carrier, *, endian="big", legacy=True):
        sections, segments = [], []
        if carrier in ("gnu", "combined"):
            sections.append((SHT_GNU_ATTRIBUTES, gnu_attribute_section(fp, endian=endian)))
        record = abi_record(fp=fp, endian=endian)
        if carrier in ("section", "combined"):
            sections.append((SHT_MIPS_ABIFLAGS, record))
        if carrier in ("segment", "combined"):
            segments.append((PT_MIPS_ABIFLAGS, record))
        return elf_image(
            endian=endian, flags=MIPS32R2_O32 | (0x200 if legacy else 0),
            sections=sections, segments=segments,
        )[0]

    def test_explicit_legacy_header_rejects_every_other_fp_variant(self):
        for endian in ("big", "little"):
            for carrier in ("gnu", "section", "segment", "combined"):
                for fp in (1, 2, 3, 5, 6, 7):
                    with self.subTest(endian=endian, carrier=carrier, fp=fp):
                        self.refuses("elf_abi_conflict", self.tagged_image(fp, carrier, endian=endian))

    def test_legacy_header_accepts_absent_unspecified_and_matching_metadata(self):
        for endian in ("big", "little"):
            raw, _ = elf_image(endian=endian, flags=MIPS32R2_O32 | 0x200)
            self.assertEqual(self.measure(raw)["arch.float_abi"], "hard")
            for carrier in ("gnu", "section", "segment", "combined"):
                for fp in (0, 4):
                    with self.subTest(endian=endian, carrier=carrier, fp=fp):
                        raw = self.tagged_image(fp, carrier, endian=endian)
                        self.assertEqual(self.measure(raw)["arch.float_abi"], "hard")
            # An unspecified declaration cannot erase a matching legacy tag
            # supplied by the other metadata source.
            for mips, gnu in ((0, 4), (4, 0)):
                with self.subTest(endian=endian, mips=mips, gnu=gnu):
                    raw, _ = elf_image(endian=endian, flags=MIPS32R2_O32 | 0x200, sections=[
                        (SHT_MIPS_ABIFLAGS, abi_record(fp=mips, endian=endian)),
                        (SHT_GNU_ATTRIBUTES, gnu_attribute_section(gnu, endian=endian)),
                    ])
                    self.assertEqual(self.measure(raw)["arch.float_abi"], "hard")

    def test_other_fp_variants_do_not_require_the_legacy_header_flag(self):
        for endian in ("big", "little"):
            for carrier in ("gnu", "section", "segment", "combined"):
                for fp in (0, 1, 2, 3, 5, 6, 7):
                    with self.subTest(endian=endian, carrier=carrier, fp=fp):
                        raw = self.tagged_image(fp, carrier, endian=endian, legacy=False)
                        expected = None if fp == 0 else "soft" if fp == 3 else "hard"
                        self.assertEqual(self.measure(raw)["arch.float_abi"], expected)

    def test_conflicting_hard_float_cannot_publish_a_registry_record(self):
        for carrier in ("gnu", "section", "segment", "combined"):
            for fp in (1, 6):
                with self.subTest(carrier=carrier, fp=fp):
                    raw = self.tagged_image(fp, carrier)
                    status, stdout, err, out = RegistryIntegrationCases.run_tool(
                        self, raw, "--expect-abi", "o32", "--expect-float-abi", "hard",
                    )
                    self.assertEqual(status, 2, err)
                    self.assertEqual(stdout, "")
                    self.assertIn("error[elf_abi_conflict]", err)
                    self.assertFalse(out.exists())


class GNUAttributeCases(FixtureCase):
    def test_gnu_only_mips_metadata_in_both_classes_and_byte_orders(self):
        for bits in (32, 64):
            for endian in ("big", "little"):
                for fp, expected in ((1, "hard"), (3, "soft")):
                    with self.subTest(bits=bits, endian=endian, fp=fp):
                        raw, _ = elf_image(
                            bits=bits, endian=endian, kind=3, names=True,
                            sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(fp, endian=endian))],
                        )
                        claims = self.measure(raw)
                        self.assertEqual(claims["arch.float_abi"], expected)
                        self.assertEqual(claims["arch.word_bits"], bits)
                        self.assertEqual(claims["arch.endianness"], endian)
                        self.assertEqual(claims["arch.abi"], "o32" if bits == 32 else "n64")

    def test_powerpc_float_field_is_separate_from_long_double_and_abi(self):
        for machine, bits in ((20, 32), (21, 64)):
            for endian in ("big", "little"):
                for tag, expected in ((0, None), (2, "soft"), (13, "hard"), (12, None)):
                    with self.subTest(machine=machine, endian=endian, tag=tag):
                        raw, _ = elf_image(
                            machine=machine, bits=bits, endian=endian,
                            sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(tag, endian=endian))],
                        )
                        claims = self.measure(raw)
                        self.assertEqual(claims["arch.isa"], "powerpc")
                        self.assertEqual(claims["arch.float_abi"], expected)
                        self.assertIsNone(claims.get("arch.abi"))
                        self.assertNotIn("arch.soc", claims)

    def test_unknown_vendors_and_nonfile_scopes_leave_float_unknown(self):
        candidates = (
            gnu_attribute_section(3, vendor=b"another-vendor"),
            gnu_attribute_section(scope=2, payload=b"\x01\0\x04\x03"),
            gnu_attribute_section(scope=3, payload=b"\x01\0\x04\x03"),
            gnu_attribute_section(scope=99, payload=b"\xff"),
            gnu_attribute_section(0),
            gnu_attribute_section(),
        )
        for index, section in enumerate(candidates):
            with self.subTest(case=index):
                raw, _ = elf_image(sections=[(SHT_GNU_ATTRIBUTES, section)])
                self.assertIsNone(self.measure(raw)["arch.float_abi"])

    def test_gnu_payload_is_used_by_section_type_not_by_byte_pattern_or_name(self):
        payload = gnu_attribute_section(3)
        # The existing fixture writer names both of these '.MIPS.abiflags';
        # the GNU section must still be read, and the PROGBITS decoy ignored.
        typed, _ = elf_image(sections=[(SHT_GNU_ATTRIBUTES, payload)], names=True)
        decoy, _ = elf_image(sections=[(1, payload)], names=True)
        self.assertEqual(self.measure(typed)["arch.float_abi"], "soft")
        self.assertIsNone(self.measure(decoy)["arch.float_abi"])

    def test_gnu_and_mips_segment_information_agrees_or_fills_an_unspecified_tag(self):
        for mips, gnu, expected in ((3, 3, "soft"), (0, 3, "soft"), (3, 0, "soft"),
                                    (6, 6, "hard"), (0, 0, None)):
            with self.subTest(mips=mips, gnu=gnu):
                raw, _ = elf_image(
                    sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(gnu))],
                    segments=[(PT_MIPS_ABIFLAGS, abi_record(fp=mips))],
                )
                self.assertEqual(self.measure(raw)["arch.float_abi"], expected)

    def test_different_hard_float_variants_are_still_source_conflicts(self):
        for mips, gnu in ((1, 6), (6, 1), (1, 3), (3, 1)):
            with self.subTest(mips=mips, gnu=gnu):
                raw, _ = elf_image(sections=[
                    (SHT_MIPS_ABIFLAGS, abi_record(fp=mips)),
                    (SHT_GNU_ATTRIBUTES, gnu_attribute_section(gnu)),
                ])
                self.refuses("elf_abi_conflict", raw)

    def test_gnu_only_mips_evidence_cannot_bypass_header_or_abi_constraints(self):
        good, _ = elf_image(sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(6))])
        self.assertEqual(self.measure(good)["arch.float_abi"], "hard")
        for bits, flags in ((32, 0x80000020), (64, 0x80000000), (32, 0x70003000)):
            with self.subTest(bits=bits, flags=hex(flags)):
                bad, _ = elf_image(
                    bits=bits, flags=flags,
                    sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(6))],
                )
                self.refuses("elf_abi_conflict", bad)
        bad, _ = elf_image(
            flags=MIPS32R2_O32 | 0x200,
            sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(3))],
        )
        self.refuses("elf_abi_conflict", bad)
        unspecified, _ = elf_image(
            flags=MIPS32R2_O32 | 0x200,
            sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(0))],
        )
        self.assertEqual(self.measure(unspecified)["arch.float_abi"], "hard")
        # EF_MIPS_FP64 denotes the deprecated FP64 convention (4). Agreement
        # between two modern FP64 tags (6) cannot erase that header conflict.
        legacy_hard, _ = elf_image(flags=MIPS32R2_O32 | 0x200, sections=[
            (SHT_MIPS_ABIFLAGS, abi_record(fp=6)),
            (SHT_GNU_ATTRIBUTES, gnu_attribute_section(6)),
        ])
        self.refuses("elf_abi_conflict", legacy_hard)
        wrong_width, _ = elf_image(flags=0x80000020, sections=[
            (SHT_MIPS_ABIFLAGS, abi_record(fp=0, isa=64, gpr=1)),
            (SHT_GNU_ATTRIBUTES, gnu_attribute_section(3)),
        ])
        self.refuses("elf_abi_conflict", wrong_width)

    def test_separate_gnu_sections_must_agree_even_for_zero_or_equal_coarse_names(self):
        matching, _ = elf_image(sections=[
            (SHT_GNU_ATTRIBUTES, gnu_attribute_section(3)),
            (SHT_GNU_ATTRIBUTES, gnu_attribute_section(3)),
        ])
        self.assertEqual(self.measure(matching)["arch.float_abi"], "soft")
        for machine, first, second in ((8, 0, 3), (8, 1, 6), (20, 1, 13)):
            with self.subTest(machine=machine, first=first, second=second):
                raw, _ = elf_image(machine=machine, sections=[
                    (SHT_GNU_ATTRIBUTES, gnu_attribute_section(first)),
                    (SHT_GNU_ATTRIBUTES, gnu_attribute_section(second)),
                ])
                self.refuses("elf_attribute_conflict", raw)

    def test_gnu_section_count_and_aggregate_byte_limits_have_positive_controls(self):
        entry = (SHT_GNU_ATTRIBUTES, gnu_attribute_section(3))
        self.assertEqual(self.measure(elf_image(sections=[entry] * 16)[0])["arch.float_abi"], "soft")
        self.refuses("elf_attribute_too_large", elf_image(sections=[entry] * 17)[0])
        permitted = [
            (SHT_GNU_ATTRIBUTES, padded_gnu_section(32768)),
            (SHT_GNU_ATTRIBUTES, padded_gnu_section(32768)),
        ]
        self.assertEqual(self.measure(elf_image(sections=permitted)[0])["arch.float_abi"], "soft")
        excessive = [permitted[0], (SHT_GNU_ATTRIBUTES, padded_gnu_section(32769))]
        self.refuses("elf_attribute_too_large", elf_image(sections=excessive)[0])

    def test_gnu_metadata_extents_cannot_alias_headers_or_tables(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                raw, layout = elf_image(
                    bits=bits, sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(3))],
                )
                self.assertEqual(self.measure(raw)["arch.float_abi"], "soft")
                sh = layout["section_headers"][1]
                offset_at = sh + (16 if bits == 32 else 24)
                for offset, code in ((0, "elf_attribute_malformed"),
                                     (layout["shoff"], "elf_attribute_malformed"),
                                     (len(raw) + 1, "elf_layout_rejected")):
                    with self.subTest(offset=offset):
                        self.refuses(code, replace_number(raw, layout, offset_at, offset, bits // 8))

    def test_compressed_or_fixed_entry_gnu_sections_are_not_raw_attributes(self):
        for bits in (32, 64):
            with self.subTest(bits=bits):
                raw, layout = elf_image(
                    bits=bits, sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(3))],
                )
                sh = layout["section_headers"][1]
                compressed = replace_number(raw, layout, sh + 8, 0x800, bits // 8)
                entries = replace_number(raw, layout, sh + (36 if bits == 32 else 56), 1, bits // 8)
                self.refuses("elf_attribute_unsupported", compressed)
                self.refuses("elf_attribute_unsupported", entries)

    def test_truncated_attributes_cannot_borrow_from_the_next_section(self):
        good = gnu_attribute_section(3)
        valid, _ = elf_image(sections=[(SHT_GNU_ATTRIBUTES, good), (1, b"\x03")])
        self.assertEqual(self.measure(valid)["arch.float_abi"], "soft")
        bad, _ = elf_image(sections=[(SHT_GNU_ATTRIBUTES, good[:-1]), (1, b"\x03")])
        self.refuses("elf_attribute_malformed", bad)
        status, stdout, err, out = RegistryIntegrationCases.run_tool(self, bad)
        self.assertEqual(status, 2, err)
        self.assertEqual(stdout, "")
        self.assertIn("error[elf_attribute_malformed]", err)
        self.assertFalse(out.exists())

    def test_gnu_only_mips_cli_export_binds_float_to_the_complete_image_digest(self):
        raw, _ = elf_image(sections=[(SHT_GNU_ATTRIBUTES, gnu_attribute_section(3))])
        status, _, err, out = RegistryIntegrationCases.run_tool(
            self, raw, "--expect-abi", "o32", "--expect-float-abi", "soft",
        )
        self.assertEqual(status, 0, err)
        record = json.loads(out.read_text(encoding="ascii"))["records"][0]
        self.assertEqual(record["claim"]["float_abi"], "soft")
        self.assertEqual(record["image"]["digest"], "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertIsNone(record["claim"]["atomic_widths"])

    def test_powerpc_gnu_float_reaches_reconcile_without_a_fabricated_abi(self):
        raw, _ = elf_image(machine=20, sections=[
            (SHT_GNU_ATTRIBUTES, gnu_attribute_section(2)),
        ])
        status, _, err, registry = RegistryIntegrationCases.run_tool(
            self, raw, "--join-model", "S5", "--join-basis", "owner-attested",
            "--revision", "1.2.3.4-5.6", "--expect-float-abi", "soft",
        )
        self.assertEqual(status, 0, err)
        capture = self.directory / "ppc-capture.json"
        capture.write_text(json.dumps({"devices": [{"fields": {
            "serialNum": "00-00-5E-00-53-06:1", "modelNumber": "S5", "modelName": "Sonos Play:5",
            "hardwareVersion": "1.2.3.4-5.6", "softwareVersion": "57.23-74170", "swGen": "1",
            "memory": "32", "flash": "32", "seriesid": "P100", "variant": "0",
        }}]}), encoding="ascii")
        stdout, stderr = io.StringIO(), io.StringIO()
        status = rc.main(
            ["--input", str(capture), "--evidence", str(registry), "--nominal-unit", "MB"],
            stdout=stdout, stderr=stderr,
        )
        self.assertEqual(status, 3, stderr.getvalue())
        profile = json.loads(stdout.getvalue())["profiles"][0]
        self.assertEqual(profile["target"]["float_abi"], "soft")
        self.assertIsNone(profile["target"]["abi"])
        self.assertIsNone(profile["target"]["atomic_widths"])
        self.assertEqual(profile["target"]["images"], [{
            "name": "fixture", "digest": hashlib.sha256(raw).hexdigest(), "digest_algorithm": "sha256",
        }])
        codes = {reason["code"] for reason in profile["reason_codes"]}
        self.assertIn("abi_not_recorded", codes)
        self.assertNotIn("float_abi_not_recorded", codes)
        self.assertFalse(profile["activation_eligible"])

    def test_long_double_only_powerpc_attributes_do_not_imply_a_float_abi(self):
        raw, _ = elf_image(machine=20, sections=[
            (SHT_GNU_ATTRIBUTES, gnu_attribute_section(12)),
        ])
        status, _, err, out = RegistryIntegrationCases.run_tool(self, raw)
        self.assertEqual(status, 0, err)
        record = json.loads(out.read_text(encoding="ascii"))["records"][0]
        self.assertIsNone(record["claim"]["float_abi"])
        self.assertIsNone(record["claim"]["abi"])
        status, _, err, out = RegistryIntegrationCases.run_tool(
            self, raw, "--expect-float-abi", "soft",
        )
        self.assertEqual(status, 2, err)
        self.assertIn("error[abi_mismatch]", err)
        self.assertFalse(out.exists())


class ModuleKernelCases(FixtureCase):
    def module(self, payload, **options):
        sections = options.pop("sections", [(1, payload)])
        defaults = {"machine": 20, "kind": 1, "sections": sections, "names": True}
        raw, layout = elf_image(**(defaults | options))
        old = b".MIPS.abiflags\0"
        return raw.replace(old, b".modinfo\0".ljust(len(old), b"\0")), layout

    def run_report(self, path, *extra, out=None):
        out = out or self.directory / f"kernel-{self.sequence}.local.json"
        stderr = io.StringIO()
        code = ie.main(["module-kernel", "--module", str(path), "--out", str(out), *extra],
                       stdout=io.StringIO(), stderr=stderr)
        return code, stderr.getvalue(), out

    def test_legacy_and_vermagic_in_both_target_families(self):
        release = "2.6.14-rev1"
        for bits, endian, machine, isa, tags in (
            (32, "big", 20, "powerpc", ["kernel_version"]),
            (32, "big", 8, "mips", ["vermagic"]),
            (64, "little", 62, "x86_64", ["kernel_version", "vermagic"]),
        ):
            payload = b"author=PRIVATE-MARKER\0\0" + b"".join(
                (key + "=" + release + (" SMP mod_unload " if key == "vermagic" else "")).encode() + b"\0"
                for key in tags)
            raw, layout = self.module(payload, bits=bits, endian=endian, machine=machine, extended_names=True)
            path = self.image(raw)
            digest = hashlib.sha256(raw).hexdigest()
            code, err, out = self.run_report(path, "--expect-sha256", digest, "--expect-release", release)
            self.assertEqual(code, 0, err)
            report = json.loads(out.read_text())
            self.assertEqual((report["isa"], report["word_bits"], report["endianness"]), (isa, bits, endian))
            self.assertEqual((report["module_target_release"], report["sha256"]), (release, digest))
            self.assertEqual(report["source"], {"section": ".modinfo", "tags": tags,
                                                "file_offset": layout["section_data"][0], "size": len(payload)})
            self.assertNotIn("PRIVATE-MARKER", out.read_text())
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)

    def test_missing_conflicting_and_malformed_metadata(self):
        for payload, expected in (
            (b"license=vermagic=2.6.14\0", "target_absent"),
            (b"vermagic=2.6.14-rc1 SMP\0kernel_version=2.6.14\0", "target_conflict"),
            (b"kernel_version=2.6.14\0vermagic=2.6.14-malformed", "module_layout_rejected"),
            (b"kernel_version=2.4.20 /PRIVATE-MARKER\0", "target_malformed"),
            (b"vermagic= SMP\0", "target_malformed"),
            (b"vermagic=2.6.14" + b"x" * 65 + b"\0", "target_malformed"),
            (b"x" * (256 * 1024) + b"\0", "module_layout_rejected"),
        ):
            with self.subTest(expected=expected, length=len(payload)):
                path = self.image(self.module(payload)[0])
                code, err, out = self.run_report(path)
                self.assertEqual(code, 2)
                self.assertIn(f"error[{expected}]", err)
                self.assertNotIn("PRIVATE-MARKER", err)
                self.assertFalse(out.exists())

    def test_only_unique_explicit_relocatable_modinfo_can_declare_a_target(self):
        payload = b"vermagic=2.6.35\0"
        raw, layout = self.module(payload)
        decoy = raw.replace(b".modinfo\0", b".comment\0")
        # Mutate only section offsets or flags; retain the release bytes for every case.
        overlapping = replace_number(raw, layout, layout["section_headers"][1] + 16, layout["shoff"])
        compressed = replace_number(raw, layout, layout["section_headers"][1] + 8, 0x800)
        for candidate, expected in (
            (self.module(payload, kind=2)[0], "not_module"),
            (decoy, "target_absent"),
            (self.module(payload, sections=[(1, payload), (1, payload)])[0], "module_layout_rejected"),
            (self.module(payload, sections=[(8, payload)])[0], "module_layout_rejected"),
            (overlapping, "module_layout_rejected"), (compressed, "module_layout_rejected"),
        ):
            code, err, out = self.run_report(self.image(candidate))
            self.assertEqual(code, 2, err)
            self.assertIn(f"error[{expected}]", err)
            self.assertFalse(out.exists())

    def test_output_and_digest_guards_preserve_previous_report(self):
        path = self.image(self.module(b"vermagic=2.6.14-suffix SMP\0")[0])
        code, _, out = self.run_report(path)
        self.assertEqual(code, 0)
        original = out.read_bytes()
        for flag, value, error in (("--expect-release", "2.6.14", "target_mismatch"),
                                   ("--expect-sha256", "0" * 64, "digest_mismatch")):
            code, err, _ = self.run_report(path, "--overwrite", flag, value, out=out)
            self.assertEqual(code, 2, err)
            self.assertIn(error, err)
            self.assertEqual(out.read_bytes(), original)
        self.assertEqual(self.run_report(path, out=out)[0], 5)
        self.assertEqual(self.run_report(path, out=self.directory / "public.json")[0], 5)
        self.assertEqual(self.run_report(path, out=path)[0], 5)


if __name__ == "__main__":
    unittest.main()
