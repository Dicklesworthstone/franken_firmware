#!/usr/bin/env python3
"""Independent GNU object-attribute wire fixtures and bounded-parser regressions.

Run: python3 -B -I -m unittest discover -s inventory -p 'test_elf_attributes.py' -v
Fixtures follow GNU Object Attributes and the binutils OAv1 writer. The
literal vectors below do not use this module's fixture constructors.
"""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "ffw_elf_attributes_under_test", Path(__file__).with_name("elf_attributes.py"))
A = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(A)


def scope(payload=b"", *, endian="little", tag=b"\x01"):
    """OAv1 subsection: encoded scope tag, total u32 length, then payload."""
    return tag + (len(tag) + 4 + len(payload)).to_bytes(4, endian) + payload


def vendor(name=b"gnu", payload=b"", *, endian="little"):
    """Vendor span: total u32 length, NTBS name, then vendor-private data."""
    return (5 + len(name) + len(payload)).to_bytes(4, endian) + name + b"\0" + payload


def section(payload=b"", *, endian="little"):
    return b"A" + vendor(payload=scope(payload, endian=endian), endian=endian)


class TestGNUAttributes(unittest.TestCase):
    def refused(self, data, code="elf_attribute_malformed", *, endian="little", machine=8):
        with self.assertRaises(A.ElfAttributeError) as caught:
            A.gnu_float_abi(data, endian, machine)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), caught.exception.message)
        return caught.exception

    def test_literal_big_and_little_endian_mips_vectors(self):
        # 0x0f vendor span; "gnu\0"; file scope1 of length7; tag4=3 (soft).
        big = bytes.fromhex("41 0000000f 676e7500 01 00000007 0403")
        little = bytes.fromhex("41 0f000000 676e7500 01 07000000 0403")
        self.assertEqual(A.gnu_float_abi(big, "big", 8), ("soft", 3))
        self.assertEqual(A.gnu_float_abi(little, "little", 8), ("soft", 3))
        self.refused(big, endian="little")
        self.refused(little, endian="big")

    def test_literal_powerpc_long_double_composite(self):
        # PowerPC 13 = IEEE long double (12) plus double-precision hard FP (1).
        raw = bytes.fromhex("41 0000000f 676e7500 01 00000007 040d")
        self.assertEqual(A.gnu_float_abi(raw, "big", 20), ("hard", 13))
        self.assertEqual(A.gnu_float_abi(raw, "big", 21), ("hard", 13))
        self.refused(raw, "elf_attribute_unsupported", endian="big", machine=8)

    def test_all_declared_mips_fp_values(self):
        names = (None, "hard", "hard", "soft", "hard", "hard", "hard", "hard")
        for endian in ("big", "little"):
            for value, name in enumerate(names):
                with self.subTest(endian=endian, value=value):
                    self.assertEqual(A.gnu_float_abi(section(bytes((4, value)), endian=endian),
                                                     endian, 8), (name, value))

    def test_powerpc_float_and_long_double_fields_are_independent(self):
        names = (None, "hard", "soft", "hard")
        for machine in (20, 21):
            for endian in ("big", "little"):
                for long_double in (0, 4, 8, 12):
                    for fp, name in enumerate(names):
                        value = long_double | fp
                        with self.subTest(machine=machine, endian=endian, value=value):
                            self.assertEqual(A.gnu_float_abi(section(bytes((4, value)), endian=endian),
                                                             endian, machine), (name, value))

    def test_absent_and_explicit_unspecified_remain_distinguishable(self):
        self.assertEqual(A.gnu_float_abi(b"A", "little", 8), (None, None))
        self.assertEqual(A.gnu_float_abi(section(), "little", 8), (None, None))
        self.assertEqual(A.gnu_float_abi(section(b"\x04\x00"), "little", 8), (None, 0))
        self.assertEqual(A.gnu_float_abi(section(b"\x04\x08"), "little", 20), (None, 8))

    def test_unknown_vendors_are_opaque_and_names_must_match_exactly(self):
        for name in (b"GNU", b"gnu.extra", b"aeabi", b"", b"\xff"):
            # Private data is intentionally not a GNU subsection.
            raw = b"A" + vendor(name, b"\xff\x04\x03\x80")
            self.assertEqual(A.gnu_float_abi(raw, "little", 8), (None, None))
        mixed = b"A" + vendor(b"other", b"\xff\x04\x03\x80") + vendor(
            payload=scope(b"\x04\x01"))
        self.assertEqual(A.gnu_float_abi(mixed, "little", 8), ("hard", 1))

    def test_section_symbol_and_unknown_scopes_cannot_supply_file_claims(self):
        # Scope2 applies to section7; scope3 to symbol9. Each index list ends0.
        payload = scope(b"\x07\x00\x04\x03", tag=b"\x02")
        payload += scope(b"\x09\x00\x04\x01", tag=b"\x03")
        payload += scope(b"\x04\x03", tag=b"\x81\x01")  # Unknown scope129.
        raw = b"A" + vendor(payload=payload)
        self.assertEqual(A.gnu_float_abi(raw, "little", 8), (None, None))
        raw += vendor(payload=scope(b"\x04\x06"))
        self.assertEqual(A.gnu_float_abi(raw, "little", 8), ("hard", 6))

    def test_unknown_attributes_and_compatibility_do_not_desynchronize_tag4(self):
        # Odd tag5 carries a string containing bytes that resemble tag4.
        # Even tag6 and tag32's first value both exercise ULEB32_MAX.
        attrs = b"\x05secret-\x04\x03\0\x06\xff\xff\xff\xff\x0f"
        attrs += b"\x20\xff\xff\xff\xff\x0fvendor-private\0\x04\x07"
        for endian in ("big", "little"):
            self.assertEqual(A.gnu_float_abi(section(attrs, endian=endian), endian, 8),
                             ("hard", 7))
        # The largest odd tag is still a string, not a numeric FP declaration.
        attrs = b"\xff\xff\xff\xff\x0fignored\0\x04\x03"
        self.assertEqual(A.gnu_float_abi(section(attrs), "little", 8), ("soft", 3))

    def test_nonminimal_but_bounded_ulebs_are_accepted(self):
        # ULEB128 permits redundant zero groups. Length includes both scope bytes.
        attrs = b"\x84\x00\x83\x00"
        raw = b"A" + vendor(payload=scope(attrs, tag=b"\x81\x00"))
        self.assertEqual(A.gnu_float_abi(raw, "little", 8), ("soft", 3))
        attrs = b"\x84\x80\x80\x80\x00\x83\x80\x80\x80\x00"
        self.assertEqual(A.gnu_float_abi(section(attrs), "little", 8), ("soft", 3))

    def test_equal_duplicates_across_file_scopes_and_vendors_are_accepted(self):
        for value, machine, result in ((3, 8, "soft"), (5, 20, "hard"), (0, 8, None)):
            attrs = bytes((4, value))
            body = scope(attrs + attrs) + scope(attrs)
            raw = b"A" + vendor(payload=body) + vendor(payload=scope(attrs))
            self.assertEqual(A.gnu_float_abi(raw, "little", machine), (result, value))

    def test_distinct_file_declarations_are_not_merged_or_last_wins(self):
        for first, second, machine in ((1, 2, 8), (1, 3, 8), (0, 3, 8),
                                       (1, 3, 20), (5, 9, 20), (1, 5, 21)):
            with self.subTest(first=first, second=second, machine=machine):
                attrs = bytes((4, first, 4, second))
                self.refused(section(attrs), "elf_attribute_conflict", machine=machine)
                raw = b"A" + vendor(payload=scope(bytes((4, first))))
                raw += vendor(payload=scope(bytes((4, second))))
                self.refused(raw, "elf_attribute_conflict", machine=machine)

    def test_reserved_float_values_refuse_even_if_low_bits_look_known(self):
        for machine, value in ((8, 8), (8, 127), (20, 16), (20, 17), (21, 18)):
            self.refused(section(bytes((4, value))), "elf_attribute_unsupported", machine=machine)
        self.refused(section(b"\x04\xff\xff\xff\xff\x0f"), "elf_attribute_unsupported")

    def test_format_and_call_arguments_are_validated(self):
        self.refused(b"")
        for data in (b"B", b"\0", b"\xff"):
            self.refused(data, "elf_attribute_unsupported")
        for machine in (40, 0, 8.0, True, "8", None):
            self.refused(section(b"\x04\x03"), "elf_attribute_unsupported", machine=machine)
        for endian in ("<", ">", "native", "", None):
            self.refused(section(b"\x04\x03"), "elf_attribute_unsupported", endian=endian)
        for data in (None, "A", 65, [65]):
            self.refused(data)

    def test_truncated_vendor_envelopes_never_return_an_early_claim(self):
        raw = bytes.fromhex("41 0f000000 676e7500 01 07000000 0403")
        # Every incomplete nonempty vendor span must fail, not report soft.
        for end in range(2, len(raw)):
            with self.subTest(end=end):
                self.refused(raw[:end])
        for length in (0, 1, 4, 0xFFFFFFFF):
            self.refused(b"A" + length.to_bytes(4, "little") + b"gnu\0")
        self.refused(raw + b"\x01\x02")

    def test_vendor_name_terminator_must_be_inside_declared_span(self):
        # The next vendor's length contains NULs, outside this vendor's span.
        raw = b"A\x08\0\0\0gnuX" + vendor(b"other", b"")
        self.refused(raw)

    def test_subsection_length_must_include_prefix_and_stay_inside_vendor(self):
        for declared in (0, 1, 4, 8, 0xFFFFFFFF):
            body = b"\x01" + declared.to_bytes(4, "little") + b"\x04\x03"
            self.refused(b"A" + vendor(payload=body))
        self.refused(b"A" + vendor(payload=b"\x01\x05\0"))
        # Unknown scopes are skipped only after validating their length.
        self.refused(b"A" + vendor(payload=b"\x02\xff\xff\xff\xff"))
        # A multibyte scope tag must be included in its own declared size.
        self.refused(b"A" + vendor(payload=b"\x81\0\x05\0\0\0"))

    def test_attribute_values_cannot_read_past_their_scope(self):
        for attrs in (b"\x04", b"\x04\x80", b"\x05unterminated",
                      b"\x20", b"\x20\x01", b"\x20\x01unterminated"):
            with self.subTest(attrs=attrs):
                self.refused(section(attrs))
        # A terminating NUL in the next subsection cannot complete this string.
        body = scope(b"\x05secret") + scope(b"\x04\x03")
        self.refused(b"A" + vendor(payload=body))

    def test_uleb_overflow_and_unterminated_encodings_refuse(self):
        malformed = (b"\x80", b"\x80\x80\x80\x80\x80\x00",
                     b"\xff\xff\xff\xff\x10", b"\xff\xff\xff\xff\x8f")
        for value in malformed:
            with self.subTest(value=value):
                self.refused(section(b"\x04" + value))
                self.refused(section(value))
                self.refused(b"A" + vendor(payload=value))
        # Overflow also applies to unknown even-tag values.
        self.refused(section(b"\x06\xff\xff\xff\xff\x10\x04\x03"))

    def test_whole_section_limit_is_checked_before_parsing_or_copying(self):
        # Exactly64KiB of private vendor data is bounded and may be ignored.
        payload = b"x" * (A.MAX_ATTRIBUTE_BYTES - 1 - 4 - len(b"opaque\0"))
        raw = b"A" + vendor(b"opaque", payload)
        self.assertEqual(len(raw), A.MAX_ATTRIBUTE_BYTES)
        self.assertEqual(A.gnu_float_abi(raw, "little", 8), (None, None))
        self.refused(raw + b"x", "elf_attribute_too_large")
        # A non-byte memoryview's element count is not its byte length.
        view = memoryview(bytearray(A.MAX_ATTRIBUTE_BYTES + 2)).cast("H")
        self.refused(view, "elf_attribute_too_large")

    def test_vendor_and_attribute_string_limits(self):
        raw = b"A" + vendor(b"v" * A.MAX_VENDOR_BYTES)
        self.assertEqual(A.gnu_float_abi(raw, "little", 8), (None, None))
        self.refused(b"A" + vendor(b"v" * (A.MAX_VENDOR_BYTES + 1)),
                     "elf_attribute_too_large")
        attrs = b"\x05" + b"x" * A.MAX_STRING_BYTES + b"\0\x04\x03"
        self.assertEqual(A.gnu_float_abi(section(attrs), "little", 8), ("soft", 3))
        attrs = b"\x05" + b"x" * (A.MAX_STRING_BYTES + 1) + b"\0\x04\x03"
        self.refused(section(attrs), "elf_attribute_too_large")
        attrs = b"\x20\x00" + b"x" * (A.MAX_STRING_BYTES + 1) + b"\0"
        self.refused(section(attrs), "elf_attribute_too_large")

    def test_bytes_like_inputs_are_snapshotted_and_released_views_refuse(self):
        raw = section(b"\x04\x03")
        for value in (raw, bytearray(raw), memoryview(raw)):
            self.assertEqual(A.gnu_float_abi(value, "little", 8), ("soft", 3))
        released = memoryview(raw)
        released.release()
        self.refused(released)

    def test_errors_do_not_echo_attribute_strings_or_values(self):
        marker = "PRIVATE-ATTRIBUTE-SENTINEL"
        attrs = b"\x05" + marker.encode("ascii")  # Missing NTBS terminator.
        err = self.refused(section(attrs))
        self.assertNotIn(marker, str(err))
        self.assertNotIn(marker, repr(err))
        err = self.refused(section(b"\x04\x03"), "elf_attribute_unsupported", endian=marker)
        self.assertNotIn(marker, str(err))


if __name__ == "__main__":
    unittest.main()
