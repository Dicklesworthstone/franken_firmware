"""Offline payload composition, checked against independent newc byte fixtures."""
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "src/mkinitramfs.py"
SPEC = importlib.util.spec_from_file_location("payload_archive_under_test", SCRIPT)
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


def entry(name, data=b"", mode=0o100644):
    fields = (1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name.encode()) + 1, 0)
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in fields)
    header += name.encode() + b"\0"
    return header + b"\0" * (-len(header) % 4) + data + b"\0" * (-len(data) % 4)


def decode_independently(raw):
    """Read the actual serialized path/mode/data, without the production parser."""
    decoded = []
    offset = 0
    while True:
        if raw[offset:offset + 6] != b"070701":
            raise AssertionError("bad newc magic")
        mode = int(raw[offset + 14:offset + 22], 16)
        size = int(raw[offset + 54:offset + 62], 16)
        namesize = int(raw[offset + 94:offset + 102], 16)
        name = raw[offset + 110:offset + 110 + namesize - 1].decode()
        start = (offset + 110 + namesize + 3) // 4 * 4
        decoded.append((name, mode, raw[start:start + size]))
        offset = (start + size + 3) // 4 * 4
        if name == "TRAILER!!!":
            return decoded


class PayloadTests(unittest.TestCase):
    def setUp(self):
        # Retain fixtures for diagnosis; never delete another process's files.
        self.root = Path(tempfile.mkdtemp(prefix="ffw-payload-tests-"))
        self.init = self.root / "init.bin"
        self.init.write_bytes(b"synthetic init")
        self.speaker = self.root / "speaker.bin"
        self.speaker.write_bytes(b"synthetic speaker")
        self.config = self.root / "config.json"
        self.config.write_bytes(b'{"profile":"fixture"}\n')
        self.manifest = self.root / "files.json"
        self.out = self.root / "boot.cpio.gz"
        self.document = {"schema": "ffw.initramfs.files.v1", "files": [
            self.declaration(self.speaker, "usr/bin/franken-speaker", "0755"),
            self.declaration(self.config, "etc/franken/profile.json", "0600"),
        ]}
        self.save_manifest()

    def declaration(self, source, destination, mode):
        return {"source": source.name, "path": destination, "mode": mode,
                "sha256": hashlib.sha256(source.read_bytes()).hexdigest()}

    def save_manifest(self):
        self.manifest.write_text(json.dumps(self.document))

    def cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                              cwd=self.root.parent, capture_output=True, text=True, timeout=15)

    def compose(self, **kwargs):
        files = M.load_files_manifest(self.manifest)
        return M.build(self.init, self.out, M.read_manifest_payloads(files), **kwargs)

    def test_cli_composes_and_verifies_nested_pinned_files(self):
        made = self.cli("--init", self.init, "--out", self.out, "--files-manifest", self.manifest,
                        "--exclusive", "--expected-init-sha256", hashlib.sha256(self.init.read_bytes()).hexdigest())
        self.assertEqual(made.returncode, 0, made.stderr)
        actual = decode_independently(gzip.decompress(self.out.read_bytes()))
        by_name = {name: (mode, data) for name, mode, data in actual}
        names = [name for name, _, _ in actual]
        for parent, child in (("etc", "etc/franken"), ("etc/franken", "etc/franken/profile.json"),
                              ("usr", "usr/bin"), ("usr/bin", "usr/bin/franken-speaker")):
            self.assertLess(names.index(parent), names.index(child))
            self.assertEqual(by_name[parent], (0o040755, b""))
        self.assertEqual(by_name["usr/bin/franken-speaker"], (0o100755, self.speaker.read_bytes()))
        self.assertEqual(by_name["etc/franken/profile.json"], (0o100600, self.config.read_bytes()))
        self.assertNotIn("files.json", by_name)
        checked = self.cli("--verify", self.out, "--files-manifest", self.manifest, "--require-legacy-random")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertEqual(json.loads(made.stdout)["extra_files"], json.loads(checked.stdout)["extra_files"])

    def test_manifest_order_cannot_change_archive_bytes(self):
        self.compose()
        first = self.out.read_bytes()
        self.document["files"].reverse()
        self.save_manifest()
        self.compose()
        self.assertEqual(first, self.out.read_bytes())

    def test_verification_does_not_need_original_payloads(self):
        self.compose()
        for item in self.document["files"]:
            item["source"] = "not-present-anywhere.bin"
        self.save_manifest()
        result = self.cli("--verify", self.out, "--files-manifest", self.manifest)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_verifier_refuses_unlisted_payloads(self):
        self.compose()
        self.document["files"] = self.document["files"][:1]
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, "complete payload manifest"):
            M.verify_manifest_payloads(self.out.read_bytes(), M.load_files_manifest(self.manifest))

    def test_explicit_directory_mode_is_preserved_and_ordered(self):
        raw = M.build_cpio_bytes(b"init", [
            ("private/state/value", 0o100600, b"value", None),
            ("private", 0o040700, b"", None),
        ])
        rows = decode_independently(raw)
        self.assertEqual(next(row for row in rows if row[0] == "private"), ("private", 0o040700, b""))
        self.assertEqual(sum(row[0] == "private" for row in rows), 1)
        M.verify_initramfs_bytes(raw)

    def test_file_parent_and_reserved_parent_conflicts_fail_before_output(self):
        for files in (
            [("a", 0o100644, b"one"), ("a/b", 0o100644, b"two")],
            [("a/b", 0o100644, b"one"), ("a", 0o100644, b"two")],
            [("init/child", 0o100644, b"x")],
            [("dev/null/child", 0o100644, b"x")],
            [("TRAILER!!!/child", 0o100644, b"x")],
        ):
            with self.subTest(files=files), self.assertRaises(ValueError):
                M.build(self.init, self.out, files)
            self.assertFalse(self.out.exists())

    def test_independent_missing_late_or_file_parent_is_rejected(self):
        base = M.build_cpio_bytes(b"init")
        trailer = base.index(b"TRAILER!!!\0") - 110
        prefix = base[:trailer]
        for appended in (
            entry("etc/conf", b"value"),
            entry("etc/conf", b"value") + entry("etc", mode=0o040755),
            entry("etc", b"file") + entry("etc/conf", b"value"),
        ):
            with self.subTest(appended=appended), self.assertRaisesRegex(ValueError, "parent directory"):
                M.verify_initramfs_bytes(prefix + appended + entry("TRAILER!!!", mode=0))

    def test_pinned_payload_hash_and_init_hash_are_enforced_before_writing(self):
        self.speaker.write_bytes(b"changed content")
        failed = self.cli("--init", self.init, "--out", self.out, "--files-manifest", self.manifest)
        self.assertEqual(failed.returncode, 2)
        self.assertIn("pinned sha256", failed.stderr)
        self.assertFalse(self.out.exists())
        failed = self.cli("--init", self.init, "--out", self.out, "--expected-init-sha256", "0" * 64)
        self.assertEqual(failed.returncode, 2)
        self.assertFalse(self.out.exists())

    def test_corrupt_archive_payload_and_permission_drift_are_refused(self):
        files = M.load_files_manifest(self.manifest)
        expected = M.read_manifest_payloads(files)
        for altered in (
            [(name, mode, b"wrong") for name, mode, _ in expected],
            [(name, 0o100777, data) for name, _, data in expected],
        ):
            raw = M.build_cpio_bytes(b"init", [(name, mode, data, None) for name, mode, data in altered])
            with self.assertRaisesRegex(ValueError, "mode/hash"):
                M.verify_manifest_payloads(raw, files)

    def test_pinned_files_cannot_alias_through_newc_hardlinks(self):
        files = M.load_files_manifest(self.manifest)
        self.compose()
        raw = bytearray(gzip.decompress(self.out.read_bytes()))
        for item in files:
            offset = raw.index(item["path"].encode() + b"\0") - 110
            raw[offset + 6:offset + 14] = b"000003e8"  # common inode
            raw[offset + 38:offset + 46] = b"00000002"  # link count
        for verify in (M.verify_initramfs_bytes, lambda data: M.verify_manifest_payloads(data, files)):
            with self.assertRaisesRegex(ValueError, "hard-linked"):
                verify(bytes(raw))

    def test_signed_or_whitespace_newc_numbers_are_not_hex_headers(self):
        raw = entry("empty") + entry("TRAILER!!!", mode=0)
        for invalid in (b"-0000001", b"+0000000", b" 0000000", b"0000000 "):
            altered = raw[:54] + invalid + raw[62:]
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "malformed hex"):
                M.parse_cpio_bytes(altered)

    def test_output_cannot_replace_inputs_even_through_hard_links(self):
        for source in (self.init, self.manifest, self.speaker):
            original = source.read_bytes()
            result = self.cli("--init", self.init, "--out", source, "--files-manifest", self.manifest)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(source.read_bytes(), original)
        os.link(self.speaker, self.out)
        result = self.cli("--init", self.init, "--out", self.out, "--files-manifest", self.manifest)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.speaker.read_bytes(), b"synthetic speaker")

    def test_exclusive_output_and_nonregular_inputs(self):
        self.out.write_bytes(b"existing archive")
        with self.assertRaises(FileExistsError):
            self.compose(exclusive=True)
        self.assertEqual(self.out.read_bytes(), b"existing archive")
        link = self.root / "linked-input"
        link.symlink_to(self.speaker)
        with self.assertRaises((OSError, ValueError)):
            M.read_regular_file(link, 100)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            M.read_regular_file(fifo, 100)
        with self.assertRaisesRegex(ValueError, "ordinary regular file"):
            M.build(self.init, fifo)
        self.assertTrue(fifo.is_fifo())
        with self.assertRaisesRegex(ValueError, "ordinary regular file"):
            M.build(self.init, link)
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.speaker.read_bytes(), b"synthetic speaker")

    def test_replace_publishes_new_inode_and_preserves_ordinary_permissions(self):
        self.compose()
        old = self.out.read_bytes()
        self.out.chmod(0o640)
        old_link = self.root / "previous.cpio.gz"
        os.link(self.out, old_link)
        self.init.write_bytes(b"next generation")
        with self.out.open("rb") as reader:
            receipt = self.compose()
            self.assertEqual(reader.read(), old)
        self.assertEqual(old_link.read_bytes(), old)
        self.assertEqual(self.out.stat().st_mode & 0o777, 0o640)
        self.assertEqual(hashlib.sha256(self.out.read_bytes()).hexdigest(), receipt["archive_sha256"])
        self.assertNotEqual(self.out.read_bytes(), old)

    def test_stage_sync_failure_cannot_publish_partial_image(self):
        self.out.write_bytes(b"retained generation")
        for output, exclusive in ((self.out, False), (self.root / "new", True)):
            with patch.object(os, "fsync", side_effect=OSError("storage fault")):
                with self.assertRaisesRegex(OSError, "storage fault"):
                    M.build(self.init, output, exclusive=exclusive)
        self.assertEqual(self.out.read_bytes(), b"retained generation")
        self.assertFalse((self.root / "new").exists())
        self.assertEqual(list(self.root.glob(".ffw-initramfs-*")), [])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux POSIX ACLs")
    def test_acl_copy_failure_preserves_previous_archive(self):
        self.out.write_bytes(b"private prior archive")
        with patch.object(os, "listxattr", return_value=["system.posix_acl_access"]), \
             patch.object(os, "getxattr", return_value=b"synthetic ACL"), \
             patch.object(os, "setxattr", side_effect=PermissionError("ACL copy denied")):
            with self.assertRaisesRegex(PermissionError, "ACL copy denied"):
                self.compose()
        self.assertEqual(self.out.read_bytes(), b"private prior archive")

    def test_racing_exclusive_publication_preserves_the_winner(self):
        real_link = os.link

        def competing_link(staged, output):
            self.assertEqual(M.verify_initramfs_bytes(staged.read_bytes())["init_size"], len(self.init.read_bytes()))
            with output.open("xb") as winner:
                winner.write(b"other producer")
            real_link(staged, output)

        with patch.object(os, "link", side_effect=competing_link), self.assertRaises(FileExistsError):
            self.compose(exclusive=True)
        self.assertEqual(self.out.read_bytes(), b"other producer")
        self.assertEqual(list(self.root.glob(".ffw-initramfs-*")), [])

    def test_manifest_rejects_unknown_duplicate_unsafe_and_unbounded_fields(self):
        invalid = [
            {**self.document, "unknown": True},
            {"schema": "another-version", "files": []},
        ]
        for field, value in (("path", "../escape"), ("path", "etc/\0conf"), ("path", "init"),
                             ("path", "a" * 256), ("mode", "4755"), ("mode", 755),
                             ("sha256", "not-a-digest"), ("source", "")):
            item = dict(self.document["files"][0], **{field: value})
            invalid.append({"schema": M.FILES_SCHEMA, "files": [item]})
        for document in invalid:
            with self.subTest(document=document):
                self.manifest.write_text(json.dumps(document))
                with self.assertRaises(ValueError):
                    M.load_files_manifest(self.manifest)
        self.manifest.write_text('{"schema":"ffw.initramfs.files.v1","files":[],"files":[]}')
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            M.load_files_manifest(self.manifest)
        with patch.object(M, "MAX_MANIFEST_BYTES", 4), self.assertRaises(ValueError):
            M.load_files_manifest(self.manifest)

    def test_payload_and_decompression_budgets(self):
        with patch.object(M, "MAX_PAYLOAD_BYTES", 20), self.assertRaisesRegex(ValueError, "combined payload"):
            M.build(self.init, self.out, [("payload", 0o100644, b"12345678")])
        self.assertFalse(self.out.exists())
        compressed = gzip.compress(b"x" * 1025)
        with patch.object(M, "MAX_ARCHIVE_BYTES", 1024), self.assertRaisesRegex(ValueError, "uncompressed archive"):
            M.decompress_archive(compressed)
        with patch.object(M, "MAX_ENTRIES", 15), self.assertRaisesRegex(ValueError, "including parent"):
            M.build_cpio_bytes(b"init", [("a/b/c/d", 0o100644, b"value", None)])

    def test_compose_and_verify_against_exact_image_budgets(self):
        self.compose()
        image = self.out.read_bytes()
        cpio = gzip.decompress(image)
        budgets = ["--max-archive-bytes", len(image), "--max-cpio-bytes", len(cpio)]
        compose = ["--init", self.init, "--out", self.out, "--files-manifest", self.manifest]
        verify = ["--verify", self.out, "--files-manifest", self.manifest]
        for args in (compose, verify):
            result = self.cli(*args, *budgets)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["image_budget"], {
                "archive_bytes": len(image), "max_archive_bytes": len(image),
                "cpio_bytes": len(cpio), "max_cpio_bytes": len(cpio),
            })
        for field, limit in (("--max-archive-bytes", len(image)), ("--max-cpio-bytes", len(cpio))):
            for args in (compose, verify):
                with self.subTest(field=field, args=args):
                    result = self.cli(*args, field, limit - 1)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("byte limit", result.stderr)
                    self.assertEqual(self.out.read_bytes(), image)
        self.out.write_bytes(cpio)
        for field in ("--max-archive-bytes", "--max-cpio-bytes"):
            result = self.cli(*verify, field, len(cpio) - 1)
            self.assertEqual(result.returncode, 2)
            self.assertIn("byte limit", result.stderr)

    def test_cpio_limit_applies_across_members_and_cannot_raise_tool_ceiling(self):
        compressed = gzip.compress(b"x" * 120) + gzip.compress(b"y" * 80)
        self.assertEqual(len(M.decompress_archive(compressed, max_cpio_bytes=200)), 200)
        with self.assertRaisesRegex(ValueError, "uncompressed archive"):
            M.decompress_archive(compressed, max_cpio_bytes=199)
        for field in ("--max-archive-bytes", "--max-cpio-bytes"):
            for value in (0, -1, M.MAX_ARCHIVE_BYTES + 1):
                with self.subTest(field=field, value=value):
                    result = self.cli("--init", self.init, "--out", self.out, field, value)
                    self.assertEqual(result.returncode, 2)
                    self.assertFalse(self.out.exists())

    def test_wrong_cli_mode_cannot_silently_ignore_manifest(self):
        result = self.cli("--files-manifest", self.manifest)
        self.assertEqual(result.returncode, 2)
        result = self.cli("--self-test", "--init", self.init, "--out", self.out)
        self.assertEqual(result.returncode, 2)
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()
