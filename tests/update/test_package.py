"""Ordinary-file, fault and CLI checks for the offline U02 package producer.

All key material is published RFC 8032 test material. Fixtures are preserved in
fresh temporary directories. No device, network, Rust build or payload process
is used. CLI children use U01's existing bounded owned-process primitive.
"""

from __future__ import annotations

import contextlib
import copy
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import time
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "update"))

import ffw_crypto
import ffw_package as package
from ffw_errors import PackageError

CLI = ROOT / "scripts/update/ffw-package"
TEST_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
OTHER_TEST_SEED = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
)


def _bounded_runner():
    # Reuse the actual Q00/U01 process owner instead of growing another runner.
    names = ("case_log", "reference", "scenarios")
    held = {name: sys.modules.pop(name) for name in names if name in sys.modules}
    saved_path, saved_bytecode = list(sys.path), sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(
            "_package_u01_process_owner", ROOT / "tests/u01/e2e.py",
        )
        if spec is None or spec.loader is None:
            raise AssertionError("the bounded process owner is unavailable")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.run_bounded
    finally:
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        for name in names:
            sys.modules.pop(name, None)
        sys.modules.update(held)


RUN_BOUNDED = _bounded_runner()


def configuration() -> dict:
    return {
        "schema": "ffw.u02.package-config.v1",
        "profile_id": "offline-test-board",
        "hw_rev": "R1",
        "kernel_profile": "offline-kernel-profile",
        "isa": "ppc32-be",
        "version": 100,
        "security_version": 5,
        "settings_schema": 3,
        "settings_read_min": 2,
        "calibration_schema": 1,
        "wire_schema": 2,
        "wire_read_min": 1,
        "wire_read_max": 2,
        "features": ["protected_render", "synchronized_groups"],
        "evidence_digest": None,
        "ssh": None,
    }


class PackageFilesAndCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.key = Ed25519PrivateKey.from_private_bytes(TEST_SEED)
        cls.private_pem = cls.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.public_pem = cls.key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.other_public = Ed25519PrivateKey.from_private_bytes(
            OTHER_TEST_SEED,
        ).public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        # This dependency check is mandatory: security tests never skip.
        cls.crypto = ffw_crypto.Crypto()

    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="ffw-u02-package-"))
        self.config = self.root / "config.json"
        self.artifact = self.root / "input.bin"
        self.private = self.root / "published-test-private.pem"
        self.public = self.root / "trusted.pem"
        self.output = self.root / "bundle"
        self.payload = bytes(range(256)) * 513 + b"finite payload tail"
        self.config.write_text(json.dumps(configuration()), encoding="utf-8")
        self.artifact.write_bytes(self.payload)
        self.private.write_bytes(self.private_pem)
        self.private.chmod(0o600)
        self.public.write_bytes(self.public_pem)

    def create(self, output: Path | None = None) -> dict:
        return package.create_bundle(
            self.config, self.artifact, self.private, output or self.output,
        )

    def refused(self, code: str, function, *args, **kwargs) -> PackageError:
        with self.assertRaises(PackageError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def cli(self, *arguments: str):
        return RUN_BOUNDED(
            [sys.executable, "-B", str(CLI), *map(str, arguments)],
            15, "offline package CLI", cap=16 * 1024, cwd=str(ROOT),
        )

    def create_arguments(self, output: Path | None = None) -> list[str]:
        return [
            "create", "--config", str(self.config),
            "--artifact", str(self.artifact),
            "--private-key", str(self.private),
            "--output-dir", str(output or self.output),
        ]

    @staticmethod
    def replace_bytes(path: Path, value: bytes) -> None:
        path.chmod(0o600)
        path.write_bytes(value)

    def test_create_verify_and_independent_snapshot(self) -> None:
        created = self.create()
        verified = package.verify_bundle(self.output, self.public)
        self.assertEqual(created["status"], "created")
        self.assertEqual(verified["status"], "verified")
        for result in (created, verified):
            self.assertEqual(result["signature"], "verified")
            self.assertEqual(result["payload"], "verified")
            self.assertEqual(result["device_admission"], "not_evaluated")
            self.assertEqual(result["vendor_acceptance"], "not_claimed")
            self.assertEqual(result["artifact_size"], len(self.payload))
            self.assertEqual(
                result["artifact_sha256"], hashlib.sha256(self.payload).hexdigest(),
            )
        self.assertEqual(
            {item.name for item in self.output.iterdir()},
            {"artifact.bin", "manifest.ffwm", "bundle.json"},
        )
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o700)
        for path in self.output.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        self.artifact.write_bytes(b"the original source changed after packaging")
        self.assertEqual((self.output / "artifact.bin").read_bytes(), self.payload)
        package.verify_bundle(self.output, self.public)
        for path in self.output.iterdir():
            self.assertNotIn(self.private_pem, path.read_bytes())
            self.assertNotIn(str(self.private).encode(), path.read_bytes())

    def test_same_inputs_produce_identical_package_bytes(self) -> None:
        self.create()
        second = self.root / "second"
        self.create(second)
        for name in package.BUNDLE_FILES:
            self.assertEqual(
                (self.output / name).read_bytes(), (second / name).read_bytes(),
            )

    def test_existing_output_and_output_symlink_are_never_clobbered(self) -> None:
        self.output.mkdir()
        sentinel = self.output / "existing"
        sentinel.write_bytes(b"preserve this")
        self.refused("output_exists", self.create)
        self.assertEqual(sentinel.read_bytes(), b"preserve this")
        alias = self.root / "alias"
        alias.symlink_to(self.output, target_is_directory=True)
        self.refused("output_exists", self.create, alias)
        self.assertTrue(alias.is_symlink())
        self.assertEqual({p.name for p in self.output.iterdir()}, {"existing"})

    def test_strict_config_refuses_before_output_creation(self) -> None:
        changed = []
        for field, value in (
            ("version", True), ("version", 1 << 32),
            ("profile_id", "UPPERCASE"), ("profile_id", ".bad"),
            ("settings_schema", 0), ("wire_read_max", 1),
            ("features", ["protected_render", "protected_render"]),
            ("features", ["invented_feature"]), ("evidence_digest", "not-a-digest"),
            ("stage", "kernel"), ("flags", 7),
        ):
            item = configuration()
            item[field] = value
            changed.append(json.dumps(item).encode())
        changed.extend((
            b'{"schema":"a","schema":"b"}',
            b"x" * (package.MAX_CONFIG + 1),
            b'{"schema":NaN}',
        ))
        for index, raw in enumerate(changed):
            with self.subTest(case=index):
                self.config.write_bytes(raw)
                target = self.root / ("refused-" + str(index))
                with self.assertRaises(PackageError):
                    self.create(target)
                self.assertFalse(target.exists())

    def test_private_key_permissions_and_artifact_alias_refused(self) -> None:
        self.private.chmod(0o644)
        self.refused("private_key_permissions", self.create)
        self.assertFalse(self.output.exists())
        self.private.chmod(0o600)
        self.refused(
            "artifact_is_private_input", package.create_bundle,
            self.config, self.private, self.private, self.output,
        )
        self.assertFalse(self.output.exists())
        self.private.write_bytes(self.public_pem)
        self.refused("invalid_private_key", self.create)
        self.assertFalse(self.output.exists())

    def test_payload_symlink_hardlink_fifo_directory_and_empty_refused(self) -> None:
        alias = self.root / "symbolic"
        alias.symlink_to(self.artifact)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        directory = self.root / "directory"
        directory.mkdir()
        empty = self.root / "empty"
        empty.write_bytes(b"")
        cases = (
            (alias, "input_not_regular"), (fifo, "input_not_regular"),
            (directory, "input_not_regular"), (empty, "artifact_size_out_of_range"),
        )
        for index, (path, code) in enumerate(cases):
            with self.subTest(kind=code, case=index):
                target = self.root / ("refused-type-" + str(index))
                self.refused(
                    code, package.create_bundle,
                    self.config, path, self.private, target,
                )
                self.assertFalse(target.exists())
        hardlink = self.root / "hardlink"
        os.link(self.artifact, hardlink)
        self.refused(
            "input_alias", package.create_bundle,
            self.config, hardlink, self.private, self.output,
        )
        self.assertFalse(self.output.exists())

    def test_actual_short_writes_complete_without_losing_bytes(self) -> None:
        original = os.write
        partial_calls = []

        def short_write(fd, value):
            if len(value) > 4093:
                partial_calls.append(len(value))
                return original(fd, value[:4093])
            return original(fd, value)

        with mock.patch.object(package.os, "write", side_effect=short_write):
            self.create()
        self.assertTrue(partial_calls)
        self.assertEqual((self.output / "artifact.bin").read_bytes(), self.payload)
        package.verify_bundle(self.output, self.public)

    def test_corrupted_actual_destination_is_not_published_complete(self) -> None:
        original = os.write
        changed = []

        def corrupt_once(fd, value):
            if not changed and len(value) >= package.CHUNK_BYTES:
                damaged = bytearray(value)
                damaged[0] ^= 1
                changed.append(True)
                return original(fd, damaged)
            return original(fd, value)

        with mock.patch.object(package.os, "write", side_effect=corrupt_once):
            self.refused("output_integrity", self.create)
        self.assertTrue(changed)
        self.assertTrue((self.output / "artifact.bin").exists())
        self.assertFalse((self.output / "bundle.json").exists())
        self.refused("bundle_incomplete", package.verify_bundle, self.output, self.public)

    def test_changing_source_during_copy_is_not_signed(self) -> None:
        original = os.read
        source_inode = self.artifact.stat().st_ino
        changed = []

        def change_during_read(fd, amount):
            data = original(fd, amount)
            if (
                not changed and amount >= package.CHUNK_BYTES
                and os.fstat(fd).st_ino == source_inode
            ):
                with self.artifact.open("ab") as output:
                    output.write(b"concurrent change")
                changed.append(True)
            return data

        with mock.patch.object(package.os, "read", side_effect=change_during_read):
            self.refused("input_changed", self.create)
        self.assertTrue(changed)
        self.assertFalse((self.output / "bundle.json").exists())

    def test_sync_failure_before_publication_retains_partial_output(self) -> None:
        with mock.patch.object(package.os, "fsync", side_effect=OSError(errno.EIO, "fault")):
            self.refused("file_io", self.create)
        self.assertTrue(self.output.is_dir())
        self.assertTrue((self.output / "artifact.bin").exists())
        self.assertFalse((self.output / "bundle.json").exists())

    def test_sync_failure_after_descriptor_never_returns_created(self) -> None:
        original = os.fsync
        injected = []

        def late_failure(fd):
            if (
                stat.S_ISDIR(os.fstat(fd).st_mode)
                and (self.output / "bundle.json").exists()
            ):
                injected.append(True)
                raise OSError(errno.EIO, "fault after descriptor")
            return original(fd)

        with mock.patch.object(package.os, "fsync", side_effect=late_failure):
            self.refused("file_io", self.create)
        self.assertTrue(injected)
        # A retained completed copy can be rechecked for present integrity.
        # This is never a proof that the failed fsync made it durable.
        verified = package.verify_bundle(self.output, self.public)
        self.assertEqual(verified["device_admission"], "not_evaluated")

    def test_payload_signature_and_unsigned_descriptor_tampering_refused(self) -> None:
        mutations = (
            ("artifact.bin", lambda raw: bytes([raw[0] ^ 1]) + raw[1:], "artifact_digest_mismatch"),
            ("artifact.bin", lambda raw: raw[:-1], "artifact_size_mismatch"),
            ("artifact.bin", lambda raw: raw + b"extra", "artifact_size_mismatch"),
            ("manifest.ffwm", lambda raw: raw[:-1] + bytes([raw[-1] ^ 1]), "bad_signature"),
            ("bundle.json", lambda raw: raw.replace(b'"key_id":"', b'"key_id":"0'), "bundle_descriptor_mismatch"),
        )
        for index, (name, mutate, code) in enumerate(mutations):
            with self.subTest(case=index):
                target = self.root / ("tamper-" + str(index))
                self.create(target)
                path = target / name
                self.replace_bytes(path, mutate(path.read_bytes()))
                self.refused(code, package.verify_bundle, target, self.public)

    def test_external_trust_is_required_and_bundled_key_cannot_replace_it(self) -> None:
        self.create()
        other = self.root / "other-trusted.pem"
        other.write_bytes(self.other_public)
        self.refused("unknown_signing_key", package.verify_bundle, self.output, other)
        package.verify_bundle(self.output, self.public)
        (self.output / "replacement-trust.pem").write_bytes(self.other_public)
        self.refused(
            "unexpected_bundle_entry", package.verify_bundle, self.output, self.public,
        )

    def test_descriptor_duplicates_bounds_and_missing_completion_refused(self) -> None:
        for index, content in enumerate((
            b'{"schema":"a","schema":"b"}',
            b" " * (package.MAX_DESCRIPTOR + 1),
            b'{"artifact_size":true}',
        )):
            with self.subTest(case=index):
                target = self.root / ("descriptor-" + str(index))
                self.create(target)
                self.replace_bytes(target / "bundle.json", content)
                with self.assertRaises(PackageError):
                    package.verify_bundle(target, self.public)
        incomplete = self.root / "incomplete"
        incomplete.mkdir()
        (incomplete / "artifact.bin").write_bytes(self.payload)
        self.refused(
            "bundle_incomplete", package.verify_bundle, incomplete, self.public,
        )

    def test_metadata_changes_during_payload_hash_refuse_success(self) -> None:
        original = package._hash_exact
        for index, name in enumerate(("manifest.ffwm", "bundle.json")):
            with self.subTest(metadata=name):
                target = self.root / ("concurrent-" + str(index))
                self.create(target)
                changed = []

                def mutate_metadata(fd, size):
                    digest = original(fd, size)
                    path = target / name
                    self.replace_bytes(path, path.read_bytes() + b" ")
                    changed.append(True)
                    return digest

                with mock.patch.object(package, "_hash_exact", side_effect=mutate_metadata):
                    self.refused(
                        "input_changed", package.verify_bundle, target, self.public,
                    )
                self.assertTrue(changed)

    def test_verify_rejects_symlink_and_hardlink_payloads(self) -> None:
        # Construct copies in new directories; never delete or replace an
        # existing output entry just to create the alias.
        self.create()
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                target = self.root / kind
                target.mkdir()
                for name in ("manifest.ffwm", "bundle.json"):
                    (target / name).write_bytes((self.output / name).read_bytes())
                if kind == "symlink":
                    (target / "artifact.bin").symlink_to(self.artifact)
                    code = "input_not_regular"
                else:
                    os.link(self.artifact, target / "artifact.bin")
                    code = "input_alias"
                self.refused(code, package.verify_bundle, target, self.public)

    def test_encrypted_private_key_via_fd_and_cli_parser(self) -> None:
        password = b"published-test-passphrase"
        encrypted = self.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        )
        self.private.write_bytes(encrypted)
        self.refused("invalid_private_key", self.create)
        self.assertFalse(self.output.exists())
        secret = self.root / "published-test-password"
        secret.write_bytes(password + b"\n")
        secret.chmod(0o600)
        with secret.open("rb") as stream:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = package.main([
                    *self.create_arguments(), "--passphrase-fd", str(stream.fileno()),
                ])
        self.assertEqual(code, 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["status"], "created")
        self.assertNotIn(password.decode(), out.getvalue() + err.getvalue())
        package.verify_bundle(self.output, self.public)

    def test_pipe_passphrase_mode_is_restored_on_success_and_timeout(self) -> None:
        for initially_blocking in (True, False):
            with self.subTest(blocking=initially_blocking):
                read_fd, write_fd = os.pipe()
                try:
                    os.set_blocking(read_fd, initially_blocking)
                    os.write(write_fd, b"public-test-password\r\n")
                    os.close(write_fd)
                    write_fd = None
                    self.assertEqual(
                        package.read_passphrase_fd(read_fd), b"public-test-password",
                    )
                    self.assertEqual(os.get_blocking(read_fd), initially_blocking)
                finally:
                    os.close(read_fd)
                    if write_fd is not None:
                        os.close(write_fd)
        read_fd, write_fd = os.pipe()
        try:
            started = time.monotonic()
            self.refused(
                "passphrase_timeout", package.read_passphrase_fd, read_fd, timeout=0.05,
            )
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertTrue(os.get_blocking(read_fd))
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_pipe_readiness_race_retries_nonblocking_under_same_deadline(self) -> None:
        read_fd, write_fd = os.pipe()
        reads = []

        def raced_read(fd, size):
            self.assertEqual(fd, read_fd)
            self.assertFalse(os.get_blocking(fd))
            reads.append(size)
            raise BlockingIOError(errno.EAGAIN, "another reader consumed the byte")

        try:
            with mock.patch.object(
                package.select, "select",
                side_effect=[([read_fd], [], []), ([], [], [])],
            ), mock.patch.object(package.os, "read", side_effect=raced_read):
                self.refused(
                    "passphrase_timeout", package.read_passphrase_fd, read_fd,
                )
            self.assertEqual(len(reads), 1)
            self.assertTrue(os.get_blocking(read_fd))
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_passphrase_size_and_line_rules(self) -> None:
        cases = (
            (b"x" * package.MAX_PASSPHRASE + b"\r\n", None),
            (b"x" * (package.MAX_PASSPHRASE + 1), "passphrase_too_long"),
            (b"", "invalid_passphrase"),
            (b"one\ntwo\n", "invalid_passphrase"),
        )
        for index, (value, code) in enumerate(cases):
            with self.subTest(case=index):
                path = self.root / ("password-" + str(index))
                path.write_bytes(value)
                with path.open("rb") as stream:
                    if code is None:
                        self.assertEqual(
                            package.read_passphrase_fd(stream.fileno()),
                            b"x" * package.MAX_PASSPHRASE,
                        )
                    else:
                        self.refused(code, package.read_passphrase_fd, stream.fileno())

    def test_missing_native_dependencies_fail_with_bounded_codes(self) -> None:
        with mock.patch.object(
            ffw_crypto.importlib, "import_module",
            side_effect=ImportError("secret-bearing loader detail"),
        ):
            self.refused("cryptography_unavailable", ffw_crypto.Crypto)
        with mock.patch.object(ffw_crypto.ctypes.util, "find_library", return_value=None):
            self.refused("libsodium_unavailable", ffw_crypto.Crypto)

    def test_real_cli_create_verify_and_wrong_trust(self) -> None:
        created = self.cli(*self.create_arguments())
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(json.loads(created.stdout)["status"], "created")
        verified = self.cli(
            "verify", "--bundle", self.output, "--trusted-key", self.public,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)["status"], "verified")
        wrong = self.root / "wrong.pem"
        wrong.write_bytes(self.other_public)
        refused = self.cli("verify", "--bundle", self.output, "--trusted-key", wrong)
        self.assertEqual(refused.returncode, 2)
        self.assertEqual(refused.stdout, "")
        self.assertEqual(json.loads(refused.stderr)["reason"], "unknown_signing_key")

    @staticmethod
    def _elf(machine: int, flags: int = 0, entry: int = 0x10054) -> bytes:
        # One four-byte instruction slot in an executable load segment.
        ident = b"\x7fELF\x01\x02\x01" + bytes(9)
        header = struct.pack(">HHIIIII6H", 2, machine, 1, entry, 52, 0, flags, 52, 32, 1, 0, 0, 0)
        segment = struct.pack(">8I", 1, 84, 0x10054, 0, 4, 4, 5, 4)
        return ident + header + segment + bytes(4)

    def _image(self, init: bytes, speaker: bytes) -> list[str]:
        from ffw_initramfs import mkinitramfs

        name = "franken-speaker"
        raw = mkinitramfs.build_cpio_bytes(init, [(name, 0o100755, speaker, None)])
        self.artifact.write_bytes(mkinitramfs.compress_deterministic_gzip(raw))
        files = self.root / "pins.json"
        files.write_text(json.dumps({"schema": mkinitramfs.FILES_SCHEMA, "files": [{
            "source": "unavailable-build-input", "path": name, "mode": "0755",
            "sha256": hashlib.sha256(speaker).hexdigest(),
        }]}))
        return ["--initramfs-files", str(files), "--expected-init-sha256", hashlib.sha256(init).hexdigest()]

    def test_cli_creates_and_verifies_pinned_target_images_for_both_isas(self) -> None:
        with mock.patch.object(sys, "path", [str(ROOT / "toolchain/src"), *sys.path]):
            replay = importlib.import_module("run-qemu-verification")
        staging = self.root / "inspection"
        snapshots = self.root / "snapshots"
        snapshots.mkdir()
        for isa, machine, flags in (("ppc32-be", 20, 0), ("mips32r2-be", 8, 0x70001000)):
            with self.subTest(isa=isa):
                self.config.write_text(json.dumps(dict(configuration(), isa=isa)))
                # Exercise a valid ELF program-header table past 64 KiB.
                elf = bytearray(self._elf(machine, flags))
                late_table = 65536
                elf[28:32] = late_table.to_bytes(4, "big")
                table = elf[52:84]
                elf.extend(bytes(late_table - len(elf)))
                elf.extend(table)
                opts = self._image(bytes(elf), bytes(elf))
                bundle = self.root / isa
                created = self.cli(*self.create_arguments(bundle), *opts)
                self.assertEqual(created.returncode, 0, created.stderr)
                verified = self.cli("verify", "--bundle", bundle, "--trusted-key", self.public, *opts)
                self.assertEqual(verified.returncode, 0, verified.stderr)
                expected = json.loads(created.stdout)["initramfs"]
                release = json.loads(verified.stdout)
                self.assertEqual(release["initramfs"], expected)
                self.assertEqual(expected["init_elf_target"], isa)
                self.assertEqual(expected["init_sha256"], opts[-1])
                self.assertEqual((expected["speaker_executables"], expected["pinned_files"]), (1, 1))
                self.assertEqual((bundle / "artifact.bin").read_bytes(), self.artifact.read_bytes())
                # Pass the signed digest to the same preflight the QEMU CLI uses.
                arch = "ppc" if machine == 20 else "mips"
                payload = bundle / "artifact.bin"
                receipt = replay.stage_replay(arch, str(payload), release["artifact_sha256"],
                                              True, False, staging, snapshots)
                self.assertEqual(receipt["init_sha256"], expected["init_sha256"])
                self.assertEqual((snapshots / receipt["snapshot"]).read_bytes(), payload.read_bytes())
                payload.chmod(0o600)
                payload.write_bytes(payload.read_bytes() + b"changed after package verification")
                with self.assertRaisesRegex(replay.ArchiveReplayError, "sha256 mismatch"):
                    replay.stage_replay(arch, str(payload), release["artifact_sha256"],
                                        True, False, staging, snapshots)


    def test_signed_opaque_package_still_requires_consumer_image_policy(self) -> None:
        opts = self._image(self._elf(20), self._elf(8, 0x70001000))
        self.create()
        verify = ["verify", "--bundle", self.output, "--trusted-key", self.public]
        for suffix, code in ((opts, "initramfs_elf_target"),
                             (opts[:2], "invalid_initramfs_options"),
                             (opts[:-1] + ["0" * 64], "initramfs_tree_mismatch")):
            with self.subTest(code=code):
                result = self.cli(*verify, *suffix)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stderr)["reason"], code)
        Path(opts[1]).write_text(json.dumps({"schema": "ffw.initramfs.files.v1", "files": []}))
        result = self.cli(*verify, *opts)
        self.assertEqual(json.loads(result.stderr)["reason"], "initramfs_tree_mismatch")

    def test_image_mismatch_prevents_signature_and_descriptor_publication(self) -> None:
        from ffw_initramfs import InitramfsPolicy
        for isa, executable, code in (
            ("ppc32-be", self._elf(20, entry=0x10058), "initramfs_elf_entry"),
            ("ppc32-be", self._elf(20)[:-1], "initramfs_elf_format"),
            ("mips32r2-be", self._elf(8, 0x50001000), "initramfs_elf_target"),
            ("mips32r2-be", self._elf(8, 0x70000020), "initramfs_elf_target"),
        ):
            with self.subTest(isa=isa, code=code):
                self.config.write_text(json.dumps(dict(configuration(), isa=isa)))
                opts = self._image(executable, executable)
                policy = InitramfsPolicy.from_options(opts[1], opts[3])
                bundle = self.root / hashlib.sha256(executable).hexdigest()
                with mock.patch.object(ffw_crypto.Crypto, "sign", side_effect=AssertionError("signed invalid image")):
                    self.refused(code, package.create_bundle, self.config, self.artifact,
                                 self.private, bundle, initramfs=policy)
                self.assertFalse((bundle / "manifest.ffwm").exists())
                self.assertFalse((bundle / "bundle.json").exists())

    def test_cli_errors_never_echo_argument_values_or_paths(self) -> None:
        marker = "DO-NOT-ECHO-THIS-SECRET"
        invalid = self.cli("create", "--password", marker)
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(json.loads(invalid.stderr)["reason"], "invalid_arguments")
        self.assertNotIn(marker, invalid.stdout + invalid.stderr)
        missing = self.cli(
            "verify", "--bundle", self.root / marker, "--trusted-key", self.public,
        )
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(json.loads(missing.stderr)["reason"], "file_io")
        self.assertNotIn(marker, missing.stdout + missing.stderr)
        self.assertNotIn(str(self.root), missing.stdout + missing.stderr)


if __name__ == "__main__":
    unittest.main()
