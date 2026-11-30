"""Real package/CLI policy checks; fixtures do not establish target execution."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
import ffw_package as package
from ffw_errors import PackageError
from test_package import CLI, RUN_BOUNDED, TEST_SEED, OTHER_TEST_SEED, configuration


def executable(isa: str) -> bytes:
    """ELF32 gABI fields encoded independently of the production inspector."""
    machine, flags = (20, 0) if isa == "ppc32-be" else (8, 0x70001000)
    header = struct.pack(
        ">16sHHIIIIIHHHHHH", b"\x7fELF\x01\x02\x01" + bytes(9),
        2, machine, 1, 0x11000, 52, 0, flags, 52, 32, 1, 0, 0, 0,
    )
    segment = struct.pack(">8I", 1, 0, 0x10000, 0x10000, 0x1004, 0x1104, 5, 0x1000)
    return header + segment + bytes(0x1004 - len(header) - len(segment))


class ReleasePolicyFiles(unittest.TestCase):
    def setUp(self):
        # Preserve each new directory, including refused partial packages.
        self.root = Path(tempfile.mkdtemp(prefix="ffw-release-policy-"))
        self.config = self.root / "config.json"
        self.artifact = self.root / "userspace.elf"
        self.private = self.root / "key.pem"
        self.public = self.root / "public.pem"
        self.store = self.root / "trust.json"
        self.output = self.root / "bundle"
        self.keys = [Ed25519PrivateKey.from_private_bytes(s) for s in (TEST_SEED, OTHER_TEST_SEED)]
        self.raw_keys = [k.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        ) for k in self.keys]
        self.config.write_text(json.dumps(configuration()), encoding="utf-8")
        self.artifact.write_bytes(executable("ppc32-be"))
        self.select_key(0)
        self.write_store()

    def select_key(self, which):
        key = self.keys[which]
        self.private.write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
        self.private.chmod(0o600)
        self.public.write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    def write_store(self, revoked=(), members=(0, 1)):
        raw = json.dumps({
            "schema": "ffw.u02.trust-store.v1",
            "keys": [{"public_key": self.raw_keys[i].hex(), "revoked": i in revoked} for i in members],
        }).encode()
        self.store.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def create(self, output=None, *, strict=True, trust=True):
        return package.create_bundle(
            self.config, self.artifact, self.private, output or self.output,
            require_static_elf=strict, trust_store_path=self.store if trust else None,
        )

    def verify(self, *, strict=True, trust=True):
        return package.verify_bundle(
            self.output, None if trust else self.public,
            require_static_elf=strict, trust_store_path=self.store if trust else None,
        )

    def denied(self, call, *args, code=None, **kwargs):
        with self.assertRaises(PackageError) as caught:
            call(*args, **kwargs)
        if code is None:
            self.assertTrue(caught.exception.code.startswith("elf_"), caught.exception.code)
        else:
            self.assertEqual(caught.exception.code, code)

    def cli(self, *args):
        return RUN_BOUNDED(
            [sys.executable, "-B", str(CLI), *map(str, args)],
            15, "release policy CLI", cap=16 * 1024, cwd=str(ROOT),
        )

    def test_both_target_snapshots_create_and_verify_after_source_changes(self):
        for isa in ("ppc32-be", "mips32r2-be"):
            with self.subTest(isa=isa):
                cfg = configuration()
                cfg["isa"] = isa
                self.config.write_text(json.dumps(cfg), encoding="utf-8")
                self.artifact.write_bytes(executable(isa))
                self.output = self.root / isa
                created = self.create()
                self.artifact.write_bytes(b"source changed after the snapshot")
                checked = self.verify()
                self.assertEqual(created["executable"], checked["executable"])
                self.assertEqual(checked["isa"], isa)
                self.assertEqual(checked["device_admission"], "not_evaluated")
                self.assertEqual(checked["executable"]["runtime_compatibility"], "not_evaluated")
                self.assertEqual(checked["artifact_sha256"], hashlib.sha256(executable(isa)).hexdigest())

    def test_optional_policies_leave_package_bytes_unchanged(self):
        self.create()
        other = self.root / "opaque-default"
        self.create(other, strict=False, trust=False)
        for name in package.BUNDLE_FILES:
            self.assertEqual((self.output / name).read_bytes(), (other / name).read_bytes())
        legacy = package.verify_bundle(other, self.public)
        self.assertNotIn("executable", legacy)
        self.assertNotIn("trust_store_sha256", legacy)

    def test_opaque_payload_and_target_mismatch_are_never_signed_by_strict_mode(self):
        for label, raw in (
            ("archive", b"opaque userspace archive"),
            ("wrong-target", executable("mips32r2-be")),
        ):
            with self.subTest(label=label):
                self.artifact.write_bytes(raw)
                self.output = self.root / label
                self.denied(self.create)
                self.assertTrue((self.output / "artifact.bin").exists())
                self.assertFalse((self.output / "manifest.ffwm").exists())
                self.assertFalse((self.output / "bundle.json").exists())
                self.output = self.root / (label + "-opaque")
                self.create(strict=False)
                self.verify(strict=False)
                self.denied(self.verify)

    def test_native_key_rotation_then_revocation_preserves_only_active_signer(self):
        old = self.output
        self.create()
        self.select_key(1)
        self.output = self.root / "rotated"
        self.create()
        for target in (old, self.output):
            package.verify_bundle(target, trust_store_path=self.store)
        digest = self.write_store(revoked=(0,))
        self.assertEqual(self.verify()["trust_store_sha256"], digest)
        self.denied(package.verify_bundle, old, trust_store_path=self.store, code="revoked_signing_key")
        self.select_key(0)
        refused = self.root / "revoked-create"
        self.denied(self.create, refused, code="revoked_signing_key")
        self.assertFalse(refused.exists())

    def test_unknown_or_revoked_key_refused_before_payload_processing(self):
        self.create()
        for members, revoked, code in (
            ((1,), (), "unknown_signing_key"),
            ((0, 1), (0,), "revoked_signing_key"),
        ):
            with self.subTest(code=code):
                self.write_store(members=members, revoked=revoked)
                with mock.patch.object(package, "_hash_exact") as hashing:
                    self.denied(self.verify, code=code)
                hashing.assert_not_called()
                refused = self.root / code
                self.denied(self.create, refused, code=code)
                self.assertFalse(refused.exists())

    def test_exactly_one_verification_trust_source_required(self):
        self.create()
        self.denied(package.verify_bundle, self.output, code="invalid_trust_source")
        self.denied(
            package.verify_bundle, self.output, self.public,
            trust_store_path=self.store, code="invalid_trust_source",
        )
        for options in ([], ["--trusted-key", self.public, "--trust-store", self.store]):
            result = self.cli("verify", "--bundle", self.output, *options)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["reason"], "invalid_arguments")
            self.assertNotIn(str(self.root), result.stderr)

    def test_store_bytes_are_bound_but_not_written_into_package(self):
        self.create()
        original = self.verify()["trust_store_sha256"]
        self.store.write_bytes(self.store.read_bytes() + b"\n")
        result = self.verify()
        self.assertNotEqual(result["trust_store_sha256"], original)
        self.assertEqual(result["trust_store_sha256"], hashlib.sha256(self.store.read_bytes()).hexdigest())
        self.assertEqual({p.name for p in self.output.iterdir()}, package.BUNDLE_FILES)

    def test_trust_store_mutation_during_copy_prevents_manifest_publication(self):
        real = package._snapshot
        @contextlib.contextmanager
        def mutate(*args, **kwargs):
            with real(*args, **kwargs) as result:
                self.write_store(revoked=(0,))
                yield result
        with mock.patch.object(package, "_snapshot", side_effect=mutate):
            self.denied(self.create, code="input_changed")
        self.assertFalse((self.output / "manifest.ffwm").exists())

    def test_late_trust_replacement_cannot_report_created(self):
        real = package._write_new
        def replace(directory, name, data):
            result = real(directory, name, data)
            if name == "bundle.json":
                replacement = self.root / "replacement-policy"
                replacement.write_bytes(self.store.read_bytes())
                replacement.replace(self.store)
            return result
        with mock.patch.object(package, "_write_new", side_effect=replace):
            self.denied(self.create, code="input_changed")
        self.assertTrue((self.output / "bundle.json").exists())

    def test_destination_changes_during_publication_cannot_report_created(self):
        real = package._write_new
        for stage in ("manifest.ffwm", "bundle.json"):
            for replace in (False, True):
                with self.subTest(stage=stage, replace=replace):
                    self.output = self.root / (stage + str(replace))
                    def change(directory, name, content):
                        result = real(directory, name, content)
                        if name == stage:
                            destination = self.output / "artifact.bin"
                            if replace:
                                alternate = self.root / (stage + str(replace) + "-new")
                                alternate.write_bytes(executable("mips32r2-be"))
                                alternate.replace(destination)
                            else:
                                destination.chmod(0o600)
                                destination.write_bytes(executable("mips32r2-be"))
                        return result
                    with mock.patch.object(package, "_write_new", side_effect=change):
                        self.denied(self.create, code="input_changed")

    def test_trust_store_or_pem_replacement_during_hash_refuses_success(self):
        self.create()
        real = package._hash_exact
        for use_store in (True, False):
            with self.subTest(use_store=use_store):
                path = self.store if use_store else self.public
                def replace(fd, size):
                    digest = real(fd, size)
                    replacement = self.root / ("replacement-" + str(use_store))
                    replacement.write_bytes(path.read_bytes())
                    replacement.replace(path)
                    return digest
                with mock.patch.object(package, "_hash_exact", side_effect=replace):
                    self.denied(self.verify, trust=use_store, code="input_changed")

    def test_trust_input_special_alias_and_oversize_refusals_precede_creation(self):
        original = self.store
        for label in ("symlink", "fifo", "oversize"):
            path = self.root / label
            if label == "symlink":
                path.symlink_to(original)
            elif label == "fifo":
                os.mkfifo(path)
            else:
                path.write_bytes(b" " * (package.MAX_TRUST_STORE + 1))
            self.store = path
            expected = "input_too_large" if label == "oversize" else "input_not_regular"
            refused = self.root / (label + "-output")
            self.denied(self.create, refused, code=expected)
            self.assertFalse(refused.exists())
        self.store = original
        self.artifact = self.store
        self.denied(self.create, code="artifact_is_private_input")

    def test_payload_digest_precedes_elf_inspection(self):
        self.create()
        path = self.output / "artifact.bin"
        path.chmod(0o600)
        raw = bytearray(path.read_bytes())
        raw[-1] ^= 1
        path.write_bytes(raw)
        with mock.patch.object(package, "validate_elf_artifact") as inspect:
            self.denied(self.verify, code="artifact_digest_mismatch")
        inspect.assert_not_called()

    def test_inspection_uses_destination_and_rejects_changed_source(self):
        real = package.validate_elf_artifact
        def inspect(fd, size, isa):
            self.assertNotEqual(os.fstat(fd).st_ino, self.artifact.stat().st_ino)
            self.assertEqual(os.fstat(fd).st_ino, (self.output / "artifact.bin").stat().st_ino)
            result = real(fd, size, isa)
            self.artifact.write_bytes(executable("mips32r2-be"))
            return result
        with mock.patch.object(package, "validate_elf_artifact", side_effect=inspect):
            self.denied(self.create, code="input_changed")
        self.assertFalse((self.output / "manifest.ffwm").exists())

    def test_destination_mutation_during_inspection_prevents_signing(self):
        real = package.validate_elf_artifact
        def inspect(fd, size, isa):
            result = real(fd, size, isa)
            os.lseek(fd, size - 1, os.SEEK_SET)
            os.write(fd, b"\x01")
            return result
        with mock.patch.object(package, "validate_elf_artifact", side_effect=inspect):
            self.denied(self.create, code="input_changed")
        self.assertFalse((self.output / "manifest.ffwm").exists())

    def test_payload_replacement_during_inspection_prevents_verification(self):
        self.create()
        real = package.validate_elf_artifact
        def inspect(fd, size, isa):
            result = real(fd, size, isa)
            replacement = self.root / "replacement-elf"
            replacement.write_bytes(executable("mips32r2-be"))
            replacement.replace(self.output / "artifact.bin")
            return result
        with mock.patch.object(package, "validate_elf_artifact", side_effect=inspect):
            self.denied(self.verify, code="input_changed")

    def test_non_boolean_python_policy_is_refused_before_creation(self):
        self.denied(self.create, strict=1, code="invalid_arguments")
        self.assertFalse(self.output.exists())

    def image_options(self, isa="ppc32-be"):
        from ffw_initramfs import mkinitramfs

        elf = executable(isa)
        raw = mkinitramfs.build_cpio_bytes(elf, [("franken-speaker", 0o100755, elf, None)])
        self.artifact.write_bytes(mkinitramfs.compress_deterministic_gzip(raw))
        pins = self.root / "image-pins.json"
        pins.write_text(json.dumps({"schema": mkinitramfs.FILES_SCHEMA, "files": [{
            "source": "unavailable-build-input", "path": "franken-speaker", "mode": "0755",
            "sha256": hashlib.sha256(elf).hexdigest(),
        }]}), encoding="utf-8")
        return ["--initramfs-files", str(pins), "--expected-init-sha256", hashlib.sha256(elf).hexdigest()]

    def test_initramfs_validation_combines_with_external_signer_policy(self):
        for isa in ("ppc32-be", "mips32r2-be"):
            with self.subTest(isa=isa):
                self.config.write_text(json.dumps(dict(configuration(), isa=isa)), encoding="utf-8")
                self.output = self.root / ("image-" + isa)
                digest = self.write_store()
                options = self.image_options(isa)
                made = self.cli(
                    "create", "--config", self.config, "--artifact", self.artifact,
                    "--private-key", self.private, "--output-dir", self.output,
                    "--trust-store", self.store, *options,
                )
                self.assertEqual(made.returncode, 0, made.stderr)
                checked = self.cli(
                    "verify", "--bundle", self.output, "--trust-store", self.store, *options,
                )
                self.assertEqual(checked.returncode, 0, checked.stderr)
                created, verified = json.loads(made.stdout), json.loads(checked.stdout)
                self.assertEqual(created["initramfs"], verified["initramfs"])
                self.assertEqual(verified["initramfs"]["init_elf_target"], isa)
                self.assertEqual(verified["trust_store_sha256"], digest)
                self.assertNotIn("executable", verified)
                self.write_store(revoked=(0,))
                denied = self.cli(
                    "verify", "--bundle", self.output, "--trust-store", self.store, *options,
                )
                self.assertEqual(denied.returncode, 2)
                self.assertEqual(json.loads(denied.stderr)["reason"], "revoked_signing_key")

    def test_trust_change_during_image_inspection_prevents_signing(self):
        from ffw_initramfs import InitramfsPolicy

        options = self.image_options()
        policy = InitramfsPolicy.from_options(options[1], options[3])
        inspect = package._inspect_initramfs
        def change_policy(*args, **kwargs):
            result = inspect(*args, **kwargs)
            self.write_store(revoked=(0,))
            return result
        with mock.patch.object(package, "_inspect_initramfs", side_effect=change_policy):
            self.denied(
                package.create_bundle, self.config, self.artifact, self.private, self.output,
                trust_store_path=self.store, initramfs=policy, code="input_changed",
            )
        self.assertFalse((self.output / "manifest.ffwm").exists())
        self.assertFalse((self.output / "bundle.json").exists())

    def test_conflicting_artifact_policies_are_refused_before_output(self):
        from ffw_initramfs import InitramfsPolicy

        options = self.image_options()
        policy = InitramfsPolicy.from_options(options[1], options[3])
        self.denied(
            package.create_bundle, self.config, self.artifact, self.private, self.output,
            trust_store_path=self.store, require_static_elf=True, initramfs=policy,
            code="invalid_artifact_policy",
        )
        self.denied(
            package.verify_bundle, self.output, trust_store_path=self.store,
            require_static_elf=True, initramfs=policy, code="invalid_artifact_policy",
        )
        for args in (
            ("create", "--config", self.config, "--artifact", self.artifact,
             "--private-key", self.private, "--output-dir", self.output),
            ("verify", "--bundle", self.output),
        ):
            result = self.cli(*args, "--trust-store", self.store, "--require-static-elf", *options)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stderr)["reason"], "invalid_artifact_policy")
        self.assertFalse(self.output.exists())

    def test_cli_combines_signer_policy_and_executable_check(self):
        made = self.cli(
            "create", "--config", self.config, "--artifact", self.artifact,
            "--private-key", self.private, "--output-dir", self.output,
            "--trust-store", self.store, "--require-static-elf",
        )
        self.assertEqual(made.returncode, 0, made.stderr)
        checked = self.cli(
            "verify", "--bundle", self.output, "--trust-store", self.store,
            "--require-static-elf",
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)
        result = json.loads(checked.stdout)
        self.assertIn("executable", result)
        self.assertEqual(result["trust_store_sha256"], hashlib.sha256(self.store.read_bytes()).hexdigest())
        self.write_store(revoked=(0,))
        denied = self.cli("verify", "--bundle", self.output, "--trust-store", self.store)
        self.assertEqual(denied.returncode, 2)
        self.assertEqual(denied.stdout, "")
        self.assertEqual(json.loads(denied.stderr)["reason"], "revoked_signing_key")
        self.assertNotIn(str(self.root), denied.stderr)


if __name__ == "__main__":
    unittest.main()
