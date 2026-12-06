"""Offline custody of a signed, recoverable update pair across CLI processes."""

import hashlib
import json
import unittest
from unittest.mock import patch

from test_package import configuration
import test_release_policy
import ffw_kit as kit
from ffw_errors import PackageError
import ffw_package as package


class RecoveryKit(unittest.TestCase):
    def setUp(self):
        self.files = test_release_policy.ReleasePolicyFiles()
        self.files.setUp()
        self.previous = self.files.root / "previous-release"
        self.candidate = self.files.root / "candidate-release"
        self.output = self.files.root / "kit"
        self.old = self.build(self.previous, 1)
        self.files.select_key(1)
        self.new = self.build(self.candidate, 2)

    def build(self, destination, version, **fields):
        self.files.config.write_text(json.dumps(dict(configuration(), version=version, **fields)))
        self.files.artifact.write_bytes(bytes([version]) * (package.CHUNK_BYTES + 3))
        return self.files.create(destination, strict=False)

    def prepare(self, output=None):
        return kit.prepare_kit(str(self.previous), str(self.candidate),
                               str(output or self.output), str(self.files.store))

    def test_signed_byte_copies_survive_loss_of_sources(self):
        result = self.files.cli("prepare-kit", "--previous", self.previous, "--candidate", self.candidate,
                                "--output-dir", self.output, "--trust-store", self.files.store)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertEqual(hashlib.sha256((self.output / "kit.json").read_bytes()).hexdigest(),
                         receipt["kit_sha256"])
        for role, original in (("previous", self.previous), ("candidate", self.candidate)):
            for name in package.BUNDLE_FILES:
                saved = self.output / role / name
                self.assertEqual(saved.read_bytes(), (original / name).read_bytes())
                self.assertNotEqual(saved.stat().st_ino, (original / name).stat().st_ino)
            original.rename(original.with_suffix(".offline"))
            checked = package.verify_bundle(self.output / role, trust_store_path=self.files.store)
            self.assertEqual(checked["manifest_sha256"], receipt[role]["manifest_sha256"])

    def test_refuse_rollback_of_security_floor_and_write_into_source(self):
        with self.assertRaisesRegex(PackageError, "output_inside_bundle"):
            self.prepare(self.previous / "unwanted")
        self.assertEqual({p.name for p in self.previous.iterdir()}, package.BUNDLE_FILES)
        self.candidate = self.files.root / "below-floor"
        self.build(self.candidate, 3, security_version=self.old["security_version"] - 1)
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_interrupted_copy_never_publishes_a_complete_pair(self):
        original = kit._copy_package
        def interrupted(source, target, receipt, custody):
            if receipt["manifest_sha256"] == self.new["manifest_sha256"]:
                raise OSError("interrupted")
            return original(source, target, receipt, custody)
        with patch.object(kit, "_copy_package", side_effect=interrupted):
            with self.assertRaisesRegex(PackageError, "file_io"):
                self.prepare()
        self.assertFalse((self.output / "kit.json").exists())
        with self.assertRaisesRegex(PackageError, "output_exists"):
            self.prepare()
        self.assertEqual(self.prepare(self.files.root / "retry")["status"], "prepared")

    def test_replaced_source_is_never_substituted_for_verified_pair(self):
        substitute = self.files.root / "substitute"
        self.build(substitute, 3)
        original = kit._copy_package
        def swap(source, target, receipt, custody):
            if receipt["manifest_sha256"] == self.new["manifest_sha256"]:
                # Change a non-payload file before copy. Final destination
                # verification must still bind the exact original package.
                manifest = self.candidate / "manifest.ffwm"
                manifest.chmod(0o600)
                manifest.write_bytes((substitute / "manifest.ffwm").read_bytes())
            return original(source, target, receipt, custody)
        with patch.object(kit, "_copy_package", side_effect=swap), self.assertRaises(PackageError):
            self.prepare()
        self.assertFalse((self.output / "kit.json").exists())

    def open(self, receipt, role="previous", installed=None, **overrides):
        args = dict(installed_manifest=installed or self.old["manifest_sha256"],
                    floor=self.old["security_version"], settings=self.old["settings_schema"])
        return kit.open_kit(str(self.output), str(self.files.store), receipt["kit_sha256"], role,
                            **(args | overrides))

    def test_trial_failure_and_committed_upgrade_use_distinct_floors(self):
        self.candidate = self.files.root / "new-floor"
        self.new = self.build(self.candidate, 3, security_version=self.old["security_version"] + 1)
        receipt = self.prepare()
        self.assertEqual(self.open(receipt, "candidate")["manifest_sha256"], self.new["manifest_sha256"])
        self.assertEqual(self.open(receipt)["manifest_sha256"], self.old["manifest_sha256"])
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.open(receipt, installed=self.new["manifest_sha256"], allow_downgrade=True)
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.open(receipt, floor=self.new["security_version"])

    def test_restart_requires_current_trust_for_the_selected_package(self):
        receipt = self.prepare()
        self.files.write_store(revoked=(1,))
        self.previous.rename(self.previous.with_suffix(".offline"))
        self.candidate.rename(self.candidate.with_suffix(".offline"))
        result = self.files.cli(
            "open-kit", "--kit", self.output, "--kit-sha256", receipt["kit_sha256"],
            "--select", "previous", "--installed-manifest", self.old["manifest_sha256"],
            "--security-floor", self.old["security_version"], "--settings-schema", self.old["settings_schema"],
            "--trust-store", self.files.store,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        selected = json.loads(result.stdout)
        self.assertEqual(selected["manifest_sha256"], self.old["manifest_sha256"])
        self.assertEqual(selected["bundle"], "previous")
        self.assertNotEqual(selected["trust_store_sha256"], receipt["prepared_with_trust_sha256"])
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            self.open(receipt, "candidate")
        artifact = self.output / "previous" / "artifact.bin"
        artifact.chmod(0o600)
        raw = artifact.read_bytes()
        artifact.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
        with self.assertRaisesRegex(PackageError, "artifact_digest_mismatch"):
            self.open(receipt)

    def test_known_installed_and_readable_settings_and_downgrade_consent(self):
        receipt = self.prepare()
        with self.assertRaisesRegex(PackageError, "installed_manifest_mismatch"):
            self.open(receipt, installed="a" * 64)
        with self.assertRaisesRegex(PackageError, "downgrade_not_permitted"):
            self.open(receipt, installed=self.new["manifest_sha256"])
        recovered = self.open(receipt, installed=self.new["manifest_sha256"], allow_downgrade=True)
        self.assertEqual(recovered["bundle"], "previous")
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(receipt, settings=self.old["settings_schema"] + 1)
        with self.assertRaisesRegex(PackageError, "invalid_kit_policy"):
            self.open(receipt, floor=-1)

    def test_external_pin_and_selected_package_identity(self):
        receipt = self.prepare()
        with self.assertRaisesRegex(PackageError, "kit_digest_mismatch"):
            self.open(dict(receipt, kit_sha256="a" * 64))
        (self.output / "previous").rename(self.output / "saved")
        (self.output / "candidate").rename(self.output / "previous")
        with self.assertRaisesRegex(PackageError, "kit_bundle_mismatch"):
            self.open(receipt)



if __name__ == "__main__":
    unittest.main()
