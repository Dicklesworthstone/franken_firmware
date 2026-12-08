"""Discover signed bridges and consume their portable kit through the real CLI."""

import hashlib
import json
from pathlib import Path
import unittest

import test_migration_discovery as discovery_fixture
import test_route_kit_cli as cli_fixture


class MigrationDiscoveryCLI(unittest.TestCase):
    setUp = discovery_fixture.SignedDiscoveryTests.setUp
    bundle = discovery_fixture.SignedDiscoveryTests.bundle
    paths = discovery_fixture.SignedDiscoveryTests.paths
    states = discovery_fixture.SignedDiscoveryTests.states
    bindings = discovery_fixture.SignedDiscoveryTests.bindings
    accepted = cli_fixture.RouteKitCLI.accepted
    refused = cli_fixture.RouteKitCLI.refused

    def command(self, name, members, bridges=None, *, options=()):
        args = [name, "--trust-store", self.files.store]
        if name == "prepare-migration-kit":
            args.extend(("--output-dir", self.output))
        for current, target in members:
            args.extend(("--member", current, target))
        for member, paths in (bridges or {}).items():
            for path in paths:
                args.extend(("--bridge", member, path))
        return self.files.cli(*args, *options)

    def reopen(self, prepared, states):
        args = ["open-route-kit", "--kit", self.output,
                "--kit-sha256", prepared["kit_sha256"], "--trust-store", self.files.store]
        for state in states:
            args.extend(("--member-state", state["route_position"], state["manifest_sha256"],
                         state["security_floor"], state["settings_schema"]))
        return self.accepted(self.files.cli(*args))

    def test_cli_discovers_prepares_and_resumes_without_the_original_candidate_pool(self):
        routes, members, bridges = self.paths()
        found = self.accepted(self.command("discover-migration", members, bridges))
        self.assertEqual(found["schema"], "ffw.u02.migration-discovery.v1")
        self.assertEqual(found["members"], self.bindings(routes))
        self.assertEqual(found["upgrade_order"], [1, 2, 1, 2])
        self.assertFalse(self.output.exists())
        prepared = self.accepted(self.command("prepare-migration-kit", members, bridges))
        self.assertEqual(prepared["discovery"], found)
        self.assertEqual(prepared["plan"]["members"], found["members"])
        self.assertEqual(prepared["package_count"], 6)
        record = (self.output / "kit.json").read_bytes()
        self.assertEqual(hashlib.sha256(record).hexdigest(), prepared["kit_sha256"])
        self.assertNotIn("discovery", json.loads(record))
        for source in self.receipts:
            original = Path(source)
            original.rename(original.with_suffix(".offline"))
        positions = [0, 0]
        for member in found["upgrade_order"]:
            selected = self.reopen(prepared, self.states(routes, positions))
            self.assertEqual(selected["status"], "selected")
            self.assertEqual(selected["next_step"]["member"], member)
            self.assertIsNone(selected["next_step"]["settings_restore_schema"])
            self.assertFalse(selected["next_step"]["downgrade"])
            positions[member - 1] += 1
            self.assertEqual(selected["next_step"]["target_manifest_sha256"],
                             self.receipts[routes[member - 1][positions[member - 1]]]["manifest_sha256"])
        complete = self.reopen(prepared, self.states(routes, positions))
        self.assertEqual(complete["status"], "complete")
        self.assertIsNone(complete["next_step"])
        self.assertEqual((self.output / "kit.json").read_bytes(), record)

    def test_no_compatible_bridge_emits_no_plan_or_output(self):
        _, members, _ = self.paths()
        for name in ("discover-migration", "prepare-migration-kit"):
            with self.subTest(command=name):
                self.refused(self.command(name, members), "no_serial_migration_order")
                self.assertFalse(self.output.exists())

    def test_even_an_unselected_candidate_must_authenticate(self):
        _, members, bridges = self.paths()
        unused = Path(bridges[1][0]) / "artifact.bin"
        raw = unused.read_bytes()
        unused.chmod(0o600)
        unused.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        unused.chmod(0o400)
        self.refused(self.command("prepare-migration-kit", members, bridges),
                     "artifact_digest_mismatch", members=[1])
        self.assertFalse(self.output.exists())

    def test_bridge_declarations_are_bounded_before_file_or_policy_reads(self):
        missing = self.files.root / "never-opened-private-package"
        members = [(missing, missing)]
        cases = [
            (("--bridge", "not-an-index", missing), "invalid_bridge_member"),
            (("--bridge", "0", missing), "invalid_bridge_member"),
            (("--bridge", "2", missing), "invalid_bridge_member"),
            (tuple(value for _ in range(7) for value in ("--bridge", "1", missing)),
             "invalid_bridge_count"),
        ]
        for options, reason in cases:
            with self.subTest(reason=reason):
                self.refused(self.command("prepare-migration-kit", members, options=(
                    *options, "--initramfs-policy", "a5" * 32, missing, "b6" * 32)), reason)
                self.assertFalse(self.output.exists())

    def test_discovery_does_not_accept_downgrade_or_restore_authority(self):
        missing = self.files.root / "never-opened-package"
        for option in (("--allow-downgrade",), ("--settings-backup", "1", "2"),
                       ("--settings-copy", "1", "1", str(missing), "a5" * 32)):
            with self.subTest(option=option[0]):
                self.refused(self.command("prepare-migration-kit", [(missing, missing)], options=option),
                             "invalid_arguments")
                self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
