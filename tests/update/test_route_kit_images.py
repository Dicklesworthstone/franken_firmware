"""Signed image routes retain complete, target-specific policy through restart.

Archives contain synthetic ELF headers and RFC test-key signatures. The tests
exercise real package inspection and CLI processes, never execute payloads or
claim that an image boots on a device.
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
sys.path.insert(0, str(ROOT / "tests/update"))

import ffw_package as package
import ffw_route_kit as kit
import ffw_initramfs as image_policy
from ffw_errors import PackageError
from ffw_initramfs import InitramfsPolicy, mkinitramfs
from test_package import configuration
import test_release_policy
import test_route_kit
import test_route_kit_cli


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


class ImageRouteTests(unittest.TestCase):
    states = test_route_kit.RouteKits.states
    open = test_route_kit.RouteKits.open
    saved = test_route_kit.RouteKits.saved
    accepted = test_route_kit_cli.RouteKitCLI.accepted
    refused = test_route_kit_cli.RouteKitCLI.refused

    def setUp(self):
        test_route_kit.RouteKits.setUp(self)
        self.policies = {}
        self.policy_files = {}

    def bundle(self, name, version, *, isa="ppc32-be", init_isa=None, speaker_isa=None,
               key=0, **fields):
        config = dict(configuration(), version=version, isa=isa, **fields)
        init = test_release_policy.executable(init_isa or isa)
        speaker = test_release_policy.executable(speaker_isa or isa)
        settings = canonical({"release": name, "version": version})
        extras = [("usr/bin/franken-speaker", 0o100755, speaker, None),
                  ("etc/franken/config.json", 0o100644, settings, None)]
        archive = mkinitramfs.compress_deterministic_gzip(mkinitramfs.build_cpio_bytes(init, extras))
        files = self.files.root / (name + "-private-pins.json")
        files.write_bytes(canonical({"schema": mkinitramfs.FILES_SCHEMA, "files": [
            {"source": str(self.files.root / "PRIVATE-SOURCE-MARKER" / name / "speaker"),
             "path": "usr/bin/franken-speaker", "mode": "0755", "sha256": hashlib.sha256(speaker).hexdigest()},
            {"source": str(self.files.root / "PRIVATE-SOURCE-MARKER" / name / "config"),
             "path": "etc/franken/config.json", "mode": "0644", "sha256": hashlib.sha256(settings).hexdigest()},
        ]}))
        self.files.config.write_bytes(canonical(config))
        self.files.artifact.write_bytes(archive)
        self.files.select_key(key)
        path = str(self.files.root / name)
        # Signing an opaque archive is deliberately allowed. Every consumer
        # tested here must separately enforce its complete image policy.
        receipt = self.files.create(path, strict=False)
        manifest = receipt["manifest_sha256"]
        self.receipts[path] = receipt
        self.policies[manifest] = InitramfsPolicy.from_options(str(files), hashlib.sha256(init).hexdigest())
        self.policy_files[manifest] = files
        return path

    def policies_for(self, routes):
        return {self.receipts[path]["manifest_sha256"]: self.policies[self.receipts[path]["manifest_sha256"]]
                for route in routes for path in route}

    def prepare(self, routes, *, output=None, **options):
        options.setdefault("initramfs_policies", self.policies_for(routes))
        return kit.prepare_route_kit(routes, str(output or self.output), str(self.files.store), **options)

    def policy_path(self, source):
        return self.output / "policies" / (self.receipts[source]["manifest_sha256"] + ".json")

    def policy_flags(self, routes):
        flags = []
        for manifest, policy in sorted(self.policies_for(routes).items()):
            flags.extend(("--initramfs-policy", manifest, self.policy_files[manifest], policy.init_digest))
        return flags

    def assert_policies(self, receipt, routes):
        bindings = receipt["initramfs_policies"]
        expected = self.policies_for(routes)
        self.assertEqual([row["manifest_sha256"] for row in bindings], sorted(expected))
        self.assertEqual(len(bindings), len(expected))
        for row in bindings:
            self.assertEqual(set(row), {"manifest_sha256", "policy_sha256", "policy_size"})
            self.assertEqual(len(row["policy_sha256"]), 64)
            self.assertIs(type(row["policy_size"]), int)
            self.assertGreater(row["policy_size"], 0)
        return bindings

    def test_all_four_planners_inspect_every_image_under_exact_manifest_policy(self):
        a = self.bundle("current", 10)
        b = self.bundle("target", 20)
        routes = [[a, b]]
        planners = ((package.plan_rollout, [(a, b)]), (package.plan_migration, routes),
                    (package.plan_recovery, [(a, b)]), (package.plan_recovery_migration, routes))
        for planner, selections in planners:
            with self.subTest(planner=planner.__name__):
                checked = planner(selections, str(self.files.store),
                                  initramfs_policies=self.policies_for(routes))
                self.assert_policies(checked, routes)
                self.assertEqual(checked["device_admission"], "not_evaluated")
                legacy = planner(selections, str(self.files.store))
                self.assertNotIn("initramfs_policies", legacy)
        bad = self.bundle("wrong-target", 30, speaker_isa="mips32r2-be")
        for planner, selections in ((package.plan_rollout, [(a, bad)]),
                                    (package.plan_migration, [[a, b, bad]]),
                                    (package.plan_recovery, [(a, bad)]),
                                    (package.plan_recovery_migration, [[a, b, bad]])):
            with self.subTest(planner=planner.__name__), self.assertRaisesRegex(
                    PackageError, "initramfs_elf_target"):
                planner(selections, str(self.files.store), initramfs_policies=self.policies_for(selections))

    def test_wrong_init_or_speaker_isa_is_refused_before_output_or_copy(self):
        for component in ("init_isa", "speaker_isa"):
            with self.subTest(component=component):
                a = self.bundle(component + "-current", 10)
                b = self.bundle(component + "-wrong", 20, **{component: "mips32r2-be"})
                output = self.files.root / (component + "-refused-kit")
                with patch.object(kit, "_copy_package", wraps=kit._copy_package) as copier:
                    with self.assertRaisesRegex(PackageError, "initramfs_elf_target"):
                        self.prepare([[a, b]], output=output)
                    copier.assert_not_called()
                self.assertFalse(output.exists())

    def test_final_image_policy_failure_prevents_the_whole_route_from_being_published(self):
        route = [self.bundle(name, version) for name, version in (("first", 10), ("middle", 20), ("last", 30))]
        policies = self.policies_for([route])
        last = self.receipts[route[-1]]["manifest_sha256"]
        changed = copy.deepcopy(policies[last])
        changed.files[-1]["sha256"] = "0" * 64
        policies[last] = changed
        with patch.object(kit, "_copy_package", wraps=kit._copy_package) as copier:
            with self.assertRaisesRegex(PackageError, "initramfs_tree_mismatch"):
                self.prepare([route], initramfs_policies=policies)
            copier.assert_not_called()
        self.assertFalse(self.output.exists())
        prepared = self.prepare([route])
        self.assertEqual(prepared["plan"]["recovery_order"], [1, 1])

    def test_image_mode_requires_exact_unique_manifest_coverage_including_holds(self):
        a = self.bundle("current", 10)
        b = self.bundle("target", 20)
        held = self.bundle("held", 15, isa="mips32r2-be")
        routes = [[a, b], [held]]
        complete = self.policies_for(routes)
        for missing in complete:
            with self.subTest(missing=missing), self.assertRaisesRegex(PackageError, "initramfs_policy_coverage"):
                self.prepare(routes, initramfs_policies={key: value for key, value in complete.items()
                                                       if key != missing})
            self.assertFalse(self.output.exists())
        for supplied in ({}, {**complete, "0" * 64: next(iter(complete.values()))}):
            with self.subTest(keys=list(supplied)), self.assertRaisesRegex(PackageError, "initramfs_policy_coverage"):
                self.prepare(routes, initramfs_policies=supplied)
            self.assertFalse(self.output.exists())
        prepared = self.prepare(routes)
        self.assertEqual(prepared["package_count"], 3)
        self.assert_policies(prepared, routes)

    def test_policy_shape_validation_precedes_any_bundle_access(self):
        policy = InitramfsPolicy([], "1" * 64)
        invalid = ([], {True: policy}, {"not-a-manifest": policy}, {"A" * 64: policy},
                   {"a" * 64: None}, {"a" * 64: InitramfsPolicy([], "bad-init-pin")})
        for policies in invalid:
            with self.subTest(policies=policies), patch.object(package, "verify_bundle") as verify:
                with self.assertRaisesRegex(PackageError, "invalid_initramfs_policy"):
                    package.plan_migration([["absent-current", "absent-target"]], "absent-trust",
                                           initramfs_policies=policies)
                verify.assert_not_called()

    def test_policy_count_file_count_and_encoded_byte_budgets_precede_bundle_access(self):
        tiny = InitramfsPolicy([], "1" * 64)
        rows = [{"path": "payload/" + "a" * 200 + f"/{index:05d}-" + "b" * 90,
                 "mode": 0o100644, "sha256": "2" * 64} for index in range(2600)]
        bounded = InitramfsPolicy(rows[:2000], "1" * 64)
        encoded_size = len(bounded.to_bytes())
        self.assertLess(encoded_size, image_policy.MAX_POLICY_BYTES)
        aggregate_count = image_policy.MAX_TOTAL_POLICY_BYTES // encoded_size + 1
        self.assertLess(aggregate_count, image_policy.MAX_POLICIES)
        policies = (
            {f"{index:064x}": tiny for index in range(image_policy.MAX_POLICIES + 1)},
            {"a" * 64: InitramfsPolicy([{"path": f"payload/{index}", "mode": 0o100644,
                                       "sha256": "2" * 64}
                                      for index in range(mkinitramfs.MAX_ENTRIES + 1)], "1" * 64)},
            {"a" * 64: InitramfsPolicy(rows, "1" * 64)},
            {f"{index:064x}": bounded for index in range(aggregate_count)},
        )
        for label, supplied in zip(("policies", "files", "single-policy-bytes", "all-policy-bytes"), policies):
            with self.subTest(bound=label), patch.object(package, "verify_bundle") as verify:
                with self.assertRaisesRegex(PackageError, "initramfs_policy_limit"):
                    package.plan_migration([["absent-current", "absent-target"]], "absent-trust",
                                           initramfs_policies=supplied)
                verify.assert_not_called()

    def test_v3_copies_sanitized_complete_policies_and_keeps_pin_deterministic(self):
        routes = [[self.bundle("ppc-current", 10), self.bundle("ppc-target", 20)],
                  [self.bundle("mips-current", 10, isa="mips32r2-be"),
                   self.bundle("mips-target", 20, isa="mips32r2-be")]]
        prepared = self.prepare(routes)
        self.assertEqual(prepared["schema"], "ffw.u02.recovery-route-kit.v3")
        self.assertEqual(prepared["step_settings_backups"], [])
        bindings = self.assert_policies(prepared, routes)
        raw = (self.output / "kit.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), prepared["kit_sha256"])
        for row in bindings:
            path = self.output / "policies" / (row["manifest_sha256"] + ".json")
            data = path.read_bytes()
            self.assertEqual((hashlib.sha256(data).hexdigest(), len(data)),
                             (row["policy_sha256"], row["policy_size"]))
            saved = json.loads(data)
            self.assertEqual(set(saved), {"schema", "init_sha256", "files"})
            self.assertEqual(saved["schema"], "ffw.u02.initramfs-policy.v1")
            self.assertEqual(saved["init_sha256"], self.policies[row["manifest_sha256"]].init_digest)
            self.assertEqual(saved["files"], sorted(saved["files"], key=lambda item: item["path"]))
            self.assertTrue(all(set(item) == {"path", "mode", "sha256"} for item in saved["files"]))
            self.assertNotIn("PRIVATE-SOURCE-MARKER", data.decode())
            self.assertNotIn(str(self.files.root), data.decode())
        changed_sources = {}
        for manifest, policy in reversed(tuple(self.policies_for(routes).items())):
            files = [{**row, "source": Path("/another-private-build") / str(index)}
                     for index, row in enumerate(reversed(policy.files))]
            changed_sources[manifest] = InitramfsPolicy(files, policy.init_digest)
        again = self.prepare(routes, output=self.files.root / "same-pins", initramfs_policies=changed_sources)
        self.assertEqual(again, prepared)

    def test_mixed_isa_routes_reopen_after_all_original_packages_and_policy_paths_move(self):
        routes = [[self.bundle("ppc-a", 10), self.bundle("ppc-b", 20), self.bundle("ppc-c", 30)],
                  [self.bundle("mips-a", 10, isa="mips32r2-be"),
                   self.bundle("mips-b", 20, isa="mips32r2-be"), self.bundle("mips-c", 30, isa="mips32r2-be")]]
        prepared = self.prepare(routes)
        for route in routes:
            for source in route:
                Path(source).rename(Path(source).with_suffix(".offline"))
        for files in self.policy_files.values():
            files.rename(files.with_suffix(".offline"))
        positions = [0, 0]
        for _ in range(4):
            selected = self.open(prepared, self.states(routes, positions))
            step = selected["next_step"]
            member, position = step["member"], step["route_step"]
            target = self.receipts[routes[member - 1][position]]
            self.assertEqual((step["target_manifest_sha256"], step["artifact_sha256"]),
                             (target["manifest_sha256"], target["artifact_sha256"]))
            self.assertEqual(step["initramfs"]["init_elf_target"], target["isa"])
            self.assertEqual(step["initramfs"]["init_sha256"], self.policies[target["manifest_sha256"]].init_digest)
            binding = next(row for row in prepared["initramfs_policies"]
                           if row["manifest_sha256"] == target["manifest_sha256"])
            self.assertEqual(step["policy_sha256"], binding["policy_sha256"])
            self.assertEqual(selected["device_admission"], "not_evaluated")
            self.assertNotIn(str(self.files.root), json.dumps(selected))
            positions[member - 1] = position
        complete = self.open(prepared, self.states(routes, positions))
        self.assertEqual((complete["status"], complete["next_step"]), ("complete", None))

    def test_changed_late_policy_is_detected_by_pin_and_by_complete_image_reinspection(self):
        route = [self.bundle(name, version) for name, version in (("old", 10), ("next", 20), ("late", 30))]
        prepared = self.prepare([route])
        policy_path = self.policy_path(route[-1])
        value = json.loads(policy_path.read_bytes())
        value["files"][-1]["sha256"] = "0" * 64
        changed = canonical(value)
        policy_path.chmod(0o600)
        policy_path.write_bytes(changed)
        with self.assertRaisesRegex(PackageError, "kit_policy_digest_mismatch"):
            self.open(prepared, self.states([route]))
        # Even a deliberately re-pinned policy cannot make a wrong file hash
        # match the signed image. A valid immediate next release is not enough.
        record_path = self.output / "kit.json"
        record = json.loads(record_path.read_bytes())
        manifest = self.receipts[route[-1]]["manifest_sha256"]
        binding = next(row for row in record["initramfs_policies"] if row["manifest_sha256"] == manifest)
        binding.update(policy_sha256=hashlib.sha256(changed).hexdigest(), policy_size=len(changed))
        record_path.chmod(0o600)
        encoded = canonical(record)
        record_path.write_bytes(encoded)
        repinned = {**prepared, "kit_sha256": hashlib.sha256(encoded).hexdigest()}
        with self.assertRaisesRegex(PackageError, "initramfs_tree_mismatch"):
            self.open(repinned, self.states([route]))

    def test_v3_record_refuses_missing_duplicate_extra_and_malformed_policy_bindings(self):
        routes = [[self.bundle("record-a", 10), self.bundle("record-b", 20)]]
        self.prepare(routes)
        record = json.loads((self.output / "kit.json").read_bytes())
        changed = []
        value = copy.deepcopy(record); value["initramfs_policies"].pop(); changed.append(value)
        value = copy.deepcopy(record); value["initramfs_policies"].append(value["initramfs_policies"][0]); changed.append(value)
        value = copy.deepcopy(record); value["initramfs_policies"][0]["manifest_sha256"] = "0" * 64; changed.append(value)
        value = copy.deepcopy(record); value["initramfs_policies"][0]["policy_size"] = True; changed.append(value)
        value = copy.deepcopy(record); value["initramfs_policies"][0]["policy_sha256"] = "not-a-digest"; changed.append(value)
        value = copy.deepcopy(record); value["initramfs_policies"][0]["path"] = "../outside"; changed.append(value)
        value = copy.deepcopy(record); value["schema"] = "ffw.u02.recovery-route-kit.v1"; changed.append(value)
        for value in changed:
            encoded = canonical(value)
            with self.subTest(value=value), self.assertRaisesRegex(PackageError, "invalid_kit"):
                kit._check_record(encoded, hashlib.sha256(encoded).hexdigest())

    def test_repinning_malformed_retained_policy_cannot_bypass_archive_policy_validation(self):
        routes = [[self.bundle("malformed-a", 10), self.bundle("malformed-b", 20)]]
        prepared = self.prepare(routes)
        manifest = self.receipts[routes[0][-1]]["manifest_sha256"]
        policy_path = self.policy_path(routes[0][-1])
        original = json.loads(policy_path.read_bytes())
        record_path = self.output / "kit.json"
        record = json.loads(record_path.read_bytes())
        invalid = []
        for field, value in (("path", "../escape"), ("mode", "4755"), ("sha256", True),
                             ("source", "/PRIVATE-SOURCE-MARKER")):
            changed = copy.deepcopy(original)
            changed["files"][0][field] = value
            invalid.append(changed)
        duplicate = copy.deepcopy(original)
        duplicate["files"].append(duplicate["files"][0])
        invalid.append(duplicate)
        policy_path.chmod(0o600)
        record_path.chmod(0o600)
        for changed in invalid:
            raw = canonical(changed)
            policy_path.write_bytes(raw)
            repinned = copy.deepcopy(record)
            binding = next(row for row in repinned["initramfs_policies"] if row["manifest_sha256"] == manifest)
            binding.update(policy_sha256=hashlib.sha256(raw).hexdigest(), policy_size=len(raw))
            encoded = canonical(repinned)
            record_path.write_bytes(encoded)
            with self.subTest(policy=changed), self.assertRaisesRegex(PackageError, "invalid_kit_policy"):
                self.open({**prepared, "kit_sha256": hashlib.sha256(encoded).hexdigest()}, self.states(routes))

    def test_retained_policy_replacement_after_inspection_refuses_success_receipt(self):
        routes = [[self.bundle("custody-a", 10), self.bundle("custody-b", 20)]]
        prepared = self.prepare(routes)
        verify = kit._verified_routes
        policy_path = self.policy_path(routes[0][-1])

        def replace_after_inspection(*args, **kwargs):
            checked = verify(*args, **kwargs)
            raw = policy_path.read_bytes()
            policy_path.rename(self.files.root / "replaced-retained-policy")
            policy_path.write_bytes(raw)
            return checked

        with patch.object(kit, "_verified_routes", side_effect=replace_after_inspection):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.open(prepared, self.states(routes))

    def test_completed_only_policy_and_package_can_retire_but_current_and_held_cannot(self):
        a = self.bundle("retired", 10, key=0)
        b = self.bundle("current", 20, key=1)
        c = self.bundle("future", 30, key=1)
        routes = [[a, b, c]]
        prepared = self.prepare(routes)
        self.saved(a).rename(self.files.root / "retired-package-copy")
        self.policy_path(a).rename(self.files.root / "retired-policy-copy")
        self.files.write_store(revoked=(0,))
        selected = self.open(prepared, self.states(routes, [1]))
        self.assertEqual(selected["next_step"]["route_step"], 2)
        with self.assertRaises(PackageError):
            self.open(prepared, self.states(routes))
        self.policy_path(b).rename(self.files.root / "current-policy-copy")
        with self.assertRaisesRegex(PackageError, "kit_incomplete"):
            self.open(prepared, self.states(routes, [1]))

        self.output = self.files.root / "held-policy-kit"
        self.files.write_store()
        held_routes = [[a, b, c], [a]]
        held = self.prepare(held_routes)
        self.policy_path(a).rename(self.files.root / "held-policy-copy")
        with self.assertRaisesRegex(PackageError, "kit_incomplete"):
            self.open(held, self.states(held_routes, [1, 0]))

    def test_repeated_manifest_keeps_policy_binding_and_original_resume_position(self):
        a = self.bundle("revisit-a", 10)
        b = self.bundle("revisit-b", 20)
        c = self.bundle("revisit-c", 30)
        routes = [[a, b, a, c]]
        prepared = self.prepare(routes, allow_downgrade=True)
        self.assertEqual((prepared["package_count"], len(prepared["initramfs_policies"])), (3, 3))
        self.policy_path(b).rename(self.files.root / "past-policy")
        selected = self.open(prepared, self.states(routes, [2]))
        self.assertEqual((selected["next_step"]["route_step"], selected["next_step"]["target_manifest_sha256"]),
                         (3, self.receipts[c]["manifest_sha256"]))
        self.assertEqual(selected["next_step"]["initramfs"]["init_elf_target"], "ppc32-be")
        with self.assertRaisesRegex(PackageError, "kit_incomplete"):
            self.open(prepared, self.states(routes), allow_downgrade=True)

    def test_image_mode_preserves_fresh_trust_security_floor_and_original_step_backups(self):
        a = self.bundle("settings-a", 30, settings_schema=5, settings_read_min=5)
        b = self.bundle("settings-b", 20, key=1, settings_schema=3, settings_read_min=3)
        c = self.bundle("settings-c", 10, key=1, settings_schema=2, settings_read_min=2)
        routes = [[a, b, c]]
        backups = {(1, 1): 3, (1, 2): 2}
        prepared = self.prepare(routes, allow_downgrade=True, step_settings_backups=backups)
        observed = self.states(routes, [1])
        with self.assertRaisesRegex(PackageError, "settings_incompatible"):
            self.open(prepared, observed, allow_downgrade=True)
        selected = self.open(prepared, observed, allow_downgrade=True, step_settings_backups={(1, 2): 2})
        self.assertEqual((selected["next_step"]["route_step"], selected["next_step"]["settings_restore_schema"]), (2, 2))
        self.assertIn("initramfs", selected["next_step"])
        raised = copy.deepcopy(observed)
        raised[0]["security_floor"] = 6
        with self.assertRaisesRegex(PackageError, "below_security_floor"):
            self.open(prepared, raised, allow_downgrade=True, step_settings_backups={(1, 2): 2})
        self.files.write_store(revoked=(1,))
        with self.assertRaisesRegex(PackageError, "revoked_signing_key"):
            self.open(prepared, observed, allow_downgrade=True, step_settings_backups={(1, 2): 2})

    def test_legacy_v1_and_v2_kits_keep_opaque_behavior_and_do_not_claim_image_checks(self):
        routes = [[self.bundle("legacy-a", 10), self.bundle("legacy-b", 20)]]
        for version, options in ((1, {}), (2, {"step_settings_backups": {(1, 1): 2}})):
            with self.subTest(version=version):
                self.output = self.files.root / ("legacy-kit-" + str(version))
                prepared = self.prepare(routes, initramfs_policies=None, **options)
                self.assertEqual(prepared["schema"], f"ffw.u02.recovery-route-kit.v{version}")
                self.assertNotIn("initramfs_policies", prepared)
                self.assertFalse((self.output / "policies").exists())
                selected = self.open(prepared, self.states(routes), **options)
                self.assertNotIn("initramfs", selected["next_step"])
                self.assertNotIn("policy_sha256", selected["next_step"])

    def test_cli_prepares_image_checked_routes_and_reopens_using_only_copied_policies(self):
        routes = [[self.bundle("cli-a", 10), self.bundle("cli-b", 20)]]
        flags = self.policy_flags(routes)
        plan = self.accepted(self.files.cli("plan-migration", "--trust-store", self.files.store,
                                            "--route", *routes[0], *flags))
        self.assert_policies(plan, routes)
        prepared = self.accepted(self.files.cli(
            "prepare-route-kit", "--output-dir", self.output, "--trust-store", self.files.store,
            "--route", *routes[0], *flags))
        self.assertEqual(prepared["schema"], "ffw.u02.recovery-route-kit.v3")
        for files in self.policy_files.values():
            files.rename(files.with_suffix(".offline"))
        for source in routes[0]:
            Path(source).rename(Path(source).with_suffix(".offline"))
        state = self.states(routes)[0]
        selected = self.accepted(self.files.cli(
            "open-route-kit", "--kit", self.output, "--kit-sha256", prepared["kit_sha256"],
            "--trust-store", self.files.store, "--member-state", state["route_position"],
            state["manifest_sha256"], state["security_floor"], state["settings_schema"]))
        self.assertEqual(selected["next_step"]["initramfs"]["init_elf_target"], "ppc32-be")

    def test_cli_refuses_duplicate_missing_unused_and_invalid_policy_identity(self):
        routes = [[self.bundle("cli-current", 10), self.bundle("cli-target", 20)]]
        flags = self.policy_flags(routes)
        base = ("plan-recovery", "--trust-store", self.files.store, "--member", *routes[0])
        self.assert_policies(self.accepted(self.files.cli(*base, *flags)), routes)
        self.refused(self.files.cli(*base, *flags, *flags[:4]), "duplicate_initramfs_policy")
        self.refused(self.files.cli(*base, *flags[:4]), "initramfs_policy_coverage")
        self.refused(self.files.cli(*base, *flags, "--initramfs-policy", "0" * 64, flags[2], flags[3]),
                     "initramfs_policy_coverage")
        self.refused(self.files.cli(*base, "--initramfs-policy", "PRIVATE-POLICY-MARKER", flags[2], flags[3]),
                     "invalid_initramfs_policy")


if __name__ == "__main__":
    unittest.main()
