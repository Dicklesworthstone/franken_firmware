"""Real CLI continuation of synthetic signed routes; no payloads are executed."""

from __future__ import annotations

import hashlib
import json
import unittest

from test_package import configuration
import test_release_policy


class RouteKitCLI(unittest.TestCase):
    def setUp(self):
        self.files = test_release_policy.ReleasePolicyFiles()
        self.files.setUp()
        self.output = self.files.root / "route-kit"

    def release(self, name, version, *, isa="ppc32-be", wire=(2, 1, 2),
                settings=3, security=5, key=0):
        config = dict(configuration(), version=version, isa=isa, wire_schema=wire[0],
                      wire_read_min=wire[1], wire_read_max=wire[2],
                      settings_schema=settings, security_version=security)
        self.files.config.write_text(json.dumps(config), encoding="utf-8")
        self.files.artifact.write_bytes(test_release_policy.executable(isa))
        self.files.select_key(key)
        path = self.files.root / name
        return path, self.files.create(path)

    def prepare(self, routes, *, policy=(), output=None):
        args = ["prepare-route-kit", "--output-dir", output or self.output,
                "--trust-store", self.files.store]
        for route in routes:
            args.extend(("--route", *(path for path, _ in route)))
        return self.files.cli(*args, *policy)

    def states(self, routes, positions=None):
        positions = [0] * len(routes) if positions is None else positions
        result = []
        for route, position in zip(routes, positions):
            receipt = route[position][1]
            result.append((position, receipt["manifest_sha256"],
                           receipt["security_version"], receipt["settings_schema"]))
        return result

    def reopen(self, prepared, states, *, policy=(), pin=None):
        args = ["open-route-kit", "--kit", self.output,
                "--kit-sha256", pin or prepared["kit_sha256"],
                "--trust-store", self.files.store]
        for state in states:
            args.extend(("--member-state", *state))
        return self.files.cli(*args, *policy)

    def accepted(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertNotIn(str(self.files.root), result.stdout)
        value = json.loads(result.stdout)
        self.assertEqual(value["device_admission"], "not_evaluated")
        return value

    def refused(self, result, reason, *, members=None):
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(str(self.files.root), result.stderr)
        value = json.loads(result.stderr)
        self.assertEqual(value["schema"], "ffw.u02.package-result.v1")
        self.assertEqual(value["status"], "refused")
        self.assertEqual(value["reason"], reason)
        if members is not None:
            self.assertEqual(value["members"], members)

    def test_mixed_isa_route_starts_resumes_and_completes_without_original_paths(self):
        routes = []
        for member, isa in ((1, "ppc32-be"), (2, "mips32r2-be")):
            routes.append([
                self.release(f"member-{member}-release-{step}", version, isa=isa,
                             wire=wire, settings=2 if step == 3 else 3,
                             key=int(step in (1, 2)))
                for step, (version, wire) in enumerate((
                    (30, (2, 2, 2)), (20, (2, 1, 2)),
                    (19, (1, 1, 2)), (10, (1, 1, 1)),
                ))
            ])
        policy = ("--allow-downgrade", "--settings-backup", 1, 2,
                  "--settings-backup", 2, 2)
        prepared = self.accepted(self.prepare(routes, policy=policy))
        self.assertEqual(prepared["schema"], "ffw.u02.recovery-route-kit.v1")
        self.assertEqual(prepared["status"], "prepared")
        self.assertEqual(prepared["package_count"], 8)
        saved_record = (self.output / "kit.json").read_bytes()
        self.assertEqual(hashlib.sha256(saved_record).hexdigest(), prepared["kit_sha256"])
        for route in routes:
            for original, receipt in route:
                saved = self.output / "packages" / receipt["manifest_sha256"]
                for name in ("manifest.ffwm", "bundle.json", "artifact.bin"):
                    self.assertEqual((saved / name).read_bytes(), (original / name).read_bytes())
                    self.assertNotEqual((saved / name).stat().st_ino, (original / name).stat().st_ino)
                original.rename(original.with_suffix(".offline"))
                self.assertFalse(original.exists())

        positions = [0, 0]
        expected = [(1, 1), (2, 1), (1, 2), (2, 2), (1, 3), (2, 3)]
        for index, (member, route_step) in enumerate(expected):
            with self.subTest(member=member, route_step=route_step):
                observed = self.states(routes, positions)
                selected = self.accepted(self.reopen(prepared, observed, policy=policy))
                self.assertEqual(selected["schema"], "ffw.u02.recovery-route-selection.v1")
                self.assertEqual(selected["status"], "selected")
                self.assertEqual(selected["remaining_order"], [m for m, _ in expected[index:]])
                self.assertEqual(len(selected["remaining_steps"]), len(expected) - index)
                current = routes[member - 1][route_step - 1][1]
                target = routes[member - 1][route_step][1]
                self.assertEqual(selected["next_step"], {
                    "member": member, "route_step": route_step,
                    "current_manifest_sha256": current["manifest_sha256"],
                    "target_manifest_sha256": target["manifest_sha256"],
                    "downgrade": True, "settings_restore_schema": 2 if route_step == 3 else None,
                    "bundle": "packages/" + target["manifest_sha256"],
                    "artifact_sha256": target["artifact_sha256"],
                    "artifact_size": target["artifact_size"],
                    "security_version": target["security_version"],
                })
                self.assertEqual(selected["observed_members"], [
                    {"member": m, "route_position": state[0], "manifest_sha256": state[1],
                     "security_floor": state[2], "settings_schema": state[3]}
                    for m, state in enumerate(observed, 1)
                ])
                # Supply the next independent observation; selecting a bundle
                # itself neither advances a device nor changes the saved kit.
                self.assertEqual((self.output / "kit.json").read_bytes(), saved_record)
                positions[member - 1] = route_step
        complete = self.accepted(self.reopen(prepared, self.states(routes, positions)))
        self.assertEqual(complete["status"], "complete")
        self.assertIsNone(complete["next_step"])
        self.assertEqual(complete["remaining_steps"], [])
        self.assertEqual(complete["remaining_order"], [])
        self.assertEqual((self.output / "kit.json").read_bytes(), saved_record)

    def test_partial_malformed_and_misordered_observations_have_no_selection(self):
        routes = [
            [self.release("ppc-old", 1), self.release("ppc-new", 2)],
            [self.release("mips-old", 1, isa="mips32r2-be"),
             self.release("mips-new", 2, isa="mips32r2-be")],
        ]
        prepared = self.accepted(self.prepare(routes))
        states = self.states(routes)
        cases = (
            ([states[0][:3]], "invalid_arguments"),
            ([(0, states[0][1], "not-an-observed-floor", 3), states[1]], "invalid_kit_policy"),
            ([(0, states[0][1], 5, 0), states[1]], "invalid_kit_policy"),
            ([states[0]], "member_state_count_mismatch"),
            ([(1, *states[0][1:]), states[1]], "installed_manifest_mismatch"),
            (list(reversed(states)), "installed_manifest_mismatch"),
        )
        for observed, reason in cases:
            with self.subTest(reason=reason, observed=observed):
                self.refused(self.reopen(prepared, observed), reason)
        self.assertEqual(self.accepted(self.reopen(prepared, states))["next_step"]["member"], 1)

    def test_downgrade_and_settings_backup_require_fresh_cli_consent(self):
        routes = [[self.release("current", 30), self.release("recovery", 20, settings=2)]]
        denied_output = self.files.root / "without-consent"
        self.refused(self.prepare(routes, output=denied_output,
                                  policy=("--settings-backup", 1, 2)), "downgrade_not_permitted")
        self.assertFalse(denied_output.exists())
        self.refused(self.prepare(routes, output=denied_output,
                                  policy=("--allow-downgrade",)), "settings_incompatible")
        self.assertFalse(denied_output.exists())
        policy = ("--allow-downgrade", "--settings-backup", 1, 2)
        prepared = self.accepted(self.prepare(routes, policy=policy))
        states = self.states(routes)
        self.refused(self.reopen(prepared, states), "downgrade_not_permitted")
        self.refused(self.reopen(prepared, states, policy=("--allow-downgrade",)),
                     "settings_incompatible")
        self.refused(self.reopen(prepared, states,
                                 policy=("--allow-downgrade", "--settings-backup", 1, 3)),
                     "kit_backup_mismatch")
        selected = self.accepted(self.reopen(prepared, states, policy=policy))
        self.assertTrue(selected["next_step"]["downgrade"])
        self.assertEqual(selected["next_step"]["settings_restore_schema"], 2)

    def test_observed_security_floor_blocks_remaining_route_after_restart(self):
        routes = [
            [self.release("initial", 10), self.release("bridge", 20, security=6),
             self.release("final", 30, security=6)],
            [self.release("held", 10, isa="mips32r2-be")],
        ]
        prepared = self.accepted(self.prepare(routes))
        states = self.states(routes, [1, 0])
        raised_floor = [(1, states[0][1], 7, states[0][3]), states[1]]
        self.refused(self.reopen(prepared, raised_floor, policy=("--allow-downgrade",)),
                     "below_security_floor", members=[1])
        resumed = self.accepted(self.reopen(prepared, states))
        self.assertEqual(resumed["next_step"]["route_step"], 2)
        self.assertEqual(resumed["next_step"]["target_manifest_sha256"],
                         routes[0][2][1]["manifest_sha256"])
        # A completed/held member is an observation, not an instruction to
        # reinstall an older package below the independently supplied floor.
        final_states = self.states(routes, [2, 0])
        final_states[1] = (0, final_states[1][1], 7, final_states[1][3])
        self.assertEqual(self.accepted(self.reopen(prepared, final_states))["status"], "complete")

    def test_cli_pin_current_trust_and_complete_suffix_are_required_before_selection(self):
        routes = [[self.release("initial", 10), self.release("bridge", 20),
                   self.release("later", 30, key=1)]]
        prepared = self.accepted(self.prepare(routes))
        states = self.states(routes)
        self.refused(self.reopen(prepared, states, pin="0" * 64), "kit_digest_mismatch")
        self.files.write_store(revoked=(1,))
        self.refused(self.reopen(prepared, states), "revoked_signing_key", members=[1])
        self.files.write_store()
        later = self.output / "packages" / routes[0][2][1]["manifest_sha256"]
        later.rename(self.files.root / "unavailable-final-package")
        self.refused(self.reopen(prepared, states), "kit_incomplete")
        self.assertTrue((self.output / "packages" / routes[0][1][1]["manifest_sha256"]).is_dir())


if __name__ == "__main__":
    unittest.main()
