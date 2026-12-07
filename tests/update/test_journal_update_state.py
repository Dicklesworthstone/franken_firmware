"""Bind real signed recovery routes to independently encoded native U02 state.

These ordinary-file tests use the independent U01 oracle for both native
profiles. They do not run a Rust update owner or qualify device installation.
"""
from __future__ import annotations

import copy
import fcntl
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/update"))
sys.path.insert(0, str(ROOT / "tests/update"))

import ffw_route_kit as kit
import ffw_settings as settings
from ffw_errors import PackageError
import test_route_kit
import test_route_kit_cli
import test_settings_profiles as profiles


def installed_record(release):
    """Independent native Installed::pack encoding, including every field."""
    features = {"airplay2": 1, "alexa_bridge": 2, "protected_render": 4,
                "spotify_connect": 8, "synchronized_groups": 16, "tailnet_native": 32}
    result = b"\x01"
    for name in ("version", "security_version"):
        result += release[name].to_bytes(4, "big")
    for name in ("settings_schema", "settings_read_min", "calibration_schema",
                 "wire_schema", "wire_read_min", "wire_read_max"):
        result += release[name].to_bytes(2, "big")
    result += sum(features[name] for name in release["features"]).to_bytes(2, "big")
    return result + bytes.fromhex(release["manifest_sha256"])


class JournalUpdateStateTests(unittest.TestCase):
    bundle = test_route_kit.RouteKits.bundle
    states = test_route_kit.RouteKits.states
    prepare = test_route_kit.RouteKits.prepare
    accepted = test_route_kit_cli.RouteKitCLI.accepted
    refused = test_route_kit_cli.RouteKitCLI.refused

    def setUp(self):
        test_route_kit.RouteKits.setUp(self)
        self.backups = {}
        for schema in (3, 2):
            old = profiles.oracle.empty_state()
            old[1] = {b"volume": str(schema * 10).encode(), b"room": b"recovered-room"}
            self.backups[schema] = settings.snapshot_settings(
                profiles.journal_image(old, profiles.oracle.STANDARD), schema)
        self.routes = [self.route(1)]
        self.prepared = self.prepare(self.routes, allow_downgrade=True, settings_copies=self.copies())
        self.observed = self.states(self.routes)
        self.current = self.files.root / "current.journal"
        self.serial = 0
        self.write_state(self.native_state())

    def route(self, member):
        return [self.bundle(f"member-{member}-schema-{schema}", version,
                            settings_schema=schema, settings_read_min=schema,
                            isa="ppc32-be" if member == 1 else "mips32r2-be")
                for version, schema in ((30, 5), (20, 3), (10, 2))]

    def copies(self):
        return {(member, step): self.backups[schema]
                for member in range(1, len(self.routes) + 1) for step, schema in ((1, 3), (2, 2))}

    def native_state(self, *, profile="standard", position=0):
        state = profiles.full_state(fleet=profile == "fleet")
        state[4] = {
            b"u02.inst": installed_record(self.receipts[self.routes[0][position]]),
            b"opaque": b"x" * (464 if profile == "fleet" else 256),
        }
        state[5] = {b"u02.floor": 5, b"u02.boot_seq": 1001, b"n02.revision": 700}
        return state

    def write_state(self, state, *, profile="standard"):
        self.profile = profile
        self.limits = profiles.FLEET if profile == "fleet" else profiles.oracle.STANDARD
        self.current_state = copy.deepcopy(state)
        self.current_bytes = profiles.journal_image(state, self.limits)
        self.current.write_bytes(self.current_bytes)
        self.current.chmod(0o600)
        self.current_pin = profiles.digest(self.current_bytes)

    def output_path(self):
        self.serial += 1
        self.last_output = self.files.root / f"restored-{self.serial}.journal"
        return self.last_output

    def restore(self, *, bound=True, **policy):
        options = {"allow_downgrade": True, "journal_profile": self.profile,
                   "step_settings_backups": {key: value.settings_schema for key, value in self.copies().items()}}
        if bound is not None:
            options["require_journal_update_state"] = bound
        options.update(policy)
        return kit.restore_route_settings(
            str(self.output), str(self.files.store), self.prepared["kit_sha256"], self.observed,
            member=1, current_journal=str(self.current), output=str(self.output_path()),
            expected_journal_sha256=self.current_pin, **options)

    def restore_cli(self):
        args = ["restore-route-settings", "--kit", self.output, "--kit-sha256", self.prepared["kit_sha256"],
                "--trust-store", self.files.store, "--allow-downgrade", "--member", 1,
                "--journal", self.current, "--journal-sha256", self.current_pin,
                "--journal-profile", self.profile, "--require-journal-update-state",
                "--output", self.output_path()]
        for row in self.observed:
            args.extend(("--member-state", row["route_position"], row["manifest_sha256"],
                         row["security_floor"], row["settings_schema"]))
        for (member, step), backup in self.copies().items():
            args.extend(("--settings-backup-step", member, step, backup.settings_schema))
        return self.files.cli(*args)

    def assert_restored(self, result, *, failed=None, schema=3):
        expected = copy.deepcopy(self.current_state)
        expected[1] = dict(self.backups[schema].settings)
        self.assertEqual(profiles.reopen(self.last_output.read_bytes(), self.limits).state, expected)
        self.assertEqual(self.current.read_bytes(), self.current_bytes)
        self.assertEqual(self.last_output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(result["settings_restore"]["journal_update_state"], {
            "installed_manifest_sha256": self.observed[0]["manifest_sha256"],
            "security_floor": self.observed[0]["security_floor"],
            "failed_manifest_sha256": failed,
        })
        self.assertEqual(result["settings_restore"]["restored_journal_sha256"],
                         profiles.digest(self.last_output.read_bytes()))
        self.assertEqual(result["device_admission"], "not_evaluated")

    def assert_refused(self, reason):
        with self.assertRaisesRegex(PackageError, "^" + reason + "$"):
            self.restore()
        self.assertFalse(self.last_output.exists())
        self.assertEqual(self.current.read_bytes(), self.current_bytes)

    def test_cli_binds_and_preserves_native_state_in_both_profiles(self):
        for profile in ("standard", "fleet"):
            with self.subTest(profile=profile):
                self.write_state(self.native_state(profile=profile), profile=profile)
                self.assert_restored(self.accepted(self.restore_cli()))

    def test_legacy_default_remains_unbound_and_receipt_compatible(self):
        state = self.native_state()
        state[4] = {b"u02.inst": b"opaque historical record", b"u02.upd": b"uninspected"}
        self.write_state(state)
        omitted, explicit = self.restore(bound=None), self.restore(bound=False)
        self.assertEqual(omitted, explicit)
        self.assertNotIn("journal_update_state", omitted["settings_restore"])
        self.assertEqual(profiles.reopen(self.last_output.read_bytes(), self.limits).state[4], state[4])

    def test_opt_in_requires_a_strict_boolean_before_opening_inputs(self):
        for value in (None, 0, 1, "true", [], {}):
            with self.subTest(value=value), patch.object(kit, "_directory") as opened:
                with self.assertRaisesRegex(PackageError, "invalid_kit_policy"):
                    self.restore(require_journal_update_state=value)
                opened.assert_not_called()
                self.assertFalse(self.last_output.exists())

    def test_native_installed_record_is_required_and_exactly_versioned(self):
        state = self.native_state()
        del state[4][b"u02.inst"]
        self.write_state(state)
        self.assert_refused("journal_update_state_missing")
        original = installed_record(self.receipts[self.routes[0][0]])
        self.assertEqual(len(original), 55)
        for bad in (b"", original[:54], original + b"\0", b"\x02" + original[1:]):
            with self.subTest(length=len(bad), version=bad[:1]):
                state[4][b"u02.inst"] = bad
                self.write_state(state)
                self.assert_refused("invalid_journal_update_state")

    def test_every_installed_summary_field_and_digest_must_match(self):
        original = installed_record(self.receipts[self.routes[0][0]])
        for offset in (1, 5, 9, 11, 13, 15, 17, 19, 21, 23):
            with self.subTest(native_field_offset=offset):
                altered = bytearray(original)
                altered[offset] ^= 1
                state = self.native_state()
                state[4][b"u02.inst"] = bytes(altered)
                self.write_state(state)
                self.assert_refused("journal_installed_state_mismatch")

    def test_actual_security_floor_must_equal_observation_including_native_u64(self):
        for actual, observed in ((6, 5), (3, 5), (5, 4), (1 << 63, 5)):
            with self.subTest(actual=actual, observed=observed):
                state = self.native_state()
                state[5][b"u02.floor"] = actual
                self.observed[0]["security_floor"] = observed
                self.write_state(state)
                self.assert_refused("journal_security_floor_mismatch")

    def test_absent_floor_uses_native_zero_and_still_requires_matching_observation(self):
        state = self.native_state()
        del state[5][b"u02.floor"]
        self.write_state(state)
        self.assert_refused("journal_security_floor_mismatch")
        self.observed[0]["security_floor"] = 0
        self.assert_restored(self.restore())

    def test_any_native_pending_record_belongs_to_update_owner(self):
        target = bytes.fromhex(self.receipts[self.routes[0][1]]["manifest_sha256"])
        pending = [b"", b"corrupt", *(b"\x01" + bytes([phase]) + target + bytes(5) for phase in range(4))]
        # Tracked native trial: v2, trial phase, digest, staged count, boots,
        # pending byte, then the existing eight-byte ticket sequence.
        pending.append(b"\x02\x03" + target + bytes(4) + b"\x01\x01" + (1001).to_bytes(8, "big"))
        for raw in pending:
            with self.subTest(length=len(raw), prefix=raw[:2]):
                state = self.native_state()
                state[4][b"u02.upd"] = raw
                self.write_state(state)
                self.assert_refused("journal_update_owner_required")

    def test_failed_marker_is_exactly_versioned(self):
        for raw in (b"", b"\x01" + bytes(31), b"\x01" + bytes(33), b"\x02" + bytes(32)):
            with self.subTest(length=len(raw), version=raw[:1]):
                state = self.native_state()
                state[4][b"u02.fail"] = raw
                self.write_state(state)
                self.assert_refused("invalid_journal_update_state")

    def test_known_failed_later_candidate_blocks_first_restore(self):
        for step in (1, 2):
            with self.subTest(failed_route_step=step):
                state = self.native_state()
                state[4][b"u02.fail"] = b"\x01" + bytes.fromhex(self.receipts[self.routes[0][step]]["manifest_sha256"])
                self.write_state(state)
                self.assert_refused("candidate_previously_failed")

    def test_unrelated_failed_candidate_is_preserved_and_reported(self):
        failed = "a5" * 32
        state = self.native_state(profile="fleet")
        state[4][b"u02.fail"] = b"\x01" + bytes.fromhex(failed)
        self.write_state(state, profile="fleet")
        self.assert_restored(self.restore(), failed=failed)

    def test_only_selected_members_remaining_candidates_use_its_failed_marker(self):
        self.routes.append(self.route(2))
        self.output = self.files.root / "two-member-kit"
        self.prepared = self.prepare(self.routes, allow_downgrade=True, settings_copies=self.copies())
        self.observed = self.states(self.routes)
        failed = self.receipts[self.routes[1][2]]["manifest_sha256"]
        state = self.native_state()
        state[4][b"u02.fail"] = b"\x01" + bytes.fromhex(failed)
        self.write_state(state)
        result = self.restore()
        self.assertEqual(result["next_step"]["member"], 1)
        self.assert_restored(result, failed=failed)

    def test_resume_binds_current_package_and_excludes_completed_candidates(self):
        failed = self.receipts[self.routes[0][0]]["manifest_sha256"]
        self.observed = self.states(self.routes, [1])
        state = self.native_state(position=1)
        state[4][b"u02.fail"] = b"\x01" + bytes.fromhex(failed)
        self.write_state(state)
        result = self.restore()
        self.assertEqual(result["next_step"]["route_step"], 2)
        self.assert_restored(result, failed=failed, schema=2)

    def test_actual_settings_schema_remains_independent_of_installed_summary(self):
        self.observed[0]["settings_schema"] = 4
        self.assert_restored(self.restore())

    def test_same_current_journal_is_opened_once_and_locked_through_publication(self):
        publish = settings._publish
        calls = []

        def while_locked(*args, **kwargs):
            with self.current.open("rb") as other:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            calls.append(True)
            return publish(*args, **kwargs)

        with patch.object(settings, "_regular", wraps=settings._regular) as opened, \
                patch.object(settings, "_publish", side_effect=while_locked):
            result = self.restore()
        self.assertEqual(len(calls), 1)
        self.assertEqual([Path(call.args[0]) for call in opened.call_args_list], [self.current])
        self.assert_restored(result)

    def test_late_source_change_cannot_return_successful_binding(self):
        publish = settings._publish

        def changed_after_output(*args, **kwargs):
            result = publish(*args, **kwargs)
            with self.current.open("r+b") as source:
                source.seek(64)
                source.write(bytes([self.current_bytes[64] ^ 1]))
            return result

        with patch.object(settings, "_publish", side_effect=changed_after_output):
            with self.assertRaisesRegex(PackageError, "input_changed"):
                self.restore()
        self.assertTrue(self.last_output.exists())

    def test_cli_refusal_reasons_have_no_output_or_native_state_changes(self):
        failed_target = bytes.fromhex(self.receipts[self.routes[0][2]]["manifest_sha256"])
        cases = (
            ("journal_update_state_missing", None, None, None, 5),
            ("invalid_journal_update_state", b"bad", None, None, 5),
            ("journal_installed_state_mismatch", installed_record(self.receipts[self.routes[0][1]]), None, None, 5),
            ("journal_security_floor_mismatch", "valid", None, None, 6),
            ("journal_update_owner_required", "valid", b"", None, 5),
            ("invalid_journal_update_state", "valid", None, b"bad", 5),
            ("candidate_previously_failed", "valid", None, b"\x01" + failed_target, 5),
        )
        for reason, installed, pending, failed, floor in cases:
            with self.subTest(reason=reason):
                state = self.native_state(profile="fleet")
                if installed is None:
                    del state[4][b"u02.inst"]
                elif installed != "valid":
                    state[4][b"u02.inst"] = installed
                if pending is not None:
                    state[4][b"u02.upd"] = pending
                if failed is not None:
                    state[4][b"u02.fail"] = failed
                state[5][b"u02.floor"] = floor
                self.write_state(state, profile="fleet")
                self.refused(self.restore_cli(), reason)
                self.assertFalse(self.last_output.exists())
                self.assertEqual(self.current.read_bytes(), self.current_bytes)


if __name__ == "__main__":
    unittest.main()
