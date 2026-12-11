"""Discover signed recovery bridges and retain their complete offline route.

Every supplied package is authenticated, including unused bridges. Explicit
downgrade consent never lowers a security floor. Settings schema declarations
describe independently preserved backups; preparation can instead retain
verified copies at their selected restore steps. The existing portable
route-kit consumer rechecks observed state and consent on reopening.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Any

from ffw_errors import PackageError
from ffw_initramfs import InitramfsPolicy
from ffw_migration import _chosen_routes, _path, _stable_pool, _verified_candidates
from ffw_package import _check_stable, _directory, _identity, _initramfs_bindings
import ffw_recovery_search as search
from ffw_recovery_settings import freeze_member_copies, selected_step_copies
from ffw_route_kit import prepare_route_kit
from ffw_settings import SettingsBackup


DISCOVERY_SCHEMA = "ffw.u02.recovery-discovery.v1"


def _steps(selected):
    positions = [0] * len(selected.routes)
    steps = []
    for member in selected.order:
        position = positions[member - 1]
        current, target = selected.routes[member - 1][position:position + 2]
        steps.append({
            "member": member, "route_step": position + 1,
            "current_manifest_sha256": current["manifest_sha256"],
            "target_manifest_sha256": target["manifest_sha256"],
            "downgrade": target["version"] < current["version"],
            "settings_restore_schema": selected.restores.get((member, position + 1)),
        })
        positions[member - 1] += 1
    return steps


def _same_steps(left, right):
    # The retained kit may choose another valid interleaving of the exact same
    # member routes. Each transition must still retain its exact consent and
    # settings requirements; interleaving cannot change those requirements.
    key = lambda step: (step["member"], step["route_step"])
    return sorted(left, key=key) == sorted(right, key=key)


@contextlib.contextmanager
def _discovered(members, trust_store, *, bridges, allow_downgrade,
                settings_backups, initramfs_policies):
    search.validate_recovery_inputs(
        members, bridges, allow_downgrade=allow_downgrade, settings_backups=settings_backups,
    )
    # Freeze the declarations once, before authenticating or creating output.
    backups = {} if settings_backups is None else dict(settings_backups)
    with _verified_candidates(members, trust_store, bridges=bridges,
                              initramfs_policies=initramfs_policies) as pool:
        pools, verified, trust, policies, held = pool
        selected = search.discover_recovery(
            [(row[0], row[1]) for row in verified],
            {member: row[2:] for member, row in enumerate(verified, 1) if len(row) > 2},
            allow_downgrade=allow_downgrade, settings_backups=backups,
        )
        routes, chosen_policies = _chosen_routes(pools, verified, selected.routes, policies)
        result = {
            "schema": DISCOVERY_SCHEMA, "status": "planned",
            "trust_store_sha256": trust[1], "recovery_order": list(selected.order),
            "steps": _steps(selected),
            "members": [
                {"member": member, "route_manifest_sha256": [r["manifest_sha256"] for r in route]}
                for member, route in enumerate(selected.routes, 1)
            ],
            "states_explored": selected.states_explored,
            "device_admission": "not_evaluated", **_initramfs_bindings(selected.routes),
        }
        _stable_pool(held)
        _check_stable(trust[2], trust[3], _path(trust_store))
        yield result, routes, chosen_policies, held, backups


def discover_recovery(
    members: list[tuple[str, str]], trust_store: str, *,
    bridges: dict[int, list[str]] | None = None, allow_downgrade: bool = False,
    settings_backups: dict[int, int] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Authenticate explicit releases and choose a shortest complete recovery."""
    with _discovered(
        members, trust_store, bridges=bridges, allow_downgrade=allow_downgrade,
        settings_backups=settings_backups, initramfs_policies=initramfs_policies,
    ) as found:
        return found[0]


def prepare_recovery_kit(
    members: list[tuple[str, str]], output: str, trust_store: str, *,
    bridges: dict[int, list[str]] | None = None, allow_downgrade: bool = False,
    settings_backups: dict[int, int] | None = None,
    settings_copies: dict[int, SettingsBackup] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Retain chosen signed packages in the existing portable recovery format."""
    search.validate_recovery_inputs(
        members, bridges, allow_downgrade=allow_downgrade, settings_backups=settings_backups,
    )
    frozen = freeze_member_copies(settings_copies, len(members), settings_backups=settings_backups)
    available = ({member: backup.settings_schema for member, backup in frozen.items()}
                 if frozen is not None else settings_backups)
    destination = Path(_path(output))
    with _discovered(
        members, trust_store, bridges=bridges, allow_downgrade=allow_downgrade,
        settings_backups=available, initramfs_policies=initramfs_policies,
    ) as found:
        discovery, routes, policies, held, backups = found
        copies = selected_step_copies(discovery["steps"], frozen)
        with _directory(destination.parent) as parent:
            if any(_identity(os.fstat(directory)) == _identity(os.fstat(parent))
                   for directory, _before, _files in held.values()):
                raise PackageError("output_inside_bundle")
        prepared = prepare_route_kit(
            routes, str(destination), trust_store, allow_downgrade=allow_downgrade,
            settings_backups=backups if frozen is None else {}, settings_copies=copies,
            initramfs_policies=policies,
        )
        if (prepared["prepared_with_trust_sha256"] != discovery["trust_store_sha256"]
                or prepared["plan"]["members"] != discovery["members"]
                or not _same_steps(prepared["plan"]["steps"], discovery["steps"])):
            raise PackageError("input_changed")
        return {**prepared, "discovery": discovery}
