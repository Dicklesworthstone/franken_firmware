"""Discover compatible forward bridges from explicitly supplied signed releases.

Every supplied package is authenticated before search, including candidates the
search does not select. Chosen routes use the existing portable route-kit format
and consumer. No directory scanning, downloads, device updates or source edits
are performed here.
"""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Any

from ffw_crypto import Crypto
from ffw_errors import PackageError
from ffw_initramfs import InitramfsPolicy, freeze_policies
import ffw_migration_search as search
from ffw_package import (
    BUNDLE_FILES, _check_stable, _directory, _entries, _external_trust_store, _fingerprint,
    _identity, _initramfs_bindings, _verified_routes,
)
from ffw_rollout import RolloutError
from ffw_route_kit import _bundle_custody, prepare_route_kit


DISCOVERY_SCHEMA = "ffw.u02.migration-discovery.v1"


def _path(value):
    try:
        result = os.fspath(value)
        if type(result) is not str or not result or "\0" in result:
            raise TypeError
        return str(Path(result).absolute())
    except (TypeError, ValueError):
        raise PackageError("invalid_migration_path") from None


def _paths(members, bridges):
    """Bound the complete candidate pool before opening any caller's path."""
    search.validate_discovery_inputs(members, bridges)
    bridges = {} if bridges is None else bridges
    return [[_path(current), _path(target), *(_path(path) for path in bridges.get(member, ()))]
            for member, (current, target) in enumerate(members, 1)]


def _stable_pool(held):
    # The existing bundle contexts also retain all original file descriptors
    # until completion. This early seal check keeps a changed input from
    # reaching output creation; their exit checks cover changes during copying.
    for directory, before, files in held.values():
        if _fingerprint(os.fstat(directory)) != before:
            raise PackageError("input_changed")
        _entries(directory)
        for name, stamp in files.items():
            if _fingerprint(os.stat(name, dir_fd=directory, follow_symlinks=False)) != stamp:
                raise PackageError("input_changed")


@contextlib.contextmanager
def _verified_candidates(members, trust_store, *, bridges, initramfs_policies):
    """Authenticate and retain the complete pool through planning and copying."""
    pools = _paths(members, bridges)
    trust_store = _path(trust_store)
    policies, _encoded = freeze_policies(initramfs_policies)
    try:
        with _external_trust_store(trust_store, Crypto()) as trust, contextlib.ExitStack() as custody:
            parents, held = {}, {}
            for member, paths in enumerate(pools, 1):
                for path in paths:
                    if path in held:
                        continue
                    source = Path(path)
                    try:
                        parent = parents.get(source.parent)
                        if parent is None:
                            parent = custody.enter_context(_directory(source.parent))
                            parents[source.parent] = parent
                        directory = custody.enter_context(_bundle_custody(source.name, parent))
                        held[path] = (directory, _fingerprint(os.fstat(directory)), {
                            name: _fingerprint(os.stat(name, dir_fd=directory, follow_symlinks=False))
                            for name in BUNDLE_FILES
                        })
                    except PackageError as error:
                        raise RolloutError(error.code, member) from None
            digest, verified = _verified_routes(pools, trust_store, initramfs_policies=policies)
            if digest != trust[1]:
                raise PackageError("input_changed")
            _stable_pool(held)
            _check_stable(trust[2], trust[3], trust_store)
            yield pools, verified, trust, policies, held
            _stable_pool(held)
    except (OSError, ValueError, OverflowError):
        raise PackageError("file_io") from None


def _chosen_routes(pools, verified, selection, policies):
    """Resolve selected receipts to held paths and preserve only their policies."""
    routes = []
    for paths, receipts, route in zip(pools, verified, selection):
        by_digest = {}
        for path, receipt in zip(paths, receipts):
            manifest = receipt["manifest_sha256"]
            if manifest in by_digest and by_digest[manifest][1] != receipt:
                raise PackageError("input_changed")
            by_digest.setdefault(manifest, (path, receipt))
        chosen = []
        for receipt in route:
            path, verified_receipt = by_digest[receipt["manifest_sha256"]]
            if receipt != verified_receipt:
                raise PackageError("input_changed")
            chosen.append(path)
        routes.append(chosen)
    chosen_hashes = {r["manifest_sha256"] for route in selection for r in route}
    chosen_policies = (None if policies is None else
                       {manifest: policies[manifest] for manifest in sorted(chosen_hashes)})
    return routes, chosen_policies


@contextlib.contextmanager
def _discovered(members, trust_store, *, bridges, initramfs_policies):
    with _verified_candidates(members, trust_store, bridges=bridges,
                              initramfs_policies=initramfs_policies) as pool:
        pools, verified, trust, policies, held = pool
        selected = search.discover_migration(
            [(row[0], row[1]) for row in verified],
            {member: row[2:] for member, row in enumerate(verified, 1) if len(row) > 2},
        )
        routes, chosen_policies = _chosen_routes(pools, verified, selected.routes, policies)
        result = {
            "schema": DISCOVERY_SCHEMA, "status": "planned",
            "trust_store_sha256": trust[1], "upgrade_order": list(selected.order),
            "members": [
                {"member": member, "route_manifest_sha256": [r["manifest_sha256"] for r in route]}
                for member, route in enumerate(selected.routes, 1)
            ],
            "states_explored": selected.states_explored,
            "device_admission": "not_evaluated", **_initramfs_bindings(selected.routes),
        }
        _stable_pool(held)
        _check_stable(trust[2], trust[3], _path(trust_store))
        yield result, routes, chosen_policies, held


def discover_migration(
    members: list[tuple[str, str]], trust_store: str, *,
    bridges: dict[int, list[str]] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Authenticate explicit choices and discover complete forward routes."""
    with _discovered(members, trust_store, bridges=bridges, initramfs_policies=initramfs_policies) as found:
        return found[0]


def prepare_migration_kit(
    members: list[tuple[str, str]], output: str, trust_store: str, *,
    bridges: dict[int, list[str]] | None = None,
    initramfs_policies: dict[str, InitramfsPolicy] | None = None,
) -> dict[str, Any]:
    """Copy selected releases into the existing restart-safe portable kit."""
    destination = Path(_path(output))
    with _discovered(members, trust_store, bridges=bridges, initramfs_policies=initramfs_policies) as found:
        discovery, routes, policies, held = found
        # An unused candidate remains an input, not a location for new output.
        with _directory(destination.parent) as parent:
            if any(_identity(os.fstat(directory)) == _identity(os.fstat(parent))
                   for directory, _before, _files in held.values()):
                raise PackageError("output_inside_bundle")
        prepared = prepare_route_kit(routes, str(destination), trust_store, initramfs_policies=policies)
        if (prepared["prepared_with_trust_sha256"] != discovery["trust_store_sha256"]
                or prepared["plan"]["members"] != discovery["members"]):
            raise PackageError("input_changed")
        return {**prepared, "discovery": discovery}
