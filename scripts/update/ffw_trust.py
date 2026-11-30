"""Bounded, independently provisioned release trust for the U02 package tool.

This is a snapshot of the caller's current trust policy, not a package member or
a self-authorizing key update. Key identifiers and admission follow the existing
Rust U02 trust store: at most four canonical prime-order Ed25519 keys, including
revoked entries, and identifiers derived from the first eight SHA-256 bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import re

from ffw_crypto import Crypto
from ffw_errors import PackageError
from ffw_manifest import strict_json

TRUST_STORE_SCHEMA = "ffw.u02.trust-store.v1"
MAX_KEYS = 4
MAX_TRUST_STORE = 4096


def key_id_of(public: bytes) -> bytes:
    """The U02 identifier is derived from the key, never supplied by JSON."""
    return hashlib.sha256(public).digest()[:8]


@dataclass(frozen=True, slots=True)
class _TrustedKey:
    key_id: bytes
    public: bytes
    revoked: bool


@dataclass(frozen=True, slots=True)
class TrustStore:
    """Immutable admitted keys; an empty store deliberately admits no signer."""

    _keys: tuple[_TrustedKey, ...] = field(repr=False)

    def find(self, key_id: bytes) -> bytes:
        """Resolve an unrevoked signer or raise the same refusal as Rust U02."""
        if not isinstance(key_id, bytes) or len(key_id) != 8:
            raise PackageError("unknown_signing_key")
        for key in self._keys:
            if hmac.compare_digest(key.key_id, key_id):
                if key.revoked:
                    raise PackageError("revoked_signing_key")
                return key.public
        raise PackageError("unknown_signing_key")

    def require_signer(self, public: bytes) -> None:
        """Require the exact signing key, not merely a matching short identifier."""
        if not isinstance(public, bytes) or len(public) != 32:
            raise PackageError("bad_trust_key")
        trusted = self.find(key_id_of(public))
        if not hmac.compare_digest(trusted, public):
            raise PackageError("unknown_signing_key")


def parse_trust_store(raw: bytes, crypto: Crypto) -> TrustStore:
    """Parse a bounded external policy using native public-point validation.

    All entries, including revoked keys, must be admissible. Duplicate derived
    identifiers are refused even if their revocation declarations agree, so
    there is never a first-wins or last-wins interpretation of a collision.
    This check does not prove how a policy was provisioned or how fresh it is.
    """
    if not isinstance(raw, bytes):
        raise PackageError("invalid_json")
    if len(raw) > MAX_TRUST_STORE:
        raise PackageError("input_too_large")
    value = strict_json(raw)
    if not isinstance(value, dict) or set(value) != {"schema", "keys"}:
        raise PackageError("trust_store_fields")
    if value["schema"] != TRUST_STORE_SCHEMA:
        raise PackageError("unsupported_trust_store")
    entries = value["keys"]
    if not isinstance(entries, list):
        raise PackageError("trust_store_fields")
    if len(entries) > MAX_KEYS:
        raise PackageError("trust_store_full")

    keys: list[_TrustedKey] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"public_key", "revoked"}:
            raise PackageError("trust_store_fields")
        if type(entry["revoked"]) is not bool:
            raise PackageError("bad_field")
        encoded = entry["public_key"]
        if (
            not isinstance(encoded, str)
            or re.fullmatch(r"[0-9a-f]{64}", encoded, flags=re.ASCII) is None
        ):
            raise PackageError("bad_trust_key")
        public = bytes.fromhex(encoded)
        if not crypto.point_admissible(public):
            raise PackageError("bad_trust_key")
        key_id = key_id_of(public)
        if any(hmac.compare_digest(key.key_id, key_id) for key in keys):
            raise PackageError("duplicate_trust_key")
        keys.append(_TrustedKey(key_id, public, entry["revoked"]))
    return TrustStore(tuple(keys))
