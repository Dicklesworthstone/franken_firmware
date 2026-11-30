"""Native trust-policy checks against the committed Rust U02 key vectors.

Only published RFC 8032 public keys and signatures are used. The tests exercise
key overlap and revocation with real native signature verification, without
constructing a substitute update engine or changing the committed vectors.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "update"))

from ffw_crypto import Crypto
from ffw_errors import PackageError
import ffw_trust as trust

VECTORS = json.loads(
    (ROOT / "crates/franken-update/tests/vectors/u02_vectors.json").read_text(
        encoding="utf-8",
    )
)
PUBLIC_A = bytes.fromhex(VECTORS["keys"]["A"]["public"])
PUBLIC_B = bytes.fromhex(VECTORS["keys"]["B"]["public"])
PUBLIC_X = bytes.fromhex(VECTORS["keys"]["X"]["public"])
KEY_ID_A = bytes.fromhex(VECTORS["keys"]["A"]["key_id"])
KEY_ID_B = bytes.fromhex(VECTORS["keys"]["B"]["key_id"])


def policy(*entries: tuple[bytes, bool]) -> dict:
    return {
        "schema": "ffw.u02.trust-store.v1",
        "keys": [
            {"public_key": public.hex(), "revoked": revoked}
            for public, revoked in entries
        ],
    }


def encoded(value: dict) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


class ReleaseTrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # This is mandatory, just as in the existing package interoperability
        # suite: unavailable native crypto fails rather than skipping checks.
        cls.crypto = Crypto()

    def parse(self, value: dict) -> trust.TrustStore:
        return trust.parse_trust_store(encoded(value), self.crypto)

    def refused(self, code: str, function, *args) -> None:
        with self.assertRaises(PackageError) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), code)

    def test_all_committed_trust_vectors(self) -> None:
        cases = VECTORS["trust"]
        self.assertEqual(len(cases), 9)
        for case in cases:
            with self.subTest(case=case["id"]):
                value = policy(*(
                    (bytes.fromhex(key["public"]), key["revoked"])
                    for key in case["keys"]
                ))
                if "refuse" in case["expect"]:
                    self.refused(case["expect"]["refuse"], self.parse, value)
                    continue
                store = self.parse(value)
                for key in case["keys"]:
                    public = bytes.fromhex(key["public"])
                    if key["revoked"]:
                        self.refused(
                            "revoked_signing_key", store.require_signer, public,
                        )
                    else:
                        store.require_signer(public)

    def test_ids_match_independently_committed_u02_values(self) -> None:
        store = self.parse(policy((PUBLIC_A, False), (PUBLIC_B, False)))
        self.assertEqual(store.find(KEY_ID_A), PUBLIC_A)
        self.assertEqual(store.find(KEY_ID_B), PUBLIC_B)
        self.assertEqual(trust.key_id_of(PUBLIC_A), KEY_ID_A)
        self.assertEqual(trust.key_id_of(PUBLIC_B), KEY_ID_B)

    def test_rotation_overlap_and_revocation_with_native_signatures(self) -> None:
        before = self.parse(policy((PUBLIC_A, False)))
        overlap = self.parse(policy((PUBLIC_A, False), (PUBLIC_B, False)))
        after = self.parse(policy((PUBLIC_A, True), (PUBLIC_B, False)))
        signatures = VECTORS["ed25519"][:2]
        for store, allowed in (
            (before, (True, False)), (overlap, (True, True)),
            (after, (False, True)),
        ):
            for index, (key_id, vector) in enumerate(
                zip((KEY_ID_A, KEY_ID_B), signatures, strict=True)
            ):
                with self.subTest(stage=allowed, key=index):
                    public = bytes.fromhex(vector["public"])
                    if allowed[index]:
                        store.require_signer(public)
                        self.assertTrue(self.crypto.verify(
                            store.find(key_id),
                            bytes.fromhex(vector["message"]),
                            bytes.fromhex(vector["signature"]),
                        ))
                    else:
                        code = (
                            "unknown_signing_key" if store is before
                            else "revoked_signing_key"
                        )
                        self.refused(code, store.find, key_id)
                        self.refused(code, store.require_signer, public)
        # Revocation is local to the supplied snapshot, not a process-global
        # side effect. The tool makes no assertion about policy distribution.
        before.require_signer(PUBLIC_A)
        overlap.require_signer(PUBLIC_A)

    def test_empty_and_all_revoked_stores_admit_no_signer(self) -> None:
        empty = self.parse(policy())
        revoked = self.parse(policy((PUBLIC_A, True), (PUBLIC_B, True)))
        for public in (PUBLIC_A, PUBLIC_B, PUBLIC_X):
            self.refused("unknown_signing_key", empty.require_signer, public)
        for public in (PUBLIC_A, PUBLIC_B):
            self.refused("revoked_signing_key", revoked.require_signer, public)
        self.refused("unknown_signing_key", revoked.require_signer, PUBLIC_X)

    def test_revoked_keys_count_towards_the_four_key_limit(self) -> None:
        fourth = bytes.fromhex(
            "3b6a27bcceb6a42d62a3a8d02a6f0d73653215771de243a63ac048a18b59da29"
        )
        value = policy(
            (PUBLIC_A, True), (PUBLIC_B, True),
            (PUBLIC_X, True), (fourth, False),
        )
        store = self.parse(value)
        store.require_signer(fourth)
        # A fifth entry is refused before point validation, as in Rust U02.
        value["keys"].append({"public_key": "00" * 32, "revoked": True})
        self.refused("trust_store_full", self.parse, value)

    def test_duplicate_key_refused_for_every_revocation_combination(self) -> None:
        for first in (False, True):
            for second in (False, True):
                with self.subTest(first=first, second=second):
                    self.refused(
                        "duplicate_trust_key", self.parse,
                        policy((PUBLIC_A, first), (PUBLIC_A, second)),
                    )

    def test_distinct_keys_with_colliding_ids_are_refused(self) -> None:
        # Force the short-identifier collision without inventing a hash
        # preimage. Both real keys still pass the native point gate.
        with mock.patch.object(trust, "key_id_of", return_value=KEY_ID_A):
            self.refused(
                "duplicate_trust_key", self.parse,
                policy((PUBLIC_A, False), (PUBLIC_B, False)),
            )

    def test_creation_requires_full_key_equality_after_id_lookup(self) -> None:
        store = self.parse(policy((PUBLIC_A, False)))
        with mock.patch.object(trust, "key_id_of", return_value=KEY_ID_A):
            store.require_signer(PUBLIC_A)
            self.refused("unknown_signing_key", store.require_signer, PUBLIC_B)

    def test_all_invalid_public_point_vectors_are_refused_even_if_revoked(self) -> None:
        cases = VECTORS["keys_check"]
        self.assertEqual(len(cases), 12)
        for case in cases:
            public = bytes.fromhex(case["public"])
            for revoked in (False, True):
                with self.subTest(case=case["id"], revoked=revoked):
                    value = policy((public, revoked))
                    if case["expect"]:
                        store = self.parse(value)
                        if revoked:
                            self.refused(
                                "revoked_signing_key", store.require_signer, public,
                            )
                        else:
                            store.require_signer(public)
                    else:
                        self.refused("bad_trust_key", self.parse, value)

    def test_root_and_entry_fields_are_exact(self) -> None:
        valid = policy((PUBLIC_A, False))
        malformed = [[], None, True, "a", 0, {}, {"keys": []}]
        for field in ("key_id", "signer", "private_key", "sequence"):
            value = copy.deepcopy(valid)
            value[field] = "not-trusted"
            malformed.append(value)
            value = copy.deepcopy(valid)
            value["keys"][0][field] = "not-trusted"
            malformed.append(value)
        for value in (None, True, 0, "a", {}, [None], [[]], [{}]):
            malformed.append({"schema": trust.TRUST_STORE_SCHEMA, "keys": value})
        for index, value in enumerate(malformed):
            with self.subTest(case=index):
                self.refused("trust_store_fields", self.parse, value)

    def test_schema_is_explicit_and_versioned(self) -> None:
        for schema in (None, 1, [], {}, True, "ffw.u02.trust-store.v2", ""):
            with self.subTest(schema=schema):
                value = policy()
                value["schema"] = schema
                self.refused("unsupported_trust_store", self.parse, value)

    def test_revocation_requires_a_json_boolean(self) -> None:
        for value in (None, 0, 1, 0.0, 1.0, "true", "false", [], {}):
            with self.subTest(value=value):
                raw = policy((PUBLIC_A, False))
                raw["keys"][0]["revoked"] = value
                self.refused("bad_field", self.parse, raw)

    def test_public_key_requires_exact_lowercase_hex(self) -> None:
        for value in (
            None, 0, True, [], {}, PUBLIC_A.hex().upper(), PUBLIC_A.hex()[:-1],
            PUBLIC_A.hex() + "00", " " + PUBLIC_A.hex(),
            PUBLIC_A.hex() + "\n", "gg" * 32, "\uff10" * 64,
        ):
            with self.subTest(value=value):
                raw = policy((PUBLIC_A, False))
                raw["keys"][0]["public_key"] = value
                self.refused("bad_trust_key", self.parse, raw)

    def test_duplicate_json_keys_and_nonfinite_numbers_are_refused(self) -> None:
        raw = encoded(policy((PUBLIC_A, False)))
        duplicates = (
            raw.replace(b'"keys":', b'"keys":[],"keys":'),
            raw.replace(b'"revoked":false', b'"revoked":true,"revoked":false'),
            raw.replace(b'"public_key":', b'"public_key":"00","public_key":'),
        )
        for value in duplicates:
            self.refused(
                "duplicate_json_key", trust.parse_trust_store, value, self.crypto,
            )
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            self.refused(
                "invalid_json", trust.parse_trust_store,
                raw.replace(b"false", constant), self.crypto,
            )

    def test_json_and_byte_limits_precede_key_admission(self) -> None:
        raw = encoded(policy((PUBLIC_A, False)))
        boundary = raw + b" " * (4096 - len(raw))
        store = trust.parse_trust_store(boundary, self.crypto)
        store.require_signer(PUBLIC_A)
        with mock.patch.object(self.crypto, "point_admissible") as point_check:
            self.refused(
                "input_too_large", trust.parse_trust_store,
                boundary + b" ", self.crypto,
            )
            point_check.assert_not_called()
        for malformed in (b"", b"{", b"\xff", b"[" * 1800 + b"]" * 1799):
            with self.subTest(length=len(malformed)):
                self.refused(
                    "invalid_json", trust.parse_trust_store, malformed, self.crypto,
                )

    def test_input_mutation_cannot_change_an_admitted_snapshot(self) -> None:
        value = policy((PUBLIC_A, False), (PUBLIC_B, True))
        store = self.parse(value)
        value["keys"][0]["revoked"] = True
        value["keys"][1]["revoked"] = False
        value["keys"].clear()
        store.require_signer(PUBLIC_A)
        self.refused("revoked_signing_key", store.require_signer, PUBLIC_B)

    def test_unknown_ids_and_malformed_signers_do_not_leak_input(self) -> None:
        store = self.parse(policy((PUBLIC_A, False)))
        for key_id in (b"", bytes(7), bytes(8), bytes(9), "private-value", None):
            self.refused("unknown_signing_key", store.find, key_id)
        for public in (b"", bytes(31), bytes(33), "private-value", None):
            self.refused("bad_trust_key", store.require_signer, public)


if __name__ == "__main__":
    unittest.main()
