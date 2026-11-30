"""Native package interoperation with the independent U02 reference and Rust vectors.

These are offline fixture tests, not device qualification. The only private key
material is the public RFC 8032 section 7.1 test seed already used by tests/u02.
Both maintained native crypto dependencies are mandatory; missing dependencies
fail the suite rather than silently skipping security checks.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "update"))
sys.path.insert(0, str(ROOT / "tests" / "u02"))

from ffw_crypto import Crypto
from ffw_errors import PackageError
from ffw_manifest import DOMAIN, encode_body, parse_manifest, validate_config
from ffw_package import create_bundle, verify_bundle

# Avoid the generic module name "reference", used by other contract suites.
_spec = importlib.util.spec_from_file_location(
    "_u02_package_interop_reference", ROOT / "tests" / "u02" / "reference.py",
)
assert _spec is not None and _spec.loader is not None
REF = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = REF
_spec.loader.exec_module(REF)
ED = REF.ed

VECTORS = json.loads(
    (ROOT / "crates/franken-update/tests/vectors/u02_vectors.json").read_text(
        encoding="utf-8",
    )
)
# Published test key, never a release key.
RFC8032_TEST_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
PUBLIC_A = bytes.fromhex(VECTORS["keys"]["A"]["public"])
PUBLIC_B = bytes.fromhex(VECTORS["keys"]["B"]["public"])
BASE_RAW = bytes.fromhex(VECTORS["artifact"][0]["manifest"])
BASE_PAYLOAD = bytes.fromhex(VECTORS["artifact"][0]["artifact"])


def config_for(board_name: str = "ppc") -> dict:
    board = VECTORS["boards"][board_name]
    return {
        "schema": "ffw.u02.package-config.v1",
        "profile_id": board["profile_id"],
        "hw_rev": board["hw_rev"],
        "kernel_profile": board["kernel_profile"],
        "isa": {1: "ppc32-be", 2: "mips32r2-be"}[board["isa"]],
        "version": 100,
        "security_version": 5,
        "settings_schema": 3,
        "settings_read_min": 2,
        "calibration_schema": 1,
        "wire_schema": 2,
        "wire_read_min": 1,
        "wire_read_max": 2,
        "features": list(REF.FEATURES),
        "evidence_digest": None,
        "ssh": None,
    }


def ssh_declaration(fix: str) -> dict:
    return {
        "source_digest": hashlib.sha256(b"fixture ssh source").hexdigest(),
        "build_digest": hashlib.sha256(b"fixture ssh build").hexdigest(),
        "libc": "uclibc",
        "major": 10 if fix == "upstream" else 9,
        "minor": 6,
        "portable": 2,
        "fix": fix,
        "fix_evidence": (
            hashlib.sha256(b"fixture reviewed patch").hexdigest()
            if fix == "reviewed" else None
        ),
        "auth": ["public_key_only", "include_match_resolved"],
        "qualification": hashlib.sha256(b"fixture qualification").hexdigest(),
    }


def admission_context(board_name: str = "ppc"):
    """Locally pinned policy from the original positive admission vector."""
    baseline = VECTORS["admit"][0]["ctx"]
    installed = copy.deepcopy(baseline["installed"])
    installed["sha"] = bytes.fromhex(installed["sha"])
    return REF.Context(
        trust=REF.TrustStore([(PUBLIC_A, False), (PUBLIC_B, False)]),
        board=REF.Board(**VECTORS["boards"][board_name]),
        production=False,
        installed=REF.Installed(**installed),
        floor=baseline["floor"],
        required=baseline["required"],
        staging_bytes=baseline["staging_bytes"],
        reserve=baseline["reserve"],
        recovery_path=baseline["recovery_path"],
    )


def normalized_reference(raw: bytes) -> dict:
    parsed = REF.parse(raw)
    parsed["signature"] = parsed.pop("sig")
    return parsed


class U02PackageInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.crypto = Crypto()
        cls.native_key = Ed25519PrivateKey.from_private_bytes(RFC8032_TEST_SEED)
        cls.private_pem = cls.native_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        cls.public_pem = cls.native_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        cls.signing_key = cls.crypto.load_private_key(cls.private_pem, None)

    def signed_config(self, config: dict, payload: bytes = BASE_PAYLOAD) -> bytes:
        fields = validate_config(config)
        body = encode_body(
            fields, PUBLIC_A, len(payload), hashlib.sha256(payload).digest(),
        )
        return body + self.crypto.sign(self.signing_key, DOMAIN + body)

    def assert_refusal(self, code: str, function, *args) -> None:
        with self.assertRaises(REF.Refusal) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, code)

    def test_all_committed_key_vectors(self) -> None:
        cases = VECTORS["keys_check"]
        self.assertEqual(len(cases), 12)
        for case in cases:
            with self.subTest(case=case["id"]):
                public = bytes.fromhex(case["public"])
                self.assertEqual(ED.key_ok(public), case["expect"])
                self.assertEqual(self.crypto.point_admissible(public), case["expect"])

    def test_all_committed_signature_vectors(self) -> None:
        cases = VECTORS["ed25519"]
        self.assertEqual(len(cases), 15)
        for case in cases:
            with self.subTest(case=case["id"]):
                args = tuple(
                    bytes.fromhex(case[name])
                    for name in ("public", "message", "signature")
                )
                self.assertEqual(ED.verify(*args), case["expect"])
                self.assertEqual(self.crypto.verify(*args), case["expect"])

    def test_prime_and_mixed_order_points(self) -> None:
        # Exercise every torsion coset, including positive controls. Older
        # libsodium releases need an explicit subgroup check in addition to
        # crypto_core_ed25519_is_valid_point.
        torsion_raw = next(
            case["public"] for case in VECTORS["keys_check"]
            if case["id"] == "U02-KEY-007"
        )
        torsion = ED.decode_point(bytes.fromhex(torsion_raw))
        self.assertIsNotNone(torsion)
        self.assertTrue(ED.is_identity(ED.scalar_mult(8, torsion)))
        self.assertFalse(ED.is_identity(ED.scalar_mult(4, torsion)))
        for scalar in (1, 7, 19, 257):
            prime = ED.scalar_mult(scalar, ED.BASE)
            for shift in range(8):
                with self.subTest(scalar=scalar, torsion=shift):
                    raw = ED.encode_point(
                        ED.point_add(prime, ED.scalar_mult(shift, torsion)),
                    )
                    expected = shift == 0
                    self.assertEqual(ED.key_ok(raw), expected)
                    self.assertEqual(self.crypto.point_admissible(raw), expected)

    def test_all_committed_parser_vectors(self) -> None:
        cases = VECTORS["parse"]
        self.assertEqual(len(cases), 23)
        for case in cases:
            with self.subTest(case=case["id"]):
                raw = bytes.fromhex(case["manifest"])
                expected = case["expect"]
                if "refuse" in expected:
                    self.assert_refusal(expected["refuse"], REF.parse, raw)
                    with self.assertRaises(PackageError) as caught:
                        parse_manifest(raw)
                    self.assertEqual(caught.exception.code, expected["refuse"])
                else:
                    parsed = parse_manifest(raw)
                    self.assertEqual(parsed, normalized_reference(raw))
                    for name, value in expected["ok"].items():
                        self.assertEqual(parsed[name], value)

    def test_parser_agrees_on_admission_and_artifact_fixtures(self) -> None:
        # Admission fixtures include structurally valid but forbidden claims,
        # SSH declarations and policy refusals. A parser must not confuse
        # structure with authorization.
        raw_values = {
            case["manifest"]
            for group in ("admit", "artifact")
            for case in VECTORS[group]
        }
        for hex_raw in sorted(raw_values):
            raw = bytes.fromhex(hex_raw)
            with self.subTest(manifest=hashlib.sha256(raw).hexdigest()[:12]):
                try:
                    expected = normalized_reference(raw)
                except REF.Refusal as refusal:
                    with self.assertRaises(PackageError) as caught:
                        parse_manifest(raw)
                    self.assertEqual(caught.exception.code, refusal.code)
                else:
                    self.assertEqual(parse_manifest(raw), expected)

    def test_native_signer_reproduces_committed_manifest_exactly(self) -> None:
        self.assertEqual(DOMAIN, REF.DOMAIN)
        self.assertEqual(self.crypto.load_public_key(self.public_pem), PUBLIC_A)
        self.assertEqual(
            self.crypto.public_bytes(self.signing_key.public_key()), PUBLIC_A,
        )
        raw = self.signed_config(config_for())
        self.assertEqual(raw, BASE_RAW)
        self.assertEqual(parse_manifest(raw), normalized_reference(raw))
        admitted = REF.admit(admission_context(), raw)
        self.assertEqual(admitted["plan"], {
            "mode": "single_slot_recovery",
            "ab": "not_proven",
            "vendor_acceptance": "not_claimed",
        })
        self.assertFalse(admitted["downgrade"])
        REF.check_artifact(admitted["manifest"], BASE_PAYLOAD)

    def test_feature_names_keep_the_contract_bit_positions(self) -> None:
        for index, feature in enumerate(REF.FEATURES):
            with self.subTest(feature=feature):
                config = config_for()
                config["features"] = [feature]
                parsed = REF.parse(self.signed_config(config))
                self.assertEqual(parsed["features"], 1 << index)

    def test_wide_integers_and_digests_preserve_wire_byte_order(self) -> None:
        config = config_for("mips")
        config.update({
            "version": 0x89ABCDEF,
            "security_version": 0x10203040,
            "settings_schema": 0x4567,
            "settings_read_min": 0x1234,
            "calibration_schema": 0x3456,
            "wire_schema": 0x5678,
            "wire_read_min": 0x2345,
            "wire_read_max": 0x789A,
            "evidence_digest": hashlib.sha256(b"fixture evidence").hexdigest(),
        })
        fields = validate_config(config)
        digest = bytes(range(32))
        body = encode_body(fields, PUBLIC_A, 0x01020304, digest)
        raw = body + self.crypto.sign(self.signing_key, DOMAIN + body)
        parsed = REF.parse(raw)
        for name, value in fields.items():
            self.assertEqual(parsed[name], value, name)
        self.assertEqual(parsed["artifact_size"], 0x01020304)
        self.assertEqual(parsed["artifact_sha256"], digest)
        self.assertEqual(parsed["key_id"], REF.key_id_of(PUBLIC_A))
        self.assertEqual(REF.encode_body(parsed), body)
        self.assertTrue(ED.verify(PUBLIC_A, REF.DOMAIN + body, parsed["sig"]))

    def test_ssh_declarations_round_trip_through_independent_admission(self) -> None:
        for board in ("ppc", "mips"):
            for fix in ("upstream", "reviewed"):
                with self.subTest(board=board, fix=fix):
                    config = config_for(board)
                    config["ssh"] = ssh_declaration(fix)
                    raw = self.signed_config(config)
                    parsed = REF.admit(admission_context(board), raw)["manifest"]
                    self.assertEqual(parsed["ssh"], validate_config(config)["ssh"])
                    self.assertEqual(parse_manifest(raw), normalized_reference(raw))
                    self.assertEqual(REF.encode_body(parsed), parsed["body"])
                    REF.check_artifact(parsed, BASE_PAYLOAD)

    def test_signatures_do_not_override_local_admission_policy(self) -> None:
        raw = self.signed_config(config_for())
        REF.admit(admission_context(), raw)
        tests = (
            ("wrong_board", lambda ctx: setattr(ctx, "board", REF.Board(
                **VECTORS["boards"]["mips"],
            ))),
            ("below_security_floor", lambda ctx: setattr(ctx, "floor", 6)),
            ("profile_not_attested", lambda ctx: setattr(ctx, "production", True)),
            ("unknown_signing_key", lambda ctx: setattr(
                ctx, "trust", REF.TrustStore([(PUBLIC_B, False)]),
            )),
            ("revoked_signing_key", lambda ctx: setattr(
                ctx, "trust", REF.TrustStore([(PUBLIC_A, True)]),
            )),
        )
        for code, change in tests:
            with self.subTest(refusal=code):
                context = admission_context()
                change(context)
                self.assert_refusal(code, REF.admit, context, raw)

    def test_signature_domain_is_required_by_independent_consumer(self) -> None:
        raw = self.signed_config(config_for())
        parsed = REF.parse(raw)
        for message in (parsed["body"], b"other-domain\0" + parsed["body"]):
            with self.subTest(domain=message[:20]):
                signature = self.crypto.sign(self.signing_key, message)
                self.assertTrue(self.crypto.verify(PUBLIC_A, message, signature))
                self.assertFalse(
                    self.crypto.verify(
                        PUBLIC_A, REF.DOMAIN + parsed["body"], signature,
                    ),
                )
                self.assert_refusal(
                    "bad_signature", REF.admit, admission_context(),
                    parsed["body"] + signature,
                )

    def test_created_bundles_feed_the_independent_staging_engine(self) -> None:
        for board in ("ppc", "mips"):
            with self.subTest(board=board):
                # Preserve generated fixtures for inspection; all keys are
                # published test keys, and no test cleanup deletes files.
                root = Path(tempfile.mkdtemp(prefix="ffw-u02-interop-"))
                config_path = root / "config.json"
                artifact_path = root / "input.bin"
                private_path = root / "rfc8032-test-private.pem"
                trusted_path = root / "trusted.pem"
                output = root / "bundle"
                config_path.write_text(
                    json.dumps(config_for(board)), encoding="utf-8",
                )
                artifact_path.write_bytes(BASE_PAYLOAD)
                private_path.write_bytes(self.private_pem)
                private_path.chmod(0o600)
                trusted_path.write_bytes(self.public_pem)
                create_bundle(config_path, artifact_path, private_path, output)
                verify_bundle(output, trusted_path)
                self.assertEqual(
                    {entry.name for entry in output.iterdir()},
                    {"artifact.bin", "manifest.ffwm", "bundle.json"},
                )
                raw = (output / "manifest.ffwm").read_bytes()
                artifact = (output / "artifact.bin").read_bytes()
                self.assertEqual(artifact, BASE_PAYLOAD)
                if board == "ppc":
                    self.assertEqual(raw, BASE_RAW)
                context = admission_context(board)
                admitted = REF.admit(context, raw)
                REF.check_artifact(admitted["manifest"], artifact)
                # Package bytes enter begin_stage/write_chunk. Only the
                # consumer creates staging/journal state and advances floors.
                store = REF.Store()
                store.floor = context.floor
                store.records["u02.inst"] = context.installed.pack()
                engine = REF.Engine(store, REF.Staging(context.staging_bytes))
                engine.begin_stage(context, raw)
                for offset in range(0, len(artifact), 23):
                    engine.write_chunk(artifact[offset:offset + 23])
                engine.finish_stage()
                self.assertEqual(engine.phase(), REF.PH_STAGED)
                self.assertEqual(store.floor, 4)
                engine = engine.restart(context)
                self.assertEqual(engine.phase(), REF.PH_STAGED)
                engine.activate()
                self.assertEqual(store.floor, 4)
                self.assertEqual(engine.report_boot(True), "committed")
                self.assertEqual(store.floor, 5)
                self.assertEqual(engine.installed().version, 100)
                self.assertEqual(engine.installed().sha, hashlib.sha256(raw).digest())

    def test_independent_artifact_check_rejects_changed_payloads(self) -> None:
        parsed = REF.parse(self.signed_config(config_for()))
        REF.check_artifact(parsed, BASE_PAYLOAD)
        cases = (
            ("artifact_truncated", BASE_PAYLOAD[:-1]),
            ("artifact_oversized", BASE_PAYLOAD + b"\0"),
            ("artifact_digest_mismatch", bytes([BASE_PAYLOAD[0] ^ 1]) + BASE_PAYLOAD[1:]),
        )
        for code, payload in cases:
            with self.subTest(refusal=code):
                self.assert_refusal(code, REF.check_artifact, parsed, payload)


if __name__ == "__main__":
    unittest.main()
