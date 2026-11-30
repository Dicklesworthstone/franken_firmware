"""Native Ed25519 primitives for U02 release packaging; no curve arithmetic here.

OpenSSL, through cryptography, owns private-key import and signing. The U02
trust gate is stricter than merely loading an Ed25519 public key: it requires
a canonical, non-small-order point in the prime-order subgroup. Libsodium
performs those public-point operations. The additional subgroup check is the
upstream workaround for mixed-order acceptance in some releases <= 1.0.20:
https://doc.libsodium.org/advanced/point-arithmetic#point-validation

The same gate on R, together with S < L and OpenSSL's verification, implements
the strict signature contract for already admitted prime-order public keys.
Neither the firmware's verifier nor its test-only Python oracle is imported.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import hmac
import importlib

from ffw_errors import PackageError

ORDER = 2**252 + 27742317777372353535851937790883648493
ORDER_MINUS_ONE = (ORDER - 1).to_bytes(32, "little")
IDENTITY = b"\x01" + bytes(31)
_Point = ctypes.c_ubyte * 32
_Pointer = ctypes.POINTER(ctypes.c_ubyte)


class Crypto:
    """Fail closed if either maintained native dependency is unavailable."""

    def __init__(self) -> None:
        try:
            self.serialization = importlib.import_module(
                "cryptography.hazmat.primitives.serialization"
            )
            self.ed25519 = importlib.import_module(
                "cryptography.hazmat.primitives.asymmetric.ed25519"
            )
            self.exceptions = importlib.import_module("cryptography.exceptions")
        except ImportError:
            raise PackageError("cryptography_unavailable") from None

        try:
            library = ctypes.util.find_library("sodium")
            if not library:
                raise PackageError("libsodium_unavailable")
            self._sodium = ctypes.CDLL(library)
            self._sodium.sodium_init.argtypes = []
            self._sodium.sodium_init.restype = ctypes.c_int
            if self._sodium.sodium_init() < 0:
                raise PackageError("libsodium_unavailable")
            self._point_valid = self._sodium.crypto_core_ed25519_is_valid_point
            self._point_valid.argtypes = [_Pointer]
            self._point_valid.restype = ctypes.c_int
            self._multiply = self._sodium.crypto_scalarmult_ed25519_noclamp
            self._multiply.argtypes = [_Pointer, _Pointer, _Pointer]
            self._multiply.restype = ctypes.c_int
            self._add = self._sodium.crypto_core_ed25519_add
            self._add.argtypes = [_Pointer, _Pointer, _Pointer]
            self._add.restype = ctypes.c_int
        except (OSError, AttributeError):
            raise PackageError("libsodium_unavailable") from None

    def point_admissible(self, raw: bytes) -> bool:
        if len(raw) != 32:
            return False
        point = _Point.from_buffer_copy(raw)
        if self._point_valid(point) != 1:
            return False
        # Do not depend on version strings: vendors can backport the fix. This
        # public-point check works with both patched and older native libraries.
        product, total = _Point(), _Point()
        scalar = _Point.from_buffer_copy(ORDER_MINUS_ONE)
        return (
            self._multiply(product, scalar, point) == 0
            and self._add(total, product, point) == 0
            and hmac.compare_digest(bytes(total), IDENTITY)
        )

    def public_bytes(self, key: object) -> bytes:
        return key.public_bytes(
            self.serialization.Encoding.Raw,
            self.serialization.PublicFormat.Raw,
        )

    def load_public_key(self, pem: bytes) -> bytes:
        try:
            key = self.serialization.load_pem_public_key(pem)
        except (ValueError, TypeError, self.exceptions.UnsupportedAlgorithm):
            raise PackageError("invalid_public_key") from None
        if not isinstance(key, self.ed25519.Ed25519PublicKey):
            raise PackageError("invalid_public_key")
        raw = self.public_bytes(key)
        if not self.point_admissible(raw):
            raise PackageError("invalid_public_key")
        return raw

    def load_private_key(self, pem: bytes, password: bytes | None) -> object:
        try:
            key = self.serialization.load_pem_private_key(pem, password=password)
        except (ValueError, TypeError, self.exceptions.UnsupportedAlgorithm):
            raise PackageError("invalid_private_key") from None
        if not isinstance(key, self.ed25519.Ed25519PrivateKey):
            raise PackageError("invalid_private_key")
        if not self.point_admissible(self.public_bytes(key.public_key())):
            raise PackageError("invalid_private_key")
        return key

    def sign(self, key: object, message: bytes) -> bytes:
        try:
            signature = key.sign(message)
        except self.exceptions.UnsupportedAlgorithm:
            raise PackageError("ed25519_unavailable") from None
        if not self.verify(self.public_bytes(key.public_key()), message, signature):
            raise PackageError("signature_self_check_failed")
        return signature

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        if (
            len(signature) != 64
            or not self.point_admissible(public)
            or not self.point_admissible(signature[:32])
            or int.from_bytes(signature[32:], "little") >= ORDER
        ):
            return False
        try:
            key = self.ed25519.Ed25519PublicKey.from_public_bytes(public)
            key.verify(signature, message)
        except (self.exceptions.InvalidSignature, ValueError):
            return False
        except self.exceptions.UnsupportedAlgorithm:
            raise PackageError("ed25519_unavailable") from None
        return True
