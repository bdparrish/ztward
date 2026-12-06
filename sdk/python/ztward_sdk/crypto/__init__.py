"""
Cryptographic helpers that mirror the behavior of the Go/Java/JS SDKs.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable, List, Sequence

from cryptography import exceptions as crypto_exceptions
from cryptography.hazmat.bindings.openssl.binding import Binding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..errors import EncryptionError, ValidationError

AES_KEY_SIZE_BYTES = 32
AES_GCM_IV_BYTES = 12


def _resolve_openssl_binary() -> str:
    configured = os.environ.get("OPENSSL_BIN", "").strip()
    if configured:
        candidate = os.path.realpath(os.path.expanduser(configured))
        if not os.path.isabs(candidate):
            raise ValidationError("OPENSSL_BIN must be an absolute path.")
        if not os.path.isfile(candidate):
            raise ValidationError(f"OPENSSL_BIN does not exist: {candidate}")
        if not os.access(candidate, os.X_OK):
            raise ValidationError(f"OPENSSL_BIN is not executable: {candidate}")
        return candidate

    resolved = shutil.which("openssl")
    if not resolved:
        raise ValidationError(
            "Unable to determine OpenSSL FIPS mode; install openssl or set OPENSSL_BIN."
        )
    return resolved


def ensure_fips_mode() -> None:
    binding = Binding()
    lib = binding.lib
    ffi = binding.ffi

    if hasattr(lib, "EVP_default_properties_is_fips_enabled"):
        enabled = bool(lib.EVP_default_properties_is_fips_enabled(ffi.NULL))
        if not enabled and hasattr(lib, "EVP_default_properties_enable_fips"):
            if lib.EVP_default_properties_enable_fips(ffi.NULL, 1) != 1:
                raise ValidationError("FIPS mode requires an OpenSSL FIPS provider.")
            enabled = bool(lib.EVP_default_properties_is_fips_enabled(ffi.NULL))
        if not enabled:
            raise ValidationError("FIPS mode is enabled but OpenSSL FIPS provider is not active.")
        return

    if hasattr(lib, "FIPS_mode"):
        enabled = bool(lib.FIPS_mode())
        if not enabled and hasattr(lib, "FIPS_mode_set"):
            if lib.FIPS_mode_set(1) != 1:
                raise ValidationError("FIPS mode requires an OpenSSL FIPS-capable build.")
            enabled = bool(lib.FIPS_mode())
        if not enabled:
            raise ValidationError("FIPS mode is enabled but OpenSSL FIPS mode is not active.")
        return

    openssl_bin = _resolve_openssl_binary()
    try:
        result = subprocess.run(
            [openssl_bin, "list", "-providers"],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise ValidationError(
            "Unable to determine OpenSSL FIPS mode; ensure cryptography links to a FIPS-capable OpenSSL "
            "or set OPENSSL_BIN to a compatible openssl binary."
        ) from exc

    if result.returncode != 0:
        raise ValidationError(
            "Unable to determine OpenSSL FIPS mode; openssl provider listing failed."
        )

    if "fips" not in (result.stdout + result.stderr).lower():
        raise ValidationError("OpenSSL FIPS provider is not active.")


def generate_dek() -> bytes:
    return os.urandom(AES_KEY_SIZE_BYTES)


def generate_iv() -> bytes:
    return os.urandom(AES_GCM_IV_BYTES)


@dataclass
class PayloadEncryptionResult:
    ciphertext: bytes
    iv: bytes


def encrypt_payload(plaintext: bytes, dek: bytes, iv: bytes) -> PayloadEncryptionResult:
    if not plaintext:
        raise ValidationError("plaintext cannot be empty")
    if not dek or len(dek) != AES_KEY_SIZE_BYTES:
        raise ValidationError("DEK must be 32 bytes for AES-256-GCM")
    if not iv or len(iv) != AES_GCM_IV_BYTES:
        raise ValidationError("IV must be 12 bytes for AES-GCM")
    aesgcm = AESGCM(dek)
    ciphertext = aesgcm.encrypt(iv, plaintext, None)
    return PayloadEncryptionResult(ciphertext=ciphertext, iv=iv)


# Authenticated with every segment. The manifest is unsigned, so without it one
# segment could be presented as a whole single-blob payload (its nonce becomes
# the IV) and would open with a valid tag.
SEGMENT_AAD = b"ztdf-segment-v1"
# Separates the root signature from the policy binding, also an HMAC under the DEK.
ROOT_SIGNATURE_LABEL = b"ztdf-root-v1"


def decrypt_payload(ciphertext: bytes, dek: bytes, iv: bytes, aad: bytes | None = None) -> bytes:
    try:
        aesgcm = AESGCM(dek)
        return aesgcm.decrypt(iv, ciphertext, aad)
    except crypto_exceptions.InvalidTag as exc:
        raise EncryptionError("AES-GCM integrity check failed") from exc
    except Exception as exc:
        raise EncryptionError(f"unable to decrypt payload: {exc}") from exc


def decrypt_segmented_payload(
    payload: bytes,
    dek: bytes,
    base_nonce: bytes,
    segments: Sequence["IntegritySegment"],
    expected_root_signature: bytes | None,
    allow_unkeyed: bool = False,
) -> bytes:
    """Decrypt a segmented payload and verify its root signature.

    The signature is HMAC-SHA256 over the SHA-256 of the ciphertext, keyed with
    the DEK. Segment tags stop a segment being changed or moved, but not
    trailing segments being dropped from both payload and manifest.
    allow_unkeyed accepts the bare hash, or no signature, as older writers
    produced; such a file can be truncated without detection.
    """
    if not segments:
        raise EncryptionError("integrity segments are required for segmented payloads")

    offset = 0
    chunks: List[bytes] = []
    hasher = hashlib.sha256()

    for index, segment in enumerate(segments):
        encrypted_size = segment.encrypted_segment_size
        if encrypted_size <= 0 or offset + encrypted_size > len(payload):
            raise EncryptionError(f"segment {index} exceeds payload bounds")

        chunk = payload[offset : offset + encrypted_size]
        offset += encrypted_size

        if segment.hash_base64:
            expected_hash = segment.digest()
            if hashlib.sha256(chunk).digest() != expected_hash:
                raise EncryptionError(f"segment hash mismatch at index {index}")

        nonce = derive_chunk_nonce(base_nonce, index)
        try:
            chunks.append(decrypt_payload(chunk, dek, nonce, SEGMENT_AAD))
        except EncryptionError:
            if not allow_unkeyed:
                raise
            # Older writers sealed segments without the label.
            chunks.append(decrypt_payload(chunk, dek, nonce))
        hasher.update(chunk)

    if offset != len(payload):
        raise EncryptionError("payload length mismatch with integrity segments")

    root = hasher.digest()
    expected = expected_root_signature or b""
    if not hmac.compare_digest(hmac.new(dek, ROOT_SIGNATURE_LABEL + root, hashlib.sha256).digest(), expected):
        unkeyed = not expected or hmac.compare_digest(root, expected)
        if not (allow_unkeyed and unkeyed):
            raise EncryptionError("payload root signature mismatch")

    return b"".join(chunks)


def calculate_payload_hash(payload: bytes) -> bytes:
    return hashlib.sha256(payload).digest()


def verify_payload_hash(payload: bytes, expected: bytes) -> bool:
    return hmac.compare_digest(calculate_payload_hash(payload), expected)


def calculate_policy_binding(dek: bytes, policy_base64: str) -> bytes:
    mac = hmac.new(dek, policy_base64.encode("utf-8"), hashlib.sha256)
    return mac.digest()


def verify_policy_binding(dek: bytes, policy_base64: str, expected_base64: str) -> bool:
    expected = _b64decode(expected_base64)
    actual = calculate_policy_binding(dek, policy_base64)
    return hmac.compare_digest(actual, expected)


def encrypt_dek_to_service_key(dek: bytes, public_key_pem: str, key_type: str) -> bytes:
    """Encrypt a DEK to the service key from GetWrappingKey (RSA-OAEP, SHA-256, no label).

    ponytail: RSA service keys only; ECC and ML-KEM need the server's formats ported.
    """
    public_key = serialization.load_pem_public_key(public_key_pem.encode())
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError(f"service key type {key_type} is not supported by this SDK (RSA only)")
    return public_key.encrypt(
        dek,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def decrypt_dek(ciphertext: bytes, private_key: rsa.RSAPrivateKey, fips_enabled: bool = False) -> bytes:
    if fips_enabled:
        paddings = [
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        ]
    else:
        paddings = [
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA1(), label=None),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
            padding.PKCS1v15(),
        ]
    for pad in paddings:
        try:
            return private_key.decrypt(ciphertext, pad)
        except Exception:
            continue
    if fips_enabled:
        raise EncryptionError("unable to decrypt DEK using FIPS-approved padding")
    raise EncryptionError("unable to decrypt DEK using the provided client key")


def derive_chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    if len(base_nonce) < 4:
        return base_nonce
    # The counter replaces the last four bytes, as the Go, JS and Java SDKs do.
    return base_nonce[:-4] + index.to_bytes(4, "big")


def load_private_key(pem_data: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem_data, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValidationError("client private key must be RSA")
    return key


def _b64decode(value: str) -> bytes:
    import base64

    return base64.b64decode(value.encode("utf-8"))


@dataclass
class IntegritySegment:
    hash_base64: str
    segment_size: int
    encrypted_segment_size: int

    def digest(self) -> bytes:
        return _b64decode(self.hash_base64)
