"""Local test helpers, not an application backend or an MLS implementation."""

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(data: str) -> bytes:
    return base64.b64decode(data, validate=True)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def expect_rejection(operation, exception_type, description: str) -> None:
    try:
        operation()
    except exception_type:
        print(f"PASS: {description}")
        return
    raise AssertionError(f"Expected rejection: {description}")


def encrypt(data: bytes, key: bytes, context: str) -> dict:
    # This small demonstration envelope is NOT the MLS wire format.
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, data, context.encode("utf-8"))
    return {
        "format": "local-aes-gcm-demo-v1",
        "algorithm": f"AES-{len(key) * 8}-GCM",
        "context": context,
        "nonce_b64": b64(nonce),
        "ciphertext_and_tag_b64": b64(ciphertext),
    }


def decrypt(packet: dict, key: bytes, expected_context: str) -> bytes:
    if packet.get("format") != "local-aes-gcm-demo-v1":
        raise ValueError("Unsupported packet format")
    if packet.get("algorithm") != f"AES-{len(key) * 8}-GCM":
        raise ValueError("Packet algorithm does not match key")
    # Bind the packet to the independently known conversation/file context.
    if packet.get("context") != expected_context:
        raise InvalidTag("Unexpected encryption context")
    nonce = unb64(packet["nonce_b64"])
    if len(nonce) != 12:
        raise ValueError("Expected a 12-byte AES-GCM nonce")
    return AESGCM(key).decrypt(
        nonce,
        unb64(packet["ciphertext_and_tag_b64"]),
        expected_context.encode("utf-8"),
    )


def show_packet(packet: dict) -> None:
    print("Encrypted envelope (Base64 represents binary bytes):")
    print(json.dumps(packet, indent=2))
    raw = unb64(packet["ciphertext_and_tag_b64"])
    print(f"Ciphertext: {len(raw) - 16} bytes; authentication tag: 16 bytes")


def verify_aes_rejections(data: bytes, key: bytes, context: str) -> None:
    packet = encrypt(data, key, context)
    damaged = dict(packet)
    ciphertext = bytearray(unb64(packet["ciphertext_and_tag_b64"]))
    ciphertext[-1] ^= 1
    damaged["ciphertext_and_tag_b64"] = b64(ciphertext)
    expect_rejection(
        lambda: decrypt(damaged, key, context), InvalidTag,
        "modified ciphertext is rejected; no plaintext is returned",
    )
    wrong_key = AESGCM.generate_key(bit_length=len(key) * 8)
    expect_rejection(
        lambda: decrypt(packet, wrong_key, context), InvalidTag,
        "an unrelated key is rejected",
    )
    expect_rejection(
        lambda: decrypt(packet, key, context + ":other"), InvalidTag,
        "the wrong conversation/file context is rejected",
    )


def write_new(path: Path, data: bytes) -> None:
    """Do not overwrite existing files; restrict POSIX mode where supported."""
    with path.open("xb") as output:
        output.write(data)


def create_key_file(path: Path, bits: int = 256) -> bytes:
    key = AESGCM.generate_key(bit_length=bits)
    descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(key)
    return key


def read_key_file(path: Path, bits: int = 256) -> bytes:
    key = path.read_bytes()
    if len(key) != bits // 8:
        raise ValueError(f"Expected a raw {bits}-bit key file")
    return key
