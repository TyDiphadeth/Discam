"""Test HKDF-SHA-256 domain separation; this is not the MLS key schedule."""

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from demo_support import require


def derive(secret: bytes, salt: bytes, label: bytes, context: bytes) -> bytes:
    # Length prefixes make this LOCAL demonstration's domains unambiguous.
    # MLS uses its own RFC-defined labeled encoding, not this format.
    info = len(label).to_bytes(2, "big") + label + len(context).to_bytes(2, "big") + context
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


def main() -> None:
    # RFC 5869 appendix A.1, SHA-256 test case 1.
    vector = HKDF(
        algorithm=hashes.SHA256(), length=42,
        salt=bytes.fromhex("000102030405060708090a0b0c"),
        info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"),
    ).derive(bytes.fromhex("0b" * 22))
    require(vector.hex() ==
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
            "34007208d5b887185865", "RFC 5869 HKDF vector failed")
    print("PASS: RFC 5869 HKDF-SHA-256 vector")
    secret, salt = os.urandom(32), os.urandom(32)
    message_key = derive(secret, salt, b"demo/messages/v1", b"group:1:epoch:1")
    media_key = derive(secret, salt, b"demo/media/v1", b"group:1:epoch:1")
    next_epoch_key = derive(secret, salt, b"demo/media/v1", b"group:1:epoch:2")
    require(message_key == derive(secret, salt, b"demo/messages/v1", b"group:1:epoch:1"),
            "HKDF was not deterministic")
    require(len({message_key, media_key, next_epoch_key}) == 3, "Domains did not separate")
    print("Input: a random 32-byte secret plus a salt, domain label, and group/epoch context")
    print("Output: 32 bytes per key (secret values are not printed)")
    print("PASS: identical inputs derive the same key")
    print("PASS: message and media labels derive different keys")
    print("PASS: a changed epoch context derives a different key")
    print("Changing only HKDF context does not implement forward secrecy or post-compromise security.")


if __name__ == "__main__":
    main()
