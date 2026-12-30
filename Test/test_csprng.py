"""Generate random values with the OS CSPRNG; not a randomness/security proof."""

import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from demo_support import b64, require


def main() -> None:
    key = AESGCM.generate_key(bit_length=256)
    nonce = secrets.token_bytes(12)
    salt = secrets.token_bytes(16)
    public_identifier = secrets.token_urlsafe(24)
    require(len(key) == 32 and len(nonce) == 12 and len(salt) == 16, "Unexpected sizes")
    print("AES key: generated 32 secret bytes with the library; value not printed")
    print("Example nonce (12 bytes):", b64(nonce))
    print("Example salt (16 bytes): ", b64(salt))
    print("Example public identifier:", public_identifier)
    print("PASS: requested lengths were returned by maintained CSPRNG APIs")
    print("This is a functional test, not a statistical assessment of randomness.")
    print("Use each AES-GCM nonce once per key; production needs per-key usage limits.")


if __name__ == "__main__":
    main()
