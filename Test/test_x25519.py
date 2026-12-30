"""Demonstrate X25519 agreement, with private values kept local and unprinted."""

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from demo_support import b64, require


def main() -> None:
    # RFC 7748 section 6.1 fixed interoperability example.
    vector_alice = X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
    vector_bob = X25519PrivateKey.from_private_bytes(bytes.fromhex(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
    require(vector_alice.exchange(vector_bob.public_key()).hex() ==
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            "RFC 7748 agreement vector failed")
    print("PASS: RFC 7748 X25519 agreement vector")
    alice = X25519PrivateKey.generate()
    bob = X25519PrivateKey.generate()
    print("Alice public key:", b64(alice.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
    print("Bob public key:  ", b64(bob.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
    alice_secret = alice.exchange(bob.public_key())
    bob_secret = bob.exchange(alice.public_key())
    require(alice_secret == bob_secret, "Shared secrets differ")
    require(len(alice_secret) == 32, "Expected a 32-byte shared secret")
    print("PASS: Alice and Bob compute the same 32-byte secret without sending private keys")
    print("Private keys and the shared secret are not printed. Use a KDF before encryption.")
    print("X25519 alone does not authenticate the peer's public key.")


if __name__ == "__main__":
    main()
