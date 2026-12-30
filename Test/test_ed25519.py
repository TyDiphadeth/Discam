"""Demonstrate signing and verifying exact message bytes with Ed25519."""

import argparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from demo_support import b64, expect_rejection, require


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--message", default="Alice authorizes this example protocol message.")
    args = parser.parse_args()
    # RFC 8032 section 7.1, test 1: signing an empty message.
    vector_signer = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"))
    require(vector_signer.sign(b"").hex() ==
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
            "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            "RFC 8032 signature vector failed")
    print("PASS: RFC 8032 Ed25519 signature vector")
    data = args.message.encode("utf-8")
    signer = Ed25519PrivateKey.generate()
    public_key = signer.public_key()
    signature = signer.sign(data)
    print("Signed bytes:", repr(args.message))
    print("Public key:", b64(public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
    print("Signature:", b64(signature))
    public_key.verify(signature, data)
    print("PASS: signature verifies for the original bytes")
    expect_rejection(lambda: public_key.verify(signature, data + b"!"),
                     InvalidSignature, "modified message is rejected")
    other_identity = Ed25519PrivateKey.generate().public_key()
    expect_rejection(lambda: other_identity.verify(signature, data),
                     InvalidSignature, "another identity's public key is rejected")
    print("Signatures do not encrypt content; public-key identity binding is a separate requirement.")


if __name__ == "__main__":
    main()
