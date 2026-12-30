"""Optional real HPKE base-mode round-trip with the maintained pyhpke package."""

import argparse
import os

from demo_support import b64, require


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--message", default="A secret delivered to Bob using HPKE.")
    args = parser.parse_args()
    try:
        from pyhpke import AEADId, CipherSuite, KDFId, KEMId
    except ImportError:
        print("NOT RUN: optional package pyhpke is missing.")
        print("Install: python -m pip install 'pyhpke>=0.6,<1'")
        print("No replacement protocol or plaintext fallback is used.")
        return 2
    # RFC 9180 identifiers, matching the primitives used by MLS suite 0x0001.
    suite = CipherSuite.new(KEMId(0x0020), KDFId(0x0001), AEADId(0x0001))
    recipient = suite.kem.derive_key_pair(os.urandom(32))
    info = b"local-demo:hpke-base:v1"
    aad = b"local-demo:recipient:bob"
    encapsulated_key, sender = suite.create_sender_context(recipient.public_key, info=info)
    receiver = suite.create_recipient_context(encapsulated_key, recipient.private_key, info=info)
    ciphertext = sender.seal(args.message.encode("utf-8"), aad)
    recovered = receiver.open(ciphertext, aad)
    require(recovered == args.message.encode("utf-8"), "HPKE round-trip failed")
    print("Original:", repr(args.message))
    print("Encapsulated public key:", b64(encapsulated_key))
    print("Ciphertext and tag:", b64(ciphertext))
    print("Decrypted:", repr(recovered.decode("utf-8")))
    print("PASS: real HPKE base-mode round-trip")
    print("HPKE base mode does not authenticate the sender. This is not an MLS implementation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
