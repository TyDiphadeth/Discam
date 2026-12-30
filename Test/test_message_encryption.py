"""Run: python test_message_encryption.py --message 'Hello Bob'."""

import argparse

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from demo_support import decrypt, encrypt, require, show_packet, verify_aes_rejections


def main() -> None:
    parser = argparse.ArgumentParser(description="Standalone AES-128-GCM message demo; not MLS.")
    parser.add_argument("--message", default="Hello Bob! This is a private message.")
    args = parser.parse_args()
    # Fixed values are ONLY for this known-answer check, never for demo messages.
    expected = bytes.fromhex(
        "0388dace60b6a392f328c2b971b2fe78"
        "ab6e47d42cec13bdf53a67b21257bddf"
    )
    require(AESGCM(bytes(16)).encrypt(bytes(12), bytes(16), b"") == expected,
            "AES-128-GCM known-answer vector failed")
    print("PASS: AES-128-GCM known-answer vector")
    data = args.message.encode("utf-8")
    key = AESGCM.generate_key(bit_length=128)
    context = "local-demo:conversation:alice-bob:message:1"
    print("Primitive demo only: the key is generated locally, not through MLS.")
    print(f"Original: {args.message!r}")
    packet = encrypt(data, key, context)
    show_packet(packet)
    recovered = decrypt(packet, key, context)
    require(recovered == data, "Message did not round-trip")
    print(f"Decrypted: {recovered.decode('utf-8')!r}")
    second = encrypt(data, key, context)
    require(second["nonce_b64"] != packet["nonce_b64"], "Repeated nonce in this run")
    require(second["ciphertext_and_tag_b64"] != packet["ciphertext_and_tag_b64"], "Repeated ciphertext")
    print("PASS: the same message encrypts differently with a fresh nonce")
    verify_aes_rejections(data, key, context)


if __name__ == "__main__":
    main()
