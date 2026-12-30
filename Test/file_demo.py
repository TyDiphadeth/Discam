"""Shared CLI for local AES-256-GCM files and backup demonstrations."""

import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from demo_support import (
    b64, create_key_file, decrypt, encrypt, read_key_file, require,
    show_packet, verify_aes_rejections, write_new,
)


def run_file_demo(description: str, context: str, sample: bytes) -> None:
    parser = argparse.ArgumentParser(description=description)
    commands = parser.add_subparsers(dest="command")
    demo = commands.add_parser("demo", help="Show an in-memory round-trip (the default)")
    demo.add_argument("--input", type=Path, help="Optional local file instead of the sample")
    seal = commands.add_parser("encrypt", help="Encrypt a local file and save an envelope")
    seal.add_argument("--input", required=True, type=Path)
    seal.add_argument("--output", required=True, type=Path)
    seal.add_argument("--key-file", required=True, type=Path, help="Create a NEW local key file")
    open_command = commands.add_parser("decrypt", help="Authenticate, then decrypt a saved envelope")
    open_command.add_argument("--input", required=True, type=Path)
    open_command.add_argument("--output", required=True, type=Path)
    open_command.add_argument("--key-file", required=True, type=Path)
    args = parser.parse_args()
    expected = bytes.fromhex(
        "cea7403d4d606b6e074ec5d3baf39d18"
        "d0d1c8a799996bf0265b98b5d48ab919"
    )
    # Fixed values are used solely for this known-answer test.
    require(AESGCM(bytes(32)).encrypt(bytes(12), bytes(16), b"") == expected,
            "AES-256-GCM known-answer vector failed")
    if args.command == "encrypt":
        data = args.input.read_bytes()
        if args.output.exists():
            parser.error("Output already exists; choose a new path")
        key = create_key_file(args.key_file)
        packet = encrypt(data, key, context)
        write_new(args.output, json.dumps(packet, indent=2).encode("utf-8"))
        print(f"Encrypted {len(data)} bytes into {args.output}")
        print(f"Local key: {args.key_file}; keep it separate from uploaded ciphertext")
        show_packet(packet)
        return
    if args.command == "decrypt":
        key = read_key_file(args.key_file)
        packet = json.loads(args.input.read_text(encoding="utf-8"))
        # Authenticate in memory before creating any plaintext output file.
        recovered = decrypt(packet, key, context)
        write_new(args.output, recovered)
        print(f"Authenticated and decrypted {len(recovered)} bytes into {args.output}")
        return
    source = getattr(args, "input", None)
    data = source.read_bytes() if source else sample
    key = AESGCM.generate_key(bit_length=256)
    print("This is a LOCAL Python demo. No application backend receives file data or keys.")
    print(f"Original bytes (Base64): {b64(data)}")
    packet = encrypt(data, key, context)
    show_packet(packet)
    recovered = decrypt(packet, key, context)
    require(recovered == data, "File bytes changed")
    print(f"Decrypted bytes (Base64): {b64(recovered)}")
    if not source:
        print(f"Decrypted sample: {recovered.decode('utf-8')!r}")
    print("PASS: recovered bytes match the original exactly")
    verify_aes_rejections(data, key, context)

