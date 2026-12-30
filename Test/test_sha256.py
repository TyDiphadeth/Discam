"""SHA-256 content hashing; not password hashing or message authentication."""

import argparse
import hashlib

from demo_support import require


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--message", default="Hello, private world!")
    args = parser.parse_args()
    data = args.message.encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    print("Input:", repr(args.message))
    print("SHA-256:", digest)
    require(hashlib.sha256(b"abc").hexdigest() ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "Known SHA-256 vector failed")
    require(digest != hashlib.sha256(data + b"!").hexdigest(), "Digest did not change")
    print("PASS: known vector and changed-input checks")
    print("A hash is not encryption: it cannot be decrypted and does not authenticate a sender.")


if __name__ == "__main__":
    main()
