"""Argon2id password hashing and verification, with a fresh salt per hash."""

import argparse
import getpass

from argon2 import PasswordHasher, Type, extract_parameters
from argon2.exceptions import VerifyMismatchError

from demo_support import expect_rejection, require


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--password", default="Example-only password 123!")
    parser.add_argument("--prompt", action="store_true", help="Read a password without terminal echo")
    args = parser.parse_args()
    password = getpass.getpass("Password: ") if args.prompt else args.password
    hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4, type=Type.ID)
    stored = hasher.hash(password)
    second = hasher.hash(password)
    print("Store this encoded hash in the database:")
    print(stored)
    print("The encoded value contains the algorithm, parameters, salt, and derived hash.")
    require(extract_parameters(stored).type == Type.ID, "Expected Argon2id")
    require(hasher.verify(stored, password), "Correct password did not verify")
    print("PASS: correct password verifies")
    expect_rejection(lambda: hasher.verify(stored, password + "-incorrect"),
                     VerifyMismatchError, "incorrect password does not verify")
    require(stored != second, "Expected independently salted hashes")
    print("PASS: hashing the same password again produces a different salted value")
    print("Needs a parameter upgrade:", hasher.check_needs_rehash(stored))
    print("There is no decryption operation. Verify a login attempt against the stored hash.")


if __name__ == "__main__":
    main()
