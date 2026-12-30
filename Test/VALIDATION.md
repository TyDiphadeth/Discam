# Validation performed

Checked on 2026-12-29 in Windows with Python 3.14.0, Node.js 24.16.0, cryptography 46.0.3, argon2-cffi 25.1.0, websockets 15.0.1, and OpenSSL 3.0.18.

## Passed: 13 independently invoked scenarios

| Script / mode | Verified behavior |
| --- | --- |
| `test_message_encryption.py` | AES-128-GCM known-answer vector; original/encrypted/decrypted message; fresh-nonce behavior; wrong-key, modified-ciphertext and wrong-context rejection |
| `test_file_encryption.py` | AES-256-GCM known-answer vector; binary file encryption/decryption and authentication rejection |
| `test_backup_encryption.py` | AES-256-GCM backup envelope and recovery with an independent purpose context |
| `test_x25519.py` | RFC 7748 agreement vector and agreement between fresh generated identities |
| `test_ed25519.py` | RFC 8032 signature vector, fresh signing/verification, wrong-identity and changed-message rejection |
| `test_hkdf.py` | RFC 5869 vector, deterministic derivation, distinct purpose labels and epoch contexts |
| `test_sha256.py` | SHA-256 known-answer digest and changed-input behavior |
| `test_csprng.py` | Correct lengths from library/OS random APIs; no statistical or hardness assessment |
| `test_password_hashing.py` | Argon2id type, successful verification, incorrect-password rejection, fresh salt per hash |
| `test_https.py` | Real localhost certificate-verified TLS 1.3 exchange |
| `test_wss.py` | Real TLS 1.3 WebSocket relay in a separate spawned process; only encrypted content is sent to the relay |
| `test_rbac.py` | Community-scoped allow/deny behavior, outsider denial and removal of authorization |
| `test_browser_file_encryption.py --runtime node` | Real Node Web Crypto AES-256-GCM round-trip, modified-ciphertext/wrong-key/wrong-AAD rejection; not a browser result |

The file and backup CLIs were additionally run in separate encryption/decryption subprocesses using binary bytes `0..255` plus UTF-8 text. Recovered bytes matched exactly. Existing envelopes, key files, and decrypted outputs were preserved when overwrites were attempted. Invalid authenticated contexts stopped decryption without creating plaintext output. File and backup envelopes were rejected across purpose contexts.

Empty messages, UTF-8 messages including emoji, and empty files were checked. Empty files passed both Python AES-GCM and Node Web Crypto round-trips. All Python source files were parsed for syntax errors.

## Explicitly not run

| Scenario | Missing prerequisite | Observed default behavior |
| --- | --- | --- |
| Browser Web Crypto | Playwright package and a browser binary | `NOT RUN`, exit `2` |
| HPKE | Optional `pyhpke` package | `NOT RUN`, exit `2` |
| MLS integration | Real custom RFC 9420 implementation and local adapter | `NOT RUN`, exit `2` |
| SFrame + MLS exporter | Real custom RFC 9605 and MLS implementations plus local adapter | `NOT RUN`, exit `2` |

MLS/SFrame runners were also checked with a nonexistent adapter path; both reported missing implementation and exited `2`. No mock adapter was used to produce successful protocol results.

Not verified: full protocol conformance, forward secrecy or post-compromise security, actual browser encoded transforms, real WebRTC calls/SFU forwarding, PostgreSQL integration, volume encryption, deployment privacy boundaries, current upstream package maintenance, or absent optional-package licensing. These require their actual implementations, environments, and reviews.
