# Individual encryption tests

Each `test_*.py` is a separate program. Run only the test you want. The files show actual library output and check the recovered result; there is no combined test menu or application backend.

Use Python 3.11 or newer. Install the core dependencies:

```powershell
python -m pip install -r requirements.txt
```

## Pick a test

| Purpose | Run independently | What you see |
| --- | --- | --- |
| Message content | `python test_message_encryption.py --message "Hello Bob"` | AES-128-GCM plaintext, encrypted envelope, decrypted text, rejection checks |
| Files | `python test_file_encryption.py` | AES-256-GCM original bytes, encrypted envelope, recovered bytes |
| Backup files | `python test_backup_encryption.py` | AES-256-GCM encryption of a sample SQL backup and recovery |
| Key agreement | `python test_x25519.py` | Two public keys and confirmation that both parties derive the same secret |
| Signatures | `python test_ed25519.py --message "Hello Bob"` | Public key, signature, verification, modified-message rejection |
| Key derivation | `python test_hkdf.py` | HKDF-SHA-256 determinism and domain/context separation |
| Hashing | `python test_sha256.py --message "Hello Bob"` | SHA-256 digest; hashing is not reversible encryption |
| Secure random values | `python test_csprng.py` | CSPRNG-generated nonce, salt, and example identifier |
| Passwords | `python test_password_hashing.py` | Encoded Argon2id hash, successful verification, incorrect-password rejection |
| HTTPS | `python test_https.py` | A real local HTTPS request with verified certificate and TLS 1.3 |
| Secure WebSockets | `python test_wss.py --message "Hello Bob"` | A separate relay process receives ciphertext; the local client decrypts it |
| Permissions | `python test_rbac.py` | Community-scoped owner/admin/member allow/deny examples |
| Browser file encryption | `python test_browser_file_encryption.py` | Actual browser Web Crypto AES-256-GCM, if Playwright/browser are installed |
| HPKE | `python test_hpke.py` | Actual HPKE base-mode round-trip, if the optional `pyhpke` package is installed |
| Custom MLS | `python test_mls.py --adapter your_adapter.py` | Real group integration checks, once your implementation exists |
| Custom SFrame | `python test_sframe.py --adapter your_adapter.py` | Real frame and MLS-exporter rotation checks, once both implementations exist |

The empty pre-existing `tester.py` is unused. Shared helper modules keep the demos consistent; you do not run those helpers directly.

## What does an encrypted message become?

Run:

```powershell
python test_message_encryption.py --message "Hello Bob"
```

It prints the original message, a JSON envelope containing the nonce and encrypted bytes, then `Decrypted: 'Hello Bob'`. The encrypted bytes change on each run because the key and nonce are freshly generated. Base64 is only a printable representation of those bytes, not another encryption layer. The final 16 bytes of `ciphertext_and_tag_b64`, after Base64 decoding, are the AES-GCM authentication tag.

The key is not part of the envelope. Anyone holding the envelope still needs the right key and authenticated context to decrypt it. The demo keeps that key locally and does not print it.

These envelopes are a small local demonstration format, **not MLS or SFrame packets**. The standalone AES demo has no MLS key schedule, epochs, identity authentication, or group membership protocol.

## Encrypt and decrypt your own file in separate runs

For a disposable local test, create a directory and an input file:

```powershell
New-Item -ItemType Directory demo-output
Set-Content -Path demo-output/note.txt -Value "Private attachment"
python test_file_encryption.py encrypt --input demo-output/note.txt --output demo-output/note.encrypted.json --key-file demo-output/file.key
python test_file_encryption.py decrypt --input demo-output/note.encrypted.json --output demo-output/note.decrypted.txt --key-file demo-output/file.key
Get-Content demo-output/note.decrypted.txt
```

Use new output/key paths for each experiment: the scripts deliberately refuse to overwrite files. Decryption authenticates the complete envelope before creating a plaintext output file. File operations read the entire file into memory; they are not a production streaming file format.

The backup script supports the same `encrypt`, `decrypt`, and `demo --input` arguments. It uses a distinct authenticated context, so a backup envelope is rejected by the file script. It accepts an existing dump as an ordinary file; it does not export PostgreSQL, manage encrypted volumes, or configure a backup service.

The local raw key file is for this standalone exercise. Protect it with OS file permissions, and keep it separate from ciphertext uploaded to storage. A production browser would keep or wrap file keys on clients and distribute them through the authenticated group protocol. The file script is a local client-side diagnostic, not a file-decryption service.

## Browser Web Crypto and optional HPKE

```powershell
python -m pip install -r requirements-optional.txt
python -m playwright install chromium
python test_browser_file_encryption.py
python test_browser_file_encryption.py --input demo-output/note.txt
python test_hpke.py --message "Hello Bob"
```

The browser test generates a non-extractable AES-256-GCM key inside the browser. Its local HTTP server serves an empty static page; it receives no file contents or encryption keys. Network requests other than the static page are blocked, and the page's CSP disables connections. Decrypted sample bytes are returned only over local test automation so you can inspect the result.

To test other browser engines, install their Playwright binaries and use `--browser firefox` or `--browser webkit`. No browser support matrix is claimed until those actual tests pass. The browser engine must support a secure context and `crypto.subtle`.

If you already have Node.js, you can separately test the same Web Crypto function without Playwright:

```powershell
python test_browser_file_encryption.py --runtime node
```

This is explicitly a **Node.js test**, not evidence of browser compatibility. There is no automatic browser-to-Node fallback.

HPKE uses DHKEM(X25519, HKDF-SHA-256), HKDF-SHA-256, and AES-128-GCM with RFC 9180 IDs `0x0020`, `0x0001`, and `0x0001`. It uses `pyhpke` rather than inventing an HPKE construction. Base mode does not authenticate the sender. The optional package was not available in the original environment, so its round-trip remains unverified here.

## Custom MLS and SFrame status

Your selected MLS suite is `0x0001`, `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`. The primitive scripts exercise its building blocks through maintained libraries; **custom RFC 9420 MLS and RFC 9605 SFrame implementations are not included**.

`test_mls.py` and `test_sframe.py` are integration runners with a documented local adapter contract in [PROTOCOL_ADAPTERS.md](PROTOCOL_ADAPTERS.md). With no real adapter they exit with `NOT RUN`, not success. They contain no mock encryption, invented group protocol, or plaintext fallback. A Python adapter may control a browser implementation through local automation; it must never expose a remote key-export/decryption endpoint.

MLS must implement its actual wire encodings, credentials and identity binding, HPKE, authenticated proposals/commits, transcript and confirmation checks, Welcome/GroupInfo processing, epoch secrets, exporter, persistence, replay handling, and secret deletion. Passing independent X25519/AES/HKDF tests does not establish forward secrecy, post-compromise security, or MLS conformance. Published protocol vectors and independent review remain necessary.

The SFrame runner derives per-call, per-sender base keys through a real MLS exporter with a separate domain label, then checks rotation after removal. The SFrame implementation must handle the RFC's own key derivation, frame formats, counters, authentication, and replay rules. The runner tests frame bytes, not an actual WebRTC call or SFU. The default synthetic payload is not codec-valid audio/video.

The earlier Wire/LiveKit SDK selection was superseded and neither SDK is integrated. No LiveKit RFC 9605 compliance claim is made. See [DEPENDENCIES.md](DEPENDENCIES.md) for the dependency review and its limits.

## Privacy boundaries and test results

The WSS server runs in a **separately spawned process**. Its inputs contain no content-encryption key or plaintext message. The local test client keeps its key and only sends an encrypted envelope. HTTPS/WSS alone terminate at the server and do not replace content E2EE.

There is no production app or application backend here. These tests demonstrate the intended data flow, not a privacy guarantee for a future implementation. In the application, browsers must encrypt messages/files and decrypt received content; the backend must store and forward ciphertext only. Never add an HTTP endpoint that accepts plaintext, decrypted attachments, or E2EE secret keys. Argon2id password verification and independent storage-encryption keys belong on the backend.

Encryption/decryption errors stop the scripts; no error path returns plaintext as a substitute for encryption. The password script has `--prompt` for interactive entry without putting the password in command-line arguments.

Exit codes: `0` means the selected checks passed; `2` means an optional dependency or implementation is missing. Other errors produce a nonzero status and a traceback. These are standalone scripts: invoke them with `python`, not pytest collection.

See [VALIDATION.md](VALIDATION.md) for what was actually run in this workspace.
