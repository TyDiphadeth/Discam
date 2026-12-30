# Dependency and compatibility review

The SDK-specific plan was canceled. No `@wireapp/core-crypto`, `livekit-client`, or LiveKit server dependency is included. No claim is made that LiveKit implements RFC 9605 SFrame.

Core libraries use existing maintained cryptographic implementations; the project does not implement AES, X25519, Ed25519, SHA-256, HKDF, Argon2, or a CSPRNG by hand.

The following were read from installed distribution metadata and exercised locally:

| Package | Tested version | License from installed metadata | Role |
| --- | --- | --- | --- |
| `cryptography` | 46.0.3 | `Apache-2.0 OR BSD-3-Clause` | AES-GCM, X25519, Ed25519, HKDF, local TLS certificates |
| `argon2-cffi` | 25.1.0 | `MIT` | Argon2id password hashing |
| `websockets` | 15.0.1 | `BSD-3-Clause` | Local WSS transport |

This checks the direct packages' published metadata, not a complete legal review of their distributions and transitive dependencies. Retain the applicable notices when distributing software. Requirements allow compatible updates; use a reviewed lockfile and re-run tests for a production build.

Optional packages `pyhpke` and `playwright` were absent. Their exact selected versions, licenses, transitive dependencies, and current maintenance status were not verified here. They are listed separately in `requirements-optional.txt`; installing them enables only the associated local tests, not deployment approval or RFC conformance.

Public registry/source access was blocked by the environment, so a current upstream SDK/package review could not be completed. The links below are references for that follow-up, not sources claimed to have been fetched during this task:

- [PyCA cryptography](https://github.com/pyca/cryptography)
- [argon2-cffi](https://github.com/hynek/argon2-cffi)
- [websockets](https://github.com/python-websockets/websockets)
- [PyHPKE](https://github.com/dajiaji/pyhpke)
- [Playwright Python](https://github.com/microsoft/playwright-python)
- [RFC 9420: MLS](https://www.rfc-editor.org/rfc/rfc9420.html)
- [RFC 9180: HPKE](https://www.rfc-editor.org/rfc/rfc9180.html)
- [RFC 9605: SFrame](https://www.rfc-editor.org/rfc/rfc9605.html)
- [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API)

Browser capability is checked at runtime using an actual secure context and `crypto.subtle`. The default browser test uses Chromium; Firefox and WebKit are separate requested runs, not implicit passes. Node.js v24.16.0 passed the shared Web Crypto function, but that result does not verify browser support, encoded transforms, WebRTC, or SFrame.

The local HTTPS/WSS tests negotiated TLS 1.3 using Python's OpenSSL 3.0.18. They trust a fresh short-lived localhost certificate explicitly and keep hostname validation enabled. They do not install a system CA or change system trust settings.
