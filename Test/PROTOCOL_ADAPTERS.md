# Contracts for real custom protocol tests

There is no MLS/SFrame implementation in this project yet. These contracts let the independent Python scripts test your implementation later without confusing an algorithm demo with a complete protocol. No mock adapter is supplied.

Run each integration independently:

```powershell
python test_mls.py --adapter path/to/custom_adapter.py
python test_sframe.py --adapter path/to/custom_adapter.py
```

The adapter is a trusted local Python file, executed as code by the test runner. It can wrap your implementation directly or drive your real browser implementation using local automation. These methods are **local test interfaces, not REST endpoints**. Plaintext and keys must never be sent to the app backend. Use test identities and disposable local state.

## MLS factory and methods

Export a `create_mls_adapter()` factory returning an object with:

```python
cipher_suite = 0x0001

create_group(members: list[str]) -> str
add_member(group: str, member: str) -> None
remove_member(group: str, member: str) -> None
epoch(group: str, member: str) -> int
encrypt(group: str, sender: str, plaintext: bytes) -> bytes
decrypt(group: str, recipient: str, packet: bytes) -> bytes
export_secret(group: str, member: str, label: str, context: bytes, length: int) -> bytes
close() -> None  # optional cleanup
```

Each identity must have **independent real client state**. Creating a group must perform actual MLS initialization, credentials/KeyPackages, joins and Welcome processing. `add_member`/`remove_member` must create and process authenticated commits and synchronize the remaining clients before returning. `epoch` returns the real current MLS epoch, not a test counter.

`export_secret` must invoke the RFC 9420 MLS exporter in that client's current epoch, including MLS's specified labeled KDF encoding. The separate `test_hkdf.py` encoding is intentionally a generic demonstration and must not replace MLS's encoding.

Retain the removed member's old state for negative tests. Its attempt to open a new packet must actually invoke the implementation's authenticated decryption with that stale state. Do not substitute a membership lookup and pretend that establishes cryptographic exclusion. The script does not rely on sender self-echo, which may need a separate application strategy.

For an expected cryptographic rejection, translate the implementation's specific error to `protocol_test_support.ProtocolRejected`. Do not translate programming errors, timeouts, network failures, or missing dependencies into that exception: those must fail the test. Never return plaintext or an empty packet when encryption fails.

These tests cover two-member delivery, a three-member group, committed addition/removal, remaining-member decryption, stale-member rejection, domain-separated exporter results, and exporter rotation after removal. They are smoke tests, not the full RFC conformance suite. They do not establish forward secrecy or post-compromise security by themselves.

## SFrame factory and methods

In the same adapter module, export `create_sframe_adapter()` returning an object with:

```python
install_base_key(participant: str, sender: str, key_id: int, base_key: bytes) -> None
seal(sender: str, key_id: int, plaintext_frame: bytes, metadata: bytes) -> bytes
open(recipient: str, sender: str, packet: bytes, metadata: bytes) -> bytes
close() -> None  # optional cleanup
```

Each participant must have its own actual media crypto context. `install_base_key` installs a 32-byte MLS-exported base key into your chosen RFC 9605 profile; the implementation must apply the RFC's SFrame key schedule, not use the exporter bytes arbitrarily as an AES key. The adapter must enforce a consistent supported profile and reject unsupported configurations. `metadata` is authenticated frame metadata, mapped according to the actual SFrame profile and API.

Packets must be your actual RFC 9605 wire representation, with sender counters, key identifiers, authentication, and associated-data handling. Translate real authenticated-decryption rejection into `ProtocolRejected` as above. Leave Bob's pre-removal context intact; do not install the new key there or replace his decryption attempt with an application authorization check.

`seal` must also raise `ProtocolRejected` when the requested encryption key ID is not installed. The runner checks that this condition stops encryption rather than returning an unencrypted frame. Other programming or integration errors must still propagate normally.

The runner constructs MLS exporter context containing group, call, and sender identifiers and uses the label `privacy-chat/sframe/base-key/v1`. After a committed removal it installs the new epoch's exported base key only on remaining members. In a real calling application, pause outgoing publication on membership changes, install the fresh keys through the media interface, acknowledge the new epoch as required, and resume only with encryption confirmed active. Failure must block publication, not downgrade to transport-only encryption.

The current runner covers one sender and one call. A production design additionally needs collision-free key IDs, sender/track lifecycle handling, counters that never reset under a reused key, authenticated signaling, identity checks, and bounded/explicit handling of old epochs. A future WebRTC integration test needs actual browser encoded transforms, a self-hosted SFU, and receiver verification of real audio/video frames. Those are not provided by this frame-only smoke test.
