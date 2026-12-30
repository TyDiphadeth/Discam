"""Future custom SFrame + MLS exporter integration; not a WebRTC/SFU call test."""

import json
from pathlib import Path

from demo_support import b64, expect_rejection, require
from protocol_test_support import ProtocolRejected, factory, load_adapter, parser, run


def install_epoch(mls, media, group: str, members: list[str], context: bytes) -> tuple[int, bytes]:
    epoch = mls.epoch(group, members[0])
    key = mls.export_secret(group, members[0], "privacy-chat/sframe/base-key/v1", context, 32)
    require(isinstance(key, bytes) and len(key) == 32, "Expected a 32-byte SFrame base key")
    for member in members:
        require(mls.epoch(group, member) == epoch, "Member epochs are not synchronized")
        same_key = mls.export_secret(group, member, "privacy-chat/sframe/base-key/v1", context, 32)
        require(same_key == key, "Members disagree on media key material")
        # Local in-process/browser-test interface. Never an HTTP key-distribution endpoint.
        media.install_base_key(member, "alice", epoch, same_key)
    return epoch, key


def main() -> None:
    arguments = parser(__doc__)
    arguments.add_argument("--frame", type=Path, help="Optional local encoded frame bytes")
    args = arguments.parse_args()
    module = load_adapter(args.adapter)
    mls = factory(module, "create_mls_adapter")
    media = None
    try:
        media = factory(module, "create_sframe_adapter")
        require(mls.cipher_suite == 0x0001, "Expected MLS suite 0x0001")
        group = mls.create_group(["alice", "bob", "charlie"])
        # The epoch is already an input to the MLS exporter key schedule. Keeping this
        # context fixed lets the test verify that a real epoch change rotates its output.
        context = json.dumps({"group": group, "call": "local-call-1", "sender": "alice"},
                             sort_keys=True, separators=(",", ":")).encode("utf-8")
        frame = args.frame.read_bytes() if args.frame else b"synthetic-frame-payload-not-codec-valid"
        metadata = b"local-test:frame-metadata:v1"
        epoch, old_key = install_epoch(mls, media, group, ["alice", "bob", "charlie"], context)
        expect_rejection(lambda: media.seal("alice", epoch + 1, frame, metadata), ProtocolRejected,
                         "missing media key blocks encryption instead of returning plaintext")
        packet = media.seal("alice", epoch, frame, metadata)
        require(isinstance(packet, bytes) and bool(packet) and packet != frame, "Expected encrypted SFrame wire bytes")
        print("Encrypted frame:", b64(packet))
        for recipient in ["bob", "charlie"]:
            require(media.open(recipient, "alice", packet, metadata) == frame,
                    f"{recipient} failed to decrypt the media frame")
        print("PASS: recipients decrypt the original frame bytes")
        # The publishing application must pause media while the new group epoch and
        # sender keys are installed; this synchronous test does not implement a call UI.
        mls.remove_member(group, "bob")
        new_epoch, new_key = install_epoch(mls, media, group, ["alice", "charlie"], context)
        require(new_epoch > epoch and new_key != old_key, "Membership change did not rotate the media key")
        fresh = media.seal("alice", new_epoch, frame + b":next", metadata)
        require(isinstance(fresh, bytes) and bool(fresh), "Expected SFrame wire bytes")
        require(media.open("charlie", "alice", fresh, metadata) == frame + b":next", "Remaining member failed")
        expect_rejection(lambda: media.open("bob", "alice", fresh, metadata), ProtocolRejected,
                         "removed Bob's old media state cannot decrypt new frames")
        print("PASS: MLS-derived SFrame base keys rotate after membership changes")
        print("No real WebRTC call, codec, SFU forwarding, or RFC 9605 conformance is established here.")
    finally:
        for adapter in (media, mls):
            close = getattr(adapter, "close", None)
            if close:
                close()


if __name__ == "__main__":
    raise SystemExit(run(main))
