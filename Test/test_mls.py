"""Integration smoke test for a future custom MLS RFC 9420 implementation."""

from demo_support import b64, expect_rejection, require
from protocol_test_support import ProtocolRejected, factory, load_adapter, parser, run


def check_delivery(adapter, group: str, sender: str, recipients: list[str], data: bytes) -> bytes:
    packet = adapter.encrypt(group, sender, data)
    require(isinstance(packet, bytes) and len(packet) > 0 and packet != data, "Expected encrypted MLS wire bytes")
    print("MLS encrypted packet:", b64(packet))
    # The sender's local echo is application-specific; test the OTHER participants.
    for recipient in recipients:
        recovered = adapter.decrypt(group, recipient, packet)
        require(recovered == data, f"{recipient} did not recover the original bytes")
        print(f"PASS: {recipient} decrypts {recovered!r}")
    return packet


def main() -> None:
    args = parser(__doc__).parse_args()
    module = load_adapter(args.adapter)
    adapter = factory(module, "create_mls_adapter")
    try:
        require(adapter.cipher_suite == 0x0001, "Expected MLS cipher suite 0x0001")
        group = adapter.create_group(["alice", "bob"])
        check_delivery(adapter, group, "alice", ["bob"], b"Private two-person message")
        old_epoch = adapter.epoch(group, "alice")
        adapter.add_member(group, "charlie")
        require(adapter.epoch(group, "alice") > old_epoch, "Adding a member did not advance the epoch")
        check_delivery(adapter, group, "alice", ["bob", "charlie"], b"Welcome to the group")
        context = b"call:1:sender:alice"
        label = "privacy-chat/media/v1"
        old_media_key = adapter.export_secret(group, "alice", label, context, 32)
        require(isinstance(old_media_key, bytes) and len(old_media_key) == 32, "Invalid exporter result")
        require(old_media_key == adapter.export_secret(group, "bob", label, context, 32),
                "Members disagree on the exporter result")
        require(old_media_key != adapter.export_secret(group, "alice", "privacy-chat/files/v1", context, 32),
                "Exporter domain separation failed")
        old_epoch = adapter.epoch(group, "alice")
        adapter.remove_member(group, "bob")
        require(adapter.epoch(group, "alice") > old_epoch, "Removing a member did not advance the epoch")
        fresh = check_delivery(adapter, group, "alice", ["charlie"], b"Sent after Bob was removed")
        expect_rejection(lambda: adapter.decrypt(group, "bob", fresh), ProtocolRejected,
                         "removed Bob's retained MLS state cannot decrypt the new epoch")
        new_media_key = adapter.export_secret(group, "alice", label, context, 32)
        require(isinstance(new_media_key, bytes) and len(new_media_key) == 32, "Invalid exporter result")
        require(new_media_key != old_media_key, "Media exporter secret did not change on removal")
        require(new_media_key == adapter.export_secret(group, "charlie", label, context, 32),
                "Remaining members disagree on the exporter result")
        print("PASS: group join/leave round-trips and domain-separated exporter rotation")
        print("This smoke test is not an MLS conformance test or proof of forward secrecy/PCS.")
    finally:
        close = getattr(adapter, "close", None)
        if close:
            close()


if __name__ == "__main__":
    raise SystemExit(run(main))
