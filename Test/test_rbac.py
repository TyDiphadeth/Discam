"""A small community-scoped RBAC example; no application backend exists yet."""

from demo_support import require


PERMISSIONS = {
    "member": frozenset({"read", "send_message", "upload_file"}),
    "admin": frozenset({"read", "send_message", "upload_file", "invite", "manage_channels", "manage_members"}),
    "owner": frozenset({"read", "send_message", "upload_file", "invite", "manage_channels", "manage_members", "delete_community"}),
}


def allowed(memberships: dict, user: str, community: str, permission: str) -> bool:
    role = memberships.get((community, user))
    return permission in PERMISSIONS.get(role, frozenset())


def main() -> None:
    memberships = {
        ("friends", "alice"): "owner",
        ("friends", "bob"): "admin",
        ("friends", "charlie"): "member",
    }
    cases = [
        ("alice", "friends", "delete_community", True),
        ("bob", "friends", "manage_channels", True),
        ("bob", "friends", "delete_community", False),
        ("charlie", "friends", "send_message", True),
        ("charlie", "friends", "manage_members", False),
        ("outsider", "friends", "read", False),
        ("alice", "another-community", "read", False),
        ("alice", "friends", "unknown_permission", False),
    ]
    for user, community, permission, expected in cases:
        result = allowed(memberships, user, community, permission)
        require(result == expected, f"Unexpected permission for {user}: {permission}")
        print(f"PASS: {user:8} {community:18} {permission:18} {'ALLOW' if result else 'DENY'}")
    del memberships[("friends", "charlie")]
    require(not allowed(memberships, "charlie", "friends", "read"), "Removed member retained access")
    print("PASS: removing membership revokes authorization")
    print("Production checks belong on the server and must use an authenticated identity.")
    print("Revoking RBAC access does not rotate E2EE keys; a group protocol must do that separately.")


if __name__ == "__main__":
    main()
