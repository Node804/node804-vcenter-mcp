"""``node804-vcenter-setup`` — operator-run CLI to manage vcenters.json + keychain.

    node804-vcenter-setup defaults --username svc-mcp-ro@vsphere.local --password
    node804-vcenter-setup add prod vcenter.example.local
    node804-vcenter-setup add dr vcenter-dr.example.local --username other@vsphere.local
    node804-vcenter-setup list
    node804-vcenter-setup test prod
    node804-vcenter-setup remove dr

Passwords are always prompted (never taken from argv, which lands in shell
history and process listings) and stored in the OS keychain. ``--password`` is
a switch that asks for the prompt; it takes no value.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys

from node804_mcp_toolkit import resolve_tls_config

from .client import ResolveError, get_client
from .config.targets import (
    DEFAULT_KEYRING_ACCOUNT,
    describe_config,
    find_file_entry,
    get_config_path,
    get_default_username,
    load_target_config,
    remove_target,
    save_defaults,
    save_target,
    stored_password_exists,
    validate_target,
)
from .tools.status import probe_connectivity


def _prompt_password(label: str) -> str:
    password = getpass.getpass(label)
    if not password:
        raise ValueError("no password entered; nothing was saved.")
    return password


def _cmd_add(a: argparse.Namespace) -> int:
    default_user = get_default_username()
    username = (a.username or "").strip() or default_user
    if not username:
        raise ValueError("no --username given and no default username set (see: defaults).")
    host = validate_target(name=a.name, host=a.host, port=a.port, username=username)

    existing = find_file_entry(a.name)
    same_user = existing is None or (existing.username or default_user) == username
    password: str | None = None
    if a.password:
        password = _prompt_password(f"Password for {username} on {host}: ")
    elif same_user and stored_password_exists(a.name):
        print(f"Keeping the password already stored for '{a.name}' (use --password to replace it).")
    elif username == default_user and stored_password_exists(DEFAULT_KEYRING_ACCOUNT):
        print("Using the shared default password.")
    else:
        password = _prompt_password(f"Password for {username} on {host}: ")

    save_target(name=a.name, host=host, port=a.port, username=username, password=password)
    print(f"Saved '{a.name}' to {get_config_path()}")
    if password:
        print("Password stored in the OS keychain.")
    print("Restart the MCP server to pick up the change.")
    return 0


def _cmd_defaults(a: argparse.Namespace) -> int:
    if not a.username and not a.password:
        raise ValueError("give --username and/or --password.")
    password = _prompt_password("Shared default password: ") if a.password else None
    save_defaults(username=a.username, password=password)
    print(f"Saved shared defaults to {get_config_path()}")
    if password:
        print("Password stored in the OS keychain.")
    print("Restart the MCP server to pick up the change.")
    return 0


def _cmd_list(_a: argparse.Namespace) -> int:
    print(json.dumps(describe_config(), indent=2))
    return 0


def _cmd_remove(a: argparse.Namespace) -> int:
    if remove_target(a.name):
        print(f"Removed '{a.name}' and its stored password.")
        return 0
    print(f"No vCenter named '{a.name}'.", file=sys.stderr)
    return 1


def _cmd_test(a: argparse.Namespace) -> int:
    client = get_client(a.name, tls=resolve_tls_config(dict(os.environ), prefix="VCENTER"))
    if isinstance(client, ResolveError):
        print(f"Error: {client.message}", file=sys.stderr)
        return 1
    try:
        result = probe_connectivity(client)
    finally:
        client.close()
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["reachable"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="node804-vcenter-setup",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    add = sub.add_parser("add", help="Add or update a vCenter")
    add.add_argument("name", help="Short name used as the 'vcenter' tool parameter")
    add.add_argument("host", help="Hostname or IP")
    add.add_argument("--username", help="Defaults to the shared username")
    add.add_argument("--port", type=int, default=443)
    add.add_argument(
        "--password", action="store_true", help="Prompt for a password even if one is stored"
    )
    add.set_defaults(fn=_cmd_add)

    d = sub.add_parser("defaults", help="Set the shared username and/or password")
    d.add_argument("--username")
    d.add_argument("--password", action="store_true", help="Prompt for the shared password")
    d.set_defaults(fn=_cmd_defaults)

    sub.add_parser("list", help="Show configured vCenters (no passwords)").set_defaults(
        fn=_cmd_list
    )

    r = sub.add_parser("remove", help="Remove a vCenter and its stored password")
    r.add_argument("name")
    r.set_defaults(fn=_cmd_remove)

    t = sub.add_parser("test", help="Live, read-only login test")
    t.add_argument("name", nargs="?", help="Optional with a single vCenter")
    t.set_defaults(fn=_cmd_test)
    return p


def main(argv: list[str] | None = None) -> int:
    """Entry point for the ``node804-vcenter-setup`` console script."""
    args = build_parser().parse_args(argv)
    load_target_config()
    try:
        return int(args.fn(args))
    except (ValueError, OSError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nAborted; nothing further was saved.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
