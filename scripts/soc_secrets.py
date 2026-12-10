"""Manage SOC secrets in the operating system credential store.

Never prints a secret value. Run from the repository root:

  .\\.venv\\Scripts\\python.exe scripts\\soc_secrets.py status
  .\\.venv\\Scripts\\python.exe scripts\\soc_secrets.py import-env      # copy values set in THIS window
  .\\.venv\\Scripts\\python.exe scripts\\soc_secrets.py set SOC_MICROSOFT_CLIENT_SECRET
  .\\.venv\\Scripts\\python.exe scripts\\soc_secrets.py generate SOC_JWT_SECRET
  .\\.venv\\Scripts\\python.exe scripts\\soc_secrets.py delete SOC_JWT_SECRET

`generate` refuses to replace a stored value unless --replace is given:
a new correlation key changes every pseudonym, a new integrity key breaks
verification of what the old key signed, and a new JWT key ends every token.
"""

import argparse
import getpass
import json
import re
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import secret_store  # noqa: E402

HEX64 = re.compile(r"[0-9a-f]{64}")
FORMATS = {
    "SOC_JWT_SECRET": (lambda v: len(v.encode("utf-8")) >= 32 and v.strip() == v, "at least 32 characters"),
    "SOC_CORRELATION_KEY": (lambda v: re.fullmatch(r"[0-9a-fA-F]{64}", v) is not None, "64 hex characters"),
    "SOC_MICROSOFT_CLIENT_SECRET": (lambda v: 0 < len(v) <= 256 and not any(c.isspace() for c in v),
                                    "the app's secret value, no spaces"),
    "SOC_AUDIT_INTEGRITY_KEY": (lambda v: HEX64.fullmatch(v) is not None, "64 lowercase hex characters"),
    "SOC_AUDIT_INTEGRITY_HEAD_KEY": (lambda v: HEX64.fullmatch(v) is not None, "64 lowercase hex characters"),
    "SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS": (lambda v: len(v) <= 2500 and _json_object(v), "a JSON object"),
    "SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY": (lambda v: HEX64.fullmatch(v) is not None, "64 lowercase hex characters"),
    "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY": (lambda v: HEX64.fullmatch(v) is not None, "64 lowercase hex characters"),
    "SOC_ADAPTIVE_CHECKPOINT_VERIFY_KEYS": (lambda v: len(v) <= 1024 and _json_object(v), "a JSON object"),
}
GENERATORS = {
    "SOC_JWT_SECRET": lambda: secrets.token_urlsafe(48),
    "SOC_CORRELATION_KEY": lambda: secrets.token_hex(32),
    "SOC_AUDIT_INTEGRITY_KEY": lambda: secrets.token_hex(32),
    "SOC_AUDIT_INTEGRITY_HEAD_KEY": lambda: secrets.token_hex(32),
    "SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY": lambda: secrets.token_hex(32),
    "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY": lambda: secrets.token_hex(32),
}


def _json_object(value):
    try:
        return isinstance(json.loads(value), dict)
    except ValueError:
        return False


def _store():
    store = secret_store._backend()
    if store is None:
        raise SystemExit("ERROR: no usable credential store (install keyring: pip install keyring)")
    return store


def _check(name, value):
    if name not in FORMATS:
        raise SystemExit(f"ERROR: {name} is not a managed secret. Managed: {', '.join(secret_store.MANAGED)}")
    valid, expected = FORMATS[name]
    if not valid(value):
        raise SystemExit(f"ERROR: {name} must be {expected}. Nothing was stored.")


def status(environ):
    store = secret_store._backend()
    print(f"credential_store: {'available' if store else 'unavailable'}")
    for name, needs in secret_store.MANAGED.items():
        try:
            stored = bool(store and store.get_password(secret_store.SERVICE, name))
        except Exception:
            stored = False
        missing = [c for c in needs if not environ.get(c)]
        note = f"  (loads only when set: {', '.join(missing)})" if stored and missing else ""
        print(f"{name}: stored={'yes' if stored else 'no'} this_window={'set' if environ.get(name) else 'unset'}{note}")
    return 0


def main(argv=None, environ=None):
    import os
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status")
    sub.add_parser("import-env")
    for command in ("set", "delete"):
        sub.add_parser(command).add_argument("name")
    generate = sub.add_parser("generate")
    generate.add_argument("name")
    generate.add_argument("--replace", action="store_true")
    args = parser.parse_args(argv)

    if args.command == "status":
        return status(environ)
    store = _store()
    if args.command == "import-env":
        copied = []
        for name in secret_store.MANAGED:
            value = environ.get(name)
            if value:
                _check(name, value)
                store.set_password(secret_store.SERVICE, name, value)
                copied.append(name)
        print("copied: " + (", ".join(copied) if copied else "none (no managed secret is set in this window)"))
        return 0
    if args.command == "set":
        if args.name not in FORMATS:
            _check(args.name, "")
        value = getpass.getpass(f"{args.name} (input hidden): ").strip()
        _check(args.name, value)
        store.set_password(secret_store.SERVICE, args.name, value)
        print(f"stored: {args.name}")
        return 0
    if args.command == "generate":
        if args.name not in GENERATORS:
            raise SystemExit(f"ERROR: {args.name} cannot be generated here; use 'set'.")
        if store.get_password(secret_store.SERVICE, args.name) and not args.replace:
            raise SystemExit(f"ERROR: {args.name} is already stored. Replacing it is a key rotation; "
                             "add --replace only if you intend that.")
        store.set_password(secret_store.SERVICE, args.name, GENERATORS[args.name]())
        print(f"generated and stored: {args.name}")
        return 0
    if args.command == "delete":
        if args.name not in secret_store.MANAGED:
            _check(args.name, "")
        try:
            store.delete_password(secret_store.SERVICE, args.name)
            print(f"deleted: {args.name}")
        except Exception:
            print(f"not stored: {args.name}")
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
