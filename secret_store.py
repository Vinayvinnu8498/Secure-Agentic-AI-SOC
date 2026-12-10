"""Load SOC secrets from the operating system credential store.

On Windows this is Credential Manager (encrypted with the user's login), via
`keyring`. Secrets then survive new PowerShell windows without living in
session variables, profiles or files.

Rules:
- An environment variable that is already set always wins. Tests, CI and the
  acceptance runners keep full control.
- Values are never printed, logged or returned; only names and sources are.
- A secret whose companion configuration is missing is not loaded, because
  loading it alone would make that subsystem refuse to start.
- If the store or `keyring` is unavailable, nothing is loaded and nothing
  fails here. Missing secrets still fail closed where they are used.
- `SOC_SECRET_STORE=off` disables loading (the test suite sets this).
"""

import os

SERVICE = "SecureAgenticAISOC"

# name: environment settings that must already be present for it to load.
MANAGED = {
    "SOC_JWT_SECRET": (),
    "SOC_CORRELATION_KEY": (),
    "SOC_MICROSOFT_CLIENT_SECRET": (),
    "SOC_AUDIT_INTEGRITY_KEY": ("SOC_AUDIT_INTEGRITY_PATH", "SOC_AUDIT_INTEGRITY_STREAM"),
    "SOC_AUDIT_INTEGRITY_HEAD_KEY": ("SOC_AUDIT_INTEGRITY_PATH", "SOC_AUDIT_INTEGRITY_HEAD_PATH"),
    "SOC_AUDIT_INTEGRITY_PREVIOUS_KEYS": ("SOC_AUDIT_INTEGRITY_PATH", "SOC_AUDIT_INTEGRITY_KEY_ID"),
    "SOC_ADAPTIVE_CHECKPOINT_INTEGRITY_KEY": (),
    "SOC_ADAPTIVE_CHECKPOINT_FRESHNESS_KEY": ("SOC_ADAPTIVE_CHECKPOINT_KEY_ID",),
    "SOC_ADAPTIVE_CHECKPOINT_VERIFY_KEYS": ("SOC_ADAPTIVE_CHECKPOINT_KEY_ID",),
}


def _backend():
    try:
        import keyring
        from keyring.backends import fail
    except Exception:
        return None
    try:
        backend = keyring.get_keyring()
    except Exception:
        return None
    if isinstance(backend, fail.Keyring):
        return None
    return keyring


def enabled(environ=None):
    environ = os.environ if environ is None else environ
    return environ.get("SOC_SECRET_STORE", "on").strip().lower() not in {"off", "0", "false", "no"}


def load_into_environment(environ=None):
    """Fill unset managed secrets from the store. Returns {name: source}, no values."""
    environ = os.environ if environ is None else environ
    sources = {}
    on = enabled(environ)
    store = _backend() if on else None
    for name, needs in MANAGED.items():
        if environ.get(name):
            sources[name] = "environment"
            continue
        if store is None:
            sources[name] = "store_disabled" if not on else "store_unavailable"
            continue
        try:
            value = store.get_password(SERVICE, name)
        except Exception:
            sources[name] = "store_unavailable"
            continue
        if not value:
            sources[name] = "missing"
        elif any(not environ.get(companion) for companion in needs):
            sources[name] = "stored_but_companion_settings_missing"
        else:
            environ[name] = value
            sources[name] = "credential_store"
    return sources
