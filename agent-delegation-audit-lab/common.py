"""Shared constants and file helpers for the agent-delegation audit lab.

Holds no secrets. Secret values live only in secrets/*.secret, secrets/*.pw and secrets/keycloak.env (mode 0600),
created at setup and deleted by run.sh at the end.
"""
import os
from pathlib import Path

LAB = Path(__file__).resolve().parent
SECRETS = LAB / "secrets"
WORK = LAB / "work"
REALM = "lab"

KC_PORT = 8190
KC_LOCAL = f"http://127.0.0.1:{KC_PORT}"               # where this lab connects to Keycloak
ISSUER = f"http://localhost:{KC_PORT}/realms/lab"      # the iss value Keycloak writes (KC_HOSTNAME)
TOKEN_URL = f"{KC_LOCAL}/realms/lab/protocol/openid-connect/token"
AUTH_URL = f"{ISSUER}/protocol/openid-connect/auth"   # browser-facing: same host as KC_HOSTNAME, so the session cookie is sent back
JWKS_URL = f"{KC_LOCAL}/realms/lab/protocol/openid-connect/certs"
ADMIN_BASE = f"{KC_LOCAL}/admin/realms/lab"

AGENT_PORT = 8031
API_PORT = 8032
MUTANT_PORT = 8033
AGENT_URL = f"http://127.0.0.1:{AGENT_PORT}"
API_URL = f"http://127.0.0.1:{API_PORT}"
AUDIT_LOG = WORK / "api-audit.log"
REDIRECT_URI = "http://localhost:8039/callback"        # never served: the code is read from the Location header

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


def write_private(path, text):
    """Write a file readable by the owner only (0600). The value is never printed."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)


def read_secret(name):
    """Read one value from secrets/<name>. Returns the stripped text; callers must not print it."""
    return (SECRETS / name).read_text(encoding="utf-8").strip()
