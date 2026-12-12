"""Step 1 of the lab: create the Keycloak bootstrap admin password, or scan for leaked secret values.

  setup_secrets.py            creates secrets/keycloak.env (mode 0600); the value is never printed
  setup_secrets.py --scan DIR counts how many secret values from secrets/ appear in the files under DIR
                              (run before cleanup, so raw output can be published safely)
"""
import secrets
import sys
from pathlib import Path

from common import SECRETS, write_private, read_secret


def create():
    SECRETS.mkdir(mode=0o700, exist_ok=True)
    admin_password = secrets.token_urlsafe(24)
    write_private(SECRETS / "keycloak.env",
                  f"KC_BOOTSTRAP_ADMIN_USERNAME=admin\nKC_BOOTSTRAP_ADMIN_PASSWORD={admin_password}\n")
    print("created secrets/keycloak.env (mode 0600; value not printed)")


def all_secret_values():
    values = {}
    for path in sorted(SECRETS.iterdir()):
        for line in path.read_text(encoding="utf-8").splitlines():
            if "=" in line and path.name == "keycloak.env":
                values[path.name + ":" + line.split("=", 1)[0]] = line.split("=", 1)[1]
            elif path.name != "keycloak.env":
                values[path.name] = read_secret(path.name)
    return {k: v for k, v in values.items() if len(v) >= 8}


def scan(directory):
    hits = []
    values = all_secret_values()
    for path in Path(directory).rglob("*"):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for name, value in values.items():
            if value in text:
                hits.append(f"{path.name} contains the value of {name}")
    print(f"secret values checked: {len(values)}; hits in {directory}: {len(hits)}")
    for h in hits:
        print("HIT " + h)
    return len(hits)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--scan":
        sys.exit(1 if scan(sys.argv[2]) else 0)
    create()
