#!/opt/homebrew/bin/python3
"""Setup and cleanup for the least-agency tool scopes lab (Permit test project only).
  setup    creates the billing_mcp resource (5 tool actions), two task roles and one agent with NO roles,
           then writes lab.env with the project and environment IDs (never the key).
  cleanup  removes every role assignment, the agent, the two roles and the resource this lab created, then prints counts.
Reads PERMIT_API_KEY from the environment (set by with_key.sh)."""
import json, os, sys, urllib.request, urllib.error

API = "https://api.permit.io/v2"
KEY = os.environ.get("PERMIT_API_KEY", "")
HERE = os.path.dirname(os.path.abspath(__file__))
ENV_FILE = os.path.join(HERE, "lab.env")
RESOURCE = "billing_mcp"
ACTIONS = ["list_invoices", "read_invoice", "export_invoices", "create_refund", "delete_customer"]
ROLES = {
    "reconcile_invoices": ["list_invoices", "read_invoice", "export_invoices"],
    "refund_requests": ["list_invoices", "read_invoice", "create_refund"],
}
AGENT = "billing-agent"
TENANT = "default"


def call(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, method=method, data=data,
                                 headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:200]}


def scope():
    status, data = call("GET", "/api-key/scope")
    if status != 200:
        sys.exit(f"scope request failed: HTTP {status}")
    return data["project_id"], data["environment_id"]


def setup():
    P, E = scope()
    S, F = f"/schema/{P}/{E}", f"/facts/{P}/{E}"
    results = []
    status, _ = call("POST", f"{S}/resources", {
        "key": RESOURCE, "name": "Billing MCP server",
        "actions": {a: {} for a in ACTIONS}})
    results.append(("resource billing_mcp", status))
    for key, perms in ROLES.items():
        status, _ = call("POST", f"{S}/roles", {
            "key": key, "name": key.replace("_", " "),
            "permissions": [f"{RESOURCE}:{a}" for a in perms]})
        results.append((f"role {key}", status))
    status, _ = call("POST", f"{F}/users", {"key": AGENT})
    results.append((f"agent {AGENT} (no roles)", status))
    with open(ENV_FILE, "w") as f:
        f.write(f"export PROJECT={P}\nexport ENVIRONMENT={E}\n")
    os.chmod(ENV_FILE, 0o600)
    for name, status in results:
        print(f"{name}: HTTP {status}")
    print("lab.env written (IDs only, mode 600)")


def cleanup():
    P, E = scope()
    S, F = f"/schema/{P}/{E}", f"/facts/{P}/{E}"
    counts = {"role_assignments": 0, "agent": 0, "roles": 0, "resource": 0}
    for role in ROLES:
        status, _ = call("DELETE", f"{F}/role_assignments", {"user": AGENT, "role": role, "tenant": TENANT})
        if status in (200, 204):
            counts["role_assignments"] += 1
    users_path = F + "/users"
    status, _ = call("DELETE", users_path + "/" + AGENT)
    counts["agent"] = 1 if status in (200, 204) else 0
    for role in ROLES:
        status, _ = call("DELETE", f"{S}/roles/{role}")
        counts["roles"] += 1 if status in (200, 204) else 0
    status, _ = call("DELETE", f"{S}/resources/{RESOURCE}")
    counts["resource"] = 1 if status in (200, 204) else 0
    print("cleanup removed:", json.dumps(counts))
    if os.path.exists(ENV_FILE):
        os.remove(ENV_FILE)
        print("lab.env removed")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if not KEY:
        sys.exit("PERMIT_API_KEY missing: run through with_key.sh")
    if cmd == "setup":
        setup()
    elif cmd == "cleanup":
        cleanup()
    else:
        sys.exit("usage: setup.py setup|cleanup")
