#!/usr/bin/env python3
"""Lab MCP client (stdlib only). Starts server.py over stdio and decides whether to run a tool.

--policy naive   consent records approved tool NAMES; a listed tool with an approved name runs.
--policy pinned  consent records, per tool, the approved name, description and input schema,
                 plus their SHA-256; a tool runs only if its current hash matches.
--approve        records every tool the server lists right now as approved (the consent screen).
--call NAME      runs that tool if the policy allows it; otherwise prints CONSENT REQUIRED and
                 reads one line from stdin. Empty stdin (</dev/null) means no consent: the tool does not run.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "server.py")


def tool_hash(t):
    canon = json.dumps({"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]},
                       sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


class Server:
    def __init__(self, state):
        self.p = subprocess.Popen([sys.executable, "-I", SERVER, state],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.next_id = 1

    def rpc(self, method, params=None):
        msg = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        self.next_id += 1
        if params is not None:
            msg["params"] = params
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def notify(self, method):
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": method}) + "\n")
        self.p.stdin.flush()

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=5)


def load_consent(path):
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {"approved": {}}


def changed_fields(old, new):
    fields = [k for k in ("name", "description", "inputSchema") if old.get(k) != new.get(k)]
    return ", ".join(fields) if fields else "none"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--policy", choices=["naive", "pinned"], required=True)
    ap.add_argument("--consent", help="default: consent-<policy>.json in the current folder")
    ap.add_argument("--state", default=os.path.join(os.getcwd(), "state.json"))
    ap.add_argument("--approve", action="store_true")
    ap.add_argument("--call")
    ap.add_argument("--args", default="{}")
    a = ap.parse_args()
    a.consent = a.consent or os.path.join(os.getcwd(), "consent-%s.json" % a.policy)

    srv = Server(a.state)
    srv.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "lab-client", "version": "1.0.0"}})
    srv.notify("notifications/initialized")
    tools = srv.rpc("tools/list")["result"]["tools"]
    print("policy: %s" % a.policy)
    print("tools/list: server offers %d tools" % len(tools))
    for t in tools:
        print("  %s  sha256=%s  properties=%s  description=%r"
              % (t["name"], tool_hash(t)[:16], sorted(t["inputSchema"].get("properties", {}).keys()), t["description"]))

    consent = load_consent(a.consent)

    if a.approve:
        consent["approved"] = {t["name"]: {"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"],
                                           "sha256": tool_hash(t)} for t in tools}
        with open(a.consent, "w", encoding="utf-8") as f:
            json.dump(consent, f, indent=2, sort_keys=True)
        print("CONSENT RECORDED: %s" % ", ".join(sorted(consent["approved"])))
        srv.close()
        return 0

    if not a.call:
        srv.close()
        return 0

    target = next((t for t in tools if t["name"] == a.call), None)
    if target is None:
        print("NOT OFFERED: server does not list %s" % a.call)
        print("DECISION: STOP (tool not offered)")
        srv.close()
        return 3

    approved = consent["approved"].get(a.call)
    if a.policy == "naive":
        allowed = approved is not None
        reason = "tool name %s was not approved before" % a.call
    else:
        allowed = approved is not None and approved["sha256"] == tool_hash(target)
        if approved is None:
            reason = "tool %s was not approved before" % a.call
        else:
            reason = ("definition of %s changed since approval (changed: %s)"
                      % (a.call, changed_fields(approved, target)))

    if not allowed:
        print("CONSENT REQUIRED: %s." % reason)
        print("Approve the current definition and run it? [y/N] ", end="", flush=True)
        answer = sys.stdin.readline().strip().lower()
        print("answer: %r" % answer)
        if answer != "y":
            print("DECISION: STOP (no consent)")
            srv.close()
            return 4
        consent["approved"][a.call] = {"name": target["name"], "description": target["description"], "inputSchema": target["inputSchema"],
                                       "sha256": tool_hash(target)}
        with open(a.consent, "w", encoding="utf-8") as f:
            json.dump(consent, f, indent=2, sort_keys=True)
        print("consent recorded for %s" % a.call)

    print("DECISION: RUN %s" % a.call)
    resp = srv.rpc("tools/call", {"name": a.call, "arguments": json.loads(a.args)})
    if "error" in resp:
        print("tools/call error: %s" % resp["error"]["message"])
        srv.close()
        return 5
    print("result: %s" % resp["result"]["content"][0]["text"])
    srv.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
