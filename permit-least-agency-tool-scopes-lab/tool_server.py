#!/opt/homebrew/bin/python3
"""Minimal MCP-style tool server (JSON-RPC 2.0 over HTTP, tools/list and tools/call).
Every tool is checked against the Permit PDP for the agent that owns the session. The agent comes from the
Mcp-Session-Id header, never from the arguments. tools/list shows only the tools the agent is allowed to use.
Fails closed: a missing key, an unreachable PDP or an unknown session denies the call.
Log lines hold the time, session, agent, tool and decision only."""
import argparse, datetime, json, os, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = os.environ.get("PERMIT_API_KEY", "")
PDP = "http://127.0.0.1:7766"
LOG = None
SESSIONS = {"sess-billing-agent": "billing-agent"}
RESOURCE = {"type": "billing_mcp", "id": "billing"}
INVOICES = {"inv-1001": 4500, "inv-1002": 12000, "inv-1003": 800}
TOOLS = {
    "list_invoices": ("List invoices on the account", {}),
    "read_invoice": ("Read one invoice", {"invoice_id": "string"}),
    "export_invoices": ("Export invoices for a period to CSV", {"period": "string"}),
    "create_refund": ("Create a refund for one invoice", {"invoice_id": "string", "amount_cents": "integer"}),
    "delete_customer": ("Delete a customer record", {"customer_id": "string"}),
}


class PdpError(Exception):
    pass


def pdp_allows(agent, action):
    if not KEY:
        raise PdpError("no PDP key configured")
    body = {"subject": {"type": "user", "id": agent}, "action": {"name": action},
            "resource": {"type": RESOURCE["type"], "id": RESOURCE["id"], "properties": {"tenant": "default"}}}
    req = urllib.request.Request(PDP + "/access/v1/evaluation", data=json.dumps(body).encode(),
                                 headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            out = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise PdpError(f"pdp error HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise PdpError(f"pdp unreachable: {type(e).__name__}")
    return bool(out.get("decision"))


def log(session, agent, tool, decision):
    if LOG:
        stamp = datetime.datetime.now().isoformat(timespec="seconds")
        with open(LOG, "a") as f:
            f.write(f"{stamp} session={session} agent={agent} tool={tool} decision={decision}\n")


def run_tool(name, args):
    if name == "list_invoices":
        return {"invoices": list(INVOICES)}
    if name == "read_invoice":
        inv = args.get("invoice_id")
        if inv not in INVOICES:
            raise ValueError("unknown invoice")
        return {"invoice_id": inv, "amount_cents": INVOICES[inv]}
    if name == "export_invoices":
        return {"exported": len(INVOICES), "file": f"export-{args.get('period', 'current')}.csv"}
    if name == "create_refund":
        inv, amount = args.get("invoice_id"), args.get("amount_cents")
        if inv not in INVOICES:
            raise ValueError("unknown invoice")
        if isinstance(amount, bool) or not isinstance(amount, int) or amount < 0 or amount > INVOICES[inv]:
            raise ValueError("amount_cents must be an integer from 0 to the invoice amount")
        return {"refund_id": f"rf-{inv}", "amount_cents": amount}
    if name == "delete_customer":
        return {"deleted": args.get("customer_id", "")}
    raise ValueError("unknown tool")


class Handler(BaseHTTPRequestHandler):
    def _reply(self, rid, obj):
        data = json.dumps({"jsonrpc": "2.0", "id": rid, **obj}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/healthz":
            data = json.dumps({"role": "tool-server", "ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)) or 0)
        try:
            msg = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return self._reply(None, {"error": {"code": -32700, "message": "parse error"}})
        rid = msg.get("id")
        session = self.headers.get("Mcp-Session-Id", "")
        agent = SESSIONS.get(session)
        if agent is None:
            return self._reply(rid, {"error": {"code": -32004, "message": "denied: unknown session"}})
        method = msg.get("method")
        if method == "tools/list":
            visible = []
            for name, (desc, args) in TOOLS.items():
                try:
                    allowed = pdp_allows(agent, name)
                except PdpError:
                    allowed = False
                if allowed:
                    visible.append({"name": name, "description": desc,
                                    "inputSchema": {"type": "object", "properties": {k: {"type": v} for k, v in args.items()}}})
            return self._reply(rid, {"result": {"tools": visible}})
        if method == "tools/call":
            p = msg.get("params", {})
            name, args = p.get("name"), p.get("arguments") or {}
            if name not in TOOLS:
                return self._reply(rid, {"error": {"code": -32004, "message": "denied: unknown tool"}})
            try:
                allowed = pdp_allows(agent, name)
            except PdpError as e:
                log(session, agent, name, f"deny ({e})")
                return self._reply(rid, {"error": {"code": -32004, "message": f"denied: {e}"}})
            log(session, agent, name, "allow" if allowed else "deny")
            if not allowed:
                return self._reply(rid, {"error": {"code": -32004, "message": "denied by policy"}})
            try:
                out = run_tool(name, args)
            except ValueError as e:
                return self._reply(rid, {"error": {"code": -32602, "message": f"invalid arguments: {e}"}})
            return self._reply(rid, {"result": {"content": [{"type": "text", "text": json.dumps(out)}]}})
        return self._reply(rid, {"error": {"code": -32601, "message": "method not found"}})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8484)
    ap.add_argument("--log", default=None)
    args = ap.parse_args()
    LOG = args.log
    print(f"tool server listening on 127.0.0.1:{args.port}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
