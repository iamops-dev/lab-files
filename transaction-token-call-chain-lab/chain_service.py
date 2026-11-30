#!/usr/bin/env python3
"""Three small services for the transaction-token call chain lab. Standard library only.

  issuer    POST /token/service       plain token for a workload (sub)
            POST /token/transaction   transaction token: requester, purpose, invoice, amount
  payments  POST /pay                 checks the token, then calls the ledger with the same token
  ledger    POST /entries             checks the token, records the entry

Every role serves GET /healthz. Each request is appended to --log as one JSON line,
including the claims the service read from the token.

Lab simplifications: tokens are HS256 with one shared key from --key-file, so each
service can verify offline with no network call. Real deployments use asymmetric
keys published by the issuer. The claim names (requester, actor, purpose, txn) are
this lab's names, not the draft's.
"""
import argparse
import base64
import hashlib
import hmac
import json
import secrets
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib import error as urlerror
from urllib import request as urlrequest
from urllib.parse import parse_qs

ISSUER_NAME = "chain-lab-issuer"
PURPOSE_REQUIRED = "pay_invoice"


class Reject(Exception):
    def __init__(self, status, error, reason):
        super().__init__(reason)
        self.status = status
        self.error = error
        self.reason = reason


def b64e(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(key, message):
    return b64e(hmac.new(key, message, hashlib.sha256).digest())


def encode(key, claims):
    header = b64e(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64e(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    return f"{header}.{payload}.{sign(key, f'{header}.{payload}'.encode())}"


def verify(key, token, now):
    parts = token.split(".")
    if len(parts) != 3:
        raise Reject(401, "invalid_token", "not a three-part token")
    header, payload, signature = parts
    if not hmac.compare_digest(sign(key, f"{header}.{payload}".encode()), signature):
        raise Reject(401, "invalid_token", "signature does not verify")
    claims = json.loads(b64d(payload))
    if claims.get("iss") != ISSUER_NAME:
        raise Reject(401, "invalid_token", "issuer is not the lab issuer")
    if claims.get("exp", 0) <= now:
        raise Reject(401, "invalid_token", "token expired")
    return claims


def binding_ok(claims, body):
    """If the token names an invoice or amount, the request must carry the same values."""
    for field in ("invoice", "amount"):
        if field in claims and str(claims[field]) != str(body.get(field, "")):
            return False
    return True


def make_handler(role, key, downstream, logpath):
    class Handler(BaseHTTPRequestHandler):
        server_version = "chain-lab"

        def log_message(self, fmt, *args):
            pass

        def _send(self, status, obj):
            body = json.dumps(obj, indent=2).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/healthz":
                self._send(200, {"role": role, "ok": True})
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            entry = {"ts": int(time.time()), "role": role, "path": self.path}
            try:
                status, out = self.process(raw, entry)
                entry.update(decision="accept" if status < 400 else "reject", status=status)
                self._send(status, out)
            except Reject as r:
                entry.update(decision="reject", status=r.status, error=r.error, reason=r.reason)
                self._send(r.status, {"error": r.error, "reason": r.reason})
            finally:
                with open(logpath, "a") as f:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")

        def bearer(self):
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                raise Reject(401, "invalid_token", "no bearer token")
            return auth

        def process(self, raw, entry):
            if role == "issuer":
                return self.issue(raw, entry)

            auth = self.bearer()
            claims = verify(key, auth[7:], int(time.time()))
            entry["claims"] = claims
            entry["actor"] = claims.get("actor", claims.get("sub"))
            entry["requester"] = claims.get("requester")
            entry["purpose"] = claims.get("purpose")
            entry["txn"] = claims.get("txn")
            if role not in claims.get("aud", []):
                raise Reject(401, "invalid_token", f"token audience is {', '.join(claims.get('aud', []))}, not {role}")
            body = json.loads(raw or b"{}")

            if role == "payments":
                if "requester" in claims:
                    if not claims.get("purpose"):
                        raise Reject(403, "insufficient_purpose", "purpose claim missing")
                    if claims["purpose"] != PURPOSE_REQUIRED:
                        raise Reject(403, "insufficient_purpose",
                                     f"purpose is {claims['purpose']}, payments needs {PURPOSE_REQUIRED}")
                    if not binding_ok(claims, body):
                        raise Reject(403, "request_mismatch", "invoice or amount differs from the token")
                entry["own_checks"] = "pass"
                status, ledger = self.forward(auth, raw)
                entry["downstream_status"] = status
                if status != 201:
                    entry["reason"] = ledger.get("reason")
                    return status, ledger
                return 200, {"result": "paid", "actor": entry["actor"], "ledger": ledger}

            # role == "ledger": the purpose claim is not checked here (see the lab's limits)
            if "requester" not in claims:
                raise Reject(403, "no_requester", "token has no requester claim, so no user is recorded")
            if not binding_ok(claims, body):
                raise Reject(403, "request_mismatch", "invoice or amount differs from the token")
            return 201, {"result": "recorded", "requester": claims["requester"], "invoice": body.get("invoice")}

        def issue(self, raw, entry):
            form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            now = int(time.time())
            ttl = int(form.get("ttl", "300"))
            aud = [a for a in form.get("aud", "payments,ledger").split(",") if a]
            if form.get("requester"):
                claims = {"iss": ISSUER_NAME, "actor": form.get("actor", "agent-1"),
                          "requester": form["requester"], "txn": secrets.token_hex(8),
                          "aud": aud, "iat": now, "exp": now + ttl}
                if form.get("purpose"):
                    claims["purpose"] = form["purpose"]
                if form.get("invoice"):
                    claims["invoice"] = form["invoice"]
                if form.get("amount"):
                    claims["amount"] = form["amount"]
                kind = "transaction"
            else:
                claims = {"iss": ISSUER_NAME, "sub": form.get("sub", "agent-1"),
                          "aud": aud, "iat": now, "exp": now + ttl}
                kind = "service"
            entry.update(decision="accept", status=200, kind=kind, claims=claims)
            return 200, {"token": encode(key, claims)}

        def forward(self, auth, raw):
            req = urlrequest.Request(downstream.rstrip("/") + "/entries", data=raw, method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": auth})
            try:
                with urlrequest.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read() or b"{}")
            except urlerror.HTTPError as err:
                return err.code, json.loads(err.read() or b"{}")

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["issuer", "payments", "ledger"])
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--downstream", default="")
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    with open(args.key_file, "rb") as f:
        key = f.read().strip()
    handler = make_handler(args.role, key, args.downstream, args.log)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"{args.role} listening on 127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
