#!/usr/bin/env python3
"""Authorization server and resource API for the scopes vs consent lab. Standard library only.

  authz  POST /authorize   the app asks for scopes; the server returns the consent screen text
         POST /consent     the user approves some of the asked scopes (it can only narrow)
         POST /token       exchanges the code for an access token with the approved scopes
  api    GET  /calendar/events   needs calendar.read
         POST /mail/send         needs mail.send
         GET  /users             needs users.read.all

Every role serves GET /healthz. Each request is appended to --log as one JSON line.

Lab simplifications: tokens are HS256 signed with one shared key from --key-file, so the API
checks them offline. Real servers publish asymmetric keys. The user is a curl call to /consent,
not a sign-in page. Requests and codes live in memory and are lost when the process stops.
"""
import argparse
import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

ISSUER = "consent-lab-authz"
API_AUDIENCE = "consent-lab-api"
CLIENT_ID = "demo-agent"
SCOPES = {
    "calendar.read": "Read your calendar events",
    "mail.send": "Send email as you",
    "users.read.all": "Read every user in the company directory",
}
ROUTE_SCOPE = {
    ("GET", "/calendar/events"): "calendar.read",
    ("POST", "/mail/send"): "mail.send",
    ("GET", "/users"): "users.read.all",
}
TOKEN_TTL = 300
CODE_TTL = 60


class Reject(Exception):
    def __init__(self, status, error, reason, **extra):
        super().__init__(reason)
        self.status = status
        self.error = error
        self.reason = reason
        self.extra = extra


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
    if claims.get("iss") != ISSUER:
        raise Reject(401, "invalid_token", "issuer is not the lab authorization server")
    if claims.get("aud") != API_AUDIENCE:
        raise Reject(401, "invalid_token", f"token audience is {claims.get('aud')}, not {API_AUDIENCE}")
    if claims.get("exp", 0) <= now:
        raise Reject(401, "invalid_token", "token expired")
    return claims


class JsonHandler(BaseHTTPRequestHandler):
    server_version = "consent-lab"
    role = ""
    logpath = ""

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, obj):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def write_log(self, entry):
        entry["ts"] = int(time.time())
        entry["role"] = self.role
        with open(self.logpath, "a") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

    def handle_request(self, method):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        entry = {"method": method, "path": path}
        try:
            status, out = self.dispatch(method, path, raw, entry)
        except Reject as r:
            status, out = r.status, {"error": r.error, "reason": r.reason, **r.extra}
        entry["status"] = status
        entry["decision"] = "accept" if status < 400 else "reject"
        if status >= 400:
            entry["reason"] = out.get("reason")
        self.send_json(status, out)
        self.write_log(entry)

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")


def make_authz(key, log_file):
    state = {"requests": {}, "codes": {}}
    guard = threading.Lock()

    class Authz(JsonHandler):
        role = "authz"
        logpath = log_file

        def dispatch(self, method, path, raw, entry):
            if method == "GET" and path == "/healthz":
                return 200, {"role": "authz", "ok": True}
            form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
            if method == "POST" and path == "/authorize":
                return self.authorize(form, entry)
            if method == "POST" and path == "/consent":
                return self.consent(form, entry)
            if method == "POST" and path == "/token":
                return self.token(form, entry)
            return 404, {"error": "not_found", "reason": f"no route {method} {path}"}

        def authorize(self, form, entry):
            asked = form.get("scope", "").split()
            unknown = [s for s in asked if s not in SCOPES]
            if not asked or unknown:
                raise Reject(400, "invalid_scope", "unknown or empty scope", unknown=unknown)
            request_id = secrets.token_hex(8)
            with guard:
                state["requests"][request_id] = {"asked": asked}
            entry["asked"] = asked
            screen = [{"scope": s, "meaning": SCOPES[s]} for s in asked]
            return 200, {"request_id": request_id, "client_id": CLIENT_ID, "consent_screen": screen}

        def consent(self, form, entry):
            with guard:
                req = state["requests"].get(form.get("request_id", ""))
            if req is None:
                raise Reject(400, "invalid_request", "unknown or already used request_id")
            approved = form.get("approve", "").split()
            not_asked = [s for s in approved if s not in req["asked"]]
            if not_asked:
                raise Reject(400, "scope_not_requested", "consent can only narrow the request",
                             not_asked=not_asked)
            entry["asked"] = req["asked"]
            entry["approved"] = approved
            if not approved:
                with guard:
                    state["requests"].pop(form["request_id"], None)
                raise Reject(400, "access_denied", "the user approved no scope")
            code = secrets.token_hex(16)
            with guard:
                state["requests"].pop(form["request_id"], None)
                state["codes"][code] = {"scopes": approved, "expires": time.time() + CODE_TTL}
            not_approved = [s for s in req["asked"] if s not in approved]
            return 200, {"code": code, "approved": approved, "not_approved": not_approved}

        def token(self, form, entry):
            if form.get("grant_type") != "authorization_code":
                raise Reject(400, "unsupported_grant_type", "use authorization_code")
            with guard:
                code = state["codes"].pop(form.get("code", ""), None)
            if code is None:
                raise Reject(400, "invalid_grant", "code unknown or already used")
            if time.time() > code["expires"]:
                raise Reject(400, "invalid_grant", "code expired")
            if form.get("client_id") != CLIENT_ID:
                raise Reject(401, "invalid_client", "client_id does not match the code")
            scopes = code["scopes"]
            if form.get("scope"):
                wanted = form["scope"].split()
                not_approved = [s for s in wanted if s not in code["scopes"]]
                if not_approved:
                    raise Reject(400, "invalid_scope", "token request asks for scopes the user did not approve",
                                 not_approved=not_approved)
                scopes = wanted
            now = int(time.time())
            claims = {"iss": ISSUER, "sub": "demo-user", "client_id": CLIENT_ID, "aud": API_AUDIENCE,
                      "scope": " ".join(scopes), "iat": now, "exp": now + TOKEN_TTL}
            entry["scope"] = claims["scope"]
            return 200, {"access_token": encode(key, claims), "token_type": "Bearer",
                         "expires_in": TOKEN_TTL, "scope": claims["scope"]}

    return Authz


def make_api(key, log_file):
    class Api(JsonHandler):
        role = "api"
        logpath = log_file

        def dispatch(self, method, path, raw, entry):
            if method == "GET" and path == "/healthz":
                return 200, {"role": "api", "ok": True}
            if (method, path) not in ROUTE_SCOPE:
                return 404, {"error": "not_found", "reason": f"no route {method} {path}"}
            needed = ROUTE_SCOPE[(method, path)]
            entry["needed"] = needed
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                raise Reject(401, "invalid_token", "no bearer token")
            claims = verify(key, auth[7:], int(time.time()))
            granted = claims.get("scope", "").split()
            entry["scope"] = claims.get("scope")
            if needed not in granted:
                raise Reject(403, "insufficient_scope", f"token scope does not include {needed}",
                             needed=needed, granted=granted)
            if (method, path) == ("GET", "/calendar/events"):
                return 200, {"events": [{"title": "Team sync", "day": "Mon"},
                                        {"title": "Planning", "day": "Wed"}]}
            if (method, path) == ("POST", "/mail/send"):
                return 200, {"sent": True, "as": claims.get("sub")}
            return 200, {"users": ["user-1", "user-2", "user-3"]}

    return Api


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["authz", "api"])
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--log", required=True)
    args = ap.parse_args()
    with open(args.key_file, "rb") as f:
        key = f.read().strip()
    handler = make_authz(key, args.log) if args.role == "authz" else make_api(key, args.log)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"{args.role} listening on 127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
