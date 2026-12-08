#!/opt/homebrew/bin/python3
"""Lab authorization server (standard library only, 127.0.0.1 only).

It implements the parts of OAuth 2.0 the lab is about:
- /authorize issues an authorization code with PKCE (no login: the lab has no user).
- /token exchanges the code, and rotates refresh tokens on every refresh.
- A refresh token that was already used is treated as theft: the whole family
  (every refresh token issued from the same sign-in) is revoked.
- /resource is a protected endpoint that accepts access tokens until they expire.
- /events lists what the server decided, in order.

Access tokens live ACCESS_TTL seconds. Nothing is persisted: a restart starts clean.
"""
import base64
import hashlib
import http.server
import json
import secrets
import socketserver
import sys
import threading
import time
import urllib.parse

HOST = "127.0.0.1"
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
ACCESS_TTL = 20  # seconds
CLIENT_ID = "lab-public-app"
REDIRECT_URI = "http://127.0.0.1:9999/callback"

lock = threading.Lock()
codes = {}          # code -> {challenge, expires}
refresh = {}        # refresh token -> {family, status, issued}  status: active|used|revoked
access = {}         # access token -> {family, expires}
families = {}       # family -> {"revoked": bool}
events = []
counter = {"family": 0}


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def log(kind, **kw):
    entry = {"t": round(time.time(), 1), "event": kind}
    entry.update(kw)
    events.append(entry)


def issue_tokens(family):
    at = "at_" + secrets.token_urlsafe(24)
    rt = "rt_" + secrets.token_urlsafe(24)
    access[at] = {"family": family, "expires": time.time() + ACCESS_TTL}
    refresh[rt] = {"family": family, "status": "active", "issued": round(time.time(), 1)}
    return at, rt


class Handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code, body, headers=None):
        data = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(url.query))
        if url.path == "/authorize":
            with lock:
                if q.get("client_id") != CLIENT_ID or q.get("redirect_uri") != REDIRECT_URI:
                    return self._send(400, {"error": "invalid_client"})
                if q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
                    return self._send(400, {"error": "invalid_request", "error_description": "PKCE S256 required"})
                code = "code_" + secrets.token_urlsafe(16)
                codes[code] = {"challenge": q["code_challenge"], "expires": time.time() + 60}
                log("authorize_issued_code", client_id=CLIENT_ID, pkce="S256")
            loc = REDIRECT_URI + "?" + urllib.parse.urlencode({"code": code, "state": q.get("state", "")})
            return self._send(302, {"location": loc}, {"Location": loc})
        if url.path == "/resource":
            auth = self.headers.get("Authorization", "")
            tok = auth[7:] if auth.startswith("Bearer ") else ""
            with lock:
                rec = access.get(tok)
                if not rec:
                    log("resource_denied", reason="unknown_token")
                    return self._send(401, {"error": "invalid_token"})
                if time.time() > rec["expires"]:
                    log("resource_denied", reason="access_token_expired", family=rec["family"])
                    return self._send(401, {"error": "invalid_token", "error_description": "access token expired"})
                log("resource_ok", family=rec["family"])
                return self._send(200, {"resource": "lab-api", "family": rec["family"]})
        if url.path == "/events":
            with lock:
                return self._send(200, {"events": events})
        self._send(404, {"error": "not_found"})

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        length = int(self.headers.get("Content-Length", 0))
        f = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
        if url.path != "/token":
            return self._send(404, {"error": "not_found"})
        with lock:
            if f.get("client_id") != CLIENT_ID:
                return self._send(401, {"error": "invalid_client"})
            if f.get("grant_type") == "authorization_code":
                rec = codes.pop(f.get("code", ""), None)
                if not rec or time.time() > rec["expires"]:
                    log("code_exchange_denied", reason="invalid_or_expired_code")
                    return self._send(400, {"error": "invalid_grant"})
                if b64url(hashlib.sha256(f.get("code_verifier", "").encode()).digest()) != rec["challenge"]:
                    log("code_exchange_denied", reason="pkce_mismatch")
                    return self._send(400, {"error": "invalid_grant", "error_description": "PKCE verifier mismatch"})
                counter["family"] += 1
                fam = "fam-%d" % counter["family"]
                families[fam] = {"revoked": False}
                at, rt = issue_tokens(fam)
                log("code_exchange_ok", family=fam, refresh_issued=True)
                return self._send(200, {"access_token": at, "refresh_token": rt,
                                        "token_type": "Bearer", "expires_in": ACCESS_TTL})
            if f.get("grant_type") == "refresh_token":
                tok = f.get("refresh_token", "")
                rec = refresh.get(tok)
                if not rec:
                    log("refresh_denied", reason="unknown_refresh_token")
                    return self._send(400, {"error": "invalid_grant"})
                fam = rec["family"]
                if families[fam]["revoked"]:
                    log("refresh_denied", reason="family_revoked", family=fam)
                    return self._send(400, {"error": "invalid_grant", "error_description": "token family revoked"})
                if rec["status"] == "used":
                    families[fam]["revoked"] = True
                    for r in refresh.values():
                        if r["family"] == fam:
                            r["status"] = "revoked"
                    log("reuse_detected", family=fam, action="family_revoked")
                    return self._send(400, {"error": "invalid_grant",
                                            "error_description": "refresh token reuse detected; token family revoked"})
                if rec["status"] == "revoked":
                    log("refresh_denied", reason="token_revoked", family=fam)
                    return self._send(400, {"error": "invalid_grant", "error_description": "token revoked"})
                rec["status"] = "used"
                at, new_rt = issue_tokens(fam)
                log("refresh_ok", family=fam, old_refresh_marked="used")
                return self._send(200, {"access_token": at, "refresh_token": new_rt,
                                        "token_type": "Bearer", "expires_in": ACCESS_TTL})
            return self._send(400, {"error": "unsupported_grant_type"})


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


if __name__ == "__main__":
    print("listening on %s:%d" % (HOST, PORT), flush=True)
    Server((HOST, PORT), Handler).serve_forever()
