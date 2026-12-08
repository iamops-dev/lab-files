#!/usr/bin/env python3
"""The lab's protected API: GET /orders needs a valid token, POST /payments also needs the authentication context.

Needs Python 3.10+ and `pip install "pyjwt[crypto]"`.
Set TENANT_ID, API_APP_ID and CONTEXT (for example c1), then run `python3 api.py`. It listens on 127.0.0.1:9310.
`python3 api.py selftest` checks the rules offline with locally signed test tokens and touches no tenant.
"""
import base64, json, os, sys, threading, time, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt  # PyJWT, crypto extra

PORT = 9310


def challenge_header(tenant, context_id):
    claims = {"access_token": {"acrs": {"essential": True, "value": context_id}}}
    b64 = base64.b64encode(json.dumps(claims, separators=(",", ":")).encode()).decode()
    return (f'Bearer realm="", authorization_uri="https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize", '
            f'error="insufficient_claims", claims="{b64}"')


def as_list(value):
    return value if isinstance(value, list) else [value] if value else []


def make_handler(cfg, key_for):
    """cfg: tenant, audience, issuer, context. key_for(token) returns the public key."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def send(self, code, body, headers=None):
            data = json.dumps(body).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def token(self):
            # 1. signature, audience, issuer and expiry
            raw = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            try:
                c = jwt.decode(raw, key_for(raw), algorithms=["RS256"], audience=cfg["audience"], issuer=cfg["issuer"],
                               options={"require": ["exp", "aud", "iss"]})
            except Exception as e:
                self.send(401, {"error": f"invalid token: {type(e).__name__}"}, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
                return None
            # 2. the delegated scope
            if "Payments.Use" not in str(c.get("scp", "")).split():
                self.send(403, {"error": "the token needs the delegated scope Payments.Use"})
                return None
            return c

        def do_GET(self):
            if self.path != "/orders":
                return self.send(404, {"error": "not found"})
            c = self.token()
            if c:
                self.send(200, {"orders": 3, "acrs_in_token": as_list(c.get("acrs"))})

        def do_POST(self):
            if self.path != "/payments":
                return self.send(404, {"error": "not found"})
            c = self.token()
            if not c:
                return
            # 3. the authentication context, only for this request
            if cfg["context"] in as_list(c.get("acrs")):
                return self.send(200, {"payment": "accepted", "acrs_in_token": as_list(c.get("acrs"))})
            # 4. a claims challenge only for clients that declared they can handle one (cp1)
            if "cp1" not in [str(v).lower() for v in as_list(c.get("xms_cc"))]:
                return self.send(403, {"error": "this client cannot handle a claims challenge"})
            self.send(401, {"error": "insufficient_claims", "needs": cfg["context"]},
                      {"WWW-Authenticate": challenge_header(cfg["tenant"], cfg["context"])})
    return Handler


def selftest():
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cfg = {"tenant": "<TENANT_ID>", "audience": "api-app", "issuer": "https://issuer.example/v2.0", "context": "c1"}
    srv = HTTPServer(("127.0.0.1", PORT), make_handler(cfg, lambda t: key.public_key()))
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    def tok(signer=key, **extra):
        c = {"aud": cfg["audience"], "iss": cfg["issuer"], "exp": int(time.time()) + 300, "scp": "Payments.Use", "xms_cc": ["cp1"]}
        c.update(extra)
        return jwt.encode({k: v for k, v in c.items() if v is not None}, signer, algorithm="RS256")

    def call(method, path, token):
        req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method,
                                     data=b"{}" if method == "POST" else None, headers={"Authorization": f"Bearer {token}"})
        try:
            r = urllib.request.urlopen(req)
            return r.status, r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.headers

    cases = [("orders, no acrs", "GET", "/orders", tok(), 200),
             ("payment, no acrs", "POST", "/payments", tok(), 401),
             ("payment, acrs c1", "POST", "/payments", tok(acrs=["c1"]), 200),
             ("payment, acrs c2 only", "POST", "/payments", tok(acrs=["c2"]), 401),
             ("payment, acrs as text c10", "POST", "/payments", tok(acrs="c10"), 401),
             ("payment, client without cp1", "POST", "/payments", tok(xms_cc=None), 403),
             ("orders, missing scope", "GET", "/orders", tok(scp="Other"), 403),
             ("orders, expired", "GET", "/orders", tok(exp=int(time.time()) - 60), 401),
             ("orders, wrong audience", "GET", "/orders", tok(aud="someone-else"), 401),
             ("orders, wrong issuer", "GET", "/orders", tok(iss="https://other.example"), 401),
             ("payment, other signing key", "POST", "/payments", tok(signer=other, acrs=["c1"]), 401)]
    passed = 0
    try:
        for name, method, path, t, want in cases:
            code, headers = call(method, path, t)
            ok = code == want
            if name == "payment, no acrs" and ok:
                b64 = headers["WWW-Authenticate"].split('claims="', 1)[1].split('"', 1)[0]
                ok = json.loads(base64.b64decode(b64)) == {"access_token": {"acrs": {"essential": True, "value": "c1"}}}
            passed += ok
            print(f"{'PASS' if ok else 'FAIL'}  {name}: HTTP {code} (expected {want})")
    finally:
        srv.shutdown(); srv.server_close()
    print(f"{passed}/{len(cases)} offline checks passed")
    sys.exit(0 if passed == len(cases) else 1)


def main():
    tenant, audience, context = (os.environ.get(k, "") for k in ("TENANT_ID", "API_APP_ID", "CONTEXT"))
    if not (tenant and audience and context):
        raise SystemExit("set TENANT_ID, API_APP_ID and CONTEXT first")
    keys = jwt.PyJWKClient(f"https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys")
    cfg = {"tenant": tenant, "audience": audience, "issuer": f"https://login.microsoftonline.com/{tenant}/v2.0", "context": context}
    print(f"API on http://127.0.0.1:{PORT}  (GET /orders, POST /payments needs acrs {context}); Ctrl+C to stop")
    HTTPServer(("127.0.0.1", PORT), make_handler(cfg, lambda t: keys.get_signing_key_from_jwt(t).key)).serve_forever()


if __name__ == "__main__":
    selftest() if sys.argv[1:] == ["selftest"] else main()
