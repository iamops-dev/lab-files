#!/usr/bin/env python3
"""Local authorization server (RFC 8693 token exchange) and tickets API for the
agent token exchange actor-chain lab. Standard library only, no cloud account.

  python3 as_server.py setup   # writes 0600 secrets and lab.env (prints names only)
  LAB_PORT=8790 python3 as_server.py serve   # listens on 127.0.0.1:LAB_PORT (default 8790)

Simplifications, stated on purpose: HS256 with a local key; the password grant
stands in for a sign-in; a used subject token is remembered in memory only.
"""
import base64, hashlib, hmac, json, os, secrets as pysecrets, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LAB = os.path.dirname(os.path.abspath(__file__))
SEC = os.path.join(LAB, "secrets")
ENV = os.path.join(LAB, "lab.env")
AUDIT = os.path.join(LAB, "audit.jsonl")
PORT = int(os.environ.get("LAB_PORT", "8790"))
ISS = f"http://127.0.0.1:{PORT}"
P = "lab-agent-token-exchange-actor-chain-lab"
ACCESS_TYPE = "urn:ietf:params:oauth:token-type:access_token"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
TTL = 300
CLIENTS = {
    f"{P}-web":     {"public": True,  "scopes": {"tickets.read", "tickets.write"}, "targets": {f"{P}-agent"}},
    f"{P}-agent":   {"public": False, "secret": "agent.secret",   "scopes": {"tickets.read", "tickets.write"},
                     "targets": {f"{P}-agent", f"{P}-tickets-api"}},
    f"{P}-gateway": {"public": False, "secret": "gateway.secret", "scopes": {"tickets.read"},
                     "targets": {f"{P}-tickets-api"}},
}
API_AUD = f"{P}-tickets-api"
USER_AUD = f"{P}-agent"
USED = set()
LOCK = threading.Lock()


def read_secret(name):
    with open(os.path.join(SEC, name)) as f:
        return f.read().strip()


def key():
    return read_secret("signing.key").encode()


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(claims):
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    sig = hmac.new(key(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{b64u(sig)}"


def verify(tok):
    try:
        h, p, s = tok.split(".")
    except ValueError:
        raise ValueError("malformed token")
    want = b64u(hmac.new(key(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(want, s):
        raise ValueError("signature does not verify")
    c = json.loads(b64d(p))
    if c.get("exp", 0) < time.time():
        raise ValueError("token expired")
    return c


def chain(c):
    """user first, then the actors, outermost (current) actor last in the act nesting."""
    actors, act = [], c.get("act")
    while act:
        actors.insert(0, act["sub"])
        act = act.get("act")
    return [c["sub"]] + actors


def audit(event, **kw):
    line = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **kw}
    with open(AUDIT, "a") as f:
        f.write(json.dumps(line, sort_keys=True) + "\n")


def mint(sub, aud, scope, client_id, act=None):
    now = int(time.time())
    claims = {"iss": ISS, "sub": sub, "aud": aud, "client_id": client_id,
              "scope": " ".join(sorted(scope)), "iat": now, "exp": now + TTL, "jti": str(uuid.uuid4())}
    if act:
        claims["act"] = act
    return sign(claims), claims


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-as"

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _err(self, code, error, desc):
        return self._send(code, {"error": error, "error_description": desc})

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz":
            return self._send(200, {"status": "ok"})
        if path == "/api/tickets":
            return self.tickets()
        self._err(404, "not_found", "no such path")

    def do_POST(self):
        if urlparse(self.path).path != "/token":
            return self._err(404, "not_found", "no such path")
        n = int(self.headers.get("Content-Length", 0))
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode()).items()}
        g = form.get("grant_type", "")
        if g == "password":
            return self.password(form)
        if g == EXCHANGE:
            return self.exchange(form)
        self._err(400, "unsupported_grant_type", "grant_type not supported here")

    def password(self, form):
        cid = form.get("client_id", "")
        c = CLIENTS.get(cid)
        if not c or not c["public"]:
            return self._err(401, "invalid_client", "client cannot use the password grant")
        user, pw = form.get("username", ""), form.get("password", "")
        if user != "alice" or not hmac.compare_digest(pw, read_secret("alice.pw")):
            audit("password.denied", client_id=cid, username=user)
            return self._err(400, "invalid_grant", "wrong username or password")
        scope = set(form.get("scope", "tickets.read").split())
        if not scope <= c["scopes"]:
            return self._err(400, "invalid_scope", "scope not allowed for this client")
        tok, claims = mint("alice", USER_AUD, scope, cid)
        audit("user.token", client_id=cid, sub="alice", aud=USER_AUD, scope=claims["scope"], jti=claims["jti"],
              chain=["alice"])
        self._send(200, {"access_token": tok, "token_type": "Bearer", "expires_in": TTL, "scope": claims["scope"]})

    def exchange(self, form):
        cid = form.get("client_id", "")
        c = CLIENTS.get(cid)
        if not c or c["public"] or not hmac.compare_digest(form.get("client_secret", ""), read_secret(c["secret"])):
            audit("exchange.denied", client_id=cid, reason="invalid_client")
            return self._err(401, "invalid_client", "client authentication failed")
        if form.get("subject_token_type") != ACCESS_TYPE:
            return self._err(400, "invalid_request", "subject_token_type must be access_token")
        try:
            subj = verify(form.get("subject_token", ""))
        except ValueError as e:
            audit("exchange.denied", client_id=cid, reason=str(e))
            return self._err(400, "invalid_grant", str(e))
        with LOCK:
            if subj["jti"] in USED:
                audit("exchange.denied", client_id=cid, reason="subject token already exchanged",
                      subject_jti=subj["jti"], chain=chain(subj))
                return self._err(400, "invalid_grant", "subject token already exchanged")
            allowed = set(subj["scope"].split()) & c["scopes"]
            requested = set(form.get("scope", " ".join(sorted(allowed))).split())
            if not requested <= allowed:
                audit("exchange.denied", client_id=cid, reason="invalid_scope", requested=sorted(requested),
                      chain=chain(subj))
                return self._err(400, "invalid_scope", "requested scope is wider than the subject token allows")
            target = form.get("audience", "")
            if target not in c["targets"]:
                audit("exchange.denied", client_id=cid, reason="invalid_target", audience=target)
                return self._err(400, "invalid_target", "this client may not request that audience")
            act = {"sub": cid}
            if subj.get("act"):
                act["act"] = subj["act"]
            tok, claims = mint(subj["sub"], target, requested, cid, act=act)
            USED.add(subj["jti"])
        new_chain = chain(claims)
        audit("exchange.ok", client_id=cid, sub=subj["sub"], aud=target, scope=claims["scope"],
              subject_jti=subj["jti"], jti=claims["jti"], chain=new_chain)
        self._send(200, {"access_token": tok, "issued_token_type": ACCESS_TYPE, "token_type": "Bearer",
                         "expires_in": TTL, "scope": claims["scope"]})

    def tickets(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return self._send(401, {"error": "invalid_token", "error_description": "bearer token missing"},
                              {"WWW-Authenticate": 'Bearer error="invalid_token"'})
        try:
            c = verify(auth[len("Bearer "):].strip())
        except ValueError as e:
            audit("api.denied", reason=str(e))
            return self._send(401, {"error": "invalid_token", "error_description": str(e)},
                              {"WWW-Authenticate": 'Bearer error="invalid_token"'})
        if c.get("aud") != API_AUD:
            audit("api.denied", reason="audience mismatch", aud=c.get("aud"), jti=c.get("jti"), chain=chain(c))
            return self._send(401, {"error": "invalid_token", "error_description": "audience mismatch"},
                              {"WWW-Authenticate": 'Bearer error="invalid_token", error_description="audience"'})
        if "tickets.read" not in c.get("scope", "").split():
            audit("api.denied", reason="insufficient_scope", jti=c["jti"], chain=chain(c))
            return self._send(403, {"error": "insufficient_scope", "error_description": "tickets.read required"},
                              {"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
        audit("tool.call", client_id=c.get("client_id"), sub=c["sub"], aud=c["aud"], scope=c["scope"],
              jti=c["jti"], chain=chain(c), resource="tickets", action="read")
        self._send(200, {"tickets": [{"id": "T-101", "title": "Reset MFA for a user"},
                                     {"id": "T-102", "title": "Review sign-in alert"}]})


def setup():
    os.makedirs(SEC, mode=0o700, exist_ok=True)
    os.chmod(SEC, 0o700)
    for name, nbytes in [("signing.key", 48), ("agent.secret", 32), ("gateway.secret", 32), ("alice.pw", 18)]:
        path = os.path.join(SEC, name)
        if os.path.exists(path):
            continue
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(pysecrets.token_urlsafe(nbytes))
    with open(ENV, "w") as f:
        f.write(f"export LAB_ISSUER={ISS}\n"
                f"export LAB_SECRETS={SEC}\n"
                f"export LAB_USER=alice\n"
                f"export LAB_CLIENT_WEB={P}-web\n"
                f"export LAB_CLIENT_AGENT={P}-agent\n"
                f"export LAB_CLIENT_GATEWAY={P}-gateway\n"
                f"export LAB_AUDIENCE_AGENT={P}-agent\n"
                f"export LAB_AUDIENCE_API={P}-tickets-api\n")
    print("setup ok")
    print("secret files (names and modes only):")
    for name in sorted(os.listdir(SEC)):
        print(f"  {oct(os.stat(os.path.join(SEC, name)).st_mode & 0o777)} {name}")
    print("env file: lab.env (variable names only shown below)")
    for line in open(ENV):
        print("  " + line.split("=")[0].replace("export ", ""))


def serve():
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"listening on {ISS}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "setup":
        setup()
    elif cmd == "serve":
        serve()
    else:
        print("usage: as_server.py setup | serve")
        sys.exit(2)
