#!/usr/bin/env python3
"""Authorization server and resource API for the scopes vs consent lab. Standard library only.

  authz  POST /authorize   the app asks for scopes; the server returns the consent screen text
         POST /consent     the user approves some of the asked scopes (it can only narrow)
         POST /token       exchanges the code for an access token with the approved scopes
  authz  GET  /authorize   browser version: the app redirects the browser here, then to the consent page
         GET  /consent-screen   MOCK consent page: one checkbox per scope, Approve and Deny buttons
         POST /consent-screen   the form posts the ticked scopes and the browser follows the redirect
  api    GET  /calendar/events   needs calendar.read
         POST /mail/send         needs mail.send
         GET  /users             needs users.read.all
  api    GET  /app               MOCK product page: calendar and mail views that call the API
         GET  /app/callback      receives the code, exchanges it, keeps the token in the browser

Every role serves GET /healthz. Each request is appended to --log as one JSON line.

Lab simplifications: tokens are HS256 signed with one shared key from --key-file, so the API
checks them offline. Real servers publish asymmetric keys. The consent pages are a mock built for
this lab. They are not a real provider's screens. Requests and codes live in memory and are lost
when the process stops.
"""
import argparse
import base64
import hashlib
import hmac
import html as htmllib
import json
import secrets
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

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
REDIRECT_URI = "http://127.0.0.1:4802/app/callback"
DEFAULT_AUTHZ_URL = "http://127.0.0.1:4801"


class Reject(Exception):
    def __init__(self, status, error, reason, **extra):
        super().__init__(reason)
        self.status = status
        self.error = error
        self.reason = reason
        self.extra = extra


class Raw:
    """A non-JSON response: an HTML page, or a redirect with a Location header."""

    def __init__(self, status, body="", content_type="text/html; charset=utf-8", headers=None):
        self.status = status
        self.body = body.encode() if isinstance(body, str) else body
        self.content_type = content_type
        self.headers = headers or {}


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


def consent_page(request_id, asked):
    rows = []
    for s in asked:
        rows.append(
            '<label class="scope"><input type="checkbox" name="approve" value="%s" checked>'
            '<span><strong>%s</strong><br>%s</span></label>'
            % (htmllib.escape(s), htmllib.escape(s), htmllib.escape(SCOPES[s])))
    return CONSENT_PAGE.replace("__REQUEST__", htmllib.escape(request_id)).replace("__ROWS__", "\n".join(rows))


def exchange_code(authz_url, code):
    body = urlencode({"grant_type": "authorization_code", "code": code, "client_id": CLIENT_ID}).encode()
    req = urllib.request.Request(authz_url + "/token", data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return json.loads(err.read())


CONSENT_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Example consent</title>
<style>
body{font-family:system-ui,sans-serif;max-width:520px;margin:32px auto;padding:0 16px;color:#1d1d1f}
.mock{background:#fff3cd;border:1px solid #e0c060;padding:10px 14px;border-radius:6px;font-size:14px}
.card{border:1px solid #d0d7de;border-radius:8px;padding:20px;margin-top:16px}
label.scope{display:flex;gap:10px;align-items:flex-start;padding:12px 0;border-bottom:1px solid #eee}
button{font-size:15px;padding:9px 16px;border-radius:6px;border:1px solid #888;background:#fff;cursor:pointer;margin-right:8px}
button.primary{background:#1f5fbf;color:#fff;border-color:#1f5fbf}
.note{font-size:13px;color:#555}
</style></head>
<body>
<div class="mock"><strong>MOCK screen built for this lab.</strong> It is not a real provider's consent screen, and no real provider shows this layout.</div>
<div class="card">
<h1>Example consent</h1>
<p><strong>demo-agent</strong> (a lab app) asks for these scopes. Untick any scope you do not want to give.</p>
<form method="post" action="/consent-screen">
<input type="hidden" name="request_id" value="__REQUEST__">
__ROWS__
<p><button class="primary" type="submit" name="action" value="approve">Approve selected</button><button type="submit" name="action" value="deny">Deny</button></p>
</form>
<p class="note">The app gets only the scopes that stay ticked. Consent cannot add a scope the app did not ask for.</p>
</div>
</body></html>
"""

CALLBACK_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Example app, signing in</title></head>
<body><p>Example app: receiving the token.</p>
<script>sessionStorage.setItem("lab_token", __TOKEN__); location.replace("/app");</script>
</body></html>
"""

APP_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Example calendar and mail</title>
<style>
body{font-family:system-ui,sans-serif;max-width:640px;margin:32px auto;padding:0 16px;color:#1d1d1f}
.mock{background:#fff3cd;border:1px solid #e0c060;padding:10px 14px;border-radius:6px;font-size:14px}
.bar{margin-top:16px;padding-bottom:12px;border-bottom:1px solid #ddd}
button{font-size:14px;padding:7px 14px;border:1px solid #888;border-radius:6px;background:#fff;cursor:pointer;margin-right:6px}
button.on{background:#1f5fbf;color:#fff;border-color:#1f5fbf}
pre{background:#f4f4f4;padding:10px;border-radius:6px;font-size:13px;white-space:pre-wrap}
.ok{color:#17692b;font-weight:600}
.no{color:#a40e26;font-weight:600}
</style></head>
<body>
<div class="mock"><strong>MOCK product built for this lab.</strong> It is not a real calendar or mail product.</div>
<h1>Example calendar and mail</h1>
<div id="session"></div>
<div id="app" hidden>
  <div class="bar">
    <button id="tab-cal">Calendar</button><button id="tab-mail">Mail</button>
    <button id="signout">Sign out</button>
  </div>
  <section id="view-cal">
    <p>Shows the calendar events. The call needs calendar.read.</p>
    <button id="load-cal">Load events</button>
    <div id="out-cal"></div>
  </section>
  <section id="view-mail" hidden>
    <p>Sends one test message. The call needs mail.send.</p>
    <button id="send-mail">Send test mail</button>
    <div id="out-mail"></div>
  </section>
</div>
<script>
const KEY = "lab_token";
const SIGN_IN = "__AUTHZ__/authorize?client_id=demo-agent&scope=calendar.read+mail.send&redirect_uri=" + encodeURIComponent("http://127.0.0.1:4802/app/callback");
function tok() { return sessionStorage.getItem(KEY); }
function claims(t) {
  try {
    let p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    while (p.length % 4) p += "=";
    return JSON.parse(atob(p));
  } catch (e) { return {}; }
}
function render(id, status, text) {
  const el = document.getElementById(id);
  el.textContent = "";
  const s = document.createElement("p");
  s.className = status < 300 ? "ok" : "no";
  s.textContent = "HTTP " + status;
  const pre = document.createElement("pre");
  pre.textContent = text;
  el.append(s, pre);
}
async function api(method, path, body) {
  const headers = {"Authorization": "Bearer " + tok()};
  const opts = {method: method, headers: headers};
  if (body) { headers["Content-Type"] = "application/json"; opts.body = body; }
  const r = await fetch(path, opts);
  return {status: r.status, text: await r.text()};
}
function tab(which) {
  document.getElementById("view-cal").hidden = which !== "cal";
  document.getElementById("view-mail").hidden = which !== "mail";
  document.getElementById("tab-cal").className = which === "cal" ? "on" : "";
  document.getElementById("tab-mail").className = which === "mail" ? "on" : "";
}
function refresh() {
  const t = tok();
  const err = new URLSearchParams(location.search).get("error");
  const s = document.getElementById("session");
  s.textContent = "";
  const p = document.createElement("p");
  if (!t) {
    p.textContent = err ? "Access was not granted (" + err + "). No token was issued." : "Not signed in.";
    const a = document.createElement("a");
    a.href = SIGN_IN;
    a.textContent = "Sign in to the example app";
    s.append(p, a);
    document.getElementById("app").hidden = true;
    return;
  }
  const c = claims(t);
  p.textContent = "Signed in as " + (c.sub || "unknown") + ". Scopes in the token: " + (c.scope || "none") + ".";
  s.append(p);
  document.getElementById("app").hidden = false;
}
document.getElementById("tab-cal").onclick = () => tab("cal");
document.getElementById("tab-mail").onclick = () => tab("mail");
document.getElementById("signout").onclick = () => { sessionStorage.removeItem(KEY); location.href = "/app"; };
document.getElementById("load-cal").onclick = async () => {
  const r = await api("GET", "/calendar/events");
  render("out-cal", r.status, r.text);
};
document.getElementById("send-mail").onclick = async () => {
  const r = await api("POST", "/mail/send", JSON.stringify({subject: "test"}));
  render("out-mail", r.status, r.text);
};
tab("cal");
refresh();
</script>
</body></html>
"""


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

    def send_raw(self, raw):
        self.send_response(raw.status)
        self.send_header("Content-Type", raw.content_type)
        self.send_header("Content-Length", str(len(raw.body)))
        for name, value in raw.headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw.body)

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
        entry["decision"] = "accept" if status < 400 and "error" not in entry else "reject"
        if status >= 400 or "error" in entry:
            entry["reason"] = entry.get("reason") or (out.get("reason") if isinstance(out, dict) else None)
        if isinstance(out, Raw):
            self.send_raw(out)
        else:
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
            if method == "GET" and path == "/favicon.ico":
                return 204, Raw(204, "", "image/x-icon")
            if method == "GET" and path == "/authorize":
                return self.ui_authorize(urlsplit(self.path).query, entry)
            if method == "GET" and path == "/consent-screen":
                return self.ui_screen(urlsplit(self.path).query, entry)
            if method == "POST" and path == "/consent-screen":
                return self.ui_consent(raw, entry)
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
                state["requests"][request_id] = {"asked": asked, "redirect_uri": REDIRECT_URI}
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

        def ui_authorize(self, query, entry):
            q = {k: v[0] for k, v in parse_qs(query).items()}
            if q.get("client_id") != CLIENT_ID:
                raise Reject(401, "invalid_client", "client_id is not registered")
            if q.get("redirect_uri") != REDIRECT_URI:
                raise Reject(400, "invalid_request", "redirect_uri is not registered")
            asked = q.get("scope", "").split()
            unknown = [s for s in asked if s not in SCOPES]
            if not asked or unknown:
                raise Reject(400, "invalid_scope", "unknown or empty scope", unknown=unknown)
            request_id = secrets.token_hex(8)
            with guard:
                state["requests"][request_id] = {"asked": asked, "redirect_uri": REDIRECT_URI}
            entry["asked"] = asked
            return 303, Raw(303, "", "text/plain; charset=utf-8",
                            {"Location": "/consent-screen?request_id=" + request_id})

        def ui_screen(self, query, entry):
            rid = {k: v[0] for k, v in parse_qs(query).items()}.get("request_id", "")
            with guard:
                req = state["requests"].get(rid)
            if req is None:
                raise Reject(400, "invalid_request", "unknown or already used request_id")
            entry["asked"] = req["asked"]
            return 200, Raw(200, consent_page(rid, req["asked"]))

        def ui_consent(self, raw, entry):
            fields = parse_qs(raw.decode())
            rid = fields.get("request_id", [""])[0]
            action = fields.get("action", ["approve"])[0]
            approved = " ".join(fields.get("approve", []))
            if action == "deny":
                approved = ""
            with guard:
                req = state["requests"].get(rid)
            if req is None:
                raise Reject(400, "invalid_request", "unknown or already used request_id")
            entry["asked"] = req["asked"]
            entry["approved"] = approved.split()
            try:
                _, out = self.consent({"request_id": rid, "approve": approved}, entry)
            except Reject as r:
                entry["error"] = r.error
                entry["reason"] = r.reason
                loc = REDIRECT_URI + "?" + urlencode({"error": r.error, "error_description": r.reason})
                return 303, Raw(303, "", "text/plain; charset=utf-8", {"Location": loc})
            loc = REDIRECT_URI + "?" + urlencode({"code": out["code"]})
            return 303, Raw(303, "", "text/plain; charset=utf-8", {"Location": loc})

    return Authz


def make_api(key, log_file, authz_url):
    class Api(JsonHandler):
        role = "api"
        logpath = log_file

        def dispatch(self, method, path, raw, entry):
            if method == "GET" and path == "/healthz":
                return 200, {"role": "api", "ok": True}
            if method == "GET" and path == "/favicon.ico":
                return 204, Raw(204, "", "image/x-icon")
            if method == "GET" and path == "/app":
                return 200, Raw(200, APP_PAGE.replace("__AUTHZ__", authz_url))
            if method == "GET" and path == "/app/callback":
                return self.callback(urlsplit(self.path).query, entry)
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

        def callback(self, query, entry):
            q = {k: v[0] for k, v in parse_qs(query).items()}
            if "error" in q:
                entry["error"] = q["error"]
                entry["reason"] = q.get("error_description", "")
                return 303, Raw(303, "", "text/plain; charset=utf-8", {"Location": "/app?error=" + q["error"]})
            if not q.get("code"):
                raise Reject(400, "invalid_request", "no code in the callback")
            tok = exchange_code(authz_url, q["code"])
            if "access_token" not in tok:
                raise Reject(400, tok.get("error", "invalid_grant"), tok.get("reason", "token exchange failed"))
            entry["scope"] = tok.get("scope")
            page = CALLBACK_PAGE.replace("__TOKEN__", json.dumps(tok["access_token"]))
            return 200, Raw(200, page)

    return Api


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--role", required=True, choices=["authz", "api"])
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--key-file", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--authz-url", default=DEFAULT_AUTHZ_URL)
    args = ap.parse_args()
    with open(args.key_file, "rb") as f:
        key = f.read().strip()
    if args.role == "authz":
        handler = make_authz(key, args.log)
    else:
        handler = make_api(key, args.log, args.authz_url)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), handler)
    print(f"{args.role} listening on 127.0.0.1:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
