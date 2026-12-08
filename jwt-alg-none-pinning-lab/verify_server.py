#!/opt/homebrew/bin/python3
# Lab resource servers for JWT algorithm checks. Stdlib only, listens on 127.0.0.1.
# Usage: verify_server.py <naive|pinned> <port> <secret-file>
# naive:  trusts the alg in the token header (accepts alg none; HS256 checked when present)
# pinned: accepts only HS256, refuses alg none and any other alg, checks signature and exp.
import sys, json, base64, hmac, hashlib, time
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE, PORT, SECRET_FILE = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SECRET = open(SECRET_FILE, "rb").read().strip()

def b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def check(token):
    try:
        h_b64, p_b64, s_b64 = token.split(".")
    except ValueError:
        return 401, "malformed_token"
    header = json.loads(b64d(h_b64))
    payload = json.loads(b64d(p_b64))
    alg = header.get("alg")
    signing_input = (h_b64 + "." + p_b64).encode()
    if MODE == "pinned":
        if alg != "HS256":
            return 401, "alg_not_allowed"
    if alg == "none":
        pass  # naive server accepts unsigned tokens
    elif alg == "HS256":
        expected = base64.urlsafe_b64encode(hmac.new(SECRET, signing_input, hashlib.sha256).digest()).rstrip(b"=").decode()
        if not hmac.compare_digest(expected, s_b64):
            return 401, "bad_signature"
    else:
        return 401, "alg_not_allowed"
    if payload.get("exp", 0) < time.time():
        return 401, "token_expired"
    return 200, payload.get("sub", "?") + " role=" + payload.get("role", "?")

class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass
    def do_GET(self):
        if self.path != "/resource":
            self.send_response(404); self.end_headers(); return
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            code, msg = 401, "missing_token"
        else:
            try:
                code, msg = check(auth[7:])
            except Exception as e:
                code, msg = 401, "invalid_token"
        body = json.dumps({"result": msg if code == 200 else "refused", "reason": None if code == 200 else msg}, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

HTTPServer(("127.0.0.1", PORT), H).serve_forever()
