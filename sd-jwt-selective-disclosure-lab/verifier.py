#!/opt/homebrew/bin/python3
"""SD-JWT verifier for the local selective disclosure lab (RFC 9901 shape, EdDSA keys).

The verifier is the code the lab is about, so it is shown as a server. Standard library only;
the Ed25519 signature checks call the openssl CLI.

Usage: verifier.py <port> <issuer_public_pem> <expected_aud> <expected_iss>
POST /verify  body = presentation string  (issuer-jwt~disclosure~...~kb-jwt)
              header X-Expected-Nonce     (the nonce the verifier handed out)
Answers 200 with the accepted claims, or 422 with the check that failed.
"""
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

OPENSSL = "/opt/homebrew/bin/openssl"
PORT = int(sys.argv[1])
ISS_PUB = sys.argv[2]
EXPECTED_AUD = sys.argv[3]
EXPECTED_ISS = sys.argv[4]
# DER prefix of an Ed25519 SubjectPublicKeyInfo; the 32 raw key bytes follow it.
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


class Reject(Exception):
    def __init__(self, check, reason):
        super().__init__(reason)
        self.check = check
        self.reason = reason


def b64u_dec(text):
    text += "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text.encode("ascii"))


def b64u_enc(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def digest_of(disclosure):
    # SD-JWT digest: base64url(SHA-256(ASCII(disclosure string)))
    return b64u_enc(hashlib.sha256(disclosure.encode("ascii")).digest())


def eddsa_ok(pub_pem_path, signing_input, signature):
    tmp = tempfile.mkdtemp(prefix="sdjwt-verify-")
    try:
        msg_path = os.path.join(tmp, "input")
        sig_path = os.path.join(tmp, "sig")
        with open(msg_path, "wb") as f:
            f.write(signing_input)
        with open(sig_path, "wb") as f:
            f.write(signature)
        result = subprocess.run(
            [OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", pub_pem_path,
             "-rawin", "-in", msg_path, "-sigfile", sig_path],
            capture_output=True, text=True)
        return result.returncode == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def pem_from_raw_ed25519(raw):
    body = base64.encodebytes(SPKI_PREFIX + raw).decode("ascii")
    return "-----BEGIN PUBLIC KEY-----\n" + body + "-----END PUBLIC KEY-----\n"


def verify_presentation(presentation, expected_nonce):
    parts = presentation.split("~")
    if len(parts) < 2:
        raise Reject("format", "not an SD-JWT presentation")
    issuer_jwt, disclosures, kb = parts[0], parts[1:-1], parts[-1]
    if kb == "":
        raise Reject("key_binding", "key binding JWT missing")

    # 1. issuer signature over header.payload
    segs = issuer_jwt.split(".")
    if len(segs) != 3:
        raise Reject("format", "issuer JWT does not have 3 parts")
    signing_input = (segs[0] + "." + segs[1]).encode("ascii")
    sig = b64u_dec(segs[2])
    if not eddsa_ok(ISS_PUB, signing_input, sig):
        raise Reject("issuer_signature", "issuer signature does not verify")

    payload = json.loads(b64u_dec(segs[1]))
    if payload.get("iss") != EXPECTED_ISS:
        raise Reject("issuer", "iss is not the trusted issuer")
    if payload.get("exp", 0) <= int(time.time()):
        raise Reject("expiry", "issuer JWT has expired")
    if payload.get("_sd_alg") != "sha-256":
        raise Reject("sd_alg", "unsupported _sd_alg")

    # 2. every disclosure must hash to a digest the issuer signed
    signed_digests = set(payload.get("_sd", []))
    claims = {}
    used = set()
    for disclosure in disclosures:
        d = digest_of(disclosure)
        if d not in signed_digests:
            raise Reject("disclosure_digest", "disclosure digest is not in the signed payload")
        if d in used:
            raise Reject("disclosure_digest", "same disclosure presented twice")
        used.add(d)
        salt_name_value = json.loads(b64u_dec(disclosure))
        if not isinstance(salt_name_value, list) or len(salt_name_value) != 3:
            raise Reject("format", "disclosure is not [salt, name, value]")
        _, name, value = salt_name_value
        if name in payload:
            raise Reject("disclosure_clash", "disclosed name also appears in plain payload")
        claims[name] = value

    # 3. key binding JWT: signed by the holder key the issuer put in cnf.jwk
    cnf = payload.get("cnf", {}).get("jwk", {})
    if cnf.get("kty") != "OKP" or cnf.get("crv") != "Ed25519":
        raise Reject("key_binding", "cnf.jwk is not an Ed25519 key")
    holder_pem = pem_from_raw_ed25519(b64u_dec(cnf["x"]))
    kb_segs = kb.split(".")
    if len(kb_segs) != 3:
        raise Reject("key_binding", "key binding JWT does not have 3 parts")
    kb_header = json.loads(b64u_dec(kb_segs[0]))
    if kb_header.get("typ") != "kb+jwt" or kb_header.get("alg") != "EdDSA":
        raise Reject("key_binding", "key binding JWT header is wrong")
    kb_payload = json.loads(b64u_dec(kb_segs[1]))
    if kb_payload.get("aud") != EXPECTED_AUD:
        raise Reject("key_binding", "aud does not match this verifier")
    if kb_payload.get("nonce") != expected_nonce:
        raise Reject("key_binding", "nonce does not match the one this verifier issued")
    # sd_hash binds the key binding JWT to exactly the presented issuer JWT and disclosures
    presented_part = "~".join(parts[:-1]) + "~"
    if kb_payload.get("sd_hash") != digest_of(presented_part):
        raise Reject("key_binding", "sd_hash does not match the presented disclosures")
    tmp_holder = tempfile.mkdtemp(prefix="sdjwt-holder-")
    try:
        holder_path = os.path.join(tmp_holder, "holder.pem")
        with open(holder_path, "w", encoding="utf-8") as f:
            f.write(holder_pem)
        kb_input = (kb_segs[0] + "." + kb_segs[1]).encode("ascii")
        if not eddsa_ok(holder_path, kb_input, b64u_dec(kb_segs[2])):
            raise Reject("key_binding", "key binding signature does not verify")
    finally:
        shutil.rmtree(tmp_holder, ignore_errors=True)

    plain = sorted(k for k in payload if k not in ("_sd", "_sd_alg", "cnf"))
    return {
        "accepted": True,
        "disclosed_claims": claims,
        "plain_claims_in_token": plain,
        "digests_not_disclosed": len(signed_digests) - len(disclosures),
        "key_binding": "ok",
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("%s %s\n" % (self.command, self.path))

    def _send(self, code, body):
        data = (json.dumps(body, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path != "/verify":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        presentation = self.rfile.read(length).decode("ascii", errors="replace").strip()
        nonce = self.headers.get("X-Expected-Nonce", "")
        try:
            result = verify_presentation(presentation, nonce)
            sys.stderr.write("ACCEPT\n")
            self._send(200, result)
        except Reject as exc:
            sys.stderr.write("REJECT %s: %s\n" % (exc.check, exc.reason))
            self._send(422, {"accepted": False, "failed_check": exc.check, "reason": exc.reason})
        except (ValueError, KeyError, IndexError) as exc:
            sys.stderr.write("REJECT malformed: %s\n" % exc)
            self._send(422, {"accepted": False, "failed_check": "malformed", "reason": str(exc)})


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
