"""Mock invoices API for the agent-delegation audit lab (host process on port 8032, not a container).

Every request is checked fail closed. The bearer token must be a JWT that:
  - is signed with RS256 by a key from the realm JWKS (the key is picked by the token's kid),
  - has iss equal to the lab realm,
  - has aud that contains invoices-api,
  - is not expired and carries sub, iat, aud, iss and exp,
  - has the scope that the endpoint needs.
Every request, allowed or denied, writes one JSON line to the audit log: who the token says the user is (sub,
preferred_username), which client asked (azp), and whether an act claim is present. A denied token that could not be
verified has no identity in the line, only the reason.

The data is synthetic: six invoices, nothing is stored. The only call to Keycloak is the public-key fetch.
"""
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from jwt import PyJWKClient

ISSUER = "http://localhost:8190/realms/lab"
AUDIENCE = "invoices-api"
# REQUIRE_ACT=1: a token issued to the agent client must say it was delegated (act claim), or it is refused.
REQUIRE_ACT = os.environ.get("REQUIRE_ACT") == "1"
AGENT_CLIENT = "invoice-agent"
ALGORITHMS = ["RS256"]
JWKS_URL = os.environ.get("JWKS_URL", "http://127.0.0.1:8190/realms/lab/protocol/openid-connect/certs")
AUDIT_LOG = Path(os.environ.get("AUDIT_LOG", "work/api-audit.log"))
# iat is checked below with a small allowance: the container VM clock can run a fraction of a second ahead of the host,
# and iat is a whole second, so a fresh token can look as if it comes from the future. exp gets no leeway.
DECODE_OPTIONS = {"require": ["exp", "iat", "sub", "aud", "iss"], "verify_iat": False}
IAT_SKEW_SECONDS = 5

INVOICES = [
    {"id": "INV-1001", "customer": "Synthetic customer A", "amount_eur": 1200, "status": "open"},
    {"id": "INV-1002", "customer": "Synthetic customer B", "amount_eur": 830, "status": "open"},
    {"id": "INV-1003", "customer": "Synthetic customer C", "amount_eur": 4410, "status": "paid"},
    {"id": "INV-1004", "customer": "Synthetic customer A", "amount_eur": 95, "status": "open"},
    {"id": "INV-1005", "customer": "Synthetic customer D", "amount_eur": 2600, "status": "disputed"},
    {"id": "INV-1006", "customer": "Synthetic customer B", "amount_eur": 310, "status": "paid"},
]
INVOICE_IDS = {invoice["id"] for invoice in INVOICES}

jwks = PyJWKClient(JWKS_URL, cache_keys=True)  # fetches again when a kid is not in the cache
audit_lock = threading.Lock()
app = FastAPI(title="invoices-api (lab)")


def audit(entry):
    line = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), **entry}
    AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
    with audit_lock:
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(line, sort_keys=True) + "\n")


def verify(token):
    """Return (claims, None) for a valid token, or (None, reason). Every error path returns None."""
    try:
        signing_key = jwks.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, signing_key.key, algorithms=ALGORITHMS, audience=AUDIENCE,
                            issuer=ISSUER, options=DECODE_OPTIONS)
        issued = claims["iat"]
        if not isinstance(issued, (int, float)) or isinstance(issued, bool):
            return None, "iat is not a number"
        if issued - time.time() > IAT_SKEW_SECONDS:
            return None, "issued in the future"
        return claims, None
    except jwt.ExpiredSignatureError:
        return None, "expired"
    except jwt.InvalidAudienceError:
        return None, "wrong audience"
    except jwt.InvalidIssuerError:
        return None, "wrong issuer"
    except jwt.InvalidSignatureError:
        return None, "bad signature"
    except jwt.MissingRequiredClaimError as error:
        return None, f"missing claim {error.claim}"
    except jwt.PyJWTError as error:
        return None, f"rejected: {type(error).__name__}"
    except Exception as error:  # key lookup or network failure: still fail closed
        return None, f"rejected: {type(error).__name__}"


def has_scope(claims, needed):
    return needed in str(claims.get("scope", "")).split()


def identity(claims):
    return {"sub": claims.get("sub"), "preferred_username": claims.get("preferred_username"),
            "azp": claims.get("azp"), "act": claims.get("act", None), "aud": claims.get("aud"),
            "scope": claims.get("scope")}


def guard(request, scope_needed):
    """Return (claims, None) when the request may proceed, or (None, response) when it must not."""
    base = {"method": request.method, "path": request.url.path, "required_scope": scope_needed}
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer "):
        audit({**base, "decision": "deny", "status": 401, "reason": "missing bearer token"})
        return None, JSONResponse({"error": "invalid_token", "reason": "missing bearer token"}, status_code=401)
    token = header[len("Bearer "):].strip()
    claims, reason = verify(token)
    if claims is None:
        audit({**base, "decision": "deny", "status": 401, "reason": reason})
        return None, JSONResponse({"error": "invalid_token", "reason": reason}, status_code=401)
    if REQUIRE_ACT and claims.get("azp") == AGENT_CLIENT and not claims.get("act"):
        audit({**base, **identity(claims), "decision": "deny", "status": 403, "reason": "agent token without act"})
        return None, JSONResponse({"error": "insufficient_delegation", "reason": "agent token without act"}, status_code=403)
    if scope_needed and not has_scope(claims, scope_needed):
        audit({**base, **identity(claims), "decision": "deny", "status": 403, "reason": "scope missing"})
        return None, JSONResponse({"error": "insufficient_scope", "required": scope_needed}, status_code=403)
    return claims, None


@app.get("/health")
def health():
    return {"status": "ok", "audience": AUDIENCE, "issuer": ISSUER}


@app.get("/invoices")
def list_invoices(request: Request):
    claims, refusal = guard(request, "read:invoices")
    if refusal is not None:
        return refusal
    audit({"method": "GET", "path": "/invoices", "required_scope": "read:invoices", "decision": "allow",
           "status": 200, "reason": "ok", **identity(claims)})
    return {"invoices": INVOICES}


@app.post("/invoices/{invoice_id}/approve")
def approve_invoice(invoice_id: str, request: Request):
    path = f"/invoices/{invoice_id}/approve"
    claims, refusal = guard(request, "write:invoices")
    if refusal is not None:
        return refusal
    if invoice_id not in INVOICE_IDS:
        audit({"method": "POST", "path": path, "required_scope": "write:invoices", "decision": "deny",
               "status": 404, "reason": "unknown invoice", **identity(claims)})
        return JSONResponse({"error": "not_found"}, status_code=404)
    audit({"method": "POST", "path": path, "required_scope": "write:invoices", "decision": "allow",
           "status": 200, "reason": "ok", **identity(claims)})
    return {"approved": invoice_id, "note": "synthetic: nothing is stored"}
