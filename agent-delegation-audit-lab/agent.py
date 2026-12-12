"""Agent STAND-IN for the agent-delegation audit lab (host process on port 8031). No language model is called.

The stand-in is a fixed program with two tasks. For each request it:
  1. takes the user's access token from the Authorization header (what the console hands to the agent),
  2. performs an RFC 8693 token exchange at Keycloak as client invoice-agent (its secret is read from
     secrets/invoice-agent.secret), asking for the scope the task needs,
  3. calls the invoices API with the exchanged token.
The response summarises the exchange (claims only). No token is ever returned or logged.

  POST /tasks/list-invoices                 scope read:invoices (fixed in this program)
  POST /tasks/approve-invoice/{invoice_id}  scope write:invoices (fixed in this program; Keycloak refuses it for
                                            invoice-agent, so this task is expected to fail at the exchange)

The caller cannot choose the exchange scope: the request body is not read. Escalation tests call Keycloak directly.
"""
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import jwt
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

LAB = Path(__file__).resolve().parent
TOKEN_URL = os.environ.get("TOKEN_URL", "http://127.0.0.1:8190/realms/lab/protocol/openid-connect/token")
API_URL = os.environ.get("API_URL", "http://127.0.0.1:8032")
AGENT_CLIENT_ID = "invoice-agent"
AGENT_SECRET_FILE = Path(os.environ.get("AGENT_SECRET_FILE", LAB / "secrets" / "invoice-agent.secret"))
LIST_SCOPE = "read:invoices"
APPROVE_SCOPE = "write:invoices"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"

app = FastAPI(title="invoice agent stand-in (lab)")


def post_form(url, data, headers=None):
    body = urllib.parse.urlencode(data).encode()
    request = urllib.request.Request(url, data=body, method="POST", headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read() or b"{}")
        except ValueError:
            return error.code, {}


def call_api(method, path, token):
    request = urllib.request.Request(f"{API_URL}{path}", method=method,
                                     headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read() or b"{}")
        except ValueError:
            return error.code, {}


def exchange(subject_token, scope):
    """RFC 8693 token exchange: the user's token in, a token for invoices-api with the requested scope out."""
    secret = AGENT_SECRET_FILE.read_text(encoding="utf-8").strip()
    # The agent's own token, sent as actor_token: Keycloak then writes the act claim (delegation preview).
    status, own = post_form(TOKEN_URL, {"grant_type": "client_credentials", "client_id": AGENT_CLIENT_ID,
                                        "client_secret": secret})
    if status != 200 or "access_token" not in own:
        return status, own
    return post_form(TOKEN_URL, {
        "grant_type": TOKEN_EXCHANGE,
        "actor_token": own["access_token"],
        "actor_token_type": ACCESS_TOKEN_TYPE,
        "subject_token": subject_token,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "requested_token_type": ACCESS_TOKEN_TYPE,
        "audience": "invoices-api",
        "scope": scope,
        "client_id": AGENT_CLIENT_ID,
        "client_secret": secret,
    })


def summary(token):
    """Claims of the token for the response. Signature is not checked here: the API does that check."""
    claims = jwt.decode(token, options={"verify_signature": False})
    return {"sub": claims.get("sub"), "azp": claims.get("azp"), "aud": claims.get("aud"),
            "scope": claims.get("scope"), "act": claims.get("act", "absent"),
            "lifetime_s": claims.get("exp", 0) - claims.get("iat", 0)}


def bearer(request):
    header = request.headers.get("authorization", "")
    return header[len("Bearer "):].strip() if header.startswith("Bearer ") else ""


def run_task(user_token, scope, method, path):
    if not user_token:
        return JSONResponse({"error": "missing user token"}, status_code=401)
    status, body = exchange(user_token, scope)
    if status != 200 or "access_token" not in body:
        return JSONResponse({"stage": "exchange", "exchange_status": status,
                             "error": body.get("error"), "error_description": body.get("error_description")},
                            status_code=502)
    exchanged = body["access_token"]
    api_status, api_body = call_api(method, path, exchanged)
    return {"stage": "done", "requested_scope": scope, "exchange_status": status,
            "exchanged_token": summary(exchanged), "api_status": api_status, "api_body": api_body}


@app.get("/health")
def health():
    return {"status": "ok", "stand_in": True, "model_called": False}


@app.post("/tasks/list-invoices")
def list_invoices(request: Request):
    return run_task(bearer(request), LIST_SCOPE, "GET", "/invoices")


@app.post("/tasks/approve-invoice/{invoice_id}")
def approve_invoice(invoice_id: str, request: Request):
    return run_task(bearer(request), APPROVE_SCOPE, "POST", f"/invoices/{invoice_id}/approve")
