# Agent delegation audit lab

The files for the lab at https://iamops.dev/agent-delegation-audit-lab/ . Follow the article: you run every call yourself with curl.

- keycloak/Dockerfile: Keycloak 26.8.2 (pinned by digest) with the PREVIEW features token-exchange-delegation and parameterized-scopes
- keycloak/lab-realm.json: the lab realm
- setup_secrets.py, setup_keycloak.py, common.py: one-time setup (admin password, client secrets, users alice and bob)
- api.py: the invoices API that checks tokens and writes the audit log (REQUIRE_ACT=1 refuses agent tokens without act)
- agent.py: a stand-in agent, a fixed program with no language model
- requirements.txt: pinned Python packages

All users, clients and secrets are synthetic and local to your machine. Preview features are not for production.
