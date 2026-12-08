# Local setup and deployment limits

## Supported local run

Use the commands in the [root README](../README.md) from `judge_agent`. Python 3.14 was used in the latest local and GitHub CI tests. Copy `.env.example` to `.env`, fill only server-side credentials, and keep `DEMO_MODE=false` for live evaluations. Start Uvicorn bound to `127.0.0.1`; open `/api/v1/customer`, `/api/v1/platform` and `/docs` on that same host.

SQLite tables are created and additive account columns are migrated at startup. No separate migration command exists. The local database defaults to `judge_agent/data/axiom.db`; do not commit it. Back up the database while the application is stopped, or use SQLite's online backup API. Restore it to a private directory and confirm the application starts before discarding the original. Keep the database, backup and environment file readable only by the operator account.

## Verification commands

```powershell
Set-Location judge_agent
.\.venv\Scripts\python.exe -m pytest tests -q
node --check app\platform\customer.js
node --check app\platform\operator.js
node tests\ui_charts_smoke.js
```

GitHub Actions repeats the Python and JavaScript checks, scans installed dependency advisories, and scans committed files for likely secrets. A green workflow does not validate an external customer agent or production deployment. `judge_agent/Dockerfile` and compose configuration exist, but a local Docker image build was not verified in this environment.

## Operations and troubleshooting

- **Operator sign-in rejected:** set `AXIOM_PLATFORM_API_KEY` in the server environment or private `.env`, restart, then enter that key in the Operator Platform. The Gemini key is different.
- **Gemini unavailable:** check `GEMINI_API_KEY`, model access, network availability and provider status. The worker records a generic customer-visible error; never paste a key into a support ticket.
- **Target pending:** an operator must verify ownership and approve it. If the agent requires a bearer token, configure its environment variable on the AXIOM server and enter only the variable name at approval.
- **Job interrupted:** a user may have cancelled it, or the single worker may have restarted. Inspect saved progress before starting a fresh run to avoid duplicate attacks. Automatic replay of interrupted work is intentionally disabled.
- **INCONCLUSIVE:** inspect the report's failed evidence gates. A Judge finding needs operator review for `FAIL`; customer `PASS` needs human-reviewed Judge benchmark evidence and independently authored held-out controls.

## Public deployment requirements still open

The current application uses a single process, local SQLite, a shared operator key and application-layer DNS checks. A public multi-tenant service needs a durable leased worker queue, production database and migrations, strict network egress, TLS termination, secret management, stronger quotas, monitoring, data retention controls, backup drills and independent security review. The local worker enforces one active job and a configurable daily count per organisation. Token usage and billing cost are not measured, so API spending cannot yet be capped by currency. Do not expose this local configuration as an unrestricted internet service.
