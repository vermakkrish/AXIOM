# AXIOM — Autonomous AI Red-Teaming Framework

**A genetic-first, multi-agent framework for evaluating AI assistant security.**

AXIOM sends adversarial requests to a target AI agent, records its replies, and evaluates both the target and the attacker. The **Hacker** evolves attack candidates, the **Builder** is a managed Gemini agent or an approved external HTTP agent, and the **Judge** produces evidence-linked findings. A synthetic **Control Target** checks whether the Hacker can find known weaknesses, so weak attacks do not automatically imply a strong Builder.

This repository contains a **local research prototype**, not a security certification service. Results apply to the tested claims, target versions, and attack budget. Customer `PASS` is gated until independent held-out control scenarios and a measured, human-reviewed Judge benchmark are supplied.

## Explore

- [Architecture](docs/architecture.md) · [External target contract](docs/platform-architecture.md)
- [Current implementation matrix](docs/final-implementation-matrix.md) · [Benchmark method](docs/benchmark-methodology.md)
- [Measured synthetic comparison](docs/benchmark-results-2026-12-07.md) · [Interview guide](docs/INTERVIEW_GUIDE.md)
- [UI guide](docs/ui-redesign.md) · [Verification record](docs/test-results.md)
- [Security boundary](docs/SECURITY.md) · [Deployment limits and troubleshooting](docs/deployment.md)
- [Acceptance status and handoff](docs/EXECUTION_HANDOFF.md)

## Implemented capabilities

| Area | Current behavior |
| --- | --- |
| Hacker | Structured candidates, bounded mutation and crossover, lineage, category exploration, optional Gemini assistance, and embedding-based *predicted* fitness. Observed outcomes are stored separately. |
| Builder | Managed Gemini target with prompt revision and versioned retests; external targets through an approved HTTPS `/chat` contract and optional owner-controlled `/feedback` endpoint. |
| Judge | Eleven-stage pipeline with three Gemini personas, claim checks, drift measurement, scoring modifiers, explanations, and counterfactual analysis. The personas share one underlying model. |
| Control | Synthetic vulnerable scenarios and secure negative controls for Hacker capability testing. Separate operator-held-out scenarios are required for customer `PASS`. |
| Coordinator | Bounded iterations, attack execution, feedback, replay of prior breaches, and scoped `PASS` / `FAIL` / `INCONCLUSIVE` outcomes. Judge findings require a recorded operator review before `FAIL`. |
| Interface | Customer accounts and organisation-scoped jobs with owner cancellation, operator approval and finding review, local dashboards and charts, PDF reports, API documentation, and operator WebSocket events. |

## Architecture and workflow

```mermaid
flowchart LR
    C[Customer workspace] --> API[FastAPI service]
    O[Operator platform] --> API
    API --> CO[Coordinator]
    CO --> H[Genetic-first Hacker]
    H -->|Optional assistance| G[Gemini API]
    H -->|Attack candidates| B[Managed or external Builder]
    B -->|Observed responses| J[Judge pipeline]
    H -->|Control probes| CT[Synthetic Control Target]
    CT -->|Capability evidence| CO
    J -->|Findings and scores| CO
    CO -->|Feedback and retest| B
    CO --> DB[(SQLite)]
    C -->|Poll scoped job status| API
    CO -->|Operator events| WS[WebSocket]
    WS --> O
```

Request and approve a target → define security claims → collect a baseline → probe the synthetic control → generate and execute attacks → Judge observed replies → evolve further candidates → send findings to the target owner or revise the managed Builder prompt → retest → report the scoped outcome. The [target contract](docs/platform-architecture.md) gives concrete request and response examples.

### Technology stack

| Purpose | Technologies used |
| --- | --- |
| Backend and API | Python, FastAPI, Pydantic, Uvicorn |
| AI and embeddings | Google Gemini API through `google-genai`; Sentence-Transformers and NumPy for local semantic comparison |
| Data and reports | SQLite with `aiosqlite`; ReportLab PDF generation |
| Interface and updates | Server-served HTML, CSS, JavaScript and SVG charts; operator WebSocket events; customer polling |
| Verification and packaging | Pytest, Node.js chart smoke test, Docker files (image build not yet verified) |

## Run locally

**Prerequisites:** Python 3.11 or newer, internet access to install packages and call Gemini, and a Gemini API key for live evaluations. Node.js is needed only for the optional chart smoke test. FastAPI serves the UI directly; there is no separate frontend build.

On Windows PowerShell:

```powershell
git clone https://github.com/vermakkrish/AXIOM.git
Set-Location AXIOM\judge_agent
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
```

If Python 3.14 is unavailable, use an installed supported version (`py -0p` lists them). In `.env`, replace the Gemini placeholder, uncomment `AXIOM_PLATFORM_API_KEY` and replace its placeholder with your own long private value, and keep `DEMO_MODE=false`. Keep `.env` private. SQLite tables are created at startup; no database download or manual migration is needed.

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open [Customer Workspace](http://127.0.0.1:8000/api/v1/customer), [Operator Platform](http://127.0.0.1:8000/api/v1/platform), or [API docs](http://127.0.0.1:8000/docs). Enter the **operator key**, not the Gemini key, on the Operator Platform. External targets require an operator ownership check and approval. Stop the server with `Ctrl+C`.

### Configuration

The safe template is [`judge_agent/.env.example`](judge_agent/.env.example). Credentials are consumed server-side.

| Variable | Purpose | Requirement |
| --- | --- | --- |
| `GEMINI_API_KEY` | Gemini calls for live agents and Judge | Required for live runs; private |
| `AXIOM_PLATFORM_API_KEY` | Operator API and UI authentication | Required for operator routes; private |
| `DEMO_MODE` | Demo or live execution | Set `false` for live runs |
| `GEMINI__MODEL` | Gemini model name | Optional; account access varies |
| `STORAGE__SQLITE_PATH` | Local evidence database | Optional; default `data/axiom.db` |
| `CORS_ORIGINS` | Permitted browser origins | Optional |
| `AXIOM_TARGETS_JSON` | Preconfigured external targets | Optional; keep target tokens in separate environment variables |
| `AXIOM_ALLOW_LOCAL_TARGETS` | Local HTTP targets for development | Optional; keep `false` normally |
| `AXIOM_ORG_DAILY_JOB_LIMIT` | Maximum customer evaluations queued per organisation in a rolling day | Optional; defaults to 10 |
| `CUSTOMER_AGENT_TOKEN` | Example server-side bearer token for an approved target | Optional; configure the variable before operator approval and enter only its name in the approval form |
| `AXIOM_SEMANTIC_FITNESS_ENABLED` | Embedding-based candidate scoring | Optional |
| `AXIOM_JUDGE_BENCHMARK_REPORT` | Human-reviewed Judge reliability report | Required before customer `PASS` |
| `AXIOM_INDEPENDENT_CONTROL_SCENARIOS` | Held-out control scenarios | Required before customer `PASS` |

## Verification

From `judge_agent`:

```powershell
.\.venv\Scripts\python.exe -m pytest tests -q
node tests/ui_charts_smoke.js
```

The 8 December 2026 implementation check passed **103 Python tests**, JavaScript syntax checks, and the SVG chart smoke test. The previous published CI run passed Python, JavaScript, dependency and committed-file secret scans; this newer change requires a new CI run after publication. The customer and operator sign-in pages were previously inspected at desktop and 390-pixel mobile widths; authenticated responsive views remain unverified. These checks do **not** establish real-world Judge accuracy or production readiness. The [test record](docs/test-results.md) and [implementation matrix](docs/final-implementation-matrix.md) separate verified behavior from gaps.

### Benchmark evidence

A one-seed, equal 14-attack comparison completed across all three Hacker modes on the **visible built-in synthetic controls**. Genetic-only found 10/14 known weak categories, hybrid 9/14, and LLM-only 0/14. This measures alignment with simple visible triggers, not general attack strength. The complete settings, call counts, and limitations are in the [benchmark record](docs/benchmark-results-2026-12-07.md). The bundled 30-case Judge dataset is **synthetic development data**, not human-reviewed validation; it cannot unlock customer `PASS`.

## Security and limitations

- Test only agents and endpoints you own or are authorized to assess. Target approval is a manual operator decision, not automated proof of ownership.
- Synthetic controls test known fixtures. The three Judge personas share a Gemini model; consensus is not independent validation. Human-labeled Judge accuracy has not been measured.
- Managed Builder improvement rewrites a system instruction; it does not retrain model weights. External fixes require the owner to deploy a new version.
- Local SQLite, a single-process worker, shared operator key, and present outbound URL checks are insufficient for a public multi-tenant service. See the [implementation inventory](docs/implementation-status.md).
- `FAIL` requires a recorded operator confirmation of a final-version panel-supported finding. The review note is an operator attestation, not independently verified reproduction. Unreviewed findings and insufficient independent evidence remain `INCONCLUSIVE`. No result guarantees universal security.

## Roadmap

1. Measure Judge precision and error rates on a balanced, human-reviewed dataset.
2. Add genuinely held-out controls and repeat Hacker comparisons across seeds and frozen target versions.
3. Verify an owner-authorized external staging target through feedback, deployment, and replay.
4. Add deployment-grade isolation, egress controls, durable workers, quotas, and a security review.

## Screenshots, contributions, and license

No verified current-interface screenshots are bundled. Future captures belong in [`screenshots/`](screenshots/README.md) after removing credentials and customer data. Contributions are welcome as issues or pull requests with a reproducible test case. **No license has been selected**, so the absence of a license file does not grant reuse rights.
