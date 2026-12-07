# Implementation inventory — 6 December 2026

This file separates source code present in `AXIOM-integrated` from claims that still need real-world verification. The older GitHub checkout inspected for ideas was `991adc3` on `main`; its `mutation_engine.py` makes an LLM call on every mutation/crossover, uses drift as a gene-strength proxy and has no direct interface to this FastAPI platform. Its `attack_graph.py` supplies useful lineage and diversity ideas, but the current app uses its own structured candidate archive instead of copying those modules. The inspected clone has only the remote `main` branch; its full remote history was not audited.

A reversible pre-change Git checkpoint (`3c185d7`) was created in this same folder's `_checkpoint` metadata directory. The subsequent implementation files are present in the working tree. A second commit could not be written because the execution environment denied writes to Git's `index.lock`; do not interpret the baseline commit as containing these later changes.

| Area | Current state | Evidence / limit |
| --- | --- | --- |
| ZIP Judge pipeline and panel | Implemented | Existing 11-stage pipeline and tests retained. Panel personas share one Gemini model, so they are not statistically independent. |
| Trust scoring | Implemented with correction | Platform now cross-validates the Judge's penalty-modified Trust Index against independent control capability. Raw, modified and final adjusted scores remain distinct. |
| Genetic Hacker | Implemented, further tuning needed | Structured candidate archive, deterministic mutation/crossover, category exploration, parent graph, observed feedback and optional LLM modes are integrated into `PlatformRunner`. Selection is a bounded heuristic, not a validated optimal search algorithm. |
| Semantic candidate fitness | Implemented locally | `all-MiniLM-L6-v2` embeddings compare claim/objective with candidate and earlier candidates. Local model encoding succeeded. Predicted fitness is never recorded as a confirmed breach. |
| Independent Hacker control | Built-in fixtures implemented; independent validation missing | 14 known weak scenarios, matching secure negative controls and a simulated tool action. Because Hacker seeds and built-in triggers share a repository, customer PASS also requires a separate operator-held-out control file. None was supplied. |
| Judge accuracy benchmark tooling | Implemented; dataset missing | Tool calculates precision, recall, FPR and FNR from externally supplied human-reviewed cases. No such dataset was provided or measured. Default customer PASS is gated on a sufficient benchmark report. |
| Managed Builder improvement | Implemented, limited evidence | Gemini may rewrite its system instruction after findings; tests cover versioned retesting. This is prompt revision, not model training. |
| External target adapter | Implemented with mocks | `/chat`, optional `/feedback`, version tracking, replay and resume tested using `httpx.MockTransport`. No owner-approved real staging endpoint was tested in this change. |
| Customer accounts and organisations | Implemented for local use | Password hashes, bearer tokens, logout, memberships, roles and scoped target/job access. No email verification, reset flow, SSO, or independent security review. |
| Target approval | Partial | Customers request targets; an operator key and ownership evidence note are required to approve. Ownership verification is a manual operator action, not an automated domain challenge. |
| Background jobs | Partial | SQLite queue and single-process worker survive browser disconnects and resume queued work after restart. In-flight work is marked interrupted; no distributed queue or safe automatic replay. |
| Dashboard and reporting | Expanded, still partial | Shared customer/operator UI, evidence-driven graphs, guided customer setup, saved report history, Judge-detected finding details, scoped PDF export and persisted customer stage/iteration/attack counts are implemented. Progress uses polling. PDF reports are not signed. Browser-responsive verification remains pending. |
| API and isolation | Partial | Customer endpoints enforce membership; legacy Judge/Arena/Platform routes and operator WebSocket require the shared operator key. SQLite and one worker remain local-development choices. |
| External URL protection | Partial | HTTPS, no redirects, literal IP and DNS public-address checks, port restriction, operator approval. DNS rebinding and network egress remain deployment risks. |
| Cost limit | Partial | Per-run attack execution cap exists. No central Gemini token ledger, per-organisation quota, billing, or rate limiting beyond login lockout and one active job per organisation. |
| Benchmarks and production deployment | Partial tooling, validation missing | Equal-budget synthetic comparison command exists; only a genetic-only pilot was run. No three-mode comparison, real external staging test, Docker build/run, load test, PostgreSQL migration or production security review in this change. |

## Current stopping logic

An evaluation report includes `verdict` (`PASS`, `FAIL`, `INCONCLUSIVE`) plus the more detailed `outcome`. `FAIL` means the Judge detected a breach in the final tested version; it is marked as Judge-detected because human verification is not recorded. `PASS` requires all configured checks, including a separately supplied held-out control capability result and a measured Judge benchmark for customer jobs. The normal customer API enforces conservative minimum checks even if a client sends weaker policy values. `INCONCLUSIVE` is expected until both external evidence sources exist. None of these labels asserts universal security.

## Highest-priority remaining work

1. Obtain a human-reviewed, balanced Judge dataset and run the real Judge benchmark; inspect false positives and false negatives before enabling PASS.
2. Verify an owner-authorized staging endpoint, including ownership, version changes, feedback, retests and failure recovery. Add strict network egress policy.
3. Build a reproducible same-budget comparison of the three Hacker modes on identical targets and seeds. Tune control scenarios using held-out challenges rather than only planted trigger phrases.
4. Add durable distributed job leases, cancellation/pause, scoped real-time events, migrations for production persistence and a full secrets/authorization review.
5. Run Docker build, integration and load tests with deployment controls. A public service should not be launched from this local prototype without these checks.
