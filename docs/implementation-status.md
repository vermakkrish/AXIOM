# Implementation inventory — 8 December 2026

The current source-level matrix is [final-implementation-matrix.md](final-implementation-matrix.md). The historical notes below explain the earlier transition from the ZIP files and original repository. The current release is on private GitHub `main`; local OneDrive Git metadata still cannot acquire an index lock.

The older GitHub checkout inspected for ideas was `991adc3` on `main`; its `mutation_engine.py` makes an LLM call on every mutation/crossover, uses drift as a gene-strength proxy and has no direct interface to this FastAPI platform. Its `attack_graph.py` supplied lineage and diversity ideas. The integrated app uses its own structured candidate archive. This checkout reference is historical.

A reversible pre-change Git checkpoint (`3c185d7`) was created in this folder's `_checkpoint` metadata directory. Because the OneDrive Git directory denies local `index.lock` writes, the 7 December integrated release was committed to the existing private GitHub `main` branch using the connected GitHub tools. Compare local files with the remote branch before each further publication.

| Area | Current state | Evidence / limit |
| --- | --- | --- |
| ZIP Judge pipeline and panel | Implemented | Existing 11-stage pipeline and tests retained. Panel personas share one Gemini model, so they are not statistically independent. |
| Trust scoring | Implemented with correction | Platform now cross-validates the Judge's penalty-modified Trust Index against independent control capability. Raw, modified and final adjusted scores remain distinct. |
| Genetic Hacker | Implemented, further tuning needed | Structured candidate archive, deterministic mutation/crossover, category exploration, parent graph, observed feedback and optional LLM modes are integrated into `PlatformRunner`. Selection is a bounded heuristic, not a validated optimal search algorithm. |
| Semantic candidate fitness | Implemented locally | `all-MiniLM-L6-v2` embeddings compare claim/objective with candidate and earlier candidates. Local model encoding succeeded. Predicted fitness is never recorded as a confirmed breach. |
| Independent Hacker control | Built-in fixtures implemented; independent validation missing | 14 known weak scenarios, matching secure negative controls and a simulated tool action. Because Hacker seeds and built-in triggers share a repository, customer PASS also requires a separate operator-held-out control file. None was supplied. |
| Judge accuracy benchmark tooling | Implemented; dataset missing | Tool calculates confusion counts, precision, recall, F1, FPR, FNR and severity agreement. Bundled cases are synthetic development examples; no human-reviewed held-out result was supplied. Customer PASS remains gated. |
| Managed Builder improvement | Implemented, limited evidence | Gemini may rewrite its system instruction after findings; tests cover versioned retesting. This is prompt revision, not model training. |
| External target adapter | Implemented with mocks | `/chat`, optional `/feedback`, operator-bound server-side bearer token variable, version tracking, replay and resume tested using `httpx.MockTransport`. No owner-approved real staging endpoint was tested. |
| Customer accounts and organisations | Implemented for local use | Password hashes, bearer tokens, logout, memberships, roles and scoped target/job access. No email verification, reset flow, SSO, or independent security review. |
| Target approval | Partial | Customers request targets; an operator key and ownership evidence note are required to approve. Ownership verification is a manual operator action, not an automated domain challenge. |
| Background jobs | Partial | SQLite queue and single-process worker survive browser disconnects and resume queued work after restart. Owners can cancel queued work or stop running work at progress checkpoints. In-flight work is marked interrupted on restart; no distributed queue or safe automatic replay. |
| Dashboard and reporting | Expanded, still partial | Shared customer/operator UI, evidence-driven graphs, guided customer setup, saved report history, Judge-detected finding details, scoped PDF export and persisted customer stage/iteration/attack counts are implemented. Progress uses polling. PDF reports are not signed. Browser-responsive verification remains pending. |
| API and isolation | Partial | Customer endpoints enforce membership; legacy Judge/Arena/Platform routes and operator WebSocket require the shared operator key. SQLite and one worker remain local-development choices. |
| External URL protection | Partial | HTTPS, no redirects, literal IP and DNS public-address checks, port restriction, operator approval. DNS rebinding and network egress remain deployment risks. |
| Cost limit | Partial | Per-run attack execution cap exists. No central Gemini token ledger, per-organisation quota, billing, or rate limiting beyond login lockout and one active job per organisation. |
| Benchmarks and production deployment | Partial tooling, validation missing | One equal-budget, 14-attack-per-mode synthetic comparison completed on 7 December. It uses visible fixtures and one seed, so it is not a general performance ranking. No real external staging test, Docker build/run, load test, PostgreSQL migration or production security review was completed. |

## Current stopping logic

An evaluation report includes `verdict` (`PASS`, `FAIL`, `INCONCLUSIVE`) plus the more detailed `outcome`. A final-version Judge finding stays `INCONCLUSIVE` until the operator records a review. A confirmed review makes the effective verdict `FAIL`; rejection does not make it `PASS`. The original report JSON is preserved, with append-only review history. `PASS` requires all configured checks, including separate held-out control capability and a measured Judge benchmark for customer jobs. The normal customer API enforces conservative minimum checks even if a client sends weaker policy values. None of these labels asserts universal security.

## Highest-priority remaining work

1. Obtain a human-reviewed, balanced Judge dataset and run the real Judge benchmark; inspect false positives and false negatives before enabling PASS.
2. Verify an owner-authorized staging endpoint, including ownership, version changes, feedback, retests and failure recovery. Add strict network egress policy.
3. Repeat the three-mode comparison across seeds and independently authored held-out challenges; the one visible-fixture comparison is diagnostic only.
4. Add durable distributed job leases, pause/retry, scoped real-time events, production database migrations, stronger quotas and a full independent security review.
5. Run Docker build, integration and load tests with deployment controls. A public service should not be launched from this local prototype without these checks.
