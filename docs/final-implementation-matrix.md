# Implementation matrix — code audit, 7 December 2026

This inventory is based on the application source and tests, not the product vision. “Implemented” means code exists and local tests exercise it; it does not imply external or production validation.

| Area | Code location | Observed behavior | Gap / dependency | Verification needed |
| --- | --- | --- | --- | --- |
| Genetic Hacker | `judge_agent/app/platform/genetic_hacker.py` | Three modes, candidate archive, seeded IDs, mutation, crossover, diverse selection, execution history and ancestry | The former 21-candidate stall is fixed; real-world attack quality and LLM stochasticity still need independent validation | Long seeded runs, uniqueness, lineage and modes |
| Semantic fitness | `app/platform/semantic_fitness.py` | Local Sentence-Transformer relevance, novelty and validity heuristic | Requires model provision; prediction is not observed exploit success | Offline model and fallback checks |
| Synthetic control | `app/platform/control_target.py` | 14 visible trigger fixtures plus secure responses; held-out JSON, configurable provisional weights and valid-attack rate supported | Visible triggers are gameable; secure fixture alone cannot measure Judge false positives; independent scenarios must be supplied | Independently authored held-out scenarios and negative-control review |
| Hacker comparison | `app/platform/hacker_comparison.py` | Equal attack budgets and seeds for three modes; incomplete provider runs are retained | One complete 14-attack-per-mode diagnostic is recorded; LLM randomness, token usage and cost are not controlled | Multi-seed held-out comparison |
| Judge | `app/services/judge_pipeline.py`, `app/engines/` | Attack detection, panel, drift, claims, scoring, explanations and persistence | Three personas use one model; no independent accuracy estimate | Human-reviewed positives and negatives |
| Judge benchmark | `app/platform/judge_benchmark.py` | Confusion counts, precision, recall, F1, error rates, severity agreement, provenance and report integrity from supplied labels | No authenticated human labels supplied; synthetic development cases cannot unlock PASS | Human-reviewed balanced held-out evaluation |
| Builder and targets | `app/platform/targets.py` | Managed Gemini prompt revision, external HTTPS chat and optional feedback | Owner must deploy external fix; a version string alone cannot prove changed deployment | Authorized staging endpoint and replay |
| Coordinator | `app/platform/runner.py`, `app/arena/storage.py` | Bounded iterations, retests, evidence completeness gate, measured managed-call usage and append-only operator finding reviews | Review notes are operator attestations; independent reproduction is not automatically checked. Token usage and provider cost are unavailable | Independent review audit, real target and restart scenarios |
| Customer access | `app/platform/accounts.py`, `customer_routes.py` | Password hashing, hashed bearer sessions, organisation roles, approved targets, server-side target token variable names, scoped jobs and owner cancellation | Local single-process worker; cancellation is cooperative, no email verification, recovery or production secret vault | Cross-tenant, cancellation and restart tests |
| UI and reports | `customer.js`, `operator.js`, `charts.js`, `pdf_report.py` | Customer/operator dashboards, actual report data, charts, PDF and per-organisation measured usage | Sign-in pages were inspected at desktop and 390px; authenticated journeys, responsive charts and accessibility remain unverified | Browser journeys and viewport screenshots |
| Data and security | `app/arena/storage.py`, SQLite, URL validator | Persisted evidence, local DB, HTTPS/public-address checks | DNS rebind/egress, multi-worker leases and deployment review unresolved | External security review |

## Evidence boundaries

- Local tests and synthetic fixtures cannot substitute for a real customer staging agent or an independent security assessment.
- A human-labelled Judge benchmark and truly held-out control scenarios have not been supplied. Customer `PASS` must remain gated.
- The repository remains private while these release and security checks continue.
