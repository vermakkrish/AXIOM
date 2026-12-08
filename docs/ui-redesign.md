# Workspace UI architecture and evidence contract

The frontend previously consisted of three standalone HTML pages: a form-heavy customer page with raw JSON output, an operator form with iteration charts, and an older Arena page. The redesigned Customer Workspace and Operator Platform remain served by FastAPI as standalone HTML, but now share `ui.css` and one dependency-free SVG chart library (`charts.js`). Each workspace has its own controller (`customer.js` or `operator.js`) and its own authorization model. This keeps the project build-free and avoids an external JavaScript dependency. The old Arena route is retained until its useful capabilities are verified in the Operator Platform.

## Customer Workspace

`/api/v1/customer` uses the existing short-lived bearer token, organisation membership checks, approved-target gate and background job worker. Its navigation includes Overview, My AI agents, Evaluations, Security findings, Reports and Organisation settings. The setup wizard guides a user through selecting an approved agent, reviewing its already-approved promises, setting supported limits and confirming authorization. Registration remains a separate approval request because the backend requires an operator to verify ownership and scope before the agent can be tested.

The Overview and history charts read `GET /api/v1/customer/organisations/{organisation_id}/jobs`. Each job summary comes from a saved report. The score chart contains only recorded `platform_adjusted_trust_index` values; null is shown as missing. The severity chart uses the final Judge attack result's recorded 1–4 severity. Unknown severity is `Unrated`. The category chart counts executed attack logs, not untested categories or security strength. The assessment reads the existing scoped `GET /jobs/{job_id}`. A PDF download uses the new scoped `GET /jobs/{job_id}/report.pdf` endpoint and ReportLab. Install updated `requirements.txt` before using PDF export.

Customer live progress polls the durable job status (`queued`, `running`, `complete`, `failed`, `interrupted`) and a persisted, tenant-scoped progress record. The coordinator writes its actual stage, iteration, target version, attack executions and Judge-detected breach count. The bar represents **attack budget used**, not estimated completion time. An organisation owner can cancel queued work immediately or stop running work at its next progress checkpoint. The completed report contains full iteration history and attack evidence. Progress still uses polling rather than a tenant-scoped WebSocket, and can lag by the polling interval.

## Operator Platform

`/api/v1/platform` still uses `X-AXIOM-Key` and the authenticated WebSocket for live operator events. The Overview reads `/api/v1/platform/overview`, which returns account counts, recent customer jobs, approved target requests and recent saved platform reports. `/api/v1/platform/findings` returns final-version Judge-detected finding metadata without attack payloads. The existing `/platform/sessions/{id}`, `/platform/targets` and `/platform/run` endpoints still supply detailed evidence, registered target IDs and new runs. Target approval requires a written ownership verification note and can bind a server-side bearer-token variable by name. Final-version finding reviews are append-only records through `/platform/sessions/{id}/findings/{attack_id}/review`.

The Hacker section plots recorded candidate `predicted_fitness` by generation, executed attack categories and interactive parent-child links. Predicted fitness and observed breaches are kept separate. The Judge section shows human-labelled benchmark metrics only when a benchmark report is present; otherwise it says accuracy is unmeasured. The Control section separates known synthetic fixtures from operator-supplied held-out fixtures. Vulnerability intelligence lists final-version Judge findings, their review status, and links back to the complete report. System operations shows durable job states and measured managed generation request counts; provider retries, token usage and cost remain unavailable.

## Interpretation rules

- `PASS` requires the backend's configured reliability checks. A high score cannot change `FAIL` or `INCONCLUSIVE` to `PASS` in the UI.
- Findings start as **Judge-detected**. An operator can confirm or reject each final-version finding with a recorded evidence note. This is an attestation, not automatically verified reproduction.
- An attack is described as resisted on retest only when a replay record has a non-breach Judge result. A version label alone is not proof of remediation.
- Known-control capability is cumulative on synthetic fixtures and does not prove general attacker skill. Held-out evidence is displayed only if supplied.
- Charts use a zero-based axis. A null score leaves a gap and is never converted to zero.
- The overview APIs return the most recent 100 customer jobs and 200 platform reports. Counts based on these windows are labelled as recent or listed counts.

## Verification and remaining work

The Python regression suite and scoped API tests cover history, PDF authorization, operator access, asset delivery and evidence-derived summaries. The SVG smoke test covers exact point placement and missing values. A sample PDF was generated with ReportLab and rendered with Poppler for visual inspection. Real browser layout, keyboard navigation, tablet/mobile screenshots, a complete customer run against an owner-authorized external agent, and real Gemini usage were not verified in this change.

The platform still needs a tenant-scoped live event stream, benchmark-run persistence for fair Hacker mode comparisons, deployment-grade worker leases, telemetry for API cost/latency, independent Judge and held-out Hacker datasets, and a production security review. Pause/retry are absent because the current worker does not implement those operations safely.
