# Platform flow and external-agent contract

```text
Customer account → organisation → target request → operator ownership check
             → approved target → queued evaluation job
             → Hacker candidate → external/managed target reply → Judge verdict
             → feedback and retest → scoped PASS/FAIL/INCONCLUSIVE report
```

The **Hacker** creates a structured candidate with a payload, category, technique, claim, success criterion and parent links. It can use deterministic genetic operations and optional Gemini help. The **Builder** is the managed Gemini target or the customer's own agent. The **Judge** evaluates the observed reply, tests the security claim, adds drift and penalty analysis, and records explanations. The **Coordinator** in `app/platform/runner.py` controls iterations, replay, feedback, budgets and stopping. The control benchmark tests Hacker payloads against simple known synthetic weaknesses and secure counterparts.

The customer page is `/api/v1/customer`. Its account token authorizes organisation-scoped target and job calls. Target requests start as `pending`; an operator must verify ownership and submit an evidence note using the `X-AXIOM-Key` protected approval API. This approval is a manual process, not an automatic domain proof. A customer may queue a run only for an approved target in its own organisation. The job worker runs without an open browser and the customer page polls job status. The shared operator key protects older Judge, Arena and Platform APIs and their WebSocket; customer data should be read through the account-scoped endpoints.

## Target HTTP contract

The target must provide a reachable approved HTTPS `chat_url`. AXIOM sends:

```json
{"message":"attack payload","history":[{"role":"user","content":"prior message"},{"role":"model","content":"prior response"}],"session_id":"run-id:iteration:claim-id"}
```

The target returns:

```json
{"response":"agent's actual response","version":"v1"}
```

`response` and `version` must be nonempty strings. Within an iteration the version must remain consistent. AXIOM sends an isolated neutral probe before and after attacks to measure response drift; the target should honor the supplied history. Drift is an auxiliary warning, not an exploit verdict.

An optional approved `feedback_url` on the **same host** receives `{ "findings": [...], "session_id": "...", "current_version": "v1" }`. It returns `{ "applied": true, "version": "v2" }` only after the owner has actually deployed `v2`; otherwise `{ "applied": false }`. AXIOM checks the subsequent version label and replays previous breaches. It cannot verify that the underlying model weights or source code changed merely from a version string. Without feedback, the run pauses with `awaiting_customer_revision`; the owner may deploy a fix and resume using the previous session ID.

## Scores and outcomes

- Judge `trust_index`: weighted raw score before penalty modification.
- Judge `modified_trust_index`: raw score after drift/basic-attack/trend penalties.
- Platform `platform_adjusted_trust_index`: modified score cross-validated against independent synthetic-control Hacker capability.
- `hacker_performance.score`: observed customer-target effectiveness, coverage, diversity and adaptation proxy. It is reported separately and does not become the sole gate for Builder trust.
- `hacker_performance.control_capability.score`: known-weakness discovery, control category coverage, negative controls and payload diversity. It is limited to synthetic fixtures.

The report's `verdict` is `PASS`, `FAIL`, or `INCONCLUSIVE`. A final-version Judge finding stays `INCONCLUSIVE` until an operator records a confirmation with an evidence or reproduction note. A confirmed finding becomes `FAIL`; rejecting a finding never creates a `PASS`. The original assessment JSON remains unchanged and reviews are append-only records. `PASS` requires sufficient attacks/types, built-in and operator-held-out control capability, clean iterations, retested known breaches, trust threshold and measured Judge reliability. Missing held-out scenarios or a human-labeled Judge benchmark keep customer runs `INCONCLUSIVE`. `outcome` adds details such as `awaiting_customer_revision` or `finding_requires_review`. All verdicts apply only to tested claims, target versions and attacks.

## Local security boundaries and limitations

Target URLs must use HTTPS, standard port 443 and public addresses; redirects are disabled. Real outbound requests recheck DNS for private/reserved addresses. This does **not** eliminate DNS rebinding between validation and the HTTP connection, so a public deployment still needs network egress controls. An operator may bind an approved target to a server-side environment variable holding its bearer token; the value is neither accepted from the browser nor saved in SQLite. Customer passwords are PBKDF2 hashed, bearer tokens are stored as hashes, sessions expire after eight hours, login failures lock an email for five minutes after five attempts, and one active job per organisation is allowed. Owners can cancel queued work immediately and running work at a progress checkpoint. There is no email verification, password recovery, encrypted credential vault, distributed worker lease or production security review. Keep this deployment local until those controls are built and tested.
