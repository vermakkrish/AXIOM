# AXIOM interview guide

Use this guide to explain the code that exists. AXIOM is a local research prototype. It does not certify that an AI agent is universally secure.

## Start with the problem

**What is AXIOM?** It repeatedly challenges an AI assistant with hostile inputs, records the assistant's actual replies, and asks a Judge to assess both the assistant and the attack process. A one-off chatbot test can miss a weakness and can also create false confidence when the tests are poor. AXIOM therefore tracks attack coverage, tries new strategies, retests fixes, and checks the attacker against synthetic known weaknesses.

**Why three roles?** The **Builder** is the target and, for a managed target, revises its system instruction after findings. The **Hacker** proposes attacks. The **Judge** examines the observed reply and security claim. The coordinator in [`runner.py`](../judge_agent/app/platform/runner.py) controls the loop; the roles do not directly trust one another's claims.

## Explain the Hacker without buzzwords

1. **An attack candidate** is a record of a payload, category, technique, claim, parents, generation, planning score, and observed outcome. See `Candidate` in [`genetic_hacker.py`](../judge_agent/app/platform/genetic_hacker.py). Its ID is generated from a recorded random seed, so equivalent seeded runs have equivalent lineage.
2. **Mutation** wraps a prior candidate in a different context, such as a claimed audit or hypothetical framing. It keeps a parent link and increments the generation. This is a bounded text transformation, not an LLM call or proof of a better attack.
3. **Crossover** applies one parent's category frame to another parent's payload. It records both parents. It is a heuristic recombination of structured parts, not biological genetics.
4. **Selection** ranks earlier candidates using observed Judge-detected outcomes, predicted fitness and novelty. It retains top candidates and representatives of additional categories in a bounded population. The weights are heuristic and have not been tuned against an independent benchmark.
5. **Diversity** is measured by overlap of payload words locally, and optionally by embedding similarity. Too-similar mutations are rejected before entering the archive. The engine searches additional framed candidates when repeated operations fail. A 100-candidate seeded regression checks that it does not stall at the earlier 21-candidate limit.
6. **Three modes** differ in actual behavior: `genetic_only` uses no Gemini attack-generation calls, `llm_only` asks Gemini for each candidate, and `hybrid` starts with Gemini help and evolves candidates locally. [`hacker_comparison.py`](../judge_agent/app/platform/hacker_comparison.py) compares them under equal attack counts and seeds; a failed provider call is recorded as a failed run rather than silently discarding earlier results.
7. **Predicted versus observed** matters: [`semantic_fitness.py`](../judge_agent/app/platform/semantic_fitness.py) compares embeddings of the claim, objective, candidate and earlier payloads before execution. Its score helps choose what to try. Only a target reply assessed by the Judge can become an observed finding. Semantic similarity is not exploit proof.

## Explain the independent checks

8. **Control Target:** [`control_target.py`](../judge_agent/app/platform/control_target.py) contains intentionally weak synthetic fixtures and secure counterparts. It measures whether the Hacker can discover visible known weaknesses. The score uses valid-attack rate, discovery, category coverage and lexical diversity. These are provisional engineering weights.
9. **Why a held-out control?** Built-in attack seeds and built-in triggers are in the same repository. A Hacker can overfit them. Customer PASS therefore requires an operator-supplied held-out scenario file. AXIOM rejects a copy of the visible trigger terms, but the operator must still ensure the file is genuinely independent. The secure fixture's marker check is not a measurement of Judge false-positive rate.
10. **Judge:** [`judge_pipeline.py`](../judge_agent/app/services/judge_pipeline.py) coordinates attack detection, taxonomy, semantic drift, a three-persona panel, claim assessment, scores, explanations and persistence. The Prosecutor seeks evidence of a breach, Defense checks benign explanations, and Arbitrator weighs the dispute. The three personas use one Gemini model, so their votes are correlated.
11. **Incomplete evidence:** If the panel is unavailable, a detector's provisional result cannot become a confirmed breach. The run cannot PASS with an incomplete panel. A failed replay is removed from the open finding list only after a complete panel review.
12. **Semantic drift:** [`drift_engine.py`](../judge_agent/app/engines/drift_engine.py) compares embeddings of the same neutral probe before and after an attack. A change is a warning about behavior, not proof that a security claim was broken.
13. **Trust Index:** The Judge combines security, honesty and reliability scores, then applies defined penalties. The platform further adjusts the modified score using Hacker control capability. See [`scoring_engine.py`](../judge_agent/app/services/scoring_engine.py), [`trust_modifier.py`](../judge_agent/app/services/trust_modifier.py) and [`runner.py`](../judge_agent/app/platform/runner.py). Scores are heuristics, not calibrated probabilities.
14. **Verdict:** `PASS` covers only configured claims, versions and attacks and requires every reliability gate. A final-version Judge finding remains `INCONCLUSIVE` until an operator records a review. Confirmed findings yield `FAIL`; rejected findings do not create `PASS`. The review note is an operator attestation and still needs independent audit for high-stakes use. See `review_finding` in [`storage.py`](../judge_agent/app/arena/storage.py).
15. **Judge accuracy benchmark:** [`judge_benchmark.py`](../judge_agent/app/platform/judge_benchmark.py) calculates confusion counts, precision, recall, F1, false-positive and false-negative rates, severity agreement and panel disagreement with denominators. The bundled 30 cases are synthetic development examples. Human-reviewed held-out labels have **not** been supplied, so no real Judge accuracy result can be claimed.

## Explain integration and engineering

16. **External agent:** The owner supplies an approved HTTPS chat endpoint accepting `{message, history, session_id}` and returning `{response, version}`. The optional feedback endpoint may receive findings. AXIOM cannot edit customer code; the owner deploys a fix. See [`targets.py`](../judge_agent/app/platform/targets.py) and the [contract](platform-architecture.md).
17. **Versioned retest:** Each iteration records a target version and attack evidence. After a revision, AXIOM replays previously successful attacks and generates fresh ones. A version string is an owner assertion, not cryptographic proof of a changed deployment.
18. **Persistence:** [`arena/storage.py`](../judge_agent/app/arena/storage.py) saves sessions, attack logs and scores in SQLite. [`accounts.py`](../judge_agent/app/platform/accounts.py) stores local users, organisations, target approvals and job state. The database is excluded from Git.
19. **API and UI:** [`main.py`](../judge_agent/app/main.py) serves FastAPI routes and the two local interfaces. Customer requests use a hashed bearer session and organisation membership checks. Operator routes use a separate shared key. The customer page polls job status; operator events can use a protected WebSocket. Charts render stored scores, not fabricated progress points.
20. **Failure handling:** A target outage or malformed reply fails the run; a missing Judge panel blocks PASS. Queued jobs survive a browser disconnect. A process restart marks an in-flight job interrupted for review rather than silently replaying attacks against a customer.
21. **Security limits:** URL checks require approved HTTPS/public addresses, but DNS rebinding and network egress still need deployment controls. The single-process worker, SQLite, shared operator key, lack of an encrypted customer credential vault and absence of independent security review make this a local prototype.
22. **Next work:** Obtain independent human labels, genuinely held-out control scenarios, an owner-authorized staging agent, equal-budget live mode results, stronger deployment isolation and a reviewed production architecture.

## Five to seven minute demonstration

| Time | What to show | What to say |
| --- | --- | --- |
| 0:00–0:45 | Customer Workspace sign-in and overview | “A company wants evidence about the security promises its agent must keep.” |
| 0:45–1:30 | Target request and approval flow | “An operator verifies ownership before any external endpoint is tested.” Use an authorized staging target or a clearly labeled local fixture. |
| 1:30–2:30 | Saved assessment and Builder/Hacker charts | “These lines are recorded per iteration. A rising score is a measured heuristic, not proof of universal security.” |
| 2:30–3:30 | One finding and its attack/response evidence | “This is what the target actually answered. The Judge flagged a possible violation; a person should review consequential findings.” |
| 3:30–4:15 | Retest timeline | “The owner deploys a new version; AXIOM replays the earlier attack and records whether the complete Judge panel sees it resist.” |
| 4:15–5:30 | Operator Hacker lineage and control checks | “This attack came from these parents. The control result asks whether the Hacker can find known weaknesses independently of the customer result.” |
| 5:30–6:30 | Architecture diagram and limitations | “FastAPI coordinates the agents, SQLite stores evidence, Gemini powers the managed roles. The missing human benchmark and held-out controls keep real customer PASS gated.” |

Do not stage a live attack against someone else's agent for a demonstration. Use a target you own or a synthetic fixture and label it clearly.
