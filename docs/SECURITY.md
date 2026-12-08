# AXIOM security boundary — 8 December 2026

AXIOM is a local research prototype. It is not approved for unrestricted public deployment or security certification. Test only targets whose owner has authorised the exact scope.

## Controls implemented and locally tested

- Customer passwords use salted PBKDF2 hashes. Bearer session tokens are stored only as hashes, expire after eight hours, and can be revoked by logout. Login attempts have an email-based temporary lockout.
- Customer targets and jobs are scoped by organisation membership; only owners can register targets, queue jobs, or cancel them. One active job and a configurable rolling daily job count limit apply per organisation. These are request limits, not a monetary API spending cap. Cross-tenant API attempts have regression tests. Operator APIs and their WebSocket require a configured operator key.
- External target URLs require HTTPS on port 443 and reject literal private, loopback, link-local and reserved addresses. DNS is checked before each real request, redirects are disabled, and environment proxy settings are ignored. Approval requires a human ownership evidence note. These checks still have a DNS rebinding window at connection time.
- An optional target bearer credential is read from a server-side environment variable. Approval stores only the variable name; browser forms, target listings and SQLite target rows do not contain the secret value.
- Provider error text and raw model output are no longer copied into customer job errors or routine diagnostic log fields. The saved session error uses an exception class only. This is a narrow regression protection, not a complete secret-redaction system for attack evidence.
- Submitted attack and response text is shown as text in the customer and operator JavaScript controllers; they do not use `innerHTML`. PDF paragraphs escape markup. PDF and JSON reports intentionally contain target interaction evidence and must be treated as sensitive.
- Final-version Judge findings require a separate operator confirmation before the effective verdict becomes `FAIL`. Review decisions and notes are append-only; the original session JSON stays intact. A review note is an operator attestation, not a cryptographically proven reproduction.
- `.gitignore` excludes local environment files, databases, caches, logs, credential files and build output. `.env.example` contains placeholders. GitHub Actions runs tests, a dependency advisory scan and committed-file secret scanning with read-only repository permissions.

## Open security work before any public service

1. Put the evaluator behind authenticated HTTPS and a network egress proxy or firewall that blocks private networks and cloud metadata addresses at connection time. DNS validation alone cannot prevent rebinding.
2. Replace the shared operator key with per-operator accounts, role separation, audit review and a managed secret store. Add stronger account recovery, registration abuse controls and session administration.
3. Replace the single-process SQLite worker with a leased durable queue and deployment database. Test concurrent workers, cancellation, restart and backups under load.
4. Add a documented data retention and deletion policy, encryption and access review for stored attack transcripts. A customer target might accidentally disclose sensitive information into evidence.
5. Independently assess authentication, authorization, SSRF, prompt injection, output handling, logging, deployment configuration and dependency supply chain. Automated tests are not a penetration test.
6. Obtain a human-reviewed Judge dataset and independent held-out Hacker controls. Neither the three Gemini personas nor the built-in synthetic fixtures establish independent accuracy.

## Secret response

If a real credential is found in a commit or saved report, stop using it and rotate it with the provider or target owner. Removing a file from the latest commit does not remove it from Git history. Do not force-push rewritten shared history without assessing collaborators and obtaining explicit approval.
