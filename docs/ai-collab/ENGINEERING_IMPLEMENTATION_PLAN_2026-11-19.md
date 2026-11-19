# KotSafe engineering implementation plan

19 November 2026 · T022 · Planning only

## Decision

Fix proven trust-boundary, detection-accuracy and integration defects before adding infrastructure or new AI features. Retain working Firebase authentication, signed Android intelligence, PostgreSQL storage, Laravel controls and P2P transport. Implement the backlog in small reviewable changes, with acceptance evidence per change. No production deployment or application changes were performed for this plan.

## Reviewed baseline

- Android: `/home/kali/Documents/KotSafe`, commit `9578475d`. Read shared project state, current task history, Firestore rules, CloudSyncManager, antivirus/download/blocklist paths, signed intelligence verifier/store/worker, and CI workflow.
- Website deployment checkout: `/home/kali/Documents/kotsafe-website/kotsafe-site`, commit `6773571`. Read API/bootstrap routing, authentication/admin/CSRF/header middleware, dashboard command writer, SafeHttpClient, payment code, session config, deployment bootstrap/build and test inventory.
- Alternate backend: `/home/kali/Documents/kotsafe-website/backend`. CSRF middleware is byte-identical to deployment copy; this does not establish full-tree equivalence. Determine authoritative build source before implementation.
- Intelligence: `/home/kali/Documents/kotsafe-intelligence`, commit `9dd1e32`. Read current service, configuration, database/models, routes, dependency manifest and tests. This checkout exposes a small FastAPI API and 12 tests. Earlier notes about a much larger SDK/forensic engine cannot be assumed to describe this checkout.
- Desktop: `/home/kali/Documents/kotsafe-desktop`, commit `3ac42ac`. Read optional intelligence bridge, legacy delta ingestion, Linux containment and selected tests.
- Initial application working trees were clean. Shared task/log documentation changes belong to this planning task.
- Not inspected live: Oracle service source, systemd/container configuration, deployed Firestore rules, Hostinger release, Neon schema/quotas, production secrets/headers, payment settlement. Android TV/extension internals were not deeply reviewed; include them in protocol compatibility gates before shared API changes.

## Evidence-backed findings

**F01 — Android probabilistic hits become malware verdicts (high).**
`AntivirusScanEngine.java:569` and `:1732` use `mightContain()` as sufficient evidence for MALICIOUS. The first path persists a hash block. `DownloadFolderWatcher.java:175` calls a Bloom hit “Known Malicious”; `SecurityBlocklistManager.java:1010` returns blocked for a Bloom hit. A probabilistic prefilter cannot be a confirmed identity match. This directly conflicts with the goal of reducing false positives.

**F02 — Broad trusted-domain exceptions (high, exact effects require tests).**
`SecurityBlocklistManager.java:193` trusts whole roots/subdomains including shared hosting domains; callers at approximately 1044, 1089 and 1118 suppress rule operations for trusted names. Protecting essential connectivity is useful, but shared hosting must not grant universal trust to arbitrary content. Preserve exact necessary service endpoints without bypassing verified malicious URLs or explicit user intent.

**F03 — Firestore global device ownership can be reassigned (high, deployed rules unknown).**
`firestore.rules`, global `/devices/{deviceId}` update checks only the incoming ownerUid. It does not require the existing owner to match. An authenticated user able to address a document could attempt to overwrite ownership. Prove with two emulator users and reject cross-owner updates.

**F04 — Broad P2P discovery/pairing access (high, protocol impact unverified).**
The rules allow every authenticated user to read all `p2p_nodes` and read/write `pairings`. Android's newer same-account discovery uses a private users/devices path, but that does not tighten these legacy collections. Global node publication includes public IP and telemetry; private pairingBundle is stored under the user device path. Do not claim the bundle is globally exposed without evidence. Map actual legacy consumers before restricting them.

**F05 — Dashboard command schema mismatch (confirmed integration defect).**
`assets/dashboard.js:91` sends command/status/timestamp. Firestore command creation requires issuedAt and expiresAt; Android receiver also expires missing-expiry commands. The previous isolated dashboard fixture did not enforce Firestore rules and therefore missed this issue. Fix the producer and test against the real rules emulator.

**F06 — Remote-action completion and replay semantics incomplete.**
`CloudSyncManager.java:735–779` checks expiry and uses an in-memory running set; it marks EXECUTED immediately after starting a scan. That proves dispatch, not completed scan. Current owner-based rules allow the owner to write terminal statuses, so they are not independent device attestation. Define acknowledged/started/completed separately and persistent deduplication; do not market client-owned status as tamper-proof audit evidence.

**F07 — CSRF bypass on unverified header (high, route exploit not yet demonstrated).**
`ValidateCsrfTokenWithBearer.php` skips on bearer token OR any Authorization header. Firebase middleware verifies JWT-shaped bearer tokens, but this does not validate arbitrary headers or all token kinds. Test the full session/token middleware stack with CSRF explicitly enabled; default framework tests may bypass CSRF.

**F08 — TLS verification disabled in outbound URL fetch (high).**
`SafeHttpClient.php` rewrites HTTPS hostnames to IPs and sets `verify => false`. Its redirect/private-IP checks are useful, but certificate authentication is lost. Pin the validated connection address while preserving original hostname/SNI and certificate verification. Validate allowed schemes/ports, all resolved addresses, redirects and bounded response sizes.

**F09 — Desktop legacy delta signature check optional (high).**
`src/core/threat_feed.py` verifies only when KOTSAFE_THREAT_PUBLIC_KEY_BASE64 exists. Missing trust configuration currently allows unsigned interpretation. This is distinct from the stronger optional typed bridge and must fail closed for enforcement data.

**F10 — Desktop optional bridge depends on absent local modules.**
`intelligence_bridge.py` imports kotsafe_intelligence.sdk, endpoint and rules; those modules were not found in the inspected current intelligence tree or focused Documents search. Bridge unit tests mock the client/cache and do not instantiate the configured SDK. Identify the actual installed/deployed package before replacing or reimplementing it.

**F11 — Python health/configuration claims are not operational checks.**
`config.py` hard-codes signing_configured=True and mode=staging; `/v1/health` returns status ok without checking the database or publisher. Its test asserts the hard-coded value. Separate liveness, database readiness and publisher status; derive capabilities from verified configuration.

**F12 — Database evolution and capacity need formalisation.**
`database.py` uses metadata.create_all, not versioned migrations, and configures 5 pooled connections plus 10 overflow per process. Existing indexes cover type/value/source/expiry and active+expiry. Do not duplicate them blindly. Expiry purging alone cannot guarantee a free-tier storage quota: growth also depends on imports/audit/indexes. Measure actual Neon limits, worker count and query patterns first.

**F13 — Deployment can report success after dependency failure.**
Website package.json build suppresses composer failure with `|| true`. Backend public/index.php copies backup environment/vendor content during web requests. Replace with a fail-closed, validated release pipeline and stable secret location; preserve original keys and retain rollback artifacts. Do not delete old backend trees until consumers and deploy paths are known.

**F14 — Logging and headers need hardening.**
Bootstrap logs full URLs, exception messages and trace excerpts. SecurityHeaders accepts arbitrary request IDs and permits unsafe-inline/unsafe-eval. Laravel header coverage does not establish static Hostinger HTML header coverage. Sanitise logs, bound correlation IDs and stage CSP with actual Firebase/OAuth integrations. Verify 429 Retry-After propagation.

**F15 — Existing controls should be retained, not rebuilt.**
Android signed verifier checks signature, expiry and version; cache checks rollback. Admin middleware verifies active admin status, supports MFA/confirmation and writes audit records. Payment fulfillment uses a transaction/row lock. Session config defaults to HttpOnly, SameSite=Lax and Secure in production. Routes have several explicit throttles. Android CI and Dependabot exist. Each still requires targeted regression/deployment verification; none is a blanket security certification.

## Implementation sequence

### Phase 0 — Establish one reproducible release baseline

Owner: backend/release engineering. Depends on: none. Size: small to medium.

- Inventory authoritative website source, packaged admin, Android/desktop/TV releases, installed Python package and Oracle publisher entry points. Record commit/package hashes without secrets.
- Reconcile the current small Python checkout with the earlier engine/SDK and actual Oracle installation. Recover authoritative source from version control or an authorised read-only server inventory; do not overwrite the live service from this checkout.
- Create isolated test users, Firestore emulator, disposable SQLite/PostgreSQL databases, and a dedicated network namespace/test phone for disruptive enforcement tests.
- Preserve current P2P routes, firewall and resource limits. Measure uptime/resource baseline before later deployment work.

Acceptance: a release map identifies each artifact's source, protocol version, deploy target and rollback artifact. No unexplained SDK imports remain. Gate: this must precede engine deployment or backend-tree deletion.

### Phase 1 — Close account and transport boundaries

Owner: backend + Firebase. Depends on Phase 0. Findings: F03, F04, F07, F08, F14.

- Split create/update Firestore predicates. Require immutable existing device ownership, whitelist editable fields, protect role/tier/access state and service-authored audit data.
- Scope node discovery by owner or explicit sharing policy. Replace unrestricted legacy pairing writes with short-lived participant-bound invitations; retain deliberate cross-account sharing with host consent. Validate session participant immutability and expiry.
- Correct CSRF bypass using verified stateless authentication. Keep browser-cookie writes CSRF protected. Test valid/invalid Firebase, Sanctum and cookie combinations including identity confusion.
- Restore certificate verification in SafeHttpClient without reopening DNS rebinding. Validate IPv4/IPv6, credentials in URL, ports, redirects, body limits, timeouts and private/cloud metadata destinations.
- Redact logs, validate request IDs, verify reset/OTP/token revocation and admin MFA recovery. Replace path-substring diagnostic exemptions with explicit route policies where necessary; diagnostics must not silently publish or change settings.

Acceptance: two-user/emulator attack tests deny ownership takeover and unauthorised pairing; forged auth headers do not bypass session CSRF; invalid certificates fail; redirects/rebinding to private ranges fail; secrets do not appear in captured logs. Rollout: compatibility-test private P2P invitation protocol before deploying restrictive rules; never solve breakage with broad allow rules.

### Phase 2 — Restore accurate antivirus/firewall decisions

Owner: Android security. Depends on baseline; can be developed alongside Phase 1 in a separate change. Findings: F01, F02.

- Introduce a single verdict contract: confirmed malicious, suspicious, no known match and unavailable. Attach source, evidence type, freshness and rule version.
- Use Bloom only as a prefilter. Confirm against an exact signed local set or authenticated exact lookup before blocking/quarantining. Offline unconfirmed hits remain uncertain.
- Apply the same policy to full scans, download watcher, fast block checks and persistent rules. Test source allowlisting, expiry and removal consistently.
- Narrow broad trusted-domain exceptions to required service endpoints and documented purposes. Keep content/URL matches separate from infrastructure exceptions.
- Reconcile legacy Bloom-derived blocks by recorded provenance. Remove/review only unconfirmed auto-generated rules; preserve user rules and independently confirmed threats. Provide a preview/count and rollback backup before migration.
- Deduplicate alerts by incident/evidence/state; do not suppress materially new evidence. Packer/entropy/heuristic signals alone must not imply confirmed malware.

Acceptance: force a Bloom collision for a clean hash and prove no malicious verdict, persisted block or quarantine; exact known test hash still matches. Test malicious fixture on a shared-hosting subdomain without blanket-blocking its provider. Measure false positives on a fixed clean corpus and detection on safe known fixtures, reporting corpus size and confidence rather than “zero false positives.” No real malware on personal phones.

### Phase 3 — Make commands and intelligence updates reliable

Owner: Android/web/desktop. Depends on Phases 0–2 schema decisions. Findings: F05, F06, F09, F10.

- Publish one command schema used by dashboard and apps: stable command ID, target, allowed action, server-issued timestamp, short expiry and authenticated issuer. Use matching Firestore rules.
- Model queued, accepted/started, succeeded, failed and expired states. Report scan completion only from its completion callback. Persist deduplication across process death; retry status delivery without repeating destructive actions.
- Make every enforcement feed require pinned trust keys, audience/tenant binding where supported, freshness and rollback protection. Key rotation uses overlapping trusted keys and a tested retirement path.
- Restore/configure the typed SDK from the authoritative release; add a real configured-bridge integration test. Do not leave “opt-in off” as the only tested path.
- Ensure bounded retries with jitter, network-aware scheduling, cancellation and truthful last-success/stale/error labels. Keep P2P independently operable during intelligence outages.

Acceptance: real Firestore emulator accepts valid dashboard scans and rejects missing/expired fields; offline delivery and reboot do not repeat commands; scan progress corresponds to actual work. Desktop/Android reject missing key, altered payload, expired/replayed snapshot and wrong audience; last-good cache survives interrupted download without being presented as fresh indefinitely.

### Phase 4 — Make Python intelligence and storage production-ready

Owner: intelligence/backend. Depends on Phase 0 authoritative source reconciliation. Findings: F11, F12.

- Add database-backed readiness with short timeout; separate publisher last success/failure/count and empty-feed success. Derive signing status from usable key configuration without exposing keys.
- Introduce versioned migrations with an adoption baseline for existing tables. Never rebuild existing production tables with create_all/migrate:fresh.
- Set pool budgets from actual deployment workers and verified Neon limits; bound wait times and imports, paginate large lists, add query-driven compound indexes only after EXPLAIN.
- Bound request size/record count/upstream payloads; enforce source licence policy, review status, source pause, expiry and withdrawal at publication.
- Separate liveness, readiness and provider degradation. Use graceful shutdown and durable jobs/checkpoints for long ingest/publish tasks; no unnecessary new broker.
- Establish encrypted backups, restore drills, retention and storage/traffic budgets. Agree RPO/RTO based on measured restore results; do not promise free-tier capacity from purging alone.

Acceptance: database outage makes readiness fail but health remains diagnosable; successful empty publication differs from failed publication; source pause/withdrawal propagates to clients. Upgrade existing disposable PostgreSQL schema without losing data; restore to an isolated database and verify counts, provenance and publication versions. No production indicators/signing keys changed during tests.

### Phase 5 — Deployment, operations and security regression gates

Owner: release engineering. Depends on previous tested fixes. Findings: F13–F15.

- Fail builds on dependency errors. Build/vendor assets before serving; do not repair dependencies/secrets inside request handling. Introduce validated release promotion and rollback while preserving APP_KEY and signing keys.
- Pin Python application dependencies reproducibly; retain lockfiles elsewhere. Scan Gradle/npm/Composer/Python dependencies and verify signatures/checksums of shipped artifacts. Findings need exploitability triage, not blind upgrades.
- Extend CI beyond Android: backend, admin/web contracts, Firestore rules, intelligence and headless desktop tests. Required gates include negative authorization, feed authenticity, false-positive regressions and command schema compatibility.
- Verify public static/admin/API headers, TLS, cache privacy, OAuth redirects, cookie flags and CSP report-only results before enforcement.
- Keep separate P2P/intelligence/VM resource reporting, persistent monthly traffic, bounded peak window and state-change/recovery alerts. Mark Oracle/Neon allowances unverified until account evidence exists.
- Validate payment/webhook signature, replay and concurrent fulfillment against sandbox fixtures; retain existing transaction locking.

Acceptance: broken dependencies cannot promote a release; rollback restores a known compatible application; alerts fire once per transition; no P2P interruption in the agreed observation window; all deployed protocol consumers pass smoke checks. A successful unit suite alone is insufficient.

### Phase 6 — Performance and ordinary-user experience

Owner: clients/UI. Depends on stable semantics in Phases 2–3.

- Profile cold/warm/incremental scans, database queries, memory and battery on a fixed device/corpus. Avoid rehashing unchanged content using identity/size/mtime plus appropriate invalidation; do not trust metadata for adversarial integrity claims.
- Implement bounded scan concurrency, cancel/resume, understandable progress and notification grouping.
- Use plain-language status for protection/update/scan/account states; remove fixed “safe,” “grade A,” “online” or “protected” defaults unless supported by measurements.
- Validate keyboard/screen-reader support, contrast, reduced motion and mobile layouts. Test first-use, guest, sign-in, expired session and disabled permission flows.
- Verify consent and data minimisation for telemetry, hashes and investigations; implement retention/export/delete across all stores. Legal applicability/compliance requires separate review.

Acceptance: publish measured baselines and an agreed improvement target before performance changes; no regression in detection fixtures, P2P availability or battery budget. Accessibility and real-device user journeys pass.

## Mapping the 107-item checklist to work

- 1, 22–25, 45–47, 55–57: Phases 0/5. Load balancing, gateways, Docker, replicas and horizontal scaling are conditional; current need is reproducible deployment, not more services.
- 2–9, 27–34, 39–40, 81–101: Phase 1 with Phases 3/5 token/feed/deployment tests. MFA exists; verify and strengthen it before adding passkeys/magic links/SSO options.
- 10, 58–66, 79–80, 107: test gates in every phase, then authorised staging penetration and bounded load tests. Never attack live personal accounts or P2P traffic to “test security.”
- 11–13, 35–38, 43–44, 67–69, 73, 103–106: Phases 3/4/5. Use established password hashing and cryptography; no custom encryption designs.
- 14–21, 26, 41–42, 48–54, 70–72, 102: Phases 3–5. Start with existing retries/jobs/monitoring; add a broker/circuit breaker/tracing only where failure evidence warrants it.
- 74–78: Phase 6 plus privacy/release gates throughout. Technical debt is tracked as specific defects, not a rewrite mandate.

## Verification performed for this plan

- Intelligence: `python3 -m pytest tests/test_intelligence.py -q` — 12 passed; 47 deprecation warnings. Tests use temporary SQLite and a generated test service token, not Neon. Existing health test confirms a constant, not live readiness.
- Desktop bridge: `python3 -m pytest tests/test_intelligence_bridge.py -q` — 2 passed; mocks verify opt-in behaviour but not actual configured SDK imports.
- Combined desktop bridge/status/OAuth suite — aborted during Qt initialisation, exit 134. Offscreen retry exited 1 without test output. No combined pass claimed; stabilise headless runner before accepting its results.
- Backend and Android full suites were not rerun for this planning task. No production penetration test, migration, backup restore, deployment or physical-device test was performed.

## First implementation batch

1. F05 command-schema repair with Firestore emulator coverage, alongside F03 ownership regression tests.
2. F01 exact-confirmation gate for Bloom hits and migration preview for previously generated rules.
3. F08 verified TLS URL fetching and F07 authenticated CSRF separation.
4. F09 fail-closed desktop feed verification.

These can be separate small PRs after baseline ownership/source mapping. Do not release a stricter protocol or ruleset before compatible clients are ready. Review and approve implementation separately from this planning document. Do not use historical test counts or notes as evidence that these fixes already exist.
