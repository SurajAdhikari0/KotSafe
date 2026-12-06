# KotSafe shared project plan

## Collaboration setup — done

- [x] Add Aiteam CLI and shared memory in `docs/ai-collab/`.
- [x] Add root `AGENTS.md` instructions for assistants that can read the checkout.
- [x] Record the initial project map and handoff expectations.

## Next

- [ ] User identifies the current feature or bug and acceptance criteria.
- [ ] Assign one assistant to implement; use the other for review or a separate task.
- [ ] Record focused build/test results and hand off the checkpoint.

## 2026-11-15 19:05 IST | Antigravity | Task T009: Microsoft Defender-Grade Immediate Threat Detection & Remediation

### Objective
Upgrade KotSafe's real-time threat response and notification architecture to match Microsoft Defender:
1. In-notification 1-click remediation actions: `[ ⚡ Uninstall ]`, `[ 🛡️ Quarantine ]`, `[ 🚫 Block ]`.
2. Connect `ActionReceiver.java` to handle direct package uninstallation via Android system intent, direct quarantine via `QuarantineVaultManager`, and direct firewall blocking via `SecurityRulesDb`.
3. In-flight network alert integration in `ConnectionsRegister.java` when malicious IOCs or URLhaus indicators are blocked.
4. On-access download sentinel connection in `DownloadFolderWatcher.java` dispatching direct quarantine notifications.
5. Verify with `./gradlew testStandardDebugUnitTest` and assemble updated APKs.

## 2026-11-15 18:05 IST | Antigravity | Task T008: Expand Threat Intelligence Engine with Abuse.ch URLhaus & Exact URL Defense

### Objective
Enhance KotSafe threat intelligence across the Python intelligence engine and Android client to support full, exact URL threat detection, integrating Abuse.ch URLhaus live queries and eliminating the blind spot where malicious URLs on shared/benign hosting (GitHub, Firebase, Google Drive, Discord) were stripped to domains and missed.

### Implementation Steps
1. **Engine Provider (`kotsafe_intelligence/providers/urlhaus.py`)**:
   - Implement asynchronous URLhaus client querying `https://urlhaus-api.abuse.ch/v1/url/` (and `/host/` fallback).
   - In-memory bounded cache with TTL.
   - Extracts payload signatures (Android APK trojans, droppers), tags, threat types, and online status.
2. **Engine Endpoint & Observables (`server.py` & `service.py`)**:
   - Expose `/v1/lookup/url` in FastAPI server.
   - Add `url` observable support in `public_lookup` (`service.py`), utilizing `ObservableType.URL` and existing RFC-compliant normalization.
3. **Android Client Multi-Tier Scanner (`ThreatIntelApiClient.java` & `ThreatIntelManager.java`)**:
   - Retain full URL when `type` is `URL` rather than stripping to domain prematurely.
   - Tier 1: Query exact URL against KotSafe intelligence gateway.
   - Tier 2: If URL is unknown/clean, fallback to checking host domain.
4. **Testing & Verification**:
   - Unit tests in `test_intelligence.py` for URLhaus provider and `/v1/lookup/url` endpoint.
   - Unit tests in Android test suite (`./gradlew testStandardDebugUnitTest`).
   - Run full Python engine test suite (`pytest`).

## 2026-11-11 08:50 IST | Codex | KotSafe professional cleanup audit

Initial read-only audit across Android, desktop, website and Intelligence: establish canonical source ownership; retire alternate PHP authentication/mock-data fallback; trace and remove unreachable legacy admin component dependencies; keep AdminThreatIntel/AI/content currently imported by active routes; preserve admin.html redirect; generate deployment backend and admin from source rather than manually maintaining copies; remove workstation vendor symlink from release packaging; distinguish Chromium web desktop launcher from native Python desktop; clean only generated Android app/build, Gradle caches, frontend dist and desktop generated build outputs while preserving build scripts; move standalone Intelligence source from temporary dated workspace into a versioned repository after inventory. Neon PHP settings and Python persistence are separate and need explicit ownership. No removals authorized by this audit alone; review concrete patch before code changes under AGENTS.md.

## 2026-11-19 20:59 IST | Codex | T022 evidence-backed engineering implementation plan

Plan: docs/ai-collab/ENGINEERING_IMPLEMENTATION_PLAN_2026-11-19.md. Deep local source review found Bloom-hit enforcement, broad trusted-domain exceptions, Firestore ownership/pairing gaps, dashboard command schema mismatch, unverified-header CSRF bypass, disabled outbound TLS verification, optional desktop feed signature verification, missing local typed SDK modules, hard-coded engine readiness and deployment failure suppression. Phase 0 reconcile sources, then boundaries, accuracy, delivery, storage, operations and UX. Planning only; no application changes.

## 2026-11-19 21:15 IST | Antigravity | Task T023: Display Settings Customization for Homepage & Navigation

Create "Display" settings under SettingsActivity with customizable toggles for homepage posture pills, workbench quick tools, P2P card, and bottom navigation P2P tab. Layout must adapt responsively without empty gaps when items are hidden, scale bottom nav across 4 items when P2P is disabled, and remain 100% pixel-identical when all items are enabled.

## 2026-12-03 11:12 IST | Codex | T039 approved scope

Add a dedicated ChatGPT page under AI & Autonomous, searchable settings entry, 15 independent access categories, confirmed select-all of current categories and reset. Keep connection unavailable until real OAuth/MCP exists; store choices separately from in-app AI; no new network service, remote execution or deployment.

## 2026-12-03 11:24 IST | Codex | T040 approved implementation

Use official Python MCP SDK as an OAuth resource server with configured external authorization provider and pinned JWKS. Add durable per-owner device enrollment/permissions/command operations, Android foreground agent with encrypted credentials, per-action local access checks and local approval for mutations, bounded tools, security tests, deployment and pilot load-test instructions. Do not deploy. Existing local AI API collects broader context, so connector analysis must use an isolated bounded local summary rather than claim independent model inference.

## 2026-12-03 19:42 IST | Codex | T040 continuation: bounded exit measurements and recommendations

Continue the user-approved server/device scope. Add a fixed-endpoint, payload/time-bounded active-route probe through the existing SOCKS client, explicit local approval and per-device cooldown, per-account cached measurements and deterministic fresh-data ranking. Never silently switch routes, fetch arbitrary destinations, reuse fabricated speed fallbacks, or test live user networks during development. Run local ranking/protocol tests and limited Android compilation; keep deployment external.
