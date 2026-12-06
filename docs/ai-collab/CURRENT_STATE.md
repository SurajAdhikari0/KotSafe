# Current State
## Update — 3 December 2026, Codex T040: Oracle packaged-wheel checks and Android builds verified; live identity/ingress pending

- User resumed MCP work after confirming Oracle SSH. Continued existing T040 implementation/validation authorization; its explicit no-deployment scope remains. No persistent service, DNS/tunnel route, commit/push or device command was activated.
- Fixed an actual deployment conflict: Oracle already listens on 127.0.0.1:8787. MCP now defaults to loopback 8797, configurable by KOTSAFE_MCP_PORT. Added redacted operator-only kotsafe-mcp-check (public keys, non-example values, optional port/public OAuth discovery/PKCE/key overlap checks), a systemd startup preflight, retention prune service/timer and an Oracle installation/rollback runbook.
- Clean dependency install found python-dotenv 1.2.1 incompatible with pydantic-settings 2.16.1; corrected to 1.2.2. Advisory scan flagged cryptography 49.0.0; tested pin is now 50.0.2 with project floor >=50.0.2. Generated requirements.lock with hashes. Final scan: 29 runtime packages, zero known vulnerability records; not a vulnerability-free guarantee.
- Verified clean local Python 3.14: 92 tests, pip check and real official-client loopback HTTP/device-result/live-revocation test pass. Installed the built wheel and 29 hash-locked runtime wheels offline in a temporary Oracle Python 3.12.3 venv: 92 tests pass in 24.29s, peak test-process RSS 81,192 KiB. Synthetic identities/mock provider HTTP only; no TLS/IdP/ChatGPT/device/exit-node check or fleet/systemd resource-limit claim. Temporary Oracle validation directory removed; cloudflared/Intelligence/bridge/docker remained active and existing 8787 listener preserved.
- Standard and Full-Power targeted ChatGpt* unit tests and APK assembly both succeed (14 tests per edition, zero failures/errors). This supersedes the old Gradle sandbox blocker. Default connector URL remains blank. adb devices was empty; no APK installation or hardware firewall/VPN check.
- Reviewable offline CPython 3.12 Linux x86_64 pilot package: services/chatgpt-mcp/dist/kotsafe-mcp-oracle-pilot-20261203.tar.gz (ignored build artifact, app wheel + 29 wheels + source/tests/deploy/runbook/audit + SHA256SUMS). Archive SHA256: 65ec744001057f53a1baad6e59cd17de2c61507dddd7ddac75822d74416a60a3.
- Live prerequisites remain: approved MCP hostname (mcp.kotsafe.com did not resolve), compatible OAuth provider (auth.kotsafe.com OIDC discovery returned 404), public key refresh, verified OAuth-sub/Firebase-UID link, actual ChatGPT installation and Android enrollment/enforcement. Optional Cloudflare measurement configuration remains unavailable unless separately provisioned. User was asked for hostname/provider; no answer during validation. T039/T040 stay in progress. See services/chatgpt-mcp/deploy/ORACLE_PILOT.md. All unrelated edits preserved.

## Update — 3 December 2026, Codex T040 continuation: bounded active-exit measurements and measured-node ranking

- Continued the existing user-approved MCP/device integration task. Added Android `ChatGptExitNodeProbe`, `ChatGptExitNodeRanker`, `ChatGptProbeIO`, and read-only `ChatGptSavedNodes`; updated device dispatch/session cleanup and server tool/schema/action handling. Existing gateway getter migration/route-switch side effects are avoided, and existing speedtest fallback values are not used.
- `probe_exit_nodes` now measures only the selected eligible saved SOCKS exit with explicit local approval: 5 zero-payload HTTPS requests + 64KiB download/64KiB upload, bounded response bodies, 30-second measurement deadline, permission/account/route checks, per-device minute admission and local cooldown. Measurements are HTTPS timings and small-payload goodput including setup; they are not maximum link capacity or ICMP packet loss. No route switching/fallback or live probe was performed during development.
- Added optional fixed Cloudflare provider client and authenticated private `/agent/probe-token`. Configure provider account API credentials only on the VPS. Each owned RUNNING probe can request one 10-minute provider token capped at 131072 bytes and restricted to the observed global exit IP. Secret account credentials/issued tokens do not enter MCP results or persistent command data. Daily pilot caps: 20 issuance attempts/owner and 1000 globally. Missing configuration/provider errors fail closed.
- `recommend_exit_node` ranks only current-account, currently permitted saved-node samples no older than 300 seconds, with declared gaming/download score policies and raw evidence. Stale/future/missing/nonfinite/insufficient/removed/policy-ineligible samples are excluded. Single-candidate and insufficient-evidence outcomes are explicit; cached metadata is removed on device disconnect. No automatic node selection/hosting or model inference was added.
- **Verified:** Python **65/65** security/protocol/provider tests pass (provider calls mocked); standalone JUnit **10/10** ranker/bounded-reader tests pass; limited javac check of **13** production classes passes with cached dependencies and temporary R/BuildConfig. Syntax/compileall and whitespace checks pass. No new speed/load claim for VPS. Prior 400-request synthetic test remains a local-only baseline.
- **Not verified:** Full Gradle/APK (known sandbox wildcard-IP startup blocker), actual Android foreground/approval/network behavior, Cloudflare provisioning, external identity/domain/TLS, real ChatGPT connection, dependency advisory audit or VPS deployment. All original unrelated dirty edits preserved. See `services/chatgpt-mcp/README.md` for current supported tools and configuration. T040 remains in progress for live integration/release checks.

## Update — 3 December 2026, Codex T040: MCP server and Android bridge implemented locally; deployment/runtime checks pending

- User approved MCP server + device integration after scope review. New implementation: `services/chatgpt-mcp/` (Python package, 48 tests, operator CLI, tested-version constraints, systemd/HTTPS templates, synthetic load script, detailed README). No VPS deployment, commit or external messages.
- OAuth resource server uses official MCP SDK 1.30.0 with pinned public RSA verification keys, exact issuer/audience/client and live local revocation. It requires an externally configured compatible OAuth authorization provider; no new password/login issuer or self-service consent portal was built.
- Device enrollment additionally verifies the existing Firebase ID token and matches the signed UID to the explicit operator-linked OAuth subject. Five-minute codes are single-use; device tokens are hashed, expire in 30 days and can be revoked. Account rebinding revokes previous devices. No client-supplied UID is trusted.
- Android: new `ChatGptDeviceSession`, `ChatGptDeviceAgent`, `ChatGptAgentService`; updated settings page/strings, build URL configuration, manifest, MainActivity resume/pause and KotSafeUserManager sign-out hooks. KeyStore-protected credentials, visible foreground link, 30-second outbound polling, local permission rechecks, device-local approval for mutations, bounded journal and result uploads. Default connector URL is blank and creates no connection.
- Supported adapters: status, aggregate capture counters, isolated on-device rules analysis, latest scan counters, safe diagnostics, saved node metadata, engine firewall state, VPN capture state and quick scan completion. `probe_exit_nodes` has a server contract but no bounded Android adapter and fails unsupported. Model inference, active speed ranking/routing/hosting, arbitrary rule editing, raw capture/export, DNS/remediation/quarantine control remain unimplemented; permission selections never imply implementation. Actual firewall packet enforcement and VPN egress require hardware checks.
- Verification: Python **48/48** security/protocol tests pass; real official SDK ASGI roundtrip. Local synthetic load **400/400** requests, 20 users/concurrency 8, **213.7 req/s**, **85.8 MiB** peak RSS (not VPS/TLS/relay capacity). AAPT2 compile + XML/manifest parsing and limited javac compilation of **9** changed production classes pass using cached dependencies and temporary R/BuildConfig; Python compileall and diff whitespace checks pass.
- Full Android Gradle tests/build blocked before compilation by sandbox wildcard-IP initialization. No APK generated/installed, public dependency audit, live OAuth provider, ChatGPT installation or VPS tests performed. Keep T039/T040 in progress for those runtime/integration checks. Preserve all unrelated dirty Android/security changes.
- Next: follow `services/chatgpt-mcp/README.md`; configure reviewed domain/TLS, OAuth provider/public keys, Firebase project/public keys and verified subject-to-UID mapping; rotate trusted keys on provider cache schedule; build Android with CHATGPT_CONNECTOR_URL, run device tests, then test ChatGPT against staging. Deployment needs explicit authorization.

## Update — 3 December 2026, Codex T039: ChatGPT settings and local access choices implemented; runtime validation pending

- User explicitly approved the proposed Android settings scope. Added **AI & Autonomous → Connect with ChatGPT**, a dedicated connection/setup page, and settings-search navigation.
- Added 15 saved access categories (status, traffic, local AI, reports, diagnostics, firewall, VPN, exit nodes, scans, threat intelligence, DNS, app policies, capture tools, automation, quarantine), all off initially. Confirmed select-all writes only known categories; individual opt-out and reset supported.
- Choices use `ChatGptAccessSettings` in a dedicated private preferences file. They do not authorize remote access, alter the in-app AI configuration, or change protections. No OAuth/MCP service exists in this task; connection remains Not connected, setup explains availability, and Disconnect remains disabled. No fake endpoint or success state.
- Changed app files: `activities/prefs/SettingsActivity.java`, `activities/prefs/SettingsSearchDialog.java`, `res/xml/pref_ai_autonomous.xml`; new `ai/ChatGptAccessSettings.java`, `fragments/prefs/ChatGptSettingsFragment.java`, `res/xml/pref_chatgpt.xml`, `res/values/strings_chatgpt.xml`, and `test/.../ai/ChatGptAccessSettingsTest.java`.
- Verified XML/reference/category/navigation checks, AAPT2 compilation of 3 resources, limited javac compilation of 4 changed production classes against cached dependencies/temporary R symbols, and `git diff --check`. Full Gradle build and 4 new Robolectric tests blocked before compilation by wildcard-IP initialization in sandbox. No APK build/install/deployment performed.
- Next: run targeted Robolectric tests and assembleStandardDebug in a functioning Gradle environment, then inspect settings on a device. Real per-user OAuth/MCP and authenticated command enforcement are future work. Existing unrelated T035–T038 changes preserved.

## Update — 3 December 2026, Antigravity (In-App AI Assistant Updated for All Phase 1–3, High-Risk Mode, Direct-IP & Roaming Features `T038` — Built Locally)

- Updated KotSafe's in-app AI knowledge base and offline assistant in [KotSafe](file:///home/kali/Documents/KotSafe) so both instant offline guidance and Cloud/Local LLMs answer accurately about all newly built features:
  - **[OfflineKnowledgeEngine.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/ai/OfflineKnowledgeEngine.java):**
    - Added dedicated instant-eligible intents (`getTravelHighRiskModeGuide`, `getDirectIpBlockingGuide`, `getRoamingAndFailoverGuide`) with live state readouts (`TravelSecurityProfile.isEnabled`, `Prefs.blockDirectIp`, `Prefs.blockNewApps`, `KILL_SWITCH`, `DeviceSecurityEngine.evaluate`, and visible `GatewayTelemetry.getExitNodeIp()`).
    - Bypassed natural-language `block ... ip` rule-builder false positives on explanatory queries (`what is block direct-ip`, `what happens ...`).
    - Updated `getMercenarySpywareGuide`, `generateDeviceSecurityAudit`, and `getMasterCapabilitiesGuide` with Phase 1–3 JA4 signatures/drift, cloud delta `ja4_added` feeds, `2 MB`/`15 MB` screen-off exfiltration, `Always-On VPN` lock audit, privilege-chain stalkerware audit, roaming dual-stack DNS, and Exit Node **`Replace`** failover.
  - **[KnowledgeBase.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/ai/KnowledgeBase.java):** Updated `APP_ARCHITECTURE_KNOWLEDGE` and `getFeatureExplanation(...)` for High-Risk Travel Mode, Strict Direct-IP Blocking, Roaming/`Replace` Failover, JA4 Drift, and Privilege-Chain Audit so Cloud AI & Local Qwen/Gemma/SmolLM share identical context.
- **Verification:**
  - `./gradlew :app:testFullPowerDebugUnitTest :app:assembleFullPowerDebug`: **BUILD SUCCESSFUL** ([OfflineKnowledgeEngineTest.java](file:///home/kali/Documents/KotSafe/app/src/test/java/com/kotsafe/security/ai/OfflineKnowledgeEngineTest.java) `13/13`, [AiAssistantSubsystemTest.java](file:///home/kali/Documents/KotSafe/app/src/test/java/com/kotsafe/security/ai/AiAssistantSubsystemTest.java) `13/13` passed); `git diff --check` clean.
  - Note: Wireless ADB at `192.168.1.65:37229` timed out / offline on final install attempt (`task-4383`), so [KotSafe-fullPower-debug.apk](file:///home/kali/Documents/KotSafe/app/build/outputs/apk/fullPower/debug/KotSafe-fullPower-debug.apk) is ready to push once `192.168.1.65:37229` (or new ADB port) reconnects.

## Update — 3 December 2026, Antigravity (KotSafe Phase 3 Security, Live Exit-Node Probe, Roaming IPv6 DNS & 1-Tap Travel Mode `T037` — Verified Locally)

- Implemented **Phase 3** in [KotSafe](file:///home/kali/Documents/KotSafe) while strictly preserving **actual Exit Node IP visibility to the client** across telemetry, egress probes, and UI (local changes verified cleanly alongside `T035`/`T036`; not yet committed/pushed):
  - **Actual Exit Node IP Visibility Invariant:** [GatewayTelemetry.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/GatewayTelemetry.java), [EgressLeakChecker.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/EgressLeakChecker.java), [TravelSecurityProfile.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/TravelSecurityProfile.java), and [CrossRegionInterlockSentinel.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/CrossRegionInterlockSentinel.java) keep `GatewayTelemetry.getExitNodeIp()` unmasked and visible to the client at all times (and refresh `p.exitIp` immediately upon switching replacement nodes).
  - **Deep Stalkerware & Privilege-Chain Audit ([DeviceSecurityEngine.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/DeviceSecurityEngine.java)):** Correlates active `AccessibilityStalkerwareDetector.scanActiveServices(context)` hits plus non-system apps combining Notification Listeners, Device Admin privileges, overlay permission (`SYSTEM_ALERT_WINDOW`), and battery-optimization exemptions (`posture.stalkerwareThreatCount`, `posture.highRiskApps`).
  - **Dynamic JA4 & Spyware Cloud Delta Sync ([ThreatFeedSyncManager.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/ThreatFeedSyncManager.java)):** `applyCloudDeltaIndicators(...)` ingests `ja4_added` entries into `MercenarySpywareDetector.addDynamicMaliciousJa4(...)` and spyware-tagged domains into `addDynamicMercenaryDomain(...)`.
  - **Live Backup Probe & Dual-Stack IPv4/IPv6 Roaming DNS ([CrossRegionInterlockSentinel.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/CrossRegionInterlockSentinel.java), [GatewayProfileManager.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/GatewayProfileManager.java), [dns_policy.h](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/dns_policy.h), [dns_policy.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/dns_policy.c), [capture_engine.h](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/capture_engine.h), [capture_engine.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/capture_engine.c), [jni_bridge.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/jni_bridge.c), [KotEngineBridge.kt](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/engine/KotEngineBridge.kt), [Utils.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/Utils.java), [VpnNetworkMonitor.kt](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/vpn/VpnNetworkMonitor.kt), [CaptureService.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/CaptureService.java)):**
    - `CrossRegionInterlockSentinel.resolveSuggestedReplacement(...)` probes up to `4` same-country (then cross-region) saved backup candidates via relay `/v1/pairings/{room}/status` (skipped on main UI thread) to prefer live online replacements when multiple backups exist.
    - Separated `custom_dns_v4` and `custom_dns_v6` inside native `dns_policy.c` so setting roaming carrier IPv6 DNS (`Utils.getDnsServerV6` + `KotEngineBridge.setCustomDnsV6`) never clobbers IPv4 DNS rewriting (`10.215.173.2` -> `custom_dns_v4`).
    - **Live Galaxy S25 (`SM_S931B`) Hardware Fix ([VpnNetworkMonitor.kt](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/vpn/VpnNetworkMonitor.kt)):** Live `logcat` + `dumpsys connectivity` on Android 15/16 showed `registerDefaultNetworkCallback` lacked `NET_CAPABILITY_NOT_VPN` and got shadowed by KotSafe's own `tun0`; switched `VpnNetworkMonitor` unconditionally to `NetworkRequest` with `NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN` and priority scoring (`Ethernet > Validated Wi-Fi > Validated Cellular > Unvalidated Internet`).
  - **1-Tap Travel / High-Risk Mode ([TravelSecurityProfile.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/TravelSecurityProfile.java), [Prefs.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/Prefs.java), [FirewallStatus.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/fragments/FirewallStatus.java), [firewall_status.xml](file:///home/kali/Documents/KotSafe/app/src/main/res/layout/firewall_status.xml), [strings.xml](file:///home/kali/Documents/KotSafe/app/src/main/res/values/strings.xml)):** Single toggle arming Kill-Switch + Direct-IP Blocking + Block New Apps + Private DNS auto-block + Device Posture check (restoring prior Direct-IP/Block-New-Apps state on disable), while leaving the actual Exit Node IP visible to the client.
- **Verification (local + Galaxy S25 over Wi-Fi ADB `192.168.1.65:37229`):**
  - Host C tests `test_dns_policy` (with new dual-stack IPv4+IPv6 DNS test), `test_capture_policy`, and `test_firewall`: all passed (`exit 0`).
  - Gradle `:app:testFullPowerDebugUnitTest` + `:app:assembleFullPowerDebug`: **BUILD SUCCESSFUL**; installed `KotSafe-fullPower-debug.apk` (`versionCode=99`, `versionName=2.1.1-beta`) onto `SM_S931B` (`192.168.1.65:37229`) and verified clean launch (`PID=24412`, zero crashes).

## Update — 2 December 2026, Antigravity (Wi-Fi ↔ SIM / Roaming Recovery + Saved Exit-Node Failover `T036` — Verified Locally)

- Fixed Wi-Fi ↔ SIM switches, offline/international-roaming signal loss recovery, native stale socket cleanup, and fail-closed saved exit-node failover suggestions with a `"Replace"` notification button in [KotSafe](file:///home/kali/Documents/KotSafe) (local changes verified cleanly alongside `T035`; not yet committed/pushed):
  - **Seamless Network Switch & Roaming Signal Recovery ([VpnNetworkMonitor.kt](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/vpn/VpnNetworkMonitor.kt), [CaptureService.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/CaptureService.java), [CustomHttpProvider.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/backend/CustomHttpProvider.java)):**
    - Removed the `unregister()` call inside `VpnNetworkMonitor.onLost(...)` so KotSafe keeps monitoring `ConnectivityManager` across signal dead zones and international roaming dropouts; guarded `onLost` against make-before-break Wi-Fi→SIM races (`onAvailable(sim)` before `onLost(wifi)`), used `registerDefaultNetworkCallback` on API 24+ (and `NET_CAPABILITY_INTERNET` + `NET_CAPABILITY_NOT_VPN` fallback on API 23) while ignoring `TRANSPORT_VPN` candidates, synced `LinkProperties` / carrier DNS inside `onAvailable` and `onCapabilitiesChanged`, and promoted any active fallback physical uplink before going offline.
    - Fixed [CaptureService.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/CaptureService.java) so `registerNetworkCallbacks()` is registered whenever not pinned to a static interface or root capture — even when starting offline (`net == null`), using custom DNS (`useSystemDns == false`), or on roaming/IPv6-only carriers returning null IPv4 DNS — and calls `handleLinkProperties(...)` after monitor creation.
    - Added `onPhysicalNetworkRouteReset()` in [CaptureService.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/CaptureService.java) (invoked via `onNetworkRouteReset`) to flush stale sockets natively while preserving `CLIENT_ENABLED`, `KILL_SWITCH`, and `127.0.0.1:8095` SOCKS5 exit-node routing, recycling `CustomHttpProvider` relay links (`Link.forceReconnect()` now resets `lastDialAttempt = 0L` so recovery dials immediately).
  - **Native C/JNI Stale-Socket Reset ([forward.h](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/forward.h), [forward.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/forward.c), [capture_engine.h](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/capture_engine.h), [capture_engine.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/capture_engine.c), [jni_bridge.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/jni_bridge.c), [KotEngineBridge.kt](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/engine/KotEngineBridge.kt)):**
    - Added `netcap_forward_reset_flows(...)` (closes stale UDP/ICMP sockets and sends `TCP_FLAG_RST | TCP_FLAG_ACK` before closing TCP sockets) triggered thread-safely via an `atomic_bool` flag drained in `capture_engine.c`'s `worker_main` (`netcap_engine_reset_network_flows`), also clearing stale `dns_cache` entries.
  - **Fail-Closed Exit-Node Outage Alert & Saved-Node `"Replace"` Action ([CrossRegionInterlockSentinel.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/CrossRegionInterlockSentinel.java), [GatewayProfileManager.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/GatewayProfileManager.java), [GatewayTelemetry.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/p2p/GatewayTelemetry.java), [ActionReceiver.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/ActionReceiver.java), [CustomHttpProvider.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/backend/CustomHttpProvider.java)):**
    - Wired `CustomHttpProvider.handleHostDropped()` (for `!isHost` clients when `CLIENT_ENABLED` is ON) to `CrossRegionInterlockSentinel.handleNodeFailure(...)`, keeping `KILL_SWITCH = true` and `CLIENT_ENABLED = true` so apps never fall back onto raw carrier/roaming IP or leak user location.
    - Tracks last confirmed working profile & country code (`recordWorkingProfile` / `onHostRecovered`), checks saved exit nodes (preferring same-country saved nodes via `getFailoverCandidate(..., true)` first, then falling back to cross-region saved nodes), and posts a high-priority notification with a **`"Replace"`** action button (`ACTION_SWITCH_REGION`) + **`"Wait (... Protected)"`** (`ACTION_WAIT_REGION`), or a **`"Traffic Blocked"`** alert with **`"Stay Blocked"`** if zero backups are saved.
    - Fixed `executeCrossRegionSwitch(...)` (triggered by `"Replace"`) to reset `GatewayTelemetry.resetHostGraceForSwitch()`, clear stale notification, call `CaptureService.resetNetworkFlows()`, and reconnect relay loopback/WebSocket to the chosen replacement token.
- **Verification (local):**
  - Host C tests `test_capture_policy` and `test_firewall` (including new live TCP/UDP/RST `netcap_engine_reset_network_flows` test in [test_capture_policy.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/test_capture_policy.c)): all passed (`exit 0`).
  - Targeted tests (`VpnNetworkMonitorTest`, `CrossRegionInterlockFailoverTest`, `P2PFailoverAndCountryLockTest`): `12/12` passed.
  - Full `:app:testStandardDebugUnitTest` + `:app:assembleStandardDebug` (with NDK CMake build across `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`): **BUILD SUCCESSFUL**.

## Update — 2 December 2026, Antigravity (KotSafe Android Phase 1 & 2 Advanced Spyware Defense `T035` — Verified Locally)

- Implemented **Phase 1 (Signal Correlation & Containment)** and **Phase 2 (Proactive Native C Direct-IP Blocking & Posture Hardening)** in [KotSafe](file:///home/kali/Documents/KotSafe) (local changes verified cleanly; not yet committed/pushed):
  - **JA4 Signature Matching & Per-App Drift ([MercenarySpywareDetector.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/MercenarySpywareDetector.java), [AppBaselineDb.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/AppBaselineDb.java), [ThreatFeedSyncManager.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/ThreatFeedSyncManager.java)):**
    - Wired `ja4` inside `inspectNetworkFlow(...)` against `KNOWN_MALICIOUS_JA4` + dynamic `addDynamicMaliciousJa4(...)` feed entries (`MERCENARY_JA4_FINGERPRINT` score `10`), upgraded `AppBaselineDb` (`DB_VERSION = 2` non-destructive `ALTER TABLE` adding `known_ja4`), and added per-app JA4 baseline learning + suspicious stack drift detection (`JA4_TLS_STACK_DRIFT` score `8`, missing SNI/ALPN / high-entropy shift) while excluding multi-engine browser baselines cleanly.
    - Cleaned the dummy placeholder SHA-256 hash out of [commercial_spyware_pegasus.json](file:///home/kali/Documents/KotSafe/app/src/main/assets/rules/commercial_spyware_pegasus.json).
  - **Screen-Off Covert Beacons, Low-Tier Exfiltration & Safe Containment ([BackgroundExfiltrationSentinel.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/BackgroundExfiltrationSentinel.java), [ResponseEngine.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/security/response/ResponseEngine.java)):**
    - Added jitter-tolerant screen-off `CovertBeaconTracker` (`4+` high-entropy pulses while locked, up to `35%` jitter, `SCREEN_OFF_COVERT_BEACON` score `9`) and dual-tier screen-off exfiltration alerting (`2 MB` `ATTACK_PATTERN`/`MEDIUM` for non-exempt untrusted apps with 30-min cooldown + `15 MB` `MALWARE`/`HIGH`).
    - Added `ResponseEngine.containAppOrDestination(...)` so verified Google/browser apps stay un-isolated for OS stability while still blocking suspicious C2 destinations (`blockDestination`) and logging containment.
  - **Native C Strict Direct-IP (No-DNS) Blocking & VPN Lockdown Audit ([dns_policy.h](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/dns_policy.h), [dns_policy.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/dns_policy.c), [capture_engine.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/capture_engine.c), [jni_bridge.c](file:///home/kali/Documents/KotSafe/app/src/main/jni/kotengine/jni_bridge.c), [KotEngineBridge.kt](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/engine/KotEngineBridge.kt), [CaptureService.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/CaptureService.java), [Prefs.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/Prefs.java), [FirewallStatus.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/fragments/FirewallStatus.java), [DeviceSecurityEngine.java](file:///home/kali/Documents/KotSafe/app/src/main/java/com/kotsafe/security/model/DeviceSecurityEngine.java)):**
    - Added `netcap_dns_policy_set_block_direct_ip` / `netcap_dns_policy_should_block_direct_ip` in C to drop external raw public-IP outbound flows from user UIDs (`>= 10000`) with empty DNS cache/domain (`c->domain_name[0] == '\0'`), safely exempting LAN/multicast, DNS ports `53`/`5353`, custom DNS IPs, and active SOCKS5 proxies; added live opt-in toggle (`block_direct_ip`) in `firewall_status.xml` + `firewall_preferences.xml`.
    - Added `isVpnLockdownEnabled` check (`always_on_vpn_app` & `always_on_vpn_lockdown`) to `DeviceSecurityEngine.evaluate()`.
- **Verification (local):**
  - `git diff --check` clean; host C test `test_dns_policy.c` (`dns_policy.c` + `capture_engine.c` `-Wall -Wextra` compile): passed cleanly.
  - Gradle `:app:testStandardDebugUnitTest` across 5 suites (`SpywareDefensePhase1And2Test` `5/5`, `Phase1And2SecurityFeaturesTest` `4/4`, `ProcessSecurityInspectorTest` `1/1`, `IpsEngineTest` `8/8`, `ConnectionsRegisterTest` `22/22`): **40/40 passed**.
  - Gradle `:app:assembleStandardDebug`: **BUILD SUCCESSFUL** (compiled Java/Kotlin + CMake NDK native libraries across `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`).

## Update — 2 December 2026, Antigravity (Floating Animated Phone Showcase & Portrait Lightbox Viewer — Live `6cb2c78`)

- Committed (`kotsafe-site` `6cb2c78` on `origin/main`), synced live to Hostinger (`~/domains/kotsafe.com/public_html`, `HOST_HEAD=6cb2c78`), restored `backend/.env` (`chmod 600`, `1772` bytes) after the Git webhook sync, ran `php backend/artisan optimize:clear`, and verified live on `https://kotsafe.com`:
  - **Cleaned Floating Phone Showcase (`#screens` / `.shots`, `style.css?v=20261202e`):** Removed the outer boxy `.shot-card` / `.shot-frame` double-card wrappers so each phone floats directly on the background cleanly like the original silhouette, while retaining the symmetric full-width 4-column desktop grid (`max-width: 1360px`, `[46, 47, 46]px` gaps on `1440×900`, `28px` even stagger, `28px` tablet gap, `20px` mobile carousel). Added smooth `shotFloat` staggered idle levitation (pauses on hover and respects `prefers-reduced-motion: reduce`), plus `-1.3deg` angled hover lift (`translateY(-10px) scale(1.02)`) with ambient cobalt/mint glow and `Zoom ↗` badge.
  - **Centered Portrait Lightbox Viewer (`#lb`):** Fixed the stretched ~`92vw` dialog bug that left a blank right void behind portrait screenshots. Tightened `#lb` to `width: min(430px, 92vw)` with blurred backdrop, `@keyframes lbZoomIn` open animation, `.lb-shell` glass header (`#lb-step`, `#lb-title`), Prev (`‹`) / Next (`›`) / Close (`×`) controls (`background: var(--bg2)` for crisp light/dark button contrast), `ArrowLeft` / `ArrowRight` / `Esc` / backdrop-click support, and smooth image swap transition (`.is-swapping`).
- **Verification (local + live production):**
  - `node tests/threat-intel.test.cjs` (`11/11` passed), `node tests/dashboard.test.cjs` (`7/7` passed), `git diff --check` clean.
  - Live HTTP checks: `HOME=200`, `STYLE=200` (`style.css?v=20261202e`), `CHALLENGE=200` & `FINAL_CHALLENGE=200` (`https://kotsafe.com/api/captcha/challenge`).
  - Live headless Chromium (`1440×900`): `shotFloat` active on `.shot-media`, `4` floating cards (`overflowX: -15`), `#lb` centered at `430×701px` with `Prev`/`Next` cycling cleanly (`Home` → `Traffic`), `0` console/page errors, and live screenshots (`live_v2_screens.png`, `live_v2_lb.png`) visually inspected.

## Update — 2 December 2026, Antigravity (Homepage Phone Showcase Un-Congested, Premium Polish & Silent Empty IOC Suggestions — Live `e61afe8`)

- Committed (`kotsafe-site` `e61afe8` on `origin/main`), synced live to Hostinger (`~/domains/kotsafe.com/public_html`, `HOST_HEAD=e61afe8`), restored `backend/.env` (`chmod 600`, `1772` bytes), ran `php backend/artisan optimize:clear`, and verified live on `https://kotsafe.com`:
  - **Symmetric, Uncrowded 4-Column Phone Showcase (`#screens` / `.shots`, `?v=20261202d`):** Replaced the left-aligned `250px` staggered flex strip with a centered full-width 4-column desktop grid (`max-width: 1360px`, `gap: clamp(32px, 3.2vw, 48px)` → `[46, 47, 46]px` gaps with symmetric `43px` outer margins on `1440×900`, 2 columns with `28px` gap on tablets `<=1120px`, horizontal snap rail with `20px` gap on mobile `<=700px`), `.shot-frame` hardware bezels, `.shot-notch`, hover `Zoom ↗` pills, numbered screen tags, and click/keyboard lightbox `#lb` support.
  - **Repaired & Polished Homepage ([index.html](file:///home/kali/Documents/kotsafe-website/kotsafe-site/index.html), [style.css](file:///home/kali/Documents/kotsafe-website/kotsafe-site/assets/style.css)):** Removed the duplicated `#community` / `<footer>` / unclosed `<script>` block, restored `#business` (`.gb`), `#download` (`Get KotSafe v2.4.5` + SHA-256 checksums), `#fp-consent-dialog`, `#docs`, `#blog`, and working bottom widgets (`#apps`, `#fl`, `#dt`), plus scoped `body.ks-home` polish (subtle ambient grid, `.hero-kicker`, `.phone2`/`.fx` depth, carded `.stats`, `.c`, `.steps`, `.fl`, carded FAQ `details` accordions, dark/light parity).
  - **Threat Intel Silent Empty Suggestions (`threat-intel.html` `?v=20261202j`, [threat-intel-core.js](file:///home/kali/Documents/kotsafe-website/kotsafe-site/assets/threat-intel-core.js), [tests/threat-intel.test.cjs](file:///home/kali/Documents/kotsafe-website/kotsafe-site/tests/threat-intel.test.cjs)):** Removed hardcoded `PRESET_SUGGESTIONS`, kept `#ti-suggestions` hidden on empty focus/clear, suggested only contextual actions for the typed IOC plus matching lookups from that tab's in-memory `sessionTrail`, and verified visitor search isolation.
- **Verification (local + live production):**
  - `node --check assets/threat-intel-core.js`, `node --check assets/threat-intel.js`, `node tests/threat-intel.test.cjs` (`11/11`), `node tests/dashboard.test.cjs` (`7/7`), `git diff --check`: all passed.
  - Live production checks: `HOME=200`, `STYLE=200` (`style.css?v=20261202d`), `TI_HTML=200`, `TI_CORE=200` (`threat-intel-core.js?v=20261202j`), `CHALLENGE=200` (`https://kotsafe.com/api/captcha/challenge`); live headless Chromium on `https://kotsafe.com/` (`4` identical `300×693` `.shot-card` tiles, `[46, 47, 46]px` gaps, `hasDownload: true`, `overflowX: -15`, live screenshot visually inspected) and `https://kotsafe.com/threat-intel` (`emptyHidden: true`, `typedShown: true` for `example.com`, `clearedHidden: true`, `0` console/page errors).

## Update — 2 December 2026, Antigravity (Threat Intel VirusTotal/OTX-Style Omnibox Input — Live `909268f`)

- Redesigned the IOC input box on [threat-intel.html](file:///home/kali/Documents/kotsafe-website/kotsafe-site/threat-intel.html) (`?v=20261202i`), [threat-intel.css](file:///home/kali/Documents/kotsafe-website/kotsafe-site/assets/threat-intel.css), and [threat-intel.js](file:///home/kali/Documents/kotsafe-website/kotsafe-site/assets/threat-intel.js), committed (`kotsafe-site` `909268f` on `origin/main`), and deployed live to `https://kotsafe.com/threat-intel`:
  - **Single-Row Auto-Expanding Omnibox (`.ti-omnibox`):** Replaced the `rows="3"` multi-line scrollbar textarea with a `~57.5px` single-bar search shell (left magnifying glass icon, single-line `textarea#ti-input`, clean inline clear `×`, inline `Inspect` gradient CTA, crisp placeholder `"Search domain, URL, IP, or hash…"`), auto-expanding smoothly up to `176px` only on `Shift+Enter` or multi-line batch pastes (`resizeInput()`), plus plain `Enter` to submit single IOCs.
  - **Floating Detached Suggestions (`#ti-suggestions`):** Moved `#ti-suggestions` out of flow to a detached elevated popover (`position: absolute; top: calc(100% + 8px); z-index: 60`) with `backdrop-filter`, zero double scrollbars, and zero shell height expansion when opened; removed inner `textarea:focus` ring overlap and aligned mobile `<svg>` + `<textarea>` cleanly on row 1.
- **Verification (local + live production):**
  - `node --check assets/threat-intel.js`, `tests/threat-intel.test.cjs` (`11/11`), `tests/dashboard.test.cjs` (`7/7`), `git diff --check`: all passed.
  - Headless Chromium (`1440x960` Dark & Light + `390x844` Mobile): `shellH: 57.5` (unchanged when `#ti-suggestions` opens), `hasVertScroll: false`, `overflowX: 0` on mobile, `0` console errors, screenshots visually verified.
  - Hostinger deploy: synced files (`909268f`), restored `backend/.env` (`chmod 600`, `1772` bytes), ran `php backend/artisan optimize:clear`, and verified live `HTTP 200` on `/threat-intel` (`?v=20261202i`, `ti-omnibox`), `/assets/threat-intel.css?v=20261202i`, `/assets/threat-intel.js?v=20261202i`, and `/api/captcha/challenge`.

## Update — 2 December 2026, Antigravity (Blurred Pricing Section Overlay — Live `4886350`)

- Temporarily blurred and locked the pricing plans section in [pricing.html](file:///home/kali/Documents/kotsafe-website/kotsafe-site/pricing.html), committed (`kotsafe-site` `4886350` on `origin/main`), and deployed live to `https://kotsafe.com/pricing`:
  - Wrapped `.switch-container`, `.pricing-grid` (4 tier cards), and `.table-section` inside `.pricing-paused-wrap > .pricing-paused-blur[aria-hidden="true"][inert]` (`filter: blur(11px)`, `opacity: 0.45`, `pointer-events: none`) so all blurred controls are non-interactive and un-blurring later is a single wrapper removal.
  - Added frosted `.pricing-paused-overlay` / `.pricing-paused-card` (`"Pricing plans are paused for now"`, `"Download Free Beta"` → `/#download`, `"Back to Home"` → `/`), keeping header, hero, FAQ, and footer clear.
- **Verification (local + live production):**
  - `git diff --check`: clean; headless Chromium (`1440x960` Dark & Light + `390x844` Mobile) verified clean blur + overlay contrast, `inert: true`, `0` console/page errors, `0` horizontal overflow (`overflowX <= 0`), and visually inspected screenshots.
  - Hostinger deploy: synced `pricing.html` (`4886350`), restored `backend/.env` (`chmod 600`, `1772` bytes), ran `php backend/artisan optimize:clear`, and verified live `HTTP 200` on `https://kotsafe.com/pricing` (`pricing-paused-blur`, `"Pricing plans are paused for now"`) and `https://kotsafe.com/api/captcha/challenge`.

## Update — 2 December 2026, Antigravity (Continuous Drag Validation + Brute-Force & Session Hardening — Live `734fedd`)

- Committed (`kotsafe-site` `734fedd` on `origin/main`) and deployed live to `https://kotsafe.com` the continuous slide CAPTCHA upgrade alongside IP-binding, customer lockout, adaptive CAPTCHA, and session-only web login:
  - **Shared Widget (`assets/kotsafe-shield.js`, `assets/kotsafe-shield.css`, `login.html` `?v=20261202c`, rebuilt `admin/` `index-Bf7wuASc.js`):**
    - Removed single-click instant completion on track clicks (`onTrackClick`) and unhandled clicks (`onThumbPointerUp`).
    - Added dashed right-side target slot (`.ks-captcha-slot`), thumb shake/nudge animation (`ks-shield-nudge`) when clicked without dragging, partial-drag snap-back (`< 88%`), and continuous drag tracking (`drag_ms >= 80`, `drag_steps >= 4`, `max_pct >= 88`), plus accessible multi-step `ArrowRight`/`ArrowLeft` keyboard control (`role="slider"`).
  - **Backend Hardening (`AdminCaptchaController.php`, `AdminCaptchaService.php`, `AdminSessionController.php`, `UserController.php`, `routes/api.php`, `AdminOperationsTest.php`):**
    - Validated `drag_ms` (`60..120000`), `drag_steps` (`4..5000`), and `max_pct` (`85..100`) on `POST /api/captcha/verify` & `/api/admin/captcha/verify`.
    - Bound challenges/tokens to client IP SHA-256 digest (`ipDigest`), extended `5`-failure / `10`-min `429 locked: true` lockout to customer accounts + `(email, IP)` pairs, added adaptive CAPTCHA after `3` failures on headerless `/api/user/login`, isolated `throttle` prefixes (`captcha_challenge`, `captcha_verify`, `user_login`, `admin_session`), omitted `localStorage` bearer tokens on `X-KotSafe-Web-Login: 1`, and moved web `/v1/license/*` routes to stateful session support (`login.html`, `profile.html`).
- **Verification (local + live production):**
  - `AdminOperationsTest.php`: `22 passed (140 assertions)`; `admin.test.mjs` (`11/11`); `npm run package:admin` (`vite build`); `dashboard.test.cjs` (`7/7`); `git diff --check` clean.
  - Hostinger (`HOST_HEAD=734fedd`): restored `backend/.env` (`chmod 600`, `1772` bytes), ran `php backend/artisan optimize:clear`, confirmed HTTP `200` on `/login`, `/profile`, `/admin/`, `assets/kotsafe-shield.{js,css}?v=20261202c`, HTTP `422` rejection on synthetic `drag_steps=1` verify payloads, and verified **live** in headless Chromium against `https://kotsafe.com/login` (`afterEndClick` rejected, `afterFullDrag` → `Verified · 736 ms`, `Sign in` enabled) and `https://kotsafe.com/admin/` (`afterEndClick` rejected, `afterFullDrag` → `Verified · 668 ms`).

## Update — 2 December 2026, Antigravity (Hardened Brute-Force Lockout, IP-Bound CAPTCHA & Session-Only Web Login — Local Ready to Deploy)

- Implemented prioritized brute-force and session-hijacking hardening across `kotsafe-site` (local only, not yet pushed/deployed live):
  - **IP-Bound CAPTCHA Tokens (`AdminCaptchaService.php`, `AdminCaptchaController.php`, `AdminSessionController.php`):** Included SHA-256 hash of client IP in the HMAC challenge signature and stored `ipDigest` with verified tokens so cross-IP replay/farming fails verification (`422`).
  - **Customer Brute-Force Lockout, Adaptive CAPTCHA & Isolated Rate Buckets (`UserController.php`, `routes/api.php`):**
    - Extended `5`-failure / `15`-min rolling lockout (`10`-min `429` block) from admin-only to all accounts + IP/email pairs; resets counters on successful login.
    - Enforced adaptive CAPTCHA (`422 captcha_required: true`) after `3` failures even on raw `/api/user/login` requests lacking browser headers.
    - Isolated `throttle` buckets (`captcha_challenge`, `captcha_verify`, `user_login`, `admin_session`) so CAPTCHA refreshes never starve `/user/login` or `/admin/session` rate limits.
  - **Session-Only Web Login (`UserController.php`, `login.html`, `profile.html`, `routes/api.php`):** Suppressed `365`-day `chrome-extension` bearer token generation when `X-KotSafe-Web-Login: 1` is sent; removed `localStorage.token` writes/reads from `login.html` and `profile.html` (`buildLicenseAuthFetch` uses Firebase ID tokens or stateful `HttpOnly` `laravel_session` + `X-XSRF-TOKEN`); enabled `StartSession + EnsureFrontendRequestsAreStateful` on web `/v1/license/*` routes (`/my-license`, `/apply-to-account`, `/account-activate`, `/my-license/devices/*`, `/checkout`).
- **Verification (local):**
  - `AdminOperationsTest.php`: `21 passed (137 assertions)` (includes `test_captcha_tokens_are_bound_to_client_ip_and_reject_cross_ip_replay`, `test_customer_brute_force_triggers_adaptive_captcha_then_lockout`, and no-token assertion on `test_web_user_login_enforces_shared_captcha_single_use`).
  - `admin.test.mjs` (`11/11` passed), `dashboard.test.cjs` (`7/7` passed), inline script VM syntax check (`login.html`, `profile.html`), and `git diff --check`: all passed.
- **Next:** Awaiting user confirmation to commit, push, and deploy live to `https://kotsafe.com`.

## Update — 2 December 2026, Antigravity (Shared "KotSafe Shield" CAPTCHA + Stateless CSRF Fix — Live `02abcc3`)

- Refactored **KotSafe Shield** into ONE shared implementation (`assets/kotsafe-shield.js`, `assets/kotsafe-shield.css`) and shared backend service/controller (`AdminCaptchaService`, `AdminCaptchaController`), fixed the live `419 CSRF token mismatch.` bug on `/login`, committed (`kotsafe-site` `02abcc3` on `origin/main`), and deployed live to `https://kotsafe.com/admin/` and `https://kotsafe.com/login`:
  - **Root Cause & Fix (`backend/routes/api.php`, `assets/kotsafe-shield.js`, `login.html`):** Moved `/captcha/challenge`, `/captcha/verify`, `/admin/captcha/challenge`, and `/admin/captcha/verify` out of the stateful Sanctum `StartSession` middleware group into the stateless public group (no session/CSRF cookies needed since PoW challenges use server HMAC + Cache), attached `XSRF-TOKEN` in `assets/kotsafe-shield.js` when present, and added CSRF cookie bootstrap + `X-XSRF-TOKEN` to `POST /api/user/login` fallback in `login.html` (`?v=20261202b`).
  - **Verification (local + live Chromium):**
    - `admin.test.mjs` (`11/11` passed), `npm run package:admin` (`vite build` packaged `index-CMJMZqye.js`), `AdminOperationsTest.php` (`19 passed, 114 assertions`), `git diff --check` clean.
    - Hostinger deploy: confirmed `HOST_HEAD=02abcc3`, restored `backend/.env` (`chmod 600`, `1772` bytes), ran `php backend/artisan optimize:clear`, and verified **live** in headless Chromium against `https://kotsafe.com/login` (`ks-captcha-verified`, `Verified · 218 ms`, `submitDisabled: false`, `0` CAPTCHA/CSRF errors) and `https://kotsafe.com/admin/` (`ks-captcha-verified`, `Verified · 233 ms`).

## Update — 2 December 2026, Antigravity (Self-Hosted Admin CAPTCHA "KotSafe Shield" — Live `5156a05`)

- Implemented, committed (`kotsafe-site` `5156a05` on `origin/main`), and deployed live to Hostinger (`https://kotsafe.com/admin/`) KotSafe's own self-hosted cryptographic CAPTCHA (`KotSafe Shield`, zero third-party keys/widgets) for Administrator Console authentication (`/admin/` Email+Password & Social OAuth):
  - **Backend (`AdminCaptchaService.php`, `AdminCaptchaController.php`, `routes/api.php`, `UserController.php`, `AdminSessionController.php`):**
    - `GET /api/admin/captcha/challenge` (`throttle:30,1`, `Cache-Control: no-store`): Issues HMAC-SHA256 signed single-use challenge (`id`, `salt`, `difficulty: 4`, `expires_at`, `sig`, `CHALLENGE_TTL = 300s`).
    - `POST /api/admin/captcha/verify` (`throttle:20,1`, `Cache-Control: no-store`): Consumes single-use challenge via `Cache::pull()`, verifies HMAC + SHA-256 `salt:nonce` prefix proof (`0000`), and returns single-use `captcha_token` (`VERIFIED_TTL = 180s`).
    - Enforced `AdminCaptchaService::consumeVerifiedToken()` on `POST /api/user/login` when `X-KotSafe-Admin-Console: 1` and on `POST /api/admin/session` (`422` `captcha_required: true`), leaving regular customer mobile/desktop logins unaffected.
  - **Admin SPA (`admin-source/src/admin/AdminCaptcha.jsx`, `Login.jsx`, `api.mjs`, `admin.css` -> packaged to `admin/`):**
    - Built modern tactile **KOTSAFE SHIELD** slider + 1-click + keyboard-accessible WebCrypto SHA-256 PoW component (`Verified · <ms>`, `↻` refresh, dark/light styling).
    - Gated `Continue securely` and Google/GitHub/Microsoft OAuth buttons on verified `captcha_token`, exempted `/admin/captcha/verify` from the pre-login reauth confirmation modal in `api.mjs`, and preserved pending token across `signInWithRedirect` via `sessionStorage` (`ks_admin_pending_captcha`).
- **Verification (local + live production):**
  - `cd admin-source && npm run package:admin`: `tests/admin.test.mjs` (`11/11` passed, `0` skipped) + `vite build` (`dist/assets/index-1bPo54fB.js`, `dist/assets/index-BoRJ2LSk.css`) cleanly packaged into `admin/`.
  - `cd backend && php artisan test tests/Feature/AdminOperationsTest.php`: `18 passed (106 assertions)` (including replay rejection & standard non-admin login bypass check).
  - `git diff --check`: clean; Chromium CDP (`1440x960` + `390x844`) verified idle & emerald verified state (`Verified · 1536 ms`), `0` errors, `0` overflow.
  - Hostinger deploy + live HTTPS verification: synced compiled `admin/` (`index-1bPo54fB.js`, `index-BoRJ2LSk.css`) and backend CAPTCHA files via SCP, restored `backend/.env` (`chmod 600`, `1772` bytes), ran `php backend/artisan optimize:clear`, and verified `GET /admin/` -> `200` (`index-1bPo54fB.js`), `GET /admin/assets/index-1bPo54fB.js` -> `200`, `GET /api/admin/captcha/challenge` -> `200` (`difficulty: 4`, `sig`), and `POST /api/user/login` with `X-KotSafe-Admin-Console: 1` without `captcha_token` -> `422` (`captcha_required: true`).

## Update — 2 December 2026, Antigravity (Full-Width Evidence Map, Number Dock, Compact Mode & Center Spotlight Exchange — Live `a7a045f`)

- De-congested the Evidence Map and added numbered interaction + center spotlight exchange (`kotsafe-site` commit `a7a045f` on `origin/main` + live on Hostinger):
  - **Full-Width Stage & Decluttered Edges (`threat-intel.css`):** Expanded `.wb-map-card` to `grid-column: 1 / -1` (`~1339px` desktop canvas width) with `Timeline`, `Heat Map`, and `Evidence Details` arranged cleanly in a 3-column Row 2 below it; hid `.wb-edge-badge.is-quiet` labels unless selected/redirect/elevated so wires remain uncluttered.
  - **Unified Numbering (`0`–`N`) & Number Dock (`threat-intel-core.js`, `threat-intel.js`, `threat-intel.html` `?v=20261202h`):** Assigned `center.num = 0` and sequential `obs.num` across Map badges (`.wb-num-badge`), Timeline, Heat Map, and clickable `#wb-number-dock` pills (with `0–9` keyboard quick-select).
  - **Click-to-Exchange & Compact Toggle:** Clicking a number selects its clue across views; clicking `#wb-swap-center` (`⇄ Spotlight #N`) or double-clicking a node/dock pill glides that node smoothly into Center Spotlight (`setSpotlight()`, `(50%, 48%)`) with `0 Target` anchored left and `0` overlap; added `#wb-compact` (`Compact #` / `Detailed`) button.
- **Verification:** `threat-intel.test.cjs` (`11/11`), `dashboard.test.cjs` (`7/7`), `git diff --check`, Chromium (`mapW: 1339`, `dockCount: 9`, `swappedLeft: "50%"`, `overlapCount: 0`, `mobOv: false`, screenshots visually verified), Hostinger `HOST_HEAD=a7a045f` + `backend/.env` restored + `optimize:clear`, and live HTTPS `200` on `/threat-intel` (`?v=20261202h`, `#wb-number-dock`).

## Update — 2 December 2026, Antigravity (Redirect Streaming, Bare Shorteners & Live Suggestion Keys — Live `aae170c`)

- Fixed why redirect traces could fail or hide on the Evidence Map and added live IOC suggestions + keyboard shortcuts (`kotsafe-site` commit `aae170c` on `origin/main` + live on Hostinger):
  - **`SafeHttpClient::traceRedirects()` (`stream => true`):** Replaced the 64 KB `Body cap` abort exception (which previously turned > 64 KB landing pages like `www.google.com` into false `TIMEOUT` hops) with bounded 64 KB PSR-7 stream reading so `301`/`302`/final hops finish cleanly; bumped cache key prefix to `ti:redir:v2:`.
  - **Bare Shorteners & URLs (`IndicatorNormalizer`, `PublicThreatReportService`, `threat-intel.js`):** Scheme-less `host/path` inputs like `bit.ly/3xDemo` or `tinyurl.com/abc` now normalize to `https://` and trace HTTP/Meta/JS redirects automatically instead of failing validation or running hostname-only.
  - **Live Suggestions (`#ti-suggestions`), Shortcuts & Redirect Pill (`threat-intel-core.js`, `threat-intel.js`, `threat-intel.html` `?v=20261202g`, `threat-intel.css`):** Added `buildSuggestions()` with `↑`/`↓`/`Enter`/`Esc`, `/` to focus, `Alt+E` extract, `Alt+1`–`7` sample shortcuts, a dedicated `Redirect` sample pill (`http://google.com`), clearer `Redirects (...)` / `Final (...)` map edge badges, and solid redirect connector lines.
- **Verification:** `threat-intel.test.cjs` (`11/11`), `dashboard.test.cjs` (`7/7`), Laravel Threat Intel suite (`25 passed, 304 assertions`), `git diff --check`, Chromium (`sug_dropdown_fixed.png` + `ArrowDown`/`Enter` shortener trace with `redirNodes: 2`, `0` errors), and live Hostinger (`aae170c`, `backend/.env` restored, `optimize:clear`, live `HTTP 200` on `/threat-intel`, `http://google.com` multi-hop redirect without timeout, and `bit.ly/3xDemo` `url_with_redirects`).

## Update — 2 December 2026, Antigravity (SOC Threat Intel Track 1 + Track 2 — Live `6d54eb8`)

- Implemented, committed, pushed (`kotsafe-site` commit `6d54eb8` on `origin/main`), and deployed live to `https://kotsafe.com/threat-intel`:
  - **Track 1 — Live Infrastructure Telemetry & Map Pivots:**
    - `backend/app/Services/Security/Providers/SSLAnalyzer.php`: Added `subject_cn`, `valid_from`, `san_count`, `expired`, `domain_mismatch`, `self_signed` metadata fields.
    - `backend/app/Http/Controllers/ThreatIntelController.php`: Validated opt-in `'include_infra' => 'sometimes|boolean'` (default `false` for strict API/offline test isolation) on `publicReport()`.
    - `backend/app/Services/PublicThreatReportService.php`: Added `evaluateInfrastructure()` (15-min cached per indicator) combining `DNSAnalyzer` (A/NS/MX + SPF/DMARC TXT), `IpIntelligenceService` + active `ThreatIndicator` check on primary public resolved IP, `WhoisAnalyzer` RDAP domain age (`< 14d` / `< 30d` flagging), and `SSLAnalyzer` cert health; emits `report.infrastructure`, `sources[]` entry, `scoreBreakdown` entry, and safe escalation (`suspicious` on young/dynamic-DNS/invalid TLS, `malicious` if resolved IP hits an active high-confidence KotSafe record).
    - `assets/threat-intel-core.js`, `threat-intel.js`, `threat-intel.html` (`?v=20261202f`), `assets/threat-intel.css`: Added `#include-infra` toggle, `#infra-panel` 3-column telemetry cards with clickable resolved-IP auto-inspect pills, and Evidence Map `obs-infra-ip` / `obs-infra-whois` / `obs-infra-ssl` / `obs-infra-rdns` nodes + `Infrastructure` filter pill.
  - **Track 2 — SOC Analyst Workflow Toolkit:**
    - `assets/threat-intel-core.js`: Added `refangText()`, `defangIndicator()`, `extractIocs()` (handles defanged `hxxps://`, `[.]`, `[:]`, `[at]`, extracts URLs/SHA256/MD5/public IPv4/IPv6/domains up to 10 lines while ignoring private RFC1918 noise), and `buildSocQueries()` generating **Sentinel KQL**, **Splunk SPL**, **Elastic KQL**, **Sigma YAML**, **Blocklist**, and **STIX 2.1** JSON bundles.
    - `threat-intel.html`, `threat-intel.js`, `threat-intel.css`: Added `Extract IOCs` (`#ti-extract`), `Copy defanged` (`#copy-defanged`), `STIX 2.1` export (`#download-stix`), tabbed `#soc-queries` panel, and in-memory session `#pivot-trail` with `Export session case (.md)` (`#soc-case-export`).
- **Verification:**
  - `node --check` (`threat-intel-core.js`, `threat-intel.js`) & `git diff --check`: passed.
  - `node tests/threat-intel.test.cjs`: `10/10` passed; `node tests/dashboard.test.cjs`: `7/7` passed.
  - Laravel Threat Intel suite: `25 passed (301 assertions)` (including `test_infrastructure_enrichment_flags_young_domain_and_resolved_malicious_ip`).
  - Headless Chromium (`1440x960` + `390x844`): verified defanged log extraction, `#infra-panel`, Splunk tab switch, clickable IP auto-pivot into 2-step `#pivot-trail`, `0` JS errors, `0` mobile overflow, and visually inspected screenshots.
  - Hostinger live deploy: `FINAL_HEAD=6d54eb8`, `backend/.env` restored (`chmod 600`, `1772` bytes), `php backend/artisan optimize:clear` DONE, and live HTTPS verified (`GET /threat-intel` -> `200` with `?v=20261202f` & `#soc-queries`, `GET /assets/threat-intel-core.js?v=20261202f` -> `200`, `POST /api/v1/threat-intel/report` with `include_infra: true` on `8.8.8.8` -> `200` returning `"infrastructure"` + `dns.google` PTR).
- **Next:** Ready to upgrade the rest of `kotsafe-site` (`style.css`, `index.html`, `pricing.html`, `dashboard.css`) upon user request.

## Update — 2 December 2026, Antigravity (Threat Intel Premium & Colourful UI Upgrade — Live `efb2bc4`)

- Upgraded, committed, pushed (`kotsafe-site` commit `efb2bc4` on `origin/main`), and deployed live to `https://kotsafe.com/threat-intel` (`?v=20261202e`):
  - **Tokens, Aurora & Glassmorphism:** Added layered cobalt (`#5b8cff`/`#2563eb`), emerald/mint (`#22e6c3`/`#0d8a78`), violet (`#b074ff`/`#7c3aed`), cyan, amber, and rose tokens (`--grad-prism`, `--grad-cta`), ambient aurora mesh + micro-grid backdrop, and frosted `backdrop-filter` sticky header with gradient bottom hairline.
  - **Hero & `#inspector`:** Added pulsing `PUBLIC THREAT INTELLIGENCE` pill, animated multi-stop gradient heading, dot-coded hero chips, uniquely tinted capability cards with inline SVG icon badges (`4+ Live Feeds`, `Zero Uploads`, `Visual Triage`), gradient `.search-panel` top ribbon, chromatic `.type-chip` dots, `:has(input:checked)` option-card highlights, and luminous CTA button.
  - **Scoring, Evidence Map & Coverage:** Added SVG linear-gradient definitions (`#ring-grad-bad`/`warn`/`good`/`neutral`) with glow halos on `#score-ring-arc`, verdict-tinted panel headers, gradient `.score-tile`s, multi-colored Evidence Map ambient backdrop & node halos, light/dark high-contrast `--purple`, color-themed Coverage & Verdict cards, and sleek mobile header wrapping (`<= 560px`).
- Verification:
  - `node tests/threat-intel.test.cjs`: `8/8` passed.
  - `node tests/dashboard.test.cjs`: `7/7` passed.
  - `git diff --check`: passed.
  - Headless Chromium (`1440x960` Dark/Light mocked report + `390x844` Light mobile): `0` errors, `0` overflow across all viewports/themes; screenshots inspected visually.
  - Hostinger production deploy: `FINAL_HEAD=efb2bc4`, `backend/.env` restored (`chmod 600`, `1772` bytes), `php backend/artisan optimize:clear` DONE, live HTTPS `200` on `/threat-intel` (`threat-intel.css?v=20261202e`, `ring-grad-bad`), `/assets/threat-intel.css?v=20261202e` (`--grad-prism`), and `POST /api/v1/threat-intel/report` (`200`).
- **Next:** Ready to upgrade the rest of `kotsafe-site` (`style.css`, `index.html`, `pricing.html`, `dashboard.css`) upon user request.

## Update — 2 December 2026, Antigravity (Public Threat Intel Rebrand & Map Declutter — Live `e126cd7`)

- Updated user-facing OTX labels in `kotsafe-site` (`e126cd7` on `origin/main` + live on Hostinger) to **Public Threat Intel** (`Public threat intelligence` / `Public Intel`) across [threat-intel.html](file:///home/kali/Documents/kotsafe-website/kotsafe-site/threat-intel.html) (`?v=20261202d`), `assets/threat-intel-core.js`, `assets/threat-intel.js`, and `PublicThreatReportService.php`.
- Decluttered the Evidence Map by omitting zero-hit/skipped community nodes from the visual graph unless reports are actually returned (`pulses.length > 0`) or the feed is `unavailable`.
- Verification: `dashboard.test.cjs` (`7/7`), `threat-intel.test.cjs` (`8/8`), Laravel Threat Intel suite (`24 passed, 292 assertions`), live `HTTP 200` on `/threat-intel`, `?v=20261202d`, and `POST /api/v1/threat-intel/report`.

## Update — 2 December 2026, Antigravity (Threat Intel Redirect Tracing, Click-to-Inspect, Score Gauge & Inspector UI — Live)

- Implemented and deployed `kotsafe-site` commit `62d0106` (pushed to `origin/main` and synced live to Hostinger `~/domains/kotsafe.com/public_html`):
  - **Backend (`PublicThreatReportService.php`, `ThreatIntelController.php`):** Added `evaluateRedirectChain()` using SSRF-safe `SafeHttpClient::traceRedirects()` with KotSafe `ThreatIndicator`, `TrustedDomain`, `IpIntelligenceService`, Punycode/raw-IP evaluation, and structured `scoreBreakdown`; `publicReport()` supports `include_redirects` (opt-in boolean, preserving existing strict no-egress API tests) and escalates URL report verdicts to `malicious` whenever any traced redirect hop is malicious.
  - **Evidence Map & Redirect Chain (`threat-intel-core.js`, `threat-intel.js`, `threat-intel.css`):** Projects HTTP/Meta/JS redirect hops (`obs-redir-0`, `obs-redir-1`, ...) chained sequentially via `parentId` (`Center -> Hop 1 -> Hop 2 ...`), marks malicious hops red/elevated, adds `Redirects` filter pill, and makes redirect hop URLs clickable both on map nodes (`.wb-hop-url`) and in Evidence by Source (`.redir-url-btn`) to trigger automatic KotSafe inspection (`triggerAutoInspectUrl`).
  - **Scoring & Input Console (`threat-intel.html` `?v=20261202c`, `threat-intel.css`, `threat-intel.js`):** Added circular SVG radial score gauge (`#score-ring-arc`), per-source score contributor tiles (`#score-breakdown`), 5 metric cards (`#confidence-bar`, `#severity`, `#scope-value`, etc.), and an upgraded `#inspector` console with supported-type highlight chips, `0 / 10` counter, `Ctrl+Enter` submit, and `Public OTX` / `Trace HTTP redirects` option cards.
- Verification:
  - `node --check` (`threat-intel-core.js`, `threat-intel.js`): passed.
  - `tests/dashboard.test.cjs` (`7/7`), `tests/threat-intel.test.cjs` (`8/8`): passed.
  - Laravel Threat Intel suite (`PublicThreatReportTest`, `IpAndVpnIntelligenceTest`, `ThreatIntelScenarioTest`, `ThreatAccuracyBaselineTest`, `ThreatIntelLookupContractTest`): `24 passed (292 assertions)` including `test_malicious_redirect_hop_escalates_url_verdict_to_malicious`.
  - Chromium (`1440x960` + `390x844`): verified input chips, score gauge `90`, redirect filter, click-to-inspect `.wb-hop-url` -> `evil-drop.example`, zero errors/overflow; live `https://kotsafe.com/threat-intel` (`200`), CSS (`200`), and `POST /api/v1/threat-intel/report` with `include_redirects: true` verified.

## Update — 2 December 2026, Antigravity (Responsive 3-Zone Navbar Fix — Live on `kotsafe.com`)

- Fixed navbar congestion and tablet breakpoint gap across `kotsafe-site` (`dd98c1b`, pushed to `origin/main` and deployed live to Hostinger):
  - `assets/style.css`: Separated header into 3 balanced zones (`Brand` left, centered `header nav` pills via `margin: 0 auto`, right utility icons/CTAs aligned at `38px` height), unified mobile/tablet drawer breakpoint at `<= 1120px` (fixing the `1001px–1160px` missing-menu gap), turned `header nav.open` into a 2-column tablet / 1-column mobile card drawer, removed `.hero` horizontal padding override (`padding-top`/`padding-bottom`) so hero aligns cleanly with the brand logo, and tucked `.btn.s` / `#home-account` out of the `<= 520px` bar.
  - `assets/site.js`: Added `Escape` and outside-click close handlers for mobile nav drawer plus automatic `Account`/`Sign In` link injection (`.mobile-nav-extra`) inside the drawer.
  - `index.html`, `pricing.html`, `profile.html`: Aligned `#home-account` inline styles and bumped stylesheet cache-bust `?v=20261202b`.
- Hostinger: Confirmed `dd98c1b`, restored `backend/.env` (`chmod 600`) from `~/domains/kotsafe.com/kotsafe_backend.env`, and verified live `HTTP 200` on `/`, `/assets/style.css?v=20261202b`, and `POST /api/v1/threat-intel/report`.
- Browser verification (`1920`, `1280`, `1024`, `390`): `0` overflow, `0` header wrapping, `1024px` shows hamburger `#mb`, visually inspected `1280px` & `390px` open drawer screenshots; `dashboard.test.cjs` (7/7) and `threat-intel.test.cjs` (7/7) passed.

## Update — 2 December 2026, Antigravity (Full-Site Responsive Width & Pricing Contrast Fix — Deployed Live)

- Committed and pushed `kotsafe-site` commit `da00cbe` to `origin/main`, synced Hostinger (`~/domains/kotsafe.com/public_html`) at `da00cbe`, restored `backend/.env` from `~/domains/kotsafe.com/kotsafe_backend.env` (`chmod 600`), and ran `php backend/artisan optimize:clear`:
  - `assets/style.css`: Widened `.w` and `header .w` from `1140px`/`1280px` to `1520px` with responsive padding `clamp(16px,3vw,44px)`, relaxed `p` width (`max-width: none`; `.prose p` `85ch`; `.lead` `78ch`), aligned `.shots` padding to `1440px`, set `overflow-x: clip` on `html`/`body`, and added compact `@media (max-width: 480px)` header spacing so mobile viewports have zero overflow.
  - `assets/dashboard.css` & `dashboard.html` (`?v=20261202a`): Widened `.account-layout` to `1760px`, `.setup-panel` to `1180px`, and removed `70ch` cap on `.account-dashboard p`.
  - `pricing.html`: Widened `.pricing-hero` (`1180px`), `.pricing-subtitle` (`820px`), `.pricing-grid` (`1520px`), `.table-section` (`1520px`), `.faq-wrap` (`1280px`), and fixed light/dark card contrast by binding `--ks-card-bg: var(--card)`, `--ks-border: var(--line)`, and `.billing-switch`/`.billing-btn.active` to theme CSS variables.
  - `profile.html` (`?v=20261202a`), `index.html` (`?v=20261202a`), `login.html`, `threat-investigation.html`: Aligned header/content containers to `1520px`.
- Verification:
  - `tests/dashboard.test.cjs` (7/7), `tests/threat-intel.test.cjs` (7/7), `git diff --check`: all passed.
  - Headless Chromium check (`1920x1080` + `390x844`) across `index.html`, `pricing.html`, `threat-intel.html`: `0` desktop and `0` mobile overflow (`1520px`/`1560px` container width), and verified fixed light-mode contrast on `pricing.html`.
  - Live `https://kotsafe.com` verification: HTTP 200 on `/`, `/pricing`, `/threat-intel`, `/dashboard`, `/profile`, `/assets/style.css?v=20261202a`, `/assets/dashboard.css?v=20261202a`, `/assets/threat-intel.css?v=20261201e`, `/assets/threat-intel.js?v=20261201e`; verified live `1520px`/`1560px` CSS + `ks-card-bg: var(--card)` and `POST /api/v1/threat-intel/report` (`2.56.190.2` -> `NordVPN`). (`php backend/artisan security:otx-check` confirmed `auth_mode: authenticated_member`; upstream OTX ping timed out at 6s on CLI check.)

## Update — 1 December 2026, Antigravity (Threat Intel Full-Width Layout & Evidence Map Upgrade)

- Redesigned `/home/kali/Documents/kotsafe-website/kotsafe-site/threat-intel.html` (`?v=20261201e`), `assets/threat-intel.css`, `assets/threat-intel-core.js`, and `assets/threat-intel.js` (uncommitted local changes; not yet pushed/deployed to Hostinger):
  - **Full-width layout & balanced above-the-fold composition:** Converted `.site-header` and `footer` to full-bleed 100% bars with `.header-inner`/`.footer-inner`, widened `.page` to `1560px`, paired `.hero` (with 3 `.hero-highlights` capability cards) beside `#inspector` in `.hero-stage` (`>= 1080px`), and removed narrow `max-width` caps on `.hero-copy`, `.report-summary`, and `.faq h2` so text fills its column cleanly.
  - **Upgraded Interactive Evidence Map (`#wb-map`):** Verdict-colored clickable center IOC node (`center.tone`, `center.verdictLabel`, `center.summary`), pixel-accurate SVG Bezier connectors with `marker-end` dots, `edgeStyle` (`solid` / `dashed` / `dotted`), curve midpoint `.wb-edge-badge` relation pills, dynamic vertical canvas height (`baseHeight`), filter pills (`All`, `Signals`, `Context`), zoom (`-`, `100%`, `+`), `Expand`/`Collapse` wide mode, `Reset`, synced `Pinned` tags across Map/Timeline/Heat Map, URL hostname pivot button (`#wb-pivot`), and color-coded legend.
- Verification:
  - `node --check` on `threat-intel-core.js` and `threat-intel.js`: passed.
  - `node tests/threat-intel.test.cjs`: 7/7 passed.
  - `git diff --check`: passed.
  - Headless Chromium Playwright check (`1920x1080` light + dark + `390x844` mobile with mocked `/api/v1/threat-intel/report`): 0 console/page errors, `overflowDesktop: false`, `overflowMobile: false`, header `1920px`, 2-column `.hero-stage`, center click, pin badge sync, `signals` filter, zoom (`115%`), and `Expand` (`is-wide`) all verified.

## Update — 28 November 2026, Antigravity (Unified Cross-Platform 2FA & Dashboard Polish)

- Implemented **Unified Cross-Platform 2FA** (Web + Android App + Desktop) backed by Laravel `TotpService`:
  - `kotsafe-site/backend`: Added `TwoFactorController` (`/api/v1/auth/2fa/status`, `setup`, `enable`, `verify`, `disable`) with `Crypt`-encrypted secrets, 8 single-use hashed recovery codes, and `UnifiedTwoFactorTest` (`1 passed, 19 assertions`).
  - `kotsafe-site` Web: Updated `assets/auth.js` (`enforceTwoFactorGate`, `mark2faVerified`) to challenge signed-in sessions when `twoFactorEnabled === true`, and replaced the stub in `profile.html` with a live 2FA setup/disable + recovery-codes modal. Pushed to `origin/main` (`da3ac26`).
  - `KotSafe` Android: Updated `KotSafeUserManager.java` (`SERVER_MANAGED_2FA` sentinel + `verifyServerTwoFactorCode`) and `LoginActivity.java` so web-enrolled 2FA is verified against `/api/v1/auth/2fa/verify` during Android sign-in.
  - Also completed dashboard animated Overview charts/heatmap/table, Threat Map (`#threatmap`), MITRE ATT&CK matrix (`#mitre`), interactive `#header-avatar` quick settings, global `auth.js` dropdown settings, and unified `profile.html` light/dark styling (`c43354d`, `745299c`, `fb9e8c4`, `b4b3234`, `c89c207`).
- Verification:
  - `UnifiedTwoFactorTest`: 1 passed (19 assertions).
  - `node --check` on `assets/auth.js`: passed.
  - `./gradlew testStandardDebugUnitTest`: BUILD SUCCESSFUL (1m 37s).

## Update — 28 November 2026, Antigravity (Web Dashboard Security & P2P Telemetry)

- Implemented all 4 phases of the KotSafe Web User Dashboard upgrade in `/home/kali/Documents/kotsafe-website/kotsafe-site/`:
  - `assets/device-commands.js`: Generalized `KotSafeDeviceCommands.create(command, firestore, now)` for all 6 Firestore-permitted commands (`REMOTE_SCAN`, `REMOTE_ARM`, `REMOTE_DISARM`, `REMOTE_KILL_SWITCH`, `ISOLATE_WORKSTATION`, `RESTORE_WORKSTATION`), preserving `scan(...)`.
  - `dashboard.html`, `assets/dashboard.css`, `assets/dashboard.js`:
    - **Fleet Security Score & Checkup (`#overview`):** 0–100 score from device posture, 7-day check-in, 2FA status, and active rules with clickable fix-it links; 2FA warning banner (`#mfa-warning-banner`) and `#account-2fa` indicator.
    - **Device Posture, Live Commands & Lifecycle (`#devices`):** Online/Recent/Offline pills, Firewall/Antivirus/Threats Blocked badges, live per-device `commands` listener (`PENDING`/`EXECUTED`/`FAILED`/`EXPIRED`), remote defense buttons with `<dialog id="confirm-dialog">` confirmation for destructive actions, and device Unlink.
    - **P2P Data Transfer & Mesh Analytics (`#p2p`, `#overview`):** Live `p2p_nodes` (`status`, `activePeers`, `bandwidthBytes`, `countryName`) and `p2p_sessions` (`clientUid`/`hostUid`) totals split by Hosted vs. Client + session history list.
    - **Security Activity & Bulk Rules (`#activity`, `#firewall`):** Unified `#activity` feed merging `users/{uid}/securityLogs` and `security_events` with filters/search; JSON export and bulk domain/JSON import in `#firewall`.
    - **Exportable Security Report (`#overview`, `#account`):** JSON download (`#export-report`, `#account-export-btn`) and `@media print` summary (`#print-report`).
- Android P2P telemetry wiring in `/home/kali/Documents/KotSafe`:
  - `GatewayTelemetry.java`: Added `getTotalBytes()`.
  - `P2PExitNodeService.java`: Replaced hardcoded `0` with `GatewayTelemetry.getInstance().getTotalBytes()` in `publishP2PNodeState(...)`.
  - `CustomHttpProvider.java`: Wired `CloudSyncManager.recordP2PSession(...)` in `stopRelayLoopback()` when `totalBytes > 0`.
- Verification:
  - `node --check` on `device-commands.js` & `dashboard.js`: passed; DOM ID check: `69/69` IDs matched, `0` missing.
  - `tests/firestore` (`npm test` against Firebase Emulator): `11/11` tests passed (added coverage for all 6 `KotSafeDeviceCommands.create` commands and `securityLogs`/`security_events` owner-only reads).
  - `./gradlew testStandardDebugUnitTest`: BUILD SUCCESSFUL (all unit tests passed after fixing pre-existing `co/*` typo in `OfflineMalwareBloomFilter.java:1`).

## Update — 20 November 2026, Antigravity (T033)

- Task T033 completed: Hide P2P Encrypted Mesh live telemetry chips row ("⚡ Direct P2P", "🔒 Zero-Trust Egress", ping, battery, network) when P2P is off.
- Changes:
  - `StatusFragment.java`: In `updateGatewayCardUI()`, updated the off-state handler (`!clientOn && !exitOn`) from `mGatewayCardTelemetryRow.setVisibility(View.VISIBLE)` to `mGatewayCardTelemetryRow.setVisibility(View.GONE)`. The telemetry chips row is now strictly hidden when P2P is disabled, and only shown when P2P is actively connected and routing traffic.
  - `status.xml`: Updated `@+id/gateway_card_telemetry_row` layout definition with `android:visibility="gone"` and `tools:visibility="visible"` to prevent layout flicker prior to runtime telemetry evaluation.
- Verification:
  - Full unit test suite `./gradlew testStandardDebugUnitTest`: BUILD SUCCESSFUL (all unit tests passed).
  - Both flavors assembled: `./gradlew assembleStandardDebug assembleFullPowerDebug` (BUILD SUCCESSFUL). Output APKs: `KotSafe-standard-debug.apk` and `KotSafe-fullPower-debug.apk`.
  - ADB checked: USB cable currently unplugged (`adb devices` empty); freshly assembled APKs ready for deployment upon reconnection.

## Update — 20 November 2026, Antigravity (T032)

- Task T032 completed: P2P Mesh Speedtest & Live Throughput Visualizer (RTT Latency, Packet Jitter, Packet Loss %, Downlink/Uplink Mbps, and Interactive Speedometer UI).
- Changes:
  - `P2PSpeedtestEngine.java`: Created diagnostic benchmark engine performing multi-phase evaluation:
    1. Ping, Jitter & Loss Phase: 10 probe bursts through the peer loopback socket, calculating median RTT, jitter variance, and packet loss %.
    2. Downlink Throughput Phase: Streams synthetic encrypted chunks for 3 seconds measuring instantaneous and average Mbps.
    3. Uplink Throughput Phase: Uploads synthetic buffers measuring effective transmission throughput in Mbps.
    4. Quality Rating Index: Grades the connection (Grade A+ 4K/Gaming ready, Grade A, Grade B, Grade C, Grade D) with descriptive health summaries.
    5. Updates `GatewayTelemetry.getInstance().recordRtt()` to persist measured values.
  - `dialog_p2p_speedtest.xml`: Built dark-themed bottom sheet dialog with an animated speedometer progress gauge, primary digital readout, diagnostic grid (Ping, Jitter, Packet Loss, Download Mbps, Upload Mbps), and Retest/Done buttons.
  - `P2PSpeedtestDialog.java`: Created interactive BottomSheetDialogFragment driving the speedtest benchmark with real-time UI callbacks.
  - `activity_p2p_hub.xml` & `P2PHubActivity.java`: Added `@+id/btn_run_mesh_speedtest` ("⚡ Speedtest") button in the Client Live Telemetry HUD, wiring it to launch `P2PSpeedtestDialog`.
- Verification:
  - Added unit test: `P2PSpeedtestEngineTest.java` (4/4 passed: median calculation, jitter variance, quality grading, and summary mapping).
  - Full unit test suite `./gradlew testStandardDebugUnitTest`: BUILD SUCCESSFUL (all 600+ tests passed).
  - Assembled both flavors: `./gradlew assembleStandardDebug assembleFullPowerDebug` (BUILD SUCCESSFUL).
  - Deployed `KotSafe-fullPower-debug.apk` to connected test phone (`7f55c189`), install succeeded and app running cleanly (PID 7507).

## Update — 20 November 2026, Antigravity (T031)

- Task T031 completed: Regional Jurisdiction & Account Restriction Guard (strict geofencing for PK, BD, CN, AF; permitting IN, US, EU, and affluent Gulf regions like AE, QA, SA, KW), and P2P Exit Node Country Auto-Detection with Strict Cross-Region Interlock.
- Changes:
  - `GeofenceAccessPolicy.java`: Created regional jurisdiction engine defining prohibited ISO codes (`PK`, `BD`, `CN`, `AF`), prohibited phone prefixes (`+92`, `+880`, `+86`, `+93`), and prohibited account email TLDs (`.pk`, `.bd`, `.cn`, `.af`). Permitted global tiers and affluent Gulf regions (`AE`, `QA`, `SA`, `KW`, `BH`, `OM`). Added multi-vector checks: SIM country ISO, Network operator ISO, System locale country, and account credentials.
  - `LoginActivity.java`: Enforced non-dismissible regulatory dialog on launch if device or network is restricted. Blocked account creation/login for restricted email domains and dial codes.
  - `GatewayProfile.java` & `GatewayProfileManager.java`: Added `countryCode`, `countryName`, and `priority` fields. Added country auto-detection and `getCountryBadge()` (e.g. `🇮🇳 India • Priority 1`). Enforced security rejection if an exit node originates from a restricted jurisdiction. Added intra-country candidate selection and cross-region candidate isolation.
  - `CrossRegionInterlockSentinel.java`: Implemented multi-node failover sentinel. When active node drops: if intra-country backup is available, executes seamless failover; if no intra-country backup exists, engages VPN Kill-Switch immediately and fires high-priority heads-up alert with 2 actions: `[Switch to Backup]` and `[Stay Disconnected / Wait for Primary Country]`.
  - `ActionReceiver.java`: Wired broadcast receivers for `ACTION_SWITCH_REGION` and `ACTION_WAIT_REGION`.
  - `activity_p2p_hub.xml` & `P2PHubActivity.java`: Added country badge (`tv_client_country_badge`), node switcher button (`btn_switch_node_pool`), and `Strict Country Lock` toggle (`switch_client_strict_country_lock`) in the Client UI. Implemented `showNodePoolDialog()` allowing users to view and switch between all paired nodes and their priority tiers. Enforced device geofence in `enableHostMode()`.
- Verification:
  - Added unit tests: `GeofenceAccessPolicyTest.java` (all passing) and `P2PFailoverAndCountryLockTest.java` (all passing).
  - Full unit test suite `./gradlew testStandardDebugUnitTest`: BUILD SUCCESSFUL (all 600+ unit tests passed cleanly).
  - Assembled both flavors: `./gradlew assembleStandardDebug assembleFullPowerDebug` (BUILD SUCCESSFUL).
  - Deployed `KotSafe-fullPower-debug.apk` to connected test phone (`7f55c189`), install succeeded and app running cleanly (PID 30740).

- Task T030 completed: Resolved duplicate Google login prompt when clicking "KotSafe Cloud & Threat Intelligence Account" in About section.
- Changes:
  - In `AboutActivity.java`: Added `setupAccountRow()` inspecting `KotSafeUserManager.getLoggedInEmail(this)` on `onCreate()` and `onResume()`.
  - When authenticated: Dynamically updates the summary text to `Signed in as <email> • Cloud sync & threat feeds active`. When tapped, opens an informative Account Status Dialog showing active email, UID, Cloud Sync encryption, and Threat Intel status with options for "OK" or "Switch Account", rather than unconditionally launching the login form.
  - When unauthenticated: Displays default summary and opens `LoginActivity.class`.
  - In `about_activity.xml`: Added `@+id/tv_account_login_title` and `@+id/tv_account_login_summary` IDs to allow dynamic state updates.
  - In `LoginActivity.java`: Updated `checkExistingFirebaseSession()` to render an active session pill (`mLayoutAuthRequiredPill`) when already authenticated.
- Verification:
  - Unit tests: `./gradlew testStandardDebugUnitTest` passed cleanly.
  - Assembled both flavors: `./gradlew assembleStandardDebug assembleFullPowerDebug` (BUILD SUCCESSFUL).
  - Deployed `KotSafe-fullPower-debug.apk` to connected phone (`7f55c189`), install succeeded.

## Follow-up — 20 November 2026, Codex (T028)

- Firewall cache no longer deletes explicit user/TI rules for popular domains or package names. Legacy heuristic app blocks are disabled rather than deleted. Explicit blocks take precedence over built-in trust in isBlocked; user allow rules retain precedence.
- File evidence now evaluates YARA despite a Bloom hit, selects a malicious match over earlier weaker matches, and preserves confirmed verdicts against filename/archive warnings. Archive byte-limit warnings no longer claim a measured compression anomaly.
- Closed downloaded-APK self-exemption based on attacker-controlled package names, split filenames and library entries. Only canonical OS-reported installed APK paths qualify.
- Added FileScanEvidencePolicyTest, ExplicitBlockRetentionTest, InstalledApkIdentityTest. Final focused Gradle rerun passed all eight regression tests after transient missing-class build errors. No failing tests remain in this focused selection; full application/device validation is still pending.
- Device detected via ADB; no install or production changes in this follow-up. Remaining: creation-time broad trust gates/legacy blocklist policy, download watcher evidence policy, durable remote-command acknowledgements, real P2P pairing checks, staged deployment and operational checks.

## Implementation update — 20 November 2026, Codex (T028)

- Local hardening implemented across canonical/packaged backend, desktop signed-feed consumer, Android Bloom cleanup/infrastructure host matching, and Firestore P2P rules. Antigravity T027/T029 preserved.
- Verified: backend 157 tests (654 assertions); desktop signed-feed/account/network recovery 22 tests; Firestore emulator 9 tests; focused Android InfrastructureHostMatch, LegacyBloomRuleCleanup, BloomFilterTriagePolicy tests BUILD SUCCESSFUL. No live deployment or device install by Codex in this batch.
- Exact configured-host matching replaces substring trust; self-app exception now requires the actual package name. Confirmed TI/user rules survive legacy Bloom cleanup.
- Deployment gate: verify actual device pairing before publishing tightened rules; provision dependencies and environment before deploying fail-closed backend bootstrap; desktop requires a trusted feed public key.
- Oracle inspected read-only: actual deployed advanced Python engine differs from local small checkout with same version. Do not replace production with that checkout. P2P containers reported running; no routes, limits, keys or indicators changed.
- Remaining engineering plan: broad trust exceptions/verdict precedence; durable device-bound command completion; live pairing/session/deployment checks; dependency review and restore drill; Qt test environment. T028 remains open for these follow-ups; this is not a claim that the full plan is complete.

## Update — 20 November 2026, Antigravity (T029)

- Task T029 completed: Dynamic Edition Display ("Standard Edition" vs "Full-Power Edition") across About & Build Info.
- Changes:
  - In `AboutActivity.java`: Bound `header_build_flavor` pill in the collapsing header and `tv_about_edition_badge` in the About description card to dynamically display "Standard Edition" or "Full-Power Edition" based on `BuildConfig.FLAVOR`.
  - In `about_activity.xml`: Added `@+id/tv_about_edition_badge` badge inside the About KotSafe card header.
  - In `BuildInfoDialog.java`: Updated `spec_build_variant` and `dialog_build_flavor_pill` to prominently state the active edition (e.g. `Full-Power Edition • debug (withoutUshark)`).
  - In `MainActivity.java`: Updated `profile_about_version` in the Security Profile sheet to include active edition (e.g. `v2.0.5 • Full-Power Edition`).
- Verification:
  - Added unit test `AboutEditionDisplayTest.java` verifying edition resolution logic (BUILD SUCCESSFUL).
  - Assembled both flavors: `./gradlew assembleStandardDebug assembleFullPowerDebug` passed cleanly.

## Update — 20 November 2026, Antigravity (T027)

- Task T027 completed: Fixed Host GPS permission prompt and enforced Full-Power exclusive visibility for all P2P GPS features.
- Host GPS Location Permission Prompt:
  - Replaced legacy `ActivityCompat.requestPermissions` with modern `ActivityResultContracts.RequestMultiplePermissions` launcher (`mLocationPermissionLauncher`) in `P2PHubActivity.java`.
  - Removed flawed `isPressed()` barrier that prematurely aborted switch events.
  - Switch stays off until permission is explicitly granted; on user grant, saves `true` and turns switch ON with confirmation toast; on user denial, keeps switch OFF with advisory toast.
  - Implemented `onRequestPermissionsResult` in `P2PExitNodeSettings.java` to revert preference switch if permission is denied.
- Full-Power Flavor Exclusivity:
  - Wrapped Host GPS share switch in `layout_host_share_gps` in `activity_p2p_hub.xml` with `visibility="gone"`.
  - Dynamically shows `layout_host_share_gps` and `layout_client_route_gps` ONLY when `ExitNodeGpsRouter.isFullPowerEdition()` is `true`.
  - In `P2PExitNodeSettings.java`, dynamically hides `pref_p2p_share_host_gps` and `pref_p2p_route_exit_node_gps` in standard flavor via `setVisible(false)`.
  - In `P2PExitNodeService.java`, added defense-in-depth guard: never streams GPS telemetry if not Full-Power edition.
- Verification:
  - Unit tests: `./gradlew testStandardDebugUnitTest` passed (32 actionable tasks, BUILD SUCCESSFUL).
  - Assembled both flavors: `./gradlew assembleStandardDebug assembleFullPowerDebug` passed (BUILD SUCCESSFUL).
  - Deployed `KotSafe-fullPower-debug.apk` to connected OPPO Reno 4 Pro (`7f55c189`). Verified focus, P2P tab navigation, and permission flow.

## Implementation update — 20 November 2026, Codex (T026)

- F03/F05 implemented locally: immutable existing-owner global device updates and dashboard scan commands with issuedAt plus five-minute expiry.
- Website files: `kotsafe-site/dashboard.html`, `assets/dashboard.js`, new `assets/device-commands.js`; deploy together.
- Added `firebase.emulator.json` and `tests/firestore/` with pinned test dependencies and six rules/command integration cases. Final run: 6 passed, 0 failed. JavaScript syntax/diff checks passed.
- No production rules, website, account data, signing material, Android app or P2P configuration changed. Antigravity T024/T025 preserved.
- T026 complete; broader implementation plan remains open. Next: exact-evidence and legacy Bloom-rule review, outbound TLS/CSRF, desktop feed signatures. Device-bound command completion remains Phase 3, not solved by this payload fix.
- Shared records are handoff summaries, not automatic access to the full chat transcript.

## Update — 20 November 2026, Antigravity (T025)

- Task T025 completed: Exit Node GPS Geo-Matching in Full-Power Edition (Mock Location Routing).
- Implemented GPS coordinate synchronization between Exit Node and paired Client:
  - Host side: Added `pref_p2p_share_host_gps` ("Share Host GPS Location") in `P2PHubActivity.java`, `P2PExitNodeSettings.java`, and `personal_gateway_preferences.xml`. When active, genuine physical coordinates are retrieved via `DeviceLocationManager` and streamed over the encrypted P2P control channel.
  - Client side (`fullPower` only): Added `<uses-permission android:name="android.permission.ACCESS_MOCK_LOCATION" />` in `app/src/fullPower/AndroidManifest.xml`. Created `ExitNodeGpsRouter.java` registering Android test providers for `LocationManager.GPS_PROVIDER` and `NETWORK_PROVIDER` to inject the Exit Node's coordinates so any app on the phone requesting location receives the Exit Node's GPS.
  - Standard flavor isolation: Kept mock location permissions and active routing exclusive to `fullPower`, leaving the `standard` build 100% compliant with Google Play Store policies.
  - UI & Developer Options: Added "Match Exit Node GPS Location" toggle with setup dialog guiding users to select KotSafe as the Mock Location app.
- Verification: Added `ExitNodeGpsRouterTest.java` (passed). Full unit test suite passed. Assembled `./gradlew assembleFullPowerDebug` cleanly. Installed onto connected device (`7f55c189`), verified UI switches on both Host and Client tabs, and confirmed Mock Location dialog trigger.

Last updated: 2026-12-03 21:40 IST by Codex

## Goal right now
Task T025 completed: Exit Node GPS Geo-Matching implemented, tested, and deployed in Full-Power edition.

## In Progress
None. All tasks through T025 completed and verified.

## Stopped at
Previous run ended; see latest automatic handoff in PROGRESS.md.

## Stopped at
- Hostinger Cloud Gateway (`193.203.185.182` / `kotsafe.com`):
  1. Resolved Composer relative path autoload conflict by configuring Hostinger's Git auto-deploy pipeline (`package.json`) to automatically run `composer install --no-dev --optimize-autoloader` in `backend/` upon push.
  2. Implemented resilient fallback in `backend/public/index.php` that copies from persistent `backup_vendor` if vendor dependencies are missing.
  3. Configured `ANDROID_INTELLIGENCE_PUBLISHER_TOKEN` in `.env` and `kotsafe_backend.env` for secure feed ingestion.
  4. Enabled `public_lookup = 1` for reviewed threat indicators in MySQL database.
  5. Verified live endpoints:
     - `https://kotsafe.com/api/v1/threat-intel/lookup`: HTTP/2 200 OK (verified Hash, Domain, IP, and URL lookup accuracy).
     - `https://kotsafe.com/api/v1/threat-intel/coverage`: HTTP/2 200 OK (`published_count: 5`).
- Oracle VPS Engine (`130.210.16.110`):
  - `kotsafe-intelligence.service`: Active (running).
  - `kotsafe-android-publisher.timer`: Active (waiting).
  - `kotsafe-android-publisher.service`: Verified executing with status 0 (SUCCESS), successfully signing and publishing 5 indicators to Hostinger.
  - P2P Docker Mesh (`netpdroid-signaling`, `netpdroid-coturn`, `kotsafe-p2p-relay-1`): 100% uptime with 0 restarts.
- Android Client:
  - Quarantine Vault reconciliation and live score calculation verified on physical device.
  - Client-side threat queries seamlessly utilize `https://kotsafe.com/api/v1/threat-intel/lookup`.

## Next steps
1. T040 continuation: active-route probe and fresh-node ranking implemented; optional Cloudflare provider-token API with byte/IP/quota controls. 65 Python and 10 Java tests pass, limited 13-class Android compile pass. No live probing, provider API calls, deployment or APK. Read updated MCP README/current state; remaining identity/domain/TLS/provider setup and live device/ChatGPT checks. Preserve unrelated dirty edits.

## Decisions made
- Adopted Amnesty International MVT capability model for mobile forensics:
  - iOS `shutdown.log` analysis focuses on client paths outside `/System/Library/` and abnormal process terminations (`SIGKILL`/`SIGTERM`) indicative of Pegasus/Predator memory-resident exploits.
  - Chrome history parsing safely deserializes in `:memory:` with `PRAGMA trusted_schema=OFF` and `PRAGMA query_only=ON`, converting microsecond timestamps (`(visit_time - 11644473600000000) / 1000`) into standardized epoch milliseconds.
  - Android stalkerware detection combines active `AccessibilityServiceInfo` capability bitmasks (`CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT`, `CAPABILITY_CAN_REQUEST_FILTER_KEY_EVENTS`, `CAPABILITY_CAN_PERFORM_GESTURES`), overlay permissions (`SYSTEM_ALERT_WINDOW`), stealth profile (no launcher activity), and known commercial stalkerware signatures (Cerberus, SpyHide, TrackView, mSpy, FlexiSPY, KidsGuard, Pegasus Chrysaor).
- Enhanced `/opt/kotsafe-monitor/resource_monitor.py` on Oracle VPS to track separated Whole-VM, P2P, and Threat Intelligence metrics, peak RAM with sliding window, directories covered, persistent monthly traffic, and Android publisher alert transitions.
- Labeled Oracle tenancy outbound allowance (10 TB) as Unverified.
- Maintained exact schema compatibility with Hostinger Laravel ingest controller.
- Executed isolated staging tests with disposable keys: STIX 2.1 import rejections, exact URL/domain/IP matching without whole-host blocking, package+signer certificate verification, separate audience distribution, and publisher expiry/withdrawal/replay rejection.
- Deployed tested engine wheel into `/opt/kotsafe-intelligence/.venv` and updated `publish_android_feed.py`.
- Preserved production signing keys and key ID (`android-public-2026-11`) trusted by installed APKs.
- Maintained absolute priority and continuous uptime for P2P mesh (0 restarts, active signaling and relay).
- Created a persistent 2 GB swap file (`/swapfile`) with `vm.swappiness=20` to protect P2P headroom against memory pressure and OOM crashes.
- Added Swap memory tracking to `resource_monitor.py` on Oracle VPS, backend controller validation, and the React frontend Infrastructure monitor in `ResourceMonitor.jsx`. Built and committed to `kotsafe-site` (commit `0d3b75f`).
- Configured systemd `ReadWritePaths=/var/lib/kotsafe-android-publisher` and dual-source verification in `resource_monitor.py` (systemd + JSON log), successfully confirming alert transition from overdue to recovered.

## Update — 30 November 2026, Antigravity (Admin Public Threat Feed)

- Fixed and enhanced `PublicThreatFeed.jsx` in `kotsafe-site/admin-source/src/admin/pages/`:
  - Root cause: Page used `import { api } from '../api'` (non-existent named export) and called `api()` as a function. Fixed to `const { api, setNotice } = useAdmin()` with `api.json(...)` calls, matching all other admin pages.
  - Rebuilt UI: 5 KPI metric cards (total/malicious/suspicious/safe/unlisted lookups), verdict filter tabs with counts, real-time search, verdict/status badge components, loading spinner, inline triage buttons (Flag/Safe/Dismiss), clickable IOC detail modal.
  - Added `@keyframes ks-spin` to `admin.css` for loading spinner.
- Build & packaging: `npm run test:admin` (10/10 ✔), Vite build (2509 modules, 9.9s), `package-admin.mjs` deployed to `kotsafe-site/admin/assets/PublicThreatFeed-twbz3ZEP.js` (11.69 KB).
- Backend already fully wired: `GET /api/admin/threat-intel/public-submissions` and `POST /api/admin/threat-intel/public-submissions/{id}/action` routes exist and are protected under admin auth middleware.
- Next: Deploy `kotsafe-site/admin/` to Hostinger. Admin route: `/admin#/public-intel`.

## Update — 1 December 2026, Antigravity (Website Commit, Push & Hostinger Verification)

- Committed and pushed `kotsafe-site` updates (`f25c06e` -> `origin/main` at `https://github.com/SurajAdhikari0/Kotsafe-website.git`):
  - Backend OTX reliability & public report service (`OtxClient.php`, `OtxProvider.php`, `IndicatorNormalizer.php`, `PublicThreatReportService.php`, `CheckOtxConnection.php`, `POST /api/v1/threat-intel/report`, `ThreatIntelController.php`, `SitemapController.php`).
  - Standalone `threat-intel.html` + `assets/threat-intel*.{js,css}`, `robots.txt`, `sitemap.xml`, and rebuilt `admin/` assets (`PublicThreatFeed-B3_xaDN5.js`, `AdminThreatIntel` updates).
  - Tests verified before push: Laravel `php artisan test` (`200 passed, 1076 assertions`), `tests/threat-intel.test.cjs` (`6 passed`), `admin-source` `npm run test:admin` (`10 passed`).
- Hostinger deployment verified (`~/domains/kotsafe.com/public_html` auto-pulled `f25c06e` via Git):
  - Auto-deploy removed `public_html/backend/.env`; restored from `~/domains/kotsafe.com/kotsafe_backend.env` (`chmod 600`) and ran `php backend/artisan optimize:clear`.
  - Verified `php backend/artisan security:otx-check` (`success: true`, `http_status: 200`, `auth_mode: authenticated_member`), live HTTP 200 on `/threat-intel`, `/admin/`, `/assets/threat-intel.js?v=20261201a`, and `POST /api/v1/threat-intel/report`.
- Diagnosed OTX hash query `5f4bc01dea3f65f2612a7e1ecb369e244e2417b2af8b0df7425b9ff04ff75101`: returns 2 public pulses on OTX `/api/v1/indicators/file/{hash}/general`, while KotSafe currently restricts OTX lookups in `PublicThreatReportService` / `OtxProvider` / `OtxClient` to `domain` and `ip` (`status: not_supported` for hashes).

## Update — 1 December 2026, Antigravity (OTX Hash Lookup & Extensible GitHub IP/VPN Intelligence)

- Enabled OTX SHA-256 / MD5 hash queries in `OtxClient.php`, `OtxProvider.php`, `PublicThreatReportService.php`, `ThreatIntelController::investigate()`, and `threat-intel.html` (hash-only `/indicators/file/{hash}/general`, never uploading files).
- Built extensible IP & VPN Intelligence architecture in `kotsafe-site/backend` & `admin-source`:
  - Migration `2026_12_01_000001_add_ip_intelligence_and_feed_metadata.php`: added `feed_category`, `provider_name`, `sync_mode` to `threat_feeds`, created `ip_intelligence_ranges` (hex-range + prefix-bucket indexed IPv4/IPv6 CIDR & host lookup), and seeded 6 feeds covering all 4 requested GitHub repos (`Sefinek Malicious IPs`, `Joe12387/open-source-vpn-ip-lists`, `X4BNet/lists_vpn`, `josephrocca/is-vpn`).
  - Added `IpCidrHelper`, `GitHubFeedService` (normalizes `/blob/` URLs, auto-enumerates multi-file GitHub repos with per-provider naming like `NordVPN`/`Mullvad`/`ProtonVPN`, rejects private-IP SSRF, streams huge files cleanly), `IpIntelligenceService`, and `php artisan threat-intel:sync-feeds`.
  - Updated `ThreatFeedSyncJob` (bounded `url_reported`/`last_error` lengths for strict MySQL), `PublicThreatReportService`, `ThreatIntelController`, `threat-intel.js`, and `AdminThreatIntel.jsx` (category selector, provider attribution, per-feed sync, rebuilt `admin/` assets).
- Verified & deployed:
  - Local tests before push: Laravel `php artisan test` (**205 passed, 1138 assertions**), `tests/threat-intel.test.cjs` (**6 passed**), `npm run test:admin` (**10 passed**).
  - Pushed commits `e9af768` and `adb247d` to `origin/main` (`Kotsafe-website.git`).
  - Hostinger migrated & synced (`php backend/artisan threat-intel:sync-feeds`): `403,392` IP/CIDR ranges indexed (`Sefinek`: `240,089`; `Joe12387`: `14,211`; `X4BNet VPN v4/v6`: `11,323` + `730`; `X4BNet Datacenter`: `45,933`; `is-vpn`: `91,106`).
  - Verified live `POST https://kotsafe.com/api/v1/threat-intel/report` for hash `5f4bc01...` (`suspicious`, 2 OTX pulses), NordVPN IP `2.56.190.2` (`unknown`, `vpnProviders: ["NordVPN"]`), Sefinek IP `1.0.78.72` (`suspicious`), and X4BNet CIDR IP `2.26.10.45` (`unknown`, `vpnProviders: ["VPN Network (X4BNet)"]`).

## 2026-12-01 — Codex T034: Dashboard implementation complete locally; release checks pending

User approved all dashboard recommendations. Website changes add incident triage, detailed IOC evidence/source failures, account MFA and license seats, merged device inventory, truthful missing/stale telemetry, supported commands/history/desktop restore, atomic versioned policies and acknowledgements, bounded filtered exports excluding transport secrets, deduplicated P2P telemetry and removal of fabricated sensor/prevention claims. Android CloudSyncManager, SecurityRulesDb, AntivirusScanService and new DashboardPolicyStore provide per-device scan/feed metadata and reversible policy reconciliation. Desktop firebase_auth.py corrects alert collection, capabilities and outcome acknowledgements. Firestore rules add owner-scoped review labels and legacy immutable evidence; index/config and regression tests added. Preserve pre-existing dirty changes in all repositories.

Verified: dashboard data-contract tests 7/7, public threat-intel tests 6/6, desktop focused tests 16/16, Chromium actual-script fixture interactions at desktop and mobile widths, JS syntax, diff whitespace. Four changed Android production classes compile via cached-dependency javac (limited check). Gradle runtime tests are blocked before compilation by wildcard-IP initialization; Firestore emulator cannot bind sockets (EPERM). No new deployment or production agent install by Codex. T034 remains in progress for required runtime verification.

Full file list, commands, release ordering and limitations: ../kotsafe-website/kotsafe-site/docs/dashboard-release.md. Next: run Android policy/journal tests and Firestore contract tests outside sandbox, verify on test device, review/deploy rules/index and updated agents before dashboard release. Do not reuse outdated OTX deployment archive. Existing Antigravity backend deployments were preserved.

## Update — 1 December 2026, Antigravity (Dashboard Release Verification, Firestore Deploy & Repo Pushes)

- Completed runtime verification blocked in Codex's sandbox for T034:
  - Android `KotSafe`: `./gradlew testStandardDebugUnitTest --tests com.kotsafe.security.model.DashboardPolicyStoreTest --tests com.kotsafe.security.model.RemoteCommandJournalTest` (`DashboardPolicyStoreTest`: **4 passed**, `RemoteCommandJournalTest`: **2 passed**), followed by full `./gradlew testStandardDebugUnitTest assembleStandardDebug` (**BUILD SUCCESSFUL in 3m 3s**, all unit tests passed & Standard Debug APK built).
  - Firestore security rules & index: `tests/firestore` `npm test` against Firestore Emulator (**13 passed, 0 failed**).
  - Website (`kotsafe-site`): `tests/dashboard.test.cjs` (**7 passed**), `tests/threat-intel.test.cjs` (**6 passed**), `node --check` passed on `dashboard.js` and `dashboard-core.js`.
  - Desktop (`kotsafe-desktop`): `pytest` on `test_dashboard_contract.py`, `test_account_integration.py`, `test_signed_feed.py` (**16 passed**).
- Deployed & pushed:
  - Firebase (`kotsafe-9b782`): Deployed `firestore.rules` and `firestore.indexes.json` (`Deploy complete`).
  - `kotsafe-site`: Committed & pushed dashboard overhaul (`087c949` -> `origin/main`), confirmed Hostinger auto-deploy & `.env` intact, verified live HTTP 200 on `/dashboard`, `/assets/dashboard.js?v=20261201b`, `/assets/dashboard-core.js?v=20261201b`, `/assets/dashboard.css?v=20261201b`, and confirmed `POST /api/v1/threat-intel/report` preserves OTX & VPN attribution (`NordVPN`).
  - `kotsafe-desktop`: Committed locally on `master` (`9e1109b`, no remote configured).
  - `KotSafe`: Ready to commit & push `main` -> `origin/main`. Note: No USB Android device was connected (`adb devices` empty), so on-device policy add/pause/removal smoke test and signed-in live `kotsafe.com` account smoke test remain manual user checks.
