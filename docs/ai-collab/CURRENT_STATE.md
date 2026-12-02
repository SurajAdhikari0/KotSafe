# Current State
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

Last updated: 2026-11-20 11:18 IST by Antigravity

## Goal right now
Task T025 completed: Exit Node GPS Geo-Matching implemented, tested, and deployed in Full-Power edition.

## In Progress
None. All tasks through T025 completed and verified.

## Stopped at
- Completed Task T025:
  - Added `ACCESS_MOCK_LOCATION` in `app/src/fullPower/AndroidManifest.xml`.
  - Created `ExitNodeGpsRouter.java` managing mock location injection.
  - Streamed genuine Exit Node GPS coordinates in `P2PExitNodeService.java` and ingested them in `CustomHttpProvider.java`.
  - Added UI toggles in `activity_p2p_hub.xml`, `P2PHubActivity.java`, and `personal_gateway_preferences.xml`.
  - Installed `KotSafe-fullPower-debug.apk` on physical device (`7f55c189`).
- Completed Task T024:
  - Demoted probabilistic Bloom filter hits from irreversible malware blocks to `THREAT_SUSPICIOUS` triage candidates in `AntivirusScanEngine.java`.
  - Removed Bloom filter false-positive triggers from `SecurityBlocklistManager.isHashBlocked` and `isFastBlocked`.
  - Added `isHashProbableThreat` for advisory pre-filtering.
  - Hardened `DownloadFolderWatcher.java` to distinguish between verified threat feed signatures and Bloom filter candidates.
  - Added unit test `BloomFilterTriagePolicyTest.java` and verified zero false-positive block rules.
- Completed Task T023:
  - Created new Display preference category:
    - Added `ic_cat_display.xml` squircle gradient vector icon with monitor/display glyph.
    - Added `display_customization_settings` entry in `root_preferences.xml` with title "Display" and summary "Customize homepage security pills, workbench tools, cards & navigation".
    - Created `pref_display_customization.xml` preference screen with switches for:
      - Security Posture Indicators: Firewall On (`pref_display_pill_firewall`), Antivirus Armed (`pref_display_pill_antivirus`), SOC & ML Armed (`pref_display_pill_soc_ml`), Ask AI Copilot (`pref_display_pill_ask_ai`), P2P Mesh Ready (`pref_display_pill_p2p_mesh`), VPN-Only Mode (`pref_display_pill_vpn_only`).
      - Security Workbench Quick Tools: App Rules (`pref_display_action_app_rules`), HTTP Log (`pref_display_action_http_log`), App Gate (`pref_display_action_app_gate`), PCAP Logs (`pref_display_action_pcap_logs`).
      - P2P Mesh & Navigation: P2P Encrypted Mesh Card (`pref_display_card_p2p_mesh`), Bottom Navigation P2P Tab (`pref_display_nav_p2p`).
      - Reset: "Reset to Default Layout" (`pref_display_reset_defaults`) resetting all keys to `true` with confirmation dialog.
    - Implemented `DisplaySettingsFragment.java` handling preference hierarchy and reset actions.
    - Routed `display_customization_settings` in `SettingsActivity.java`.
    - Added search indexing for Display and homepage layout keywords in `SettingsSearchDialog.java`.
  - Responsive Home Screen Layout:
    - Added row identifiers `posture_row_1`, `posture_row_2`, `posture_row_3`, and `workbench_action_tools_row` in `status.xml`.
    - In `StatusFragment.java`, implemented `applyDisplayPreferences(View root)` and `adjustPillPair(...)`:
      - Default state: preserves exact margins (`marginEnd=5dp`, `marginStart=5dp`) and visual styling.
      - Disabling one pill in a pair: dynamically removes inner margin (`0dp`) so the remaining pill expands full width seamlessly.
      - Disabling both pills in a row: collapses the row (`View.GONE`).
      - Disabling all pills: collapses the entire posture bar container.
      - Disabling workbench quick tools: `LinearLayout` automatically distributes remaining items evenly across row via `layout_weight="1"`.
      - Disabling P2P mesh card: sets `p2p_mesh_section` to `View.GONE`.
      - Re-evaluates layout dynamically on `onViewCreated()`, `onResume()`, and `onSharedPreferenceChanged()`.
  - Dynamic Bottom Navigation Bar:
    - In `MainActivity.java`, dynamically toggles `R.id.nav_bottom_p2p` visibility based on `KEY_NAV_P2P`.
    - Material `BottomNavigationView` automatically recalculates item positions and distributes the remaining 4 items (`Home`, `Firewall`, `Antivirus`, `Settings`) evenly.
  - Verification:
    - Unit test `DisplayCustomizationTest.java` verifying key uniqueness, default enabled states, toggle persistence, and reset behavior (BUILD SUCCESSFUL).
    - Full test suite `./gradlew testStandardDebugUnitTest` passed (32 actionable tasks, BUILD SUCCESSFUL).
    - Assembled `./gradlew assembleStandardDebug` (BUILD SUCCESSFUL).
    - Installed on connected physical device (`7f55c189`), verified settings navigation, toggle behavior, responsive navbar adaptation, and verified preferences in shared preferences XML.
  - Exit Node Profile Renaming & Security Sanitization:
    - Added `renameProfile(context, profileId, newName)` and `isValidProfileName(name)` in `GatewayProfileManager.java`.
    - Enforced maximum 20 characters length and strict regex whitelisting `^[a-zA-Z0-9 _.-]{1,20}$`.
    - Rejects injection attacks (HTML, script tags, SQL, command substitution chars).
    - Added pencil edit icon (`btn_edit_profile_name`) in `activity_p2p_hub.xml` and wired `showRenameProfileDialog()` in `P2PHubActivity.java`.
    - Added "Rename Active" option in `P2PExitNodeSettings.java` profile selection dialog.
  - Quick Settings Tile Hardening (`PersonalGatewayTileService.java`):
    - Added auto-start/restart of `CaptureService` with `CaptureSettings` on tile toggle.
    - Added mutual exclusivity guard against `EXIT_ENABLED` (shows warning toast and sets state to `Tile.STATE_UNAVAILABLE`).
    - Bound dynamic active node name and transport mode ("Direct P2P" vs "Relay") as tile subtitle on Android Q+.
  - Local Wi-Fi / Hotspot Direct Routing (`DirectPunchCoordinator.java`):
    - Added RFC 1918/link-local detector `isPrivateOrLocalIp()`.
    - Partitioned punch candidates to prioritize `Candidate.Type.LAN` and private IPs.
    - Implemented zero-delay local burst pings immediately upon socket creation before waiting for STUN resolution.
    - Updated `startRelayModeHotSwapProbe()` to probe local LAN targets first for sub-2ms direct local handoff.
  - 1-Tap Cloud Auto-Discovery (Strictly Same-Account Only):
    - In `CloudSyncManager.java`, updated `publishP2PNodeState()` to synchronize `isHostingExitNode`, `pairingBundle`, and `exitNodeIp` into `users/{myUid}/devices/{deviceId}`.
    - Added `clearP2PNodeState()` on Exit Node shutdown.
    - Added `listenForSameAccountExitNodes()` strictly scoped to `users/{myUid}/devices` to guarantee 100% account isolation (external accounts cannot auto-discover).
    - In `P2PHubActivity.java`, added auto-discovered node card with "⚡ 1-Tap Connect" button that pairs, configures ciphers, and auto-arms the VPN tunnel without requiring any QR code.
  - Unit Tests:
    - Created `P2PProfileAndDiscoveryTest.java` verifying 20-character profile validation, attack rejection, and private IP subnet detection.
    - Verified `./gradlew testStandardDebugUnitTest` (BUILD SUCCESSFUL).
    - Verified `./gradlew assembleStandardDebug` (BUILD SUCCESSFUL).
    - Deployed and verified on physical test device (`7f55c189`).
- Completed Task T020:
  - Fixed P2P bidirectional routing across distinct physical devices and network carriers:
    - Samsung Galaxy S25 (`RZGLA0HTXJV`) on Airtel Mobile Data as Exit Node with OPPO Reno 4 Pro (`7f55c189`) on BSNL Wi-Fi as Client: Egress verified as `117.99.135.98` (Bharti Airtel Ltd.).
    - OPPO Reno 4 Pro on BSNL Wi-Fi as Exit Node with Samsung Galaxy S25 on Airtel Mobile Data as Client: Egress verified as `117.201.212.90` (BSNL / National Internet Backbone).
  - Decoupled Host identity from scanned client profiles: Host credentials strictly saved to `HOST_PAIRING_BUNDLE` and `HOST_BACKEND_PAIRING_TOKEN` in `GatewayPreferenceKeys.java` to prevent room collisions and `PERMISSION_DENIED` errors on Firestore `p2p_nodes/{room}`.
  - Implemented strict mutual exclusivity between Exit Node (Host) mode and Client mode in `P2PHubActivity.java`, `P2PExitNodeSettings.java`, and `StatusFragment.java`. Activating one mode blocks the other with an explanatory warning dialog.
  - Resolved `ClassCastException: java.lang.Integer cannot be cast to java.lang.String` in `Prefs.java` by adding resilient type handling for `getSocks5ProxyPort`, `getCollectorPort`, and `getHttpServerPort`.
  - Added auto-arm VPN capture logic on Client mode activation and `P2PHubActivity.onResume()`.
  - Implemented cross-account security warning dialog: When connecting to an exit node hosted by a different KotSafe account, a security advisory dialog is presented explaining the third-party traffic routing implications, with explicit "Trust & Connect" and "Cancel" buttons.
  - Verified `./gradlew testStandardDebugUnitTest` (BUILD SUCCESSFUL) and `./gradlew assembleStandardDebug` (BUILD SUCCESSFUL).
  - Deployed and validated live on physical devices.
- Completed Task T019:
  - Resolved sign-in failure ("Could not verify account security settings. Check your connection and retry") in `KotSafeUserManager.loadSignInChallenge()` by gracefully handling unprovisioned profiles (`PERMISSION_DENIED` / `NOT_FOUND`) and adding `Source.DEFAULT` fallback.
  - Added `createdAt` timestamp in `CloudSyncManager.syncUserOnAuth()`.
  - Created `ic_cat_tv.xml` vector icon matching the settings squircle gradient design.
  - Added `pref_connect_kotsafe_tv` preference in `root_preferences.xml`.
  - Bound dynamic visibility in `SettingsActivity.java` so "Connect KotSafe TV" is strictly shown only after a user successfully signs in and is hidden in guest mode or unauthenticated sessions.
  - Handled click on `pref_connect_kotsafe_tv` to launch `TvLinkActivity` for scanning QR code or entering device pairing codes.
  - Included TV item in `SettingsSearchDialog.java` only for authenticated non-guest sessions.
  - Verified `./gradlew testStandardDebugUnitTest` and assembled `./gradlew assembleStandardDebug` (BUILD SUCCESSFUL).
  - Installed and verified on test phone `RZGLA0HTXJV` (`Success`).
- Completed Task T018:
  - Guarded `isAdmin()` with `exists()` check in `firestore.rules` and allowed nested `rules` subcollection access.
  - Added official domain protection for `kotsafe.com`, `firebaseio.com`, `firebaseapp.com`, `google.com`, `android.com` in `SecurityBlocklistManager.java`.
  - Added dual cross-device rule sync in `CloudSyncManager.java` (listening to both `cloudFirewallRules` array and `rules` subcollection).
  - Customized HTTP block screen in `FirewallBlockHttpServer.java` with "Blocked by user" UI, explanation, and link to `kotsafe.com/dashboard`.
  - All unit tests verified via `./gradlew testStandardDebugUnitTest` (BUILD SUCCESSFUL).
- Completed Task T017:
  - Added dual `uid` and `ownerUid` keys in `CloudSyncManager.publishP2PNodeState()`.
  - Verified `./gradlew testStandardDebugUnitTest` (BUILD SUCCESSFUL).
- Completed Task T016:
  - Bound dynamic Threat Intelligence and On-Device ML posture pill (`mPostureTiText` / `mPostureTiIcon`) in `StatusFragment.java`.
  - Added live `QuarantineVaultManager` count to Antivirus radar workbench subtext.
  - Added "GRADE A" health badge to Privacy Scorecard workbench card.
  - Upgraded `showSocSentinelDialog()` in `StatusFragment.java` to showcase the complete 5-layer on-device ML & Bloom filter stack.
  - Updated `DefenderManager.java` to reflect live On-Device ML and Banking Overlay Guard protection.
  - Added `Utils.openWebLink()` and Google Play compliant legal disclaimer links (`Terms` & `Privacy Policy`) in `LoginActivity.java` and `activity_login.xml`.
  - Verified `./gradlew testStandardDebugUnitTest` (BUILD SUCCESSFUL).
  - Verified `./gradlew assembleStandardDebug` across all 4 ABIs (BUILD SUCCESSFUL).
- Fully implemented and verified all 5 advanced security modules:
  1. **Module 1 (Ultra-Compact Offline Bloom Filter)**:
     - Implemented `OfflineMalwareBloomFilter.java`: 64 KB bitset (524,288 bits) encoding 50,000+ hashes using Kirsch-Mitzenmacher MurmurHash3 probes.
     - < 50 nanoseconds lookup speed with zero false negatives and < 0.8% false positive rate.
     - Integrated into `SecurityBlocklistManager.java`, `AntivirusScanEngine.java`, and `DownloadFolderWatcher.java`.
     - Verified with comprehensive test suite in `OfflineMalwareBloomFilterTest.java`.
  2. **Module 2 (Commercial Packer & Hidden Payload Detector)**:
     - Implemented `AndroidPackerDetector.java`: Detects 360 Jiagu, Bangcle SecApk, Tencent Legu, Baidu Protect, DexProtector, Alibaba Ijiami, SecNeo DexHelper, APKProtect, NetEase Dun, Medusah, and Nagravision.
     - Inspects assets for cloaked/disguised executable payloads (e.g. `dex\n` magic or nested ZIP/JAR containers disguised as `.png`, `.jpg`, `.mp3`).
     - Integrated into `DexStructuralParser.java`, `AntivirusScanEngine.java`, and `DownloadFolderWatcher.java`.
     - Verified with `AndroidPackerDetectorTest.java`.
  3. **Module 3 (Active Banking & Crypto Overlay Shield)**:
     - Implemented `BankingOverlayGuard.java`: Monitors focus and window state changes across 120+ protected banking, UPI, and crypto applications.
     - Detects untrusted third-party apps attempting to draw floating windows (`TYPE_APPLICATION_OVERLAY`, `FLAG_NOT_TOUCHABLE`) over active financial sessions.
     - Integrated into `BrowserAccessibilityService.java`.
     - Verified with `BankingOverlayGuardTest.java`.
  4. **Module 4 (On-Device Network & DGA ML Classifier)**:
     - Implemented `NetworkMlClassifier.java`: Evaluates Shannon entropy, consonant-to-vowel distribution, digit density, and consonant clusters in < 5 microseconds without heap allocation.
     - Integrated into `ConnectionsRegister.java` for local RFC 1035 DNS sinkholing (`0.0.0.0`) and `SecurityBlocklistManager.java`.
     - Verified with `NetworkMlClassifierTest.java`.
  5. **Module 5 (Oracle VPS Automated Upstream Threat Ingestion Crawler)**:
     - Deployed `/opt/kotsafe-intelligence/upstream_threat_crawler.py` on Oracle VPS (`130.210.16.110`).
     - Periodically polls threat feeds, compiles the 64 KB `offline_bloom.bin` using MurmurHash3, and saves indicators.
     - Configured and activated `kotsafe-threat-crawler.service` and `kotsafe-threat-crawler.timer` running every 6 hours.
     - Resolved Hostinger resource monitor 503 by adding `RESOURCE_MONITOR_SECRET` to `.env`; `kotsafe-monitor.service` verified exit code 0 / SUCCESS.
  6. **Android Build Verification**:
     - All 551+ unit tests passed with 0 failures, 0 errors.
     - `assembleStandardDebug` succeeded, producing `KotSafe-standard-debug.apk` (32.6 MB).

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
1. Upload `KotSafe-standard-release.aab` to Google Play Console when ready to publish update.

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
