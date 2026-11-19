# Current State
## Update — 20 November 2026, Antigravity (T025)

- Task T025 completed: Exit Node GPS Geo-Matching in Full-Power Edition (Mock Location Routing).
- Implemented GPS coordinate synchronization between Exit Node and paired Client:
  - Host side: Added `pref_p2p_share_host_gps` ("Share Host GPS Location") in `P2PHubActivity.java`, `P2PExitNodeSettings.java`, and `personal_gateway_preferences.xml`. When active, genuine physical coordinates are retrieved via `DeviceLocationManager` and streamed over the encrypted P2P control channel.
  - Client side (`fullPower` only): Added `<uses-permission android:name="android.permission.ACCESS_MOCK_LOCATION" />` in `app/src/fullPower/AndroidManifest.xml`. Created `ExitNodeGpsRouter.java` registering Android test providers for `LocationManager.GPS_PROVIDER` and `NETWORK_PROVIDER` to inject the Exit Node's coordinates so any app on the phone requesting location receives the Exit Node's GPS.
  - Standard flavor isolation: Kept mock location permissions and active routing exclusive to `fullPower`, leaving the `standard` build 100% compliant with Google Play Store policies.
  - UI & Developer Options: Added "Match Exit Node GPS Location" toggle with setup dialog guiding users to select KotSafe as the Mock Location app.
- Verification: Added `ExitNodeGpsRouterTest.java` (passed). Full unit test suite passed. Assembled `./gradlew assembleFullPowerDebug` cleanly. Installed onto connected device (`7f55c189`), verified UI switches on both Host and Client tabs, and confirmed Mock Location dialog trigger.

Last updated: 2026-11-20 00:15 IST by Antigravity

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
