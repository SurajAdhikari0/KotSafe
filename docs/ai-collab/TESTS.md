# Test records

Record command, date, result, and relevant output for each test run.

## 2026-12-03 11:14 IST | Codex | T039 resource and source verification

Result: PASS (limited)
Command: T039 resource and source verification
Details: Parsed 3 XML files; checked new string names/references and all 15 category mappings/navigation; AAPT2 compiled strings_chatgpt.xml, pref_chatgpt.xml, pref_ai_autonomous.xml. Javac compiled ChatGptAccessSettings, ChatGptSettingsFragment, SettingsActivity, SettingsSearchDialog against cached dependencies and temporary R symbols. git diff --check passed. This is not a full Android build or UI runtime test.

## 2026-12-03 11:14 IST | Codex | ./gradlew :app:testStandardDebugUnitTest --tests com.kotsafe.security.ai.ChatGptAccessSettingsTest :app:assembleStandardDebug --offline

Result: BLOCKED before compilation
Command: ./gradlew :app:testStandardDebugUnitTest --tests com.kotsafe.security.ai.ChatGptAccessSettingsTest :app:assembleStandardDebug --offline
Details: Gradle FileLockContentionHandler initialization: Could not determine a usable wildcard IP for this machine. Four new Robolectric tests were added but not executed. No APK built, installed, or deployed by this task.

## 2026-12-03 15:10 IST | Codex | T040 Python MCP security/protocol suite

Result: 48 passed
Command: T040 Python MCP security/protocol suite
Details: /tmp/kotsafe-mcp-venv/bin/python -m pytest -q services/chatgpt-mcp/tests: 48 passed in 6.20s. Real official-SDK ASGI request roundtrip; OAuth/Firebase separation; wrong-account pairing; owner/grant/scope/local permission boundaries; revocation; expiry; replay/idempotency; bounded JSON/results; hostile host/origin; malformed evidence and bool coercion. No production requests.

## 2026-12-03 15:10 IST | Codex | T040 synthetic ASGI load test

Result: 400/400 succeeded (local synthetic only)
Command: T040 synthetic ASGI load test
Details: 20 synthetic users, concurrency 8, 400 authenticated list_devices requests in 1.872s; 213.7 requests/s, median 30.75ms, p95 34.23ms, peak process RSS 85.8MiB on local Linux. Excludes TLS/network/Android/relay contention and is not a VPS capacity guarantee.

## 2026-12-03 15:10 IST | Codex | T040 Android limited compilation and resources

Result: PASS (limited); Gradle runtime BLOCKED
Command: T040 Android limited compilation and resources
Details: Nine changed production Java classes compile against cached dependencies using temporary R/BuildConfig symbols; 3 resources compile with AAPT2 and manifest/resources parse. Python compileall and git diff --check pass. Full Gradle targeted tests/APK assembly blocked before compilation by FileLockContentionHandler wildcard-IP initialization; no APK/install or live device verification. No dependency-vulnerability scan or live OAuth/ChatGPT test performed.

## 2026-12-03 19:48 IST | Codex | T040 continuation Python exit-tool and security suite

Result: 52 passed
Command: T040 continuation Python exit-tool and security suite
Details: 52 passed in 7.36s. Includes explicit goal schema, 11-action agent catalog, ownership/scope/implemented-action gates, atomic owner-checked per-device probe budget and retry deduplication, rejection of arbitrary probe URLs through the real MCP transport.

## 2026-12-03 19:48 IST | Codex | T040 standalone Java ranker and bounded stream checks

Result: 10 passed
Command: T040 standalone Java ranker and bounded stream checks
Details: JUnit 4.13.2 standalone tests passed: stale/future/removed/nonfinite/insufficient samples excluded, goal-specific ranking and stable ties, latest sample retained, exact/truncated/oversized/zero-progress streams. Nine prior Android classes plus four new production classes pass limited javac check using cached dependencies and temporary R/BuildConfig. Full Gradle/APK remains unverified due existing sandbox startup failure. No live speed-test or user traffic generated.

## 2026-12-03 19:52 IST | Codex | T040 continuation final scoped Python suite

Result: 65 passed
Command: T040 continuation final scoped Python suite
Details: Run from services/chatgpt-mcp: /tmp/kotsafe-mcp-venv/bin/python -m pytest -q. 65 passed in 6.99s, including fixed provider URL, source-IP/byte restrictions, no API-key disclosure, private token API auth, single-use claim, daily quota transaction/prune behavior and provider failures. Earlier root-level pytest invocation failed collection because the package path/config was not selected; corrected package-directory invocation passes. No external traffic, production data or billable API calls.

## 2026-12-03 21:40 IST | Codex | T040 clean Python + Oracle offline wheel + Android ChatGpt variants

Result: PASS for performed checks; live acceptance pending
Command: T040 clean Python + Oracle offline wheel + Android ChatGpt variants
Details: Python 92 local and 92 Oracle; runtime pip check passes; 29-package advisory scan zero known records; real loopback official MCP client passes; Standard and FullPower 14 ChatGpt tests each and APK assembly pass. No device/real OAuth/ChatGPT/provider/TLS/systemd-limit checks.
