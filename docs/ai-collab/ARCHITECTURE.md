# KotSafe architecture notes

## Repository structure

- Android application: root Gradle project includes `:app`; Android configuration and product flavors live in `app/build.gradle`.
- Android app flavors: `standard`, `fullPower`, `corporate`, and `withoutUshark`; `standard` is configured as the default flavor.
- Native components: `app/src/main/jni/` builds through CMake and JNI; Java sources include the MaxMind DB reader submodule.
- Web portal: `web/` is a separate React/TypeScript/Vite application with Firebase dependencies and a Node license backend.

## Constraints

- Android build configuration currently uses Java 17, compile SDK 36, target SDK 34, and CMake 3.22.1 (see `app/build.gradle`).
- The README describes privacy-sensitive, on-device security behavior. Verify data flows and security boundaries before changing network, cryptographic, permission, or telemetry behavior.
- Details here are an initial map from repository configuration; update this file when verified architectural decisions are made.

## 2026-12-03 11:14 IST | Codex | T039 ChatGPT access choices

New ChatGptSettingsFragment is routed from AI & Autonomous and settings search. ChatGptAccessSettings uses a dedicated private preferences file and explicit per-category booleans; select-all is a snapshot, not a future wildcard. Choices are not OAuth grants. No live connector, token handling, or remote command dispatch is introduced. Connect opens an honest setup dialog and optional ChatGPT browser link; disconnect stays disabled until real integration exists.

## 2026-12-03 15:10 IST | Codex | T040 MCP pilot implemented locally

Server code is in services/chatgpt-mcp: official SDK 1.30.0, separate OAuth/Firebase signature verification, immutable subject-to-Firebase-UID operator mapping, one-time account-bound enrollment, hashed device tokens, explicit grants/local permissions, bounded durable operations, revocation checks, host/origin/body validation and local operator CLI. Android adds Keystore-backed session, visible foreground link, separate 30-second device API polling, local approval for mutations and isolated local rules analysis. No generic shell/URL/file tool; unimplemented capabilities remain unavailable. Identity provider and public endpoint are deployment configuration, not a newly implemented login server.

## 2026-12-03 19:48 IST | Codex | T040 exit measurements and ranking continuation

Added a connector-specific fixed Cloudflare HTTPS probe through loopback SOCKS (no direct fallback, caller URL, route mutation or fabricated fallback). Five zero-payload probes + 64KiB down/up, bounded response reads, 30s runtime, local approval, ownership/route/permission rechecks, one-minute budgets. Read-only saved profile projection avoids migration side effects. Samples are per-account; recommendations require current saved-node eligibility and <=300s measured evidence, and disclose limited goodput/HTTPS semantics. No live external probe executed.

## 2026-12-03 19:52 IST | Codex | T040 provider authorization and usage controls

Cloudflare current endpoint docs require an issued measurement token. Added optional VPS-only account credential configuration, a fixed API provider client, and /agent/probe-token guarded by authenticated device, owned RUNNING probe, grant/local permissions, original OAuth revocation and expiry. Tokens issued once per operation, capped at 131072 bytes, restricted to a global exit-IP literal and random device ID. No account API key or measurement credential in MCP results. Daily caps 20 per owner/1000 globally; redirects/provider errors fail closed; 401/403/429 stops Android measurement. All provider tests use MockTransport, no live provider call.
