# KotSafe ChatGPT MCP connector — local implementation / pilot

This is a real MCP resource server using the official Python SDK, with a separate authenticated Android device API. It has not been deployed, approved for public distribution, or tested against a live ChatGPT account. It is not a claim of zero vulnerabilities.

## What is implemented

- OAuth access-token verification against a pinned public RSA JWKS: fixed issuer, `/mcp` audience, allowed client IDs, signature, expiry, issued-at, subject, scopes, token ID and live local revocation. Token lifetimes over one hour are rejected. Token-supplied key URLs are ignored. There is no unauthenticated mode or shared ChatGPT API key.
- Per-owner device grants, single-use five-minute device enrollment bound to the verified existing Firebase UID, hashed device credentials (30-day expiry), bounded durable command queue, explicit retry keys, no automatic command redelivery, operation results and redacted audit records. Every operation is scoped to the authenticated subject and device.
- A second check on the device enforces the local toggles. The Android credential is encrypted under Android Keystore, tied to the current signed-in account and configured origin. Account changes cannot reuse it. Sign-out clears the local session and requests revocation.
- Android foreground device-link service with a persistent notification and 30-second polling. Android can stop the service; open KotSafe again to restart it. No boot auto-start is added. State changes require the Home or ChatGPT settings screen to be open for a local approval dialog; otherwise they are denied. Existing OS permission prompts are not bypassed.
- Host/origin validation, strict bounded JSON, request and result budgets, parameter schemas and a local-only operator CLI. No shell execution, generic URL fetching, network scanning, arbitrary file access or credential export tools.

## Supported tool contracts

`list_devices`, `get_capabilities`, `get_device_status`, `get_traffic_summary`, `run_local_analysis`, `get_security_report`, `get_diagnostics`, `list_exit_nodes`, `set_firewall_state`, `set_vpn_state`, `start_scan`, `probe_exit_nodes`, `recommend_exit_node`, `get_operation`.

Device requests return an operation ID; use `get_operation` to read results. QUEUED/RUNNING are not success. A lost result becomes UNKNOWN at deadline. Never retry a mutation with a fresh key just because its outcome is unknown; first inspect the device. The Android journal and server dispatch prevent automatic replay, but cannot guarantee exactly-once OS side effects.

Read summaries are explicitly projected and bounded: capture counters, completed scan counters and saved node metadata. Pairing bundles/private keys are not serialized. VPN results verify the capture service state, not independent end-to-end egress. Firewall results verify reported engine state, not a live packet-enforcement test.

`run_local_analysis` is a dedicated on-device **rules** assessment, not Qwen/Gemma inference. It only uses status/report evidence when OAuth scopes, operator grants and local switches all permit that evidence. The existing in-app AI entry point can collect a broader context; it is deliberately not called. No user instruction can directly cause an action through analysis.

`probe_exit_nodes` now measures **only the active saved exit route**, through the configured loopback SOCKS client, after local approval. It never selects a node or falls back to a direct network connection. Requests go to Cloudflare’s fixed HTTPS measurement endpoints; no caller-supplied URL is accepted. These endpoints require provider authorization, so active probing needs the optional server-side configuration below. Payload is capped at 64 KiB download + 64 KiB upload (plus protocol overhead and at most 1 KiB upload response); five zero-payload HTTPS latency requests and all transfers must fit a 30-second measurement window and the command deadline. Server admission is capped at one probe per device per fixed minute, with an additional 60-second device cooldown. Route, account and permissions are rechecked between requests. Endpoint unavailability, truncation, oversized bodies or insufficient samples fail without invented numbers.

For active probes, enable Cloudflare Network Quality and provision a restricted account API token with Network Quality Edit permission on the VPS. Configure `KOTSAFE_CLOUDFLARE_ACCOUNT_ID` and private `KOTSAFE_CLOUDFLARE_API_TOKEN` through the service environment. The API key is never embedded in Android, tool metadata or results. After local approval, the paired device calls the private `/agent/probe-token` API for its RUNNING probe operation. The server rechecks owner, grant, local permissions, OAuth revocation and expiry, then requests one short-lived Cloudflare token capped at 131,072 bytes and restricted to the observed global exit IP. A random device ID is used as the provider identifier, not an email or account UID. The issued token stays in device memory and is sent only to the fixed HTTPS measurement target; it is not stored in the command/result or returned to ChatGPT. Provider failures and redirects fail closed. HTTP 401/403/429 stops a probe without automatic retries.

Each operation can request a provider token once. Pilot issuance caps are **20 requests per owner per UTC day** and **1,000 globally per UTC day**, including failed issuance attempts. These supplement the per-minute/device cooldowns and bound provider usage; a failed operation does not automatically retry token issuance. Without provider configuration, the probe tool reports unavailable. Cached-evidence ranking still works. The provider needs the correct exit address: stale or differing IPv4/IPv6 egress can produce a rejection, never a direct-route retry. See [Cloudflare authorization tokens](https://developers.cloudflare.com/network-quality/guides/authorization-tokens/).

These are HTTPS round-trip times and small-payload goodput **including connection setup**, not ICMP ping, packet loss, sustained throughput or maximum link capacity. The existing gateway-reported exit IP is returned unchanged and is not independently confirmed by an egress-IP service. Cloudflare receives the connection through the exit; no probe runs without device-local approval. See the [measurement endpoint contract](https://developers.cloudflare.com/network-quality/reference/measurement-endpoints/).

`recommend_exit_node(goal="gaming" | "download")` ranks only this signed-in account’s cached, valid measurements from currently permitted saved nodes. Samples expire for ranking after five minutes; each requires at least 3/5 successful HTTPS attempts and finite positive measured speeds. Missing, stale, future-dated, removed or country-policy-ineligible nodes cannot be recommended. The current saved exit address must still match a stored sample when it is known. A single candidate is labeled explicitly; no fresh evidence produces no recommendation. Top five ranked candidates include raw measurements, timestamps and the scoring policy. This is a recommendation only: to measure another saved node, select it locally and explicitly request a new probe.

Scoring is a proposed product policy, not a proven performance predictor: latency quality = 1−clamp(median_ms/1000), jitter quality = 1−clamp(jitter_ms/200), reliability = successes/5, bandwidth quality = clamp(download_goodput_mbps/50). Gaming weights are 0.45/0.25/0.20/0.10 for latency/reliability/jitter/bandwidth. Download weights are 0.65/0.20/0.15 for bandwidth/reliability/latency. Values are clamped to [0,1]. Metadata is private on-device, scoped by account; disconnect deletes its cached measurements.

Automatic route selection/hosting, historical traffic, raw packet export, arbitrary firewall rule editing, DNS changes, threat feed control, quarantine actions and autonomous remediation remain unimplemented. Model inference is also not exposed. The permission switches reserve these categories; selecting a switch does not create an implementation. `get_capabilities` is the authority for implemented actions.

## Authentication and consent setup

This package is an OAuth **resource server**, not a new password/login provider. Configure a maintained OAuth authorization server that meets ChatGPT's MCP discovery and authorization-code + PKCE S256 requirements. Retain the existing KotSafe identity; the issuer subject must be an explicitly linked immutable account identifier. Do not map accounts by an email supplied by ChatGPT or a browser query.

The provider must issue signed RS256 access tokens with `iss`, `sub`, `aud`, integer `iat`/`exp`, unique `jti`, an allowed `azp` (or `client_id`) and a space-delimited `scope`. Set the resource/audience to the **exact** origin + `/mcp`. Configure the exact redirect shown by ChatGPT, supported registration/client method and refresh-session policy in the provider. Enable only reviewed `kotsafe:<category>` scopes. External provider revocation must call the operator revoke command or a trusted integration; this server does not magically receive every provider session revocation. Short access-token expiry bounds an unpropagated revocation.

Device enrollment additionally verifies the signed Firebase ID token sent by the existing Android login. Configure `KOTSAFE_FIREBASE_PROJECT` and a public-only `KOTSAFE_FIREBASE_JWKS_FILE` obtained from Google’s trusted Secure Token public keys. The Firebase project audience, issuer, signature, expiry and authenticated UID are checked separately from OAuth. Anonymous identities and unverified password identities are rejected. A pairing code for one owner cannot enroll a device logged into a different Firebase account. The operator must explicitly link the OAuth subject to the verified existing Firebase UID; the API never trusts a client-supplied UID.

Pinned Firebase keys require a managed refresh and restart before Google’s advertised cache lifetime expires. Do not substitute OAuth-provider keys or arbitrary token-supplied URLs. Firebase account disable/revocation is not queried online by this pilot: use owner/device disable to propagate revocation immediately, and include a real identity-provider revocation integration before public rollout. See [Firebase ID-token verification](https://firebase.google.com/docs/auth/admin/verify-id-tokens).

The SDK exposes protected-resource metadata at `/.well-known/oauth-protected-resource/mcp`; authorization-server discovery is hosted by your chosen provider. The consumer installation route and review process must be verified for your ChatGPT account/workspace.

Operator provisioning is intentionally local in this pilot. A self-service account-linking/consent portal is future work. The service will not accept a valid OAuth subject until the operator enables it. The device grant is also an explicit operator-selected cap; local switches cannot expand it. Later, an authenticated consent portal can replace these operator steps.

## Local development

Use Python 3.11+ in an isolated environment:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -c constraints-tested.txt -e '.[test]'
.venv/bin/python -m pytest -q
.venv/bin/python scripts/load_test.py --users 20 --requests 400 --concurrency 8
```

The included constraints-tested.txt records the local runtime versions. The runtime `requirements.lock` now pins dependencies with hashes. Install it with `--require-hashes`; refresh it deliberately when updating dependencies. The tested constraints now include python-dotenv 1.2.2 and cryptography 50.0.2. Run the advisory scanner again before release. Do not deploy a development environment with system-site packages.

## VPS deployment preparation

For the approximately 1 GiB VPS shown by the user, use this as a small pilot alongside the relay. No fleet-size guarantee is established. The systemd template caps this process at 192 MiB and 40% of one CPU; these are protective limits, not measured capacity or guaranteed adequate memory. Test them on the VPS. Keep local AI on the devices. Do not host an additional heavy identity provider on this VPS without measuring its memory needs; use existing suitable identity infrastructure.

1. Choose a dedicated hostname, e.g. `mcp.your-domain`, pointing at the VPS. Install the code under `/opt/kotsafe-mcp` with its own venv and an unprivileged `kotsafe-mcp` OS user. Keep your existing P2P relay configuration intact.
2. Review `deploy/environment.example`. Install your **public-only** provider JWKS at `/etc/kotsafe-mcp/public-jwks.json`, owned by root and readable by the service. Private signing keys stay with the provider. Configure the canonical issuer/client IDs. Rotate pinned JWKS atomically and restart the service before removing old keys at the provider.
3. Create `/etc/kotsafe-mcp/environment`; do not check it into Git. The database directory is managed by systemd with mode 0700 and a 0077 umask. Use encrypted storage/backups if required: reports and operator grants in SQLite are not application-encrypted.
4. Install the reviewed `deploy/kotsafe-mcp.service`. It listens only on `127.0.0.1:8797` by default (`KOTSAFE_MCP_PORT`); 8787 is already occupied on the inspected Oracle host. Put it behind your existing HTTPS proxy or adapt the Caddy example. Expose TCP 443; do not expose the selected loopback port publicly. The proxy must preserve the public Host header. Disable request-body/header logging and do not log bearer tokens or enrollment codes. Provider discovery must also use HTTPS.
5. Run the operator CLI as the service account with the same reviewed environment. Check permissions before activation. No commands in this repository automatically deploy or modify your VPS.

```sh
kotsafe-mcp-admin enable-owner 'exact-oauth-subject' --firebase-uid 'verified-existing-kotsafe-firebase-uid'
kotsafe-mcp-admin pair-device 'exact-oauth-subject' 'My phone' \
  --capabilities status,traffic,local_ai,reports,diagnostics,firewall,vpn,exit_nodes,scans
```

The first command must use a verified account binding; never auto-link accounts by matching email addresses. The last command outputs one sensitive, short-lived pairing code. Transfer it privately to its owner; do not put it in chat, shared logs or screenshots. Enter it in the Android pairing screen. The code is usable once, expires after five minutes, and requires the matching signed-in Firebase account for that owner/device entry.

Build Android with `-PCHATGPT_CONNECTOR_URL=https://your-reviewed-hostname`. The default is blank, with no network connection. In **AI & Autonomous → Connect with ChatGPT**, sign into KotSafe, pair the device and then enable only desired categories. Successful pairing resets all local selections to off. In ChatGPT add the HTTPS `/mcp` endpoint, complete the provider's OAuth login and test status on your own device. Pairing a device does not prove the ChatGPT installation or login succeeded.

```sh
kotsafe-mcp-admin set-grant 'exact-oauth-subject' DEVICE_ID --capabilities status,reports
kotsafe-mcp-admin revoke-device DEVICE_ID
kotsafe-mcp-admin revoke-token TOKEN_JTI TOKEN_EXPIRY_UNIX_SECONDS
kotsafe-mcp-admin disable-owner 'exact-oauth-subject'
kotsafe-mcp-admin prune
```

The provided `deploy/kotsafe-mcp-prune.service` and `.timer` run `prune` daily with the same service account/environment. Review and install them with the service. It deletes operation/result rows one day after deadline, audit events after 30 days, expired token revocations and old rate windows. Adjust retention only after documenting user expectations. Database and audit growth require disk monitoring. SQLite is single-host pilot storage; the server requires one worker. Fleet deployments need a measured database/queue design and per-tenant budgets.

## Revocation and operational limits

Server grants, token revocations and owner disable are checked again before dispatch and before releasing results. Device switches are checked before execution and before upload. An online device synchronizes changed switches on its next successful poll; results become inaccessible after 75 seconds without a heartbeat. Disconnect clears local access immediately and requests server credential revocation. If that request cannot reach the server, the UI reports the failure; revoke the device through the operator CLI. Disconnect does not roll back a VPN action that already executed.

Ingress is limited to 2,400 requests/minute globally, enrollment to 30/minute, tools to 60/minute per user (operation reads 120), resource-consuming actions to 6/minute per user, and agent calls to 30/minute per device. These simple limits prevent unbounded pilot load; they are not a DDoS service. TLS proxy/provider protections are still necessary. Agent credentials expire after 30 days and require re-pairing; unattended credential rotation is not implemented.

The included load test uses isolated synthetic subjects and an in-process ASGI transport. It measures protocol/token/database overhead only. It sends no traffic to production and does not measure TLS, relay contention, Android reliability, or VPS performance. Run staging tests on the actual VPS while monitoring resident RAM, CPU, disk latency and P2P responsiveness before increasing users. No capacity claim is based solely on a quiet CPU snapshot.

## Required release checks

- Configure a real IdP and verify discovery, PKCE, denial, account linking, scope upgrades, refresh and propagated revocation through ChatGPT.
- Build Android, run its tests, inspect enrollment/disconnect and foreground-service behavior on a real supported device. Verify local approval, sign-out, account switching, OS consent and background service termination.
- Verify actual firewall packet enforcement and VPN/DNS/egress behavior under route changes and failures. The pilot does not claim these end-to-end tests passed.
- Exercise server tests, dependency scanning and host-level limits on staging. Review the special-use foreground service against your distribution channel's requirements.

Primary integration contracts: [OpenAI MCP authentication](https://developers.openai.com/plugins/build/auth), [MCP server SDK](https://developers.openai.com/plugins/build/mcp-server), [connect and test](https://developers.openai.com/plugins/deploy/connect-chatgpt).

## Local validation record — 3 December 2026

- Python security/protocol tests: **48 passed**. Includes real official-SDK ASGI calls; no socket or production traffic required.
- Synthetic authenticated listing: **400/400** completed, 20 users, concurrency 8; 1.872 s total, 213.7 requests/s, median 30.75 ms, p95 34.23 ms; peak process RSS 85.8 MiB. Local machine only; not the user's VPS or real network.
- Android resources/manifest parsed, 3 resources compiled with AAPT2. Nine changed production Java classes passed limited cached-dependency compilation with temporary resource/config symbols.
- Full Gradle build/runtime tests blocked before compilation by sandbox wildcard-IP initialization. No APK installation, live device/ChatGPT/OAuth test, VPS deployment or dependency advisory audit was performed.

## Continuation validation — exit measurements and recommendations

Supersedes the earlier test count: **65 Python tests pass**, including private provider token issuance with mocked HTTP, identity/scope/permission checks, single-use claims, strict IP/URL validation, quotas and provider errors. **10 standalone Java tests pass** for ranking validity/freshness, goal-dependent choices, removed nodes, deterministic ties and bounded input streams. **13 production Java classes** pass limited cached-dependency compilation with temporary resource/config symbols. Python compileall and diff whitespace checks pass.

No live probe, Cloudflare account API call, real Android network check, deployment or new VPS capacity test was run. Active measurements require the optional provider configuration, and full Android build/runtime checks remain pending.


## Continuation — release preparation and runtime verification

The full Standard and Full-Power Android builds now succeed outside the old
sandbox restriction. Each edition passes **14 ChatGPT unit tests** (4 local
permission settings, 6 ranking, 4 bounded reads). These builds keep the default
connector origin blank; no live hostname was approved or configured. No Android
device was attached for installation or enforcement checks.

The clean Python 3.14 environment now passes **92 tests**, including real
loopback HTTP with the official MCP client, device enrollment, operation results
and live owner revocation. `pip check` passes. The original system-site environment
hid a dependency conflict: pydantic-settings 2.16.1 requires python-dotenv >=1.2.2;
that pin is corrected. The dependency scan also flagged cryptography 49.0.0;
50.0.2 is now the tested pin and >=50.0.2 the project minimum. The upstream
[cryptography security fix](https://cryptography.io/en/latest/changelog/#v50-0-0)
addresses CVE-2026-69247 in PKCS7 decryption; this service does not expose that
API. The final pip-audit scan of the **29 locked runtime packages** reports no
known vulnerabilities as of this check. This is not a guarantee that no
vulnerabilities exist.

`kotsafe-mcp-check` validates deployment values and public keys without creating
a database; `--check-port` checks the selected loopback port. `--online` checks
bounded public OAuth discovery and signing-key overlap without credentials. It
requires a real configured provider and does not substitute for interactive
login/refresh/revocation tests. The service runs the offline/port preflight before
startup. Unconfigured runs intentionally fail with a redacted configuration error.

See [Oracle pilot plan](deploy/ORACLE_PILOT.md) for the observed port conflict,
existing Cloudflare Tunnel, installation/rollback steps and the exact missing
identity/domain/device inputs. No persistent MCP service, DNS record or tunnel
route has been installed during this continuation.

### Oracle packaged-wheel verification — 3 December 2026

Uploaded a checksum-verified validation bundle to a unique temporary directory
on the Oracle host. A fresh, non-system-site Python **3.12.3** venv installed the
application wheel and **29** hash-locked runtime dependencies offline; `pip check`
passed. All **92 tests passed in 24.29 seconds**, including the real loopback MCP
client roundtrip and immediate owner revocation. Peak test-process RSS was
**81,192 KiB** (about 79.3 MiB); wall time including pytest startup was 27.98 seconds.
This used synthetic identities and mocked provider HTTP, not a real OAuth login,
Android device, exit node, TLS hostname or billable measurement. It is not a
production capacity benchmark or proof of the systemd CPU/memory limits.

The validation did not activate a persistent service or alter DNS/tunnel routes.
The pre-existing 8787 listener and existing services were preserved. The public
hostname/OAuth configuration, trusted key refresh, verified owner provisioning,
real ChatGPT installation, device approval and packet/egress checks remain open.

## Corrective scan lifecycle implementation (release gates pending)

See [scan lifecycle, scope, cache, migration and rollback contract](../../docs/ANTIVIRUS_SCAN_LIFECYCLE.md).
The source registry now includes 37 tools and 34 Android actions. start_scan accepts
QUICK, FULL, DEEP or CUSTOM, validated scan_configuration, and STANDARD, FRESH or
ADAPTIVE cache policy. Omitted mode remains QUICK. Success confirms durable
acceptance only. get_scan_status reads exact job state; get_security_report accepts
an optional scan_job_id under Reports permission. New tools also include
control_scan, list_scan_jobs, get_scan_findings, get_scan_history and
get_antivirus_diagnostics. Existing tools and approval rules are preserved.
Deploy the compatible server before the new APK; older servers reject a 34-action
advertisement. Local build, production registry and connector discovery are
separate release gates. No production deployment is implied by this documentation.
