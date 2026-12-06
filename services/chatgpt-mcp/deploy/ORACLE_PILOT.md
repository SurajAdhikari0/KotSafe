# Oracle MCP pilot deployment plan

Prepared 3 December 2026. This is a reviewable plan, not an instruction already
executed against production. T040's existing approval covers implementation and
validation, not persistent VPS deployment or tunnel/DNS changes.

## Observed host

- Oracle SSH: `ubuntu@130.210.16.110`; Ubuntu Python 3.12.3, x86_64.
- RAM: approximately 954 MiB total, 411 MiB available at inspection; existing
  swap is in use. This is not a measured MCP capacity guarantee.
- Existing services include P2P/signaling, TURN, Intelligence, its private bridge,
  RemoteLink, and KotHome. Preserve these services, credentials and configuration.
- Existing Cloudflare Tunnel is active. There is no existing Caddy/nginx listener
  on 80/443 in the inspected host. Prefer adding an explicitly approved hostname
  route to the existing tunnel rather than replacing the relay or starting a
  second public proxy without checking the network design.
- `127.0.0.1:8787` is occupied. MCP now defaults to `127.0.0.1:8797`, with
  `KOTSAFE_MCP_PORT` available for an operator-selected alternative.
- `mcp.kotsafe.com` did not resolve during inspection. The existing
  `auth.kotsafe.com` OIDC discovery URL returned HTTP 404. Neither is a verified
  OAuth provider or an approved new MCP hostname.

## Inputs required for live activation

1. Approved public MCP hostname and its HTTPS routing/tunnel configuration.
2. Maintained OAuth authorization provider, exact issuer, configured ChatGPT
   client identity and actual callback from the ChatGPT management screen.
3. Provider configuration: authorization-code flow, S256 PKCE, supported
   reviewed `kotsafe:<category>` scopes, resource indicator and RS256 access
   tokens carrying the claims listed in README. A password login page alone
   does not provide this contract.
4. Pinned public OAuth JWKS plus managed key rotation. Do not copy issuer private
   signing keys onto the resource server.
5. Public Google Firebase verification keys, the correct existing project and
   a refresh procedure that respects Google's cache lifetime.
6. Verified OAuth-subject-to-Firebase-UID mapping and explicitly selected device
   capabilities. No email-only account linking.
7. Connected Android test device and an eligible ChatGPT account/workspace for
   the final interactive login, device pairing and command checks.

Cloudflare Network Quality credentials are optional. Leave probing unavailable
until the provider is deliberately configured; do not fabricate measurements.

## Package preparation and offline installation

The runtime requirements lock contains package hashes. The wheelhouse is for
CPython 3.12 on Linux x86_64 and must not be reused on another architecture.
Verify `SHA256SUMS` before installation and retain the release artifact and
validation record. QA dependencies are separate and are not needed by production.

After deployment approval, create an unprivileged `kotsafe-mcp` service account,
install the reviewed application wheel and runtime wheels into a clean venv at
`/opt/kotsafe-mcp/.venv`, and keep configuration in `/etc/kotsafe-mcp`. Do not use
system-site packages. Install dependencies with:

```sh
python3 -m venv /opt/kotsafe-mcp/.venv
/opt/kotsafe-mcp/.venv/bin/pip install --no-index --find-links wheelhouse \
  --require-hashes -r requirements.lock
/opt/kotsafe-mcp/.venv/bin/pip install --no-index --no-deps \
  app/kotsafe_chatgpt_mcp-0.1.0-py3-none-any.whl
/opt/kotsafe-mcp/.venv/bin/pip check
```

Run from the verified extracted release directory. The commands assume the
approved service directories and owner have already been created. Do not run
them against an existing unrelated `/opt` application.

Install the environment with root ownership and mode 0600. Public-key files can
be root-owned and service-readable. Keep the database in systemd's 0700 state
directory. Never copy private enrollment codes into logs or shared notes.

## Preflight and startup gates

Under the service account with the reviewed environment loaded by systemd, run:

```sh
kotsafe-mcp-check --check-port
kotsafe-mcp-check --online
```

The offline preflight parses both public verification key sets, rejects example
deployment values and checks the loopback port. The online preflight fetches
only public discovery/JWKS without credentials, bounds each response to 64 KiB,
rejects redirects and checks issuer, PKCE, code flow, HTTPS endpoints, at least
one reviewed scope and signing-key overlap. For a non-OIDC provider use the
reviewed `--metadata-url`. It neither creates a database nor provisions owners.

Preflight does not exercise user login, refresh, consent, external revocation,
Firebase-account status or every allowed scope. Test those separately before
granting device-control scopes. The systemd service runs the offline/port check
before startup; a failed check must be corrected rather than bypassed.

Review/install `kotsafe-mcp.service` and the prune service/timer. Start only one
MCP worker. MemoryMax 192 MiB and CPUQuota 40% are pilot limits, not capacity
claims. Verify the chosen limits under real workload before adding users.

Add only the approved HTTPS hostname route to the existing tunnel, forwarding
to `http://127.0.0.1:8797` and preserving the public Host header. Keep 8797
unexposed in network ingress rules. Do not enable request-body/header logging.
The optional Caddy example is an alternative, not an instruction to replace
the current tunnel. Verify the origin and public protected-resource metadata,
and verify that `/mcp` rejects unauthenticated calls.

## Interactive acceptance and recovery

Provision a verified pilot owner and short-lived device code using the local
operator CLI. Build Android with the approved HTTPS origin; default builds
remain unconfigured. Pair using the matching signed-in Firebase account,
then choose local permissions. Install the MCP connection in ChatGPT and
complete real OAuth login/consent. First test status; only then test an approved
firewall/VPN operation while the device is available for its local approval.
Confirm OS state and packet/egress behavior independently.

Check two-user isolation, denied consent, token expiry, refresh, owner/device
disable, sign-out, disconnect, device offline and stale/unknown outcomes. Test
measurement only if provider authorization is configured and the user accepts
the bounded traffic. Local approval and OS consent remain mandatory.

If activation fails, stop/disable only the new MCP service and prune timer and
remove only the newly added hostname route. Preserve the state database for
diagnosis according to retention policy; do not drop tables or touch relay and
Intelligence services. Revoke test grants/device credentials. Stopping MCP does
not reverse a firewall/VPN operation already executed on a device.

## Validation completed before approval

The packaged application wheel installed offline on Oracle Python 3.12.3 with
all 29 hash-locked runtime dependencies; `pip check` passed. All 92 tests passed
in 24.29 seconds with synthetic accounts, mock provider HTTP and loopback MCP
transport. Peak test-process RSS: 81,192 KiB. No real OAuth/ChatGPT login, Android
enforcement, speed probe or systemd resource-limit validation is implied.
The advisory scan of the runtime lock reported zero known vulnerability records.
Standard and Full-Power Android debug builds succeeded, with 14 ChatGPT tests
passing in each edition; their default connector origin remains blank.
