# Local Firestore contract tests

Run `npm ci && npm test` in this directory (Java 17+, Node 22 recommended).
The runner uses only the local Firestore emulator and the synthetic project
`demo-kotsafe-contracts`. It never deploys rules or requires production credentials.

The dashboard command builder is loaded from the sibling
`kotsafe-website/kotsafe-site` checkout. Override `KOTSAFE_SITE` with that checkout's
absolute path in CI. Missing source fails the test rather than silently using a mock.

Coverage: owner CRUD, cross-account takeover/read/delete rejection, ownership
immutability, anonymous access, actual dashboard scan payload, expired/overlong
commands, forged issue timestamps, unknown actions and fabricated completed creates.

This does not attest terminal command statuses: the current rules still permit an
account owner to update terminal status. Device-bound acknowledgement and durable
execution deduplication remain a separate Phase 3 task.

Deploy `dashboard.html`, `assets/dashboard.js`, and `assets/device-commands.js`
together. The command fix is compatible with existing expiring-command rules.
Deploy global-device ownership rules after testing real registration flows; do not
relax existing-owner checks to repair ownership conflicts. Use explicit privileged
recovery for legitimate ownership changes.

Additional hardening coverage: private P2P node reads, immutable node ownership and
session participants, and denied legacy first-party pairing documents (nine tests total).
Do not deploy these P2P rules until real pairing compatibility is verified. The
external user-owned Firebase provider requires its own invitation rules; this test
suite does not validate those external projects.
