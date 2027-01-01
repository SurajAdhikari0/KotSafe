# Antivirus scan lifecycle and assessment contract

This describes the corrective implementation after 2.1.5-beta. Release approval and
runtime verification are recorded separately in RELEASE_2_1_6_VERIFICATION.md.

## Durable admission and identity

ScanJobRepository uses scan_reports.db schema 5. Local, scheduled and MCP jobs share
one admission, worker claim, checkpoint and finalization path. scan_job_id is a
UUID stored before acceptance. origin_operation_id, request_id, origin_type and the
creating pairing are independent immutable fields. Legacy report run_id values
(including legacy-* and remote-* identifiers) remain unchanged internal evidence;
missing original correlation remains null and origin UNKNOWN.

A unique active-worker index prevents overlapping workers across job origins.
Queued jobs use durable WorkManager delivery. Android can deny a background
foreground-service launch; acceptance then reports INTERRUPTED, not completion.
MCP operation SUCCEEDED means acceptance only for start_scan. Poll get_scan_status;
retrieve the exact assessment using get_security_report(scan_job_id=...).

## State transitions

QUEUED -> INITIALIZING -> RUNNING -> FINALIZING -> COMPLETED or PARTIAL.
RUNNING/INITIALIZING -> PAUSING -> PAUSED -> RESUMING -> RUNNING.
Worker cancellation is acknowledged at a cooperative boundary, then FINALIZING
and CANCELLED with retained evidence. QUEUED and INTERRUPTED can cancel directly.
Nonterminal execution may fail or become INTERRUPTED. INTERRUPTED is recoverable,
not a successful terminal state: approved RESUME -> RESUMING -> INITIALIZING.
COMPLETED, PARTIAL, FAILED and CANCELLED are immutable terminal outcomes.
Repeated identical controls are idempotent; invalid transitions fail explicitly.
Cancellation while finalization is already committing is rejected.

The report insert, exact job association and final transition share a SQLite
transaction. No clean completion is published if that transaction fails. Latest
checkpoint evidence is retained; critical persistence failures become FAILED.

## Recovery and Android restrictions

A process owner token identifies abandoned execution on application startup,
including startup following reboot where Android permits the application to run.
Abandoned work becomes INTERRUPTED. Recovery snapshots preserve previous coverage,
findings and checkpoint observations in scan_recovery_evidence. Resume restarts a
full inspection under the same job identity; it does not pretend that a previous
in-memory traversal cursor survived. A live paused worker resumes at its boundary.
No unrestricted reboot/background execution is promised. Interrupted jobs can be
resumed from the Scan lifecycle menu or authorized MCP control. Network loss does
not terminate an accepted foreground scan. New scans never depend on the original
MCP operation's deadline.

## Assessment and history

AssessmentPolicy is the effective score/outcome policy. Raw historical scores,
report identifiers, timestamps and findings are not rewritten to repair display.
Modern coverage must contain validated successful inspection evidence. Legacy
recorded counts are explicitly identified as LEGACY_RECORDED_COUNTS.
No valid coverage means null score/security_score, UNKNOWN and SCAN_NO_COVERAGE.
Confirmed malicious evidence remains THREATS_DETECTED even if other categories
failed; unresolved suspicious evidence cannot be CLEAN. Partial execution/coverage
is separate from security findings. Latest-valid assessment selection is separate
from latest report selection. Existing unresolved incidents are not erased.

get_security_report separates active_scan, latest_completed_report,
latest_valid_assessment and requested_job_report. Idle state never proves job
completion. Last-five history is a query; older reports remain available through
paginated history. Reports and remote findings require Reports permission; scan
status exposes state and report association without granting report data access.
MCP jobs from a different device pairing are excluded from remote job/report reads.

## Scope and coverage

QUICK inspects visible installed applications and permitted network evidence.
FULL adds permitted storage and system posture; DEEP additionally enables existing
deep bytecode analysis. CUSTOM selects applications, split APKs, storage files,
network indicators and system posture. Split enumeration requires applications.
Custom storage paths must be readable shared-storage directories outside Android
private-data directories and require the applicable OS permission. No arbitrary
filesystem or private file-content access is provided.

Coverage categories distinguish eligible (null when unknown), enumerated, attempted,
checked, freshly inspected, validated content cache, cache-only, unreadable, skipped
and failed. Unavailable categories have null counters. Observed empty scope is
explicit and still does not produce a clean-device score. Visible applications
are not guaranteed complete device coverage. Storage uses actual current-job
outcomes, not a historical database query. Default traversal budget is 600 items,
configurable from 1 to 10,000; recursion depth is 5 and candidate file size is at
most 50 MiB. Limitations and unreadable/failed work prevent complete coverage claims.
Existing system/self YARA exemptions remain explicit coverage limitations.

Progress percentages are stage indicators. Phase counters come from callbacks;
for storage, a configured traversal budget is not a known eligible total. Overall
ETA remains unavailable when overall work is unknown; phase ETA is estimated only
from known phase counts and observed elapsed time. Heartbeats are persisted only
at actual work/checkpoint callbacks, approximately once per second. A running
worker with no heartbeat for 120 seconds is suspected stalled; it is not marked
completed or duplicated. Pause acknowledges a real safe boundary.

## Content cache policies

file_hashes.db schema 4 adds scan_content_identity without removing compatible
legacy rows. Content identity and security verdicts are separate. Every selected
file receives a fresh SHA-256 validation; a content identity hit never suppresses
current blocklist, rule, heuristic or applicable YARA evaluation. This intentionally
favors correctness over metadata-only performance. Unknown signer/install identity
cannot become a trusted reuse hit. Split APKs are validated independently.

STANDARD validates identity, content, revision, completeness and configured age.
FRESH forces a miss/reassessment. ADAPTIVE also forces reassessment after half the
configured age. Default maximum age is 24 hours, configurable from one minute to
seven days. Update/reinstall/signer/split identity changes, changed content,
rule/engine revision changes, incomplete records, corruption, expiration and clock
rollback invalidate reuse. TI verdicts are never reused by this content cache;
current TI lookup policy and its separate response cache still apply.
Structured statistics report actual hits, misses, fresh inspections, validated
content reuse, invalidations, expiration, corruption and validation reasons.
Cache-only inspections are zero because no selected inspection is skipped on a hit.

## MCP compatibility and tools

The source registry has 37 tools and Android advertises 34 actions. Existing callers
may omit new start_scan arguments, retaining QUICK/STANDARD defaults. The six new
tools are get_scan_status, control_scan, list_scan_jobs, get_scan_findings,
get_scan_history and get_antivirus_diagnostics. Pagination limits are 1–20, with
bounded response bytes and next_offset. Control uses existing local approval and
explicit Scans permission. Ownership, OAuth scope, pairing, device permission,
request replay protection and owner-scoped result access remain enforced.

Deploy the compatible MCP server before installing an APK advertising 34 actions:
older servers limit supported_actions to 32. A local package build proves neither
production deployment nor ChatGPT connector refresh. After authorized deployment,
verify authenticated tools/list, then refresh the connector and check all eligible
37 tools. Platform restrictions and scopes must not be bypassed.

## Deployment and rollback

Do not deploy, restart services, install an APK or start a device scan without the
applicable operator authorization. Record current wheel/APK hashes and back up
server state and device databases using an authorized backup method. Stage the
wheel in a clean environment, run protocol/authorization tests, deploy server
first, verify registry, then install/test the Android candidate. Validate an exact
job ID through acceptance, controls, terminal state and associated report.

For server rollback, restore the previous reviewed wheel and service configuration
while retaining the operation database. For Android rollback, the old APK does not
understand the new report schema: use a rollback build supporting schema 5 or an
operator-approved pre-upgrade device database backup. Preserve/export post-upgrade
evidence before any database restoration. Never downgrade by dropping tables.
Repository rollback is separate from device rollback; preserve the current tree
before selectively restoring files from the recorded baseline backup.
