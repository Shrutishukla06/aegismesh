# AegisMesh security assessment (Phase 3)

This document records the Phase 3 security review, confirmed defects that were
fixed with regression tests, and the residual limitations of the prototype.
It is a maintainer self-assessment backed by automated tests and source review.
**It is not an independent penetration test, audit or certification, and
AegisMesh is not claimed to be production-secure.** The demo runs on loopback
HTTP with a single backend process, SQLite and simulation-only mitigation.

## Scope and method

Assessed components:

- FastAPI backend: authentication/authorization dependencies, request parsing
  and validation, error envelopes, SQLAlchemy transactions, SQLite locking and
  startup migrations.
- Shared `aegis_contracts` package: strict Pydantic contracts, canonical JSON,
  Ed25519 signing/verification and lifecycle/policy validation.
- Independent Python agent: seed/identity loading, local SQLite stores, HTTP
  client error handling, retry/fail-closed paths, CLI argument validation and
  log/error redaction.
- M8 dashboard: operator-token boundary, read-only aggregation, search/filter
  query handling, signature-verification reporting, built-SPA serving and
  frontend data states.

Method: targeted source review of authentication, input handling, crypto trust
boundaries, persistence and recovery paths; hostile-input and tampering tests;
real backend/agent/dashboard integration scenarios A-I; and live-process checks
in `scripts/verify_phase3.py`. Findings below are limited to what those checks
and review confirmed.

Severity labels are qualitative for this local prototype: `Medium` means a
real integrity, availability or misleading-monitoring defect within the
prototype's trust boundary; `Low` means a narrower validation, accuracy or
defence-in-depth issue. No `High` or `Critical` defect was confirmed in the
assessed scope.

## Findings and remediation

### F-01 - Unbounded HTTP request bodies (Medium, fixed)

- **Component:** backend HTTP middleware (`backend/aegis_backend/main.py`,
  `backend/aegis_backend/config.py`).
- **Finding:** There was no application-level upper bound on request body
  size. A local client able to reach the backend could send an arbitrarily
  large JSON body and force unbounded buffering/parsing before validation.
- **Remediation:** Added `max_request_body_bytes` (default 2 MiB, configured
  by `AEGIS_MAX_REQUEST_BODY_BYTES`, bounded to 1 KiB-16 MiB). The middleware
  rejects an oversized declared `Content-Length` with `413
  request_body_too_large`, rejects invalid/negative `Content-Length` with `400
  invalid_content_length`, and bounds chunked/length-less bodies while
  streaming them up to the configured limit. Error responses use the standard
  JSON envelope and request ID.
- **Verification:** `backend/tests/test_phase3_hardening.py::
  test_request_body_limit_guards_declared_chunked_and_bad_length_bodies`
  covers declared, chunked, accepted chunked and bad-length bodies;
  `scripts/verify_phase3.py` exercises a live oversized operator policy
  request and asserts `413`.
- **Remaining limitation:** The limit applies after connection acceptance and
  does not provide rate limiting, slow-client/connection limits or a reverse
  proxy. Use a TLS-terminating reverse proxy with body/time limits if the
  prototype is ever exposed beyond loopback.

### F-02 - Non-finite JSON numbers accepted in contracts and API input (Medium, fixed)

- **Component:** `packages/aegis_contracts` models
  (`models.py`, `mitigation.py`, `mitigation_lifecycle.py`) and API validation.
- **Finding:** Pydantic's default JSON number handling could admit `NaN`,
  `Infinity` or `-Infinity` in numeric fields or free-form detail maps, which
  can corrupt JSON storage/responses and bypass ordinary range thinking.
- **Remediation:** Enabled `allow_inf_nan=False` on affected request/record
  models, added recursive finite-number validation for detail/evidence maps
  (`ensure_finite_numbers`), and kept strict finite float validation for flow
  metrics. Rejected requests return the standard `422 validation_error`
  envelope.
- **Verification:**
  `packages/aegis_contracts/tests/test_phase3_validation.py` parametrizes
  `NaN`/`+inf`/`-inf` across flow, detection, heartbeat, report, audit and
  lifecycle contracts;
  `backend/tests/test_phase3_hardening.py::
  test_non_finite_json_is_rejected_at_api_boundary` covers API ingestion.
- **Remaining limitation:** Individual fields still have their own numeric
  bounds; this change rejects non-finite values rather than proving every
  numeric range is semantically meaningful. Contract changes should keep
  non-finite rejection enabled.

### F-03 - Same-ID detection replay with changed content was silently treated as idempotent (Medium, fixed)

- **Component:** `backend/aegis_backend/services/detections.py`.
- **Finding:** Replaying an existing `detection_id` owned by the same node
  returned the stored row (`200 duplicate=true`) without checking that the
  submitted content matched. A compromised or buggy agent could believe
  altered content was accepted while the old row remained.
- **Remediation:** Added canonical content comparison of engine, rule,
  explanation, severity, informational flag, IPs, timestamp, evidence and
  details. Exact replays remain idempotent; changed content now fails closed
  with `409 detection_id_conflict`.
- **Verification:** `backend/tests/test_phase3_hardening.py::
  test_detection_same_id_replay_is_idempotent_but_changed_content_conflicts`
  checks exact replay, altered variants and no extra audit event.
- **Remaining limitation:** A true concurrent race on the unique constraint can
  still surface as a generic server error rather than a friendly `409`;
  single-process SQLite is the supported deployment boundary.

### F-04 - Dashboard summary counted tampered reports as trusted (Medium, fixed)

- **Component:** `backend/aegis_backend/services/dashboard.py`
  (`list_dashboard_threat_reports`) and dashboard analytics consumers.
- **Finding:** The report list verified each stored report's Ed25519
  hash/signature live, but `trusted_count` was computed as a raw table count.
  A tampered stored report could show `trusted=false` per item while still
  being counted as trusted in the summary, misrepresenting security state.
- **Remediation:** `trusted_count` now counts only reports whose stored
  payload hash and signature verify live against the origin node's registered
  key, using the same helper as the per-item verification. The list page,
  verification metadata and summary now agree.
- **Verification:** `agent/tests/test_phase3_integration.py` scenario D and
  `scripts/verify_phase3.py` scenario D tamper two stored reports and assert
  both `trusted_count == 0` and per-item `trusted=false`.
- **Remaining limitation:** Verification proves key possession and payload
  integrity, not that the reported indicator is truly malicious. Verification
  is performed on read over the current stored rows; the dashboard remains a
  read-only reporting surface, not an enforcement point.

### F-05 - Dashboard search treated LIKE wildcards as patterns (Low, fixed)

- **Component:** `backend/aegis_backend/services/dashboard.py` SQL search
  paths for threat reports, approvals, operations and activity.
- **Finding:** User search text was interpolated into `LIKE` patterns without
  escaping `%`, `_` or `\`. SQL parameters were bound (no SQL injection), but
  input such as `%` or `_` matched unrelated rows and could be used to broaden
  authenticated search results unexpectedly. (The agent-list search already
  filtered in Python.)
- **Remediation:** Added `_contains_pattern()` to escape `\`, `%` and `_` and
  applied `escape="\\"` consistently to every searchable column, including
  `Event.entity_type`. Search is now literal case-insensitive substring
  matching for the authenticated operator.
- **Verification:** `backend/tests/test_phase3_backend_adversarial.py::
  test_hostile_inputs_ids_policies_and_query_parameters_fail_closed` asserts
  `%`, `_`, `%%` and `node-%` return zero unrelated agents, SQL activity search
  `%` and `node_a` match nothing (whereas unescaped patterns would match every
  event and `node-a`), and literal `node-a`/`node.seeded` still match. The live
  harness additionally checks threat-report search `%` and `203.0.113_50`
  return zero while literal `203.0.113.50`/`port_scan` match.
- **Remaining limitation:** Search performance is unindexed substring
  scanning over bounded pages; it is not a full-text search service.

### F-06 - Dashboard stale-operation expiry ran before authentication (Low, fixed)

- **Component:** `backend/aegis_backend/api/routes_dashboard.py`
  (`_dashboard_db` dependency).
- **Finding:** The dashboard session dependency could apply M7 stale-operation
  expiry (a state change) before operator authentication was enforced on a
  route. An unauthenticated caller could therefore trigger a lifecycle
  transition even though the dashboard routes are meant to be authenticated
  read surfaces.
- **Remediation:** Made `_dashboard_db` explicitly depend on
  `get_current_operator` so authentication resolves first and denied requests
  cannot mutate state. Authenticated reads still apply the existing, intended
  stale-operation expiry needed for truthful monitoring.
- **Verification:** `backend/tests/test_phase3_hardening.py::
  test_unauthenticated_dashboard_read_cannot_expire_stale_operation` checks
  unauthenticated `401` leaves an executing operation unchanged and an
  authenticated read applies expiry; live harness checks dashboard auth
  boundaries.
- **Remaining limitation:** Authenticated dashboard reads still perform this
  one bounded maintenance action; the dashboard is not formally side-effect
  free if stale-execution expiry is due.

### F-07 - Agent accepted invalid UTF-8 and unbounded local seed/identity files (Medium, fixed)

- **Component:** `agent/aegis_agent/identity.py` (`load_seed_file`,
  `load_identity`).
- **Finding:** Local seed and identity JSON files were read without a size
  cap. Invalid UTF-8 could raise an unhandled decoding error/crash path, and a
  huge local file could force unbounded memory use before validation. Errors
  also risked less predictable CLI handling.
- **Remediation:** Added `_read_local_document()` with a 64 KiB cap and
  `OSError`/`UnicodeDecodeError` handling that raises `IdentityError` without
  echoing file contents or secrets. Both seed and identity loading use it;
  corrupt files are never overwritten with a new identity.
- **Verification:** `agent/tests/test_phase3_agent_adversarial.py::
  test_corrupt_oversized_and_hostile_local_files_fail_closed` covers invalid
  UTF-8, oversized, hostile JSON, directory-as-file and path-traversal agent
  names; the live harness checks oversized/UTF-8 seed rejection and secret-free
  error output.
- **Remaining limitation:** Files under `runtime/` are trusted local state;
  the agent does not enforce OS ACLs or protect against a local attacker who
  can replace both keys and state.

### F-08 - CLI accepted non-finite/non-positive timeouts and out-of-range report limits (Medium, fixed)

- **Component:** `agent/aegis_agent/cli.py` argument parsing.
- **Finding:** `--timeout` accepted `NaN`, `inf` and non-positive values
  because only `<= 0` was rejected after `float()` (where comparisons with
  `NaN` are false). An infinite/NaN HTTP timeout can disable fail-closed
  network bounds. `report --limit` accepted arbitrary integers, allowing
  excessively large inspection/query windows.
- **Remediation:** `_positive_float` now requires finite values greater than
  zero; `_report_limit` enforces `1..500`. Invalid values exit with argparse
  status `2` and a clear message.
- **Verification:** `agent/tests/test_phase3_agent_adversarial.py::
  test_cli_parser_rejects_non_finite_timeouts_and_bad_limits` covers
  `nan`/`inf`/`-inf`/overflow/zero/negative/limits; the live harness invokes
  real CLI processes with bad values and asserts exit code `2`.
- **Remaining limitation:** This is CLI input validation, not a sandbox for a
  malicious local operator; other local diagnostic tooling remains trusted.

## Controls reviewed without a confirmed new defect

These areas were exercised in the Phase 3 adversarial suites and live harness;
no additional confirmed defect required a code change in this pass.

- **Authentication and authorization:** Agent routes require a registered,
  unrevoked node bearer API key; operator routes require the configured shared
  token and fail closed (`503` when unset, `401`/`403` otherwise). Agent keys
  cannot access operator routes and operator tokens cannot act as node keys.
  Unknown/extra query parameters do not bypass auth or expose secrets.
- **Ed25519 and canonicalization:** Canonical unsigned payload hashing is
  deterministic; tampered fields fail hash verification, rehashed tampering
  fails signature verification, wrong-key signatures, malformed signatures,
  empty/truncated bodies, cross-node report copying and ML/informational
  escalation are rejected or quarantined. Replay of exact signed reports is
  idempotent; conflicting reuse is rejected. Backend and agents do not expose
  private keys or raw node API keys in responses, logs, CLI output or SQLite
  bytes.
- **Input validation:** Malformed JSON, wrong types, invalid UUIDs/timestamps,
  traversals, hostile policy/CIDR payloads, invalid query filters and pagination
  bounds fail with structured `400`/`404`/`409`/`422` errors and do not create
  state. Unauthenticated dashboard reads cannot mutate operations.
- **Persistence and failure handling:** Detection/policy audit writes roll back
  atomically if an error occurs before commit; a real SQLite write lock fails
  closed quickly (`500 internal_error` without leaking database details) and
  leaves state unchanged until the lock is released. M7 lifecycle transitions,
  reconciliation and startup recovery preserve the rule that interrupted
  execution is never auto-assumed successful. Corrupt local SQLite stores fail
  closed.
- **Secret handling:** Dashboard payload redaction, command output, backend
  logs and SQLite bytes are scanned by integration tests and the live harness
  for operator tokens, seed API keys and private key material. `show` omits
  credentials, and fatal runtime/CLI errors do not echo them.

## Residual limitations and out-of-scope risks

These are design boundaries of the prototype, not newly introduced defects.

- **Network exposure:** Plain HTTP on `127.0.0.1`; no TLS, no rate limiting,
  no multi-worker deployment and a single shared static operator bearer token
  with no accounts, roles, rotation or login. Do not expose beyond a trusted
  local machine without a TLS reverse proxy and stronger operator identity.
- **Policy and approval trust:** Policy snapshots and approval/lifecycle
  records are authenticated by bearer token transport and monotonic version
  checks, not individually signed by the backend. A compromised backend or
  stolen bearer token is inside the trust boundary for policy changes.
- **Simulation-only mitigation:** No firewall, host, subprocess, socket or
  network change is made. `simulated_block_ip` rows are audit evidence only.
  There is no unblock, expiry or real enforcement.
- **Truth of intelligence:** Signatures prove origin key possession and
  payload integrity, not that an indicator is malicious. A compromised agent
  can sign fabricated detections it submitted itself; there is no corroboration,
  reputation, freshness/expiry policy or report revocation API.
- **Local state and host compromise:** Private keys and raw API keys live in
  gitignored `runtime/` files with best-effort `0600` permissions (not strong
  Windows ACL enforcement). Anyone with local write access to an agent's
  identity and SQLite stores can impersonate that node or alter its evidence.
  `Node.revoked_at` exists and blocks future access, but changing it requires
  direct database access.
- **SQLite and concurrency:** Single-process SQLite is supported. Simultaneous
  unique-constraint races or concurrent writers across multiple backend
  workers are not a supported deployment; no distributed locking exists.
- **Dashboard:** Polling only (no push), authenticated static token in browser
  memory, no per-viewer audit or export/retention controls, and a few derived
  or unavailable datasets explicitly marked unavailable rather than invented.
- **Assessment coverage:** This review did not perform fuzzing of all parsers,
  dependency/supply-chain scanning, OS-level hardening review, browser
  penetration testing, or independent cryptographic review of the custom
  canonical JSON profile.

## Reproducing the checks

From the repository root (PowerShell):

```powershell
# Full Python suite (contracts, backend, agent, including Phase 3 suites)
.\.venv\Scripts\python.exe -m pytest -o addopts='' -q

# Frontend tests and production build
cd frontend
npm test
npm run build
cd ..

# Live multi-process scenarios A-I + adversarial checks + secret scan
.\.venv\Scripts\python.exe scripts\verify_phase3.py
```
