# AegisMesh

AegisMesh is an independent collaborative cyber-defense prototype. The target
story is: **Server A detects an attack, submits signed threat intelligence, and
Servers B and C verify it and decide independently whether to simulate a
block.** This repository is a hackathon build of that idea; it is not a
production security product.

## Current status: Phase 3 complete (M0-M8 integrated, adversarially tested and hardened)

M0–M8 are implemented. Phase 3 work covered end-to-end consistency,
security/reliability hardening, documentation and integration verification.
Stage B executed the full local Python suite (207 passed), frontend locked
install/tests/build, an isolated real-process three-agent M1–M8 workflow
(including concurrency, idempotency and cross-layer tamper checks), and a
browser smoke against the built SPA served by an isolated backend. Stage B.2
added targeted residual-risk regression tests; the merged tree collects 246
Python tests, all passing in final verification. Stage C reviewed the full
uncommitted diff against surrounding
production code, found no additional confirmed production defect requiring a
code change, corrected stale documentation/test evidence, and added the
concise verified 5–8 minute demonstration in
[Integrated end-to-end demonstration](#integrated-end-to-end-demonstration).
See [Stage B verification evidence](#stage-b-verification-evidence) for exact
run evidence and [Security notes and known limitations](#security-notes-and-known-limitations)
for honest scope/portability limits (SQLite verified, PostgreSQL unverified;
mitigation simulated only; prototype shared-token operator auth).

Implemented and verified in Phase 2:

- **M0/M1 foundation:** FastAPI backend, SQLite persistence, operator CLI,
  three seeded demo nodes (`node-a`, `node-b`, `node-c`), and an independent
  Python agent per node (Ed25519 identity, registration, heartbeat loop, local
  state cache, retry handling, shared `aegis_contracts` package).
- **M2 offline detection pipeline:**
  - Safe offline PCAP/PCAPNG loading with Scapy (no live capture).
  - Deterministic bidirectional flow extraction with a documented, payload-free
    feature schema.
  - Four explainable rule detectors: `port_scan`, `syn_scan`, `ssh_bruteforce`
    and `high_connection_rate`.
  - Backend detection ingestion (`POST /api/v1/agent/detections`) and read
    endpoints/CLI, with per-agent attribution, idempotency and audit events.
- **M3 informational anomaly detection:** an Isolation Forest trained only on
  documented synthetic benign traffic, persisted locally with metadata, and
  integrated into replay as clearly separated `engine=ml` alerts that can never
  be treated as actionable rule detections.
- **M4 signed threat reports and verification:** versioned threat report
  contract, deterministic canonical JSON, SHA-256 payload hashing, Ed25519
  signing with the agent's local identity, authenticated backend ingestion with
  full cryptographic and ownership verification, persistent `threat_reports`
  table, audit events, read endpoints/CLI, and agent `report` CLI. Only
  actionable rule detections can be reported; ML and informational findings are
  excluded in the contract, agent and backend.
- **M5 threat intelligence sharing:** authenticated cursor-paginated sharing of
  stored signed threat reports (`GET /api/v1/agent/threat-reports`) with
  server-side self-exclusion and a durable `(received_at, id)` cursor; public
  node-identity lookup for origin keys (`GET /api/v1/agent/nodes/{name}/identity`);
  and an agent `sync-intel` command that independently re-verifies every shared
  report's schema, canonical hash, Ed25519 signature, origin identity,
  registered key fingerprint and actionability before storing it locally.
  Permanently invalid reports are quarantined without blocking the cursor;
  transient failures leave the cursor unchanged. ML and informational findings
  can never enter trusted local intelligence.
- **M6 policy-driven simulated mitigation:** each agent fetches its own fresh
  policy snapshot, re-verifies locally stored intelligence, evaluates ordered
  safety gates (actionability, kill switch, `off` mode, allowlist, duplicate
  action, then `auto` execute or `approval` request), and records a durable
  decision in its per-agent `mitigation.sqlite3`. `auto` creates a
  **simulated-only** block record; `approval` submits an idempotent request that
  an authenticated operator can approve or reject. Every decision, approval
  synchronization step and simulated action is append-only audited locally and
  mirrored to the backend through a retryable outbox. The backend adds
  authenticated operator policy/kill-switch/approval/audit APIs and CLI
  commands. Policies, approvals, actions and audit survive restarts. No OS
  firewall or real host/network change is made anywhere.
- **M7 mitigation orchestration, retry and recovery (simulation-only):** the
  backend is the central lifecycle authority for registered mitigation
  operations, with explicit validated states (`requested`, `policy_validation`,
  `awaiting_approval`, `approved`, `rejected`, `ready`, `executing`,
  `succeeded`, `failed`, `cancelled`, `recovery_required`, `recovered`),
  per-agent attempt ownership, idempotent claims, explicit result reports,
  transient-only retries with exponential backoff and attempt limits,
  persistent retry metadata, and startup/timeout recovery detection that never
  assumes interrupted work succeeded. Agents remain the sole executors of local
  **simulated** blocks; they register actions, claim attempts only after a fresh
  policy/approval check, report outcomes only after local persistence, reconcile
  interrupted work, and mirror lifecycle transitions to the audit outbox.
  Operator APIs and CLI add operation inspection, cancellation, retries,
  explicit recovery decisions, and lifecycle history.
- **M8 centralized security monitoring dashboard:** a dark, responsive,
  read-only React/TypeScript monitoring SPA with nine modules (overview, agent
  monitoring, threat reports, intelligence sharing, policy decisions,
  approvals/kill switch, mitigation lifecycle, activity timeline and system
  analytics). New authenticated read-only backend aggregation APIs under
  `/api/v1/operator/dashboard/*` reuse existing M1–M7 tables, services and
  Ed25519 verification results; they never evaluate policy or execute
  mitigation. Missing data is explicitly marked unavailable with a reason
  rather than shown as zero. The browser polls on a selectable interval,
  displays connection health and last successful sync, marks failed/paused
  refreshes as stale, and holds the operator token in memory only. The backend
  can optionally serve the built SPA on non-API routes from
  `AEGIS_FRONTEND_DIST_DIR` so UI and APIs share one origin. All mitigation
  remains simulation-only; no firewall or OS configuration is modified
  anywhere.
- **Phase 3 end-to-end integration, adversarial verification and hardening:**
  added a reusable nine-scenario integration suite (A-I) covering automatic
  and approval-gated mitigation, multi-agent signed sharing, invalid-signature
  rejection, kill switch, duplicate/idempotency handling, agent disconnection,
  backend restart reconciliation and uncertain/recovery workflows; adversarial
  suites for hostile API/CLI/local-file inputs, cryptographic tampering and
  replay, transaction rollback and SQLite locking; and a real-process live
  harness (`scripts/verify_phase3.py`) exercising the built M8 SPA, real
  backend and agent CLIs, persistence, live verification and secret redaction.
  Confirmed defects were fixed with regression tests: request-body limits,
  non-finite JSON rejection, detection content-conflict checks, live
  `trusted_count` verification, literal dashboard search escaping, auth-before-
  state-change ordering on dashboard reads, bounded local identity/seed reads
  and strict CLI numeric validation. Findings and residual risks are recorded
  in [`SECURITY.md`](SECURITY.md). All mitigation remains simulation-only.

## How the pieces fit together

```text
  +-------------------+     +-------------------+     +-------------------+
  | node-a agent      |     | node-b agent      |     | node-c agent      |
  | identity.json     |     | identity.json     |     | identity.json     |
  | state.sqlite3     |     | state.sqlite3     |     | state.sqlite3     |
  | intel.sqlite3     |     | intel.sqlite3     |     | intel.sqlite3     |
  | mitigation.sqlite3|     | mitigation.sqlite3|     | mitigation.sqlite3|
  +---------+---------+     +---------+---------+     +---------+---------+
            |                         |                         |
            |  HTTP/JSON + Bearer API key (loopback dev)       |
            |  register, heartbeat, detections, signed reports,|
            |  shared-report sync + origin public-key lookup,  |
            |  fresh policy fetch, approvals + audit outbox,   |
            |  operation register/claim/result/reconcile       |
            +-------------------------+-------------------------+
                                      v
                         +----------------------------------+
                         | FastAPI backend                  |
                         | /api/v1/agent/register           |
                         | /api/v1/agent/heartbeat          |
                         | /api/v1/agent/nodes/{name}/identity |
                         | /api/v1/agent/detections         |
                         | /api/v1/agent/threat-reports     |
                         | /api/v1/agent/policy             |
                         | /api/v1/agent/mitigation/...     |
                         | /api/v1/operator/... (token)     |
                         | /api/v1/operator/dashboard/*     |
                         | /api/v1/detections               |
                         | /api/v1/threat-reports           |
                         | /health, optional SPA on /       |
                         +----------------+-----------------+
                                          | SQLAlchemy
                                          v
                         +----------------------------------+
                         | SQLite runtime/aegis.db          |
                         | nodes, events, detections,       |
                         | threat_reports, approvals,       |
                         | mitigation audit mirror,         |
                         | operations/attempts/transitions  |
                         +----------------------------------+

  Operator browser (M8 React SPA, dark theme, read-only)
        |  GET /api/v1/operator/dashboard/* + operator bearer token
        |  (polling, no mutation controls; token held in memory only)
        +-------------------------> FastAPI backend
```

Agents only make outbound HTTP requests. They do not open listening ports,
contact each other, or read the database.

Replay is an offline subcommand of the same independent agent executable:

```text
  PCAP/PCAPNG --> payload-free packet metadata --> bidirectional flows
       |                                              |
       |                                  +-----------+-----------+
       |                                  v                       v
       |                          rule detectors        Isolation Forest
       |                          (actionable)           (informational only)
       |                                  |                       |
       +----------------> agent submits both via authenticated API
                                                  |
                                                  v
                                  detections stored with node_id/name
```

### Seeded demo nodes

| Node | Starting mode | Starting allowlist |
|---|---|---|
| `node-a` | `auto` | none |
| `node-b` | `auto` | `203.0.113.10/32` |
| `node-c` | `approval` | none |

M6 makes these policies live: operators update them with optimistic version
checking through the authenticated operator API or backend CLI, and each agent
fetches its own fresh snapshot before mitigation. Seeded `node-b` allowlists
`203.0.113.10/32`; update it via the policy API/CLI if a demo indicator must be
allowlisted (the synthetic `port-scan.pcap` uses `203.0.113.50`).

## Project structure

```text
AegisMesh-Prototype/
|-- .env.example
|-- .gitignore
|-- README.md
|-- SECURITY.md                 # Phase 3 findings, remediation and residual risks
|-- pytest.ini
|-- requirements.txt
|-- requirements-dev.txt
|-- agent/
|   |-- pyproject.toml
|   |-- aegis_agent/
|   |   |-- cli.py              # run, replay, train-ml, report, sync-intel, mitigate, show-mitigations, show
|   |   |-- client.py           # authenticated HTTP client (detections, reports, intel, policy, approvals, audit)
|   |   |-- pcap.py             # offline PCAP/PCAPNG loader, PcapError, stats
|   |   |-- flows.py            # bidirectional flow extraction + timeouts
|   |   |-- rules.py            # four explainable rule detectors
|   |   |-- ml.py               # Isolation Forest training, metadata, inference
|   |   |-- replay.py           # analyze PCAP -> rules + ML -> submit
|   |   |-- reports.py          # build, hash, sign and reuse threat reports
|   |   |-- intel.py            # sync shared reports, re-verify, quarantine, cursor
|   |   |-- policy.py           # local policy validation and ordered gate evaluation
|   |   |-- mitigation.py       # local mitigation store, approvals, simulated execution, audit outbox
|   |   |-- orchestration.py    # M7 operation register/claim/execute/report/reconcile loop
|   |   |-- identity.py         # seed loading, key generation, atomic storage
|   |   |-- local_state.py      # SQLite key/value state cache
|   |   |-- logging_config.py   # UTC logging without credentials
|   |   `-- runtime.py          # register -> heartbeat state machine/loop
|   `-- tests/
|-- backend/
|   |-- pyproject.toml
|   |-- aegis_backend/
|   |   |-- api/
|   |   |   |-- deps.py         # settings, DB session, node + operator authentication
|   |   |   |-- routes_agent.py # register, heartbeat, policy, identity lookup, detections
|   |   |   |-- routes_detections.py # GET /api/v1/detections...
|   |   |   |-- routes_threat_reports.py # submission, shared sync + report reads
|   |   |   |-- routes_mitigation.py # agent approvals/audit + operation register/claim/result/reconcile
|   |   |   |-- routes_operator.py # operator policy, kill switch, approvals, audit, operations/recovery
|   |   |   |-- routes_dashboard.py # M8 authenticated read-only dashboard aggregation APIs
|   |   |   `-- routes_health.py
|   |   |-- services/
|   |   |   |-- audit.py        # append-only event rows
|   |   |   |-- dashboard.py    # M8 read-only aggregation, analytics, timeline, redaction
|   |   |   |-- detections.py   # idempotent ingest, conflict checks, reads
|   |   |   |-- mitigation.py   # approvals, idempotent audit mirror, reads
|   |   |   |-- orchestration.py # M7 lifecycle/attempt/retry/recovery authority
|   |   |   |-- threat_reports.py # verify, persist, reads + shared-report cursor
|   |   |   `-- nodes.py        # policies, kill switch, registration, heartbeat, seeding
|   |   |-- cli.py              # init-db, seed/list/read + policy, approvals, audit, operations/recovery
|   |   |-- config.py           # Settings incl. operator token, retry/recovery, optional frontend dist dir
|   |   |-- main.py             # app wiring, optional built-SPA serving on non-API routes
|   |   |-- models.py           # Node, Event, Detection, ThreatReport, MitigationApproval, MitigationAuditEvent, MitigationOperation/Attempt/Transition
|   |   `-- ...
|   `-- tests/
|-- frontend/
|   |-- package.json            # React 19 + TypeScript + Vite + Vitest scripts
|   |-- tsconfig.json / vite.config.ts / vitest.config.ts
|   |-- index.html
|   `-- src/
|       |-- App.tsx             # in-memory operator login, hash routing, sidebar, sync controls
|       |-- api.ts              # authenticated GET client, error mapping, sync recording
|       |-- polling.ts / pollingControl.ts / usePolling.ts / syncStore.ts
|       |-- types.ts / format.ts / pageTypes.ts / styles.css
|       |-- components/         # UI primitives, inline SVG charts, report table, timeline
|       |-- pages/              # Overview, Agents, Threats, IntelligenceSharing, Policy,
|       |                       # Approvals, Mitigation, Activity, Analytics
|       `-- api.test.ts / polling.test.ts
|-- packages/
|   `-- aegis_contracts/
|       |-- aegis_contracts/
|       |   |-- canonical.py    # deterministic canonical JSON (stdlib only)
|       |   |-- crypto.py       # Ed25519 key, signing and verification helpers
|       |   |-- threat_reports.py # shared hash/sign/verify for report payloads
|       |   |-- mitigation.py   # policy/kill-switch/approval/audit and simulated-action contracts
|       |   |-- mitigation_lifecycle.py # M7 lifecycle graph, operation/attempt/retry/recovery contracts
|       |   |-- dashboard.py    # M8 strict read-only dashboard response contracts
|       |   `-- models.py       # FlowRecord, DetectionReport, ThreatReport, PolicySnapshot contracts
|       `-- tests/
|-- samples/pcap/               # deterministic SYNTHETIC demo captures
|-- scripts/
|   |-- generate_demo_pcaps.py  # reproducible fixture generator (fixed seed)
|   |-- evaluate_detection.py   # rule + ML evaluation on the synthetic samples
|   `-- verify_phase3.py        # isolated live A-I + adversarial + secret-scan harness
`-- runtime/                    # gitignored: DB, seeds, identities, models, logs, live checks
```

## Quick start (PowerShell, repository root)

The virtual environment already exists at `.venv` and uses Python 3.13.3.

### Rebuild the environment from scratch (only if needed)

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

`agent/pyproject.toml` pulls in `scapy`, `scikit-learn`, `numpy` and `joblib` in
addition to `httpx` and `aegis-contracts`. `pyproject.toml` files require Python
`>=3.13,<3.14`, so Python 3.14 cannot be used silently. Do not run
`deactivate`/delete steps against the system Python installations.

### Initialise and seed the database

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli init-db
.\.venv\Scripts\python.exe -m aegis_backend.cli seed-nodes
```

`seed-nodes` creates the three node rows and writes one-time API keys to
`runtime/seeds/node-a.json`, `node-b.json` and `node-c.json`. Seed files are
local secrets: `runtime/` is gitignored. Re-running `seed-nodes` with an intact
runtime directory changes nothing.

To reset the whole demo, stop all processes, delete the entire `runtime/`
directory, then run `init-db` and `seed-nodes` again. That also deletes the
trained model, so run `train-ml` again afterwards. Deleting only
`runtime/agents/node-x/identity.json` creates a new key pair for a node that is
already registered, which the backend correctly rejects.

### Generate the synthetic demo captures (already checked in)

```powershell
.\.venv\Scripts\python.exe scripts\generate_demo_pcaps.py
```

This deterministically rewrites the files under `samples/pcap/`:

| File | Content | Purpose |
|---|---|---|
| `benign-baseline.pcap` | 320 benign flows (HTTPS/HTTP/SSH/DNS/misc) | ML training traffic |
| `benign-holdout.pcap` | 80 separate benign flows (different seed/time) | held-out benign check |
| `port-scan.pcap` | 20-port TCP connect/RST scan in ~5 s | `port_scan` rule |
| `syn-scan.pcap` | 12 unanswered SYNs to 12 ports in ~3 s | `syn_scan` rule |
| `ssh-bruteforce.pcap` | 14 SSH TCP attempts in ~6.5 s | `ssh_bruteforce` rule |
| `high-connection-rate.pcap` | 40 TCP connections to :443 in ~4 s | `high_connection_rate` rule |

All captures are **synthetic** traffic using documentation IP ranges. They are
test fixtures, not measurements of real networks.

### Train the informational Isolation Forest

```powershell
.\.venv\Scripts\python.exe -m aegis_agent train-ml
```

Defaults: reads `samples/pcap/benign-baseline.pcap`, writes
`runtime/models/isolation_forest.joblib` and
`runtime/models/isolation_forest.metadata.json`. Useful options:
`--benign-pcap`, `--model-path`, `--n-estimators` (default 100),
`--contamination` (default 0.05), `--random-state` (default 42).

`runtime/` is gitignored, so run this once after cloning/resetting the runtime
directory. Model and metadata must be retrained if the feature schema or
scikit-learn version changes; `load_anomaly_detector` refuses mismatched files.

### Start the backend (terminal 1)

```powershell
.\.venv\Scripts\python.exe -m uvicorn aegis_backend.main:app --host 127.0.0.1 --port 8000
```

Check health:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health | ConvertTo-Json
```

Expected shape: `status: "ok"`, `database: "ok"`, `database_backend: "sqlite"`.
Interactive API docs are at `http://127.0.0.1:8000/docs`.

### Start the three agents (terminals 2, 3 and 4)

```powershell
# terminal 2
.\.venv\Scripts\python.exe -m aegis_agent run --name node-a --seed-file runtime\seeds\node-a.json

# terminal 3
.\.venv\Scripts\python.exe -m aegis_agent run --name node-b --seed-file runtime\seeds\node-b.json

# terminal 4
.\.venv\Scripts\python.exe -m aegis_agent run --name node-c --seed-file runtime\seeds\node-c.json
```

`--seed-file` is only required on first run. On later runs the agent loads its
own key pair and API key from `runtime/agents/<name>/identity.json`; passing the
seed file again is harmless because an existing identity is never overwritten.
`replay` also registers a first-time identity automatically when given a seed
file.

Inspect the fleet from another terminal:

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli list-nodes
.\.venv\Scripts\python.exe -m aegis_agent show --name node-a
```

`show` prints only public identity fields, cached policy and heartbeat state; it
never prints the API key or private key.

### Open the M8 monitoring dashboard

The dashboard is a separate, read-only React/TypeScript SPA and reads only the
authenticated operator APIs, so the backend must be started with an operator
token configured (`AEGIS_OPERATOR_TOKEN`; see `.env.example`; when unset the
dashboard APIs fail closed with HTTP 503). Build the SPA once:

```powershell
cd frontend
npm install
npm run build
cd ..
```

If PowerShell blocks `npm.ps1` under the local execution policy, use
`npm.cmd install`, `npm.cmd run build`, `npm.cmd test` and `npm.cmd run dev`
instead.

Then serve it from the backend together with the APIs:

```powershell
$env:AEGIS_OPERATOR_TOKEN = "<your-long-random-operator-token>"
$env:AEGIS_FRONTEND_DIST_DIR = "frontend/dist"
.\.venv\Scripts\python.exe -m uvicorn aegis_backend.main:app --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/` and paste the same token into the sign-in card.
The token is held in browser memory only (never in local/session storage,
cookies or URLs) and is cleared on reload or **Lock**. No dashboard data is
requested until a token is entered. The top bar shows connection health, last
successful sync, a selectable auto-refresh interval (5/10/30/60 seconds,
default 10), a pause/resume control and a lock button. Each dashboard read
issues only `GET` requests; policy changes, approvals, kill switches and
recovery decisions remain on the operator APIs/CLI and are never exposed as UI
mutation controls.

Alternatively, run the Vite dev server in another terminal while the backend is
running without `AEGIS_FRONTEND_DIST_DIR`:

```powershell
cd frontend
npm run dev
```

Open `http://127.0.0.1:5173/`; Vite proxies `/api` to
`http://127.0.0.1:8000`. For a non-default API origin, set
`VITE_API_BASE_URL` before building/starting Vite. Without
`AEGIS_FRONTEND_DIST_DIR` the backend serves only APIs, `/health`, `/docs` and
`/openapi.json`; setting it to a directory containing `index.html` enables
same-origin SPA serving, with assets under `/assets` and non-API paths falling
back to `index.html`. API, `/health`, `/docs`, `/redoc` and `/openapi.json`
paths are never rewritten to the SPA.

### Replay captures and inspect detections

With the backend running (agents do not need to be running for replay, but the
node must already be registered; using a seed file on a fresh node registers
it automatically):

```powershell
# node-a: port scan (rule + informational ML alerts)
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-a --pcap samples\pcap\port-scan.pcap

# node-a: SYN scan, rule detection only
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-a --pcap samples\pcap\syn-scan.pcap --skip-ml

# node-b: SSH brute-force pattern
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-b --pcap samples\pcap\ssh-bruteforce.pcap

# node-c: high connection rate
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-c --pcap samples\pcap\high-connection-rate.pcap

# node-c: benign holdout (no rule detections; a few informational ML alerts)
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-c --pcap samples\pcap\benign-holdout.pcap
```

Replay options: `--model-path` points at a different persisted model,
`--skip-ml` disables ML scoring entirely, `--state-root` defaults to
`runtime/agents`, and `--seed-file` is needed only for first-time identities. The agent loads the model before replaying; if it is missing and
`--skip-ml` was not passed, replay exits with code 2 and suggests `train-ml`.

Inspect persisted detections:

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli list-detections
.\.venv\Scripts\python.exe -m aegis_backend.cli list-detections --node node-a --engine rule
.\.venv\Scripts\python.exe -m aegis_backend.cli list-detections --engine ml --limit 10

# HTTP read API (unauthenticated in this local prototype)
Invoke-RestMethod http://127.0.0.1:8000/api/v1/detections | Format-Table
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/detections?node=node-b&engine=rule" | Format-List
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/detections/<detection_id>" | Format-List
```

`GET /api/v1/detections` supports `node` (node name), `engine` (`rule`/`ml`),
`rule_id` and `limit` (default 100, max 500). Detections are returned newest
first.

### Create, sign and inspect threat reports (M4)

With the backend running and a node identity already registered (any of the
three agents; the agent loop does not need to be running):

```powershell
# Sign and submit every not-yet-reported actionable rule detection for node-a.
# ML anomalies and informational findings are skipped.
.\.venv\Scripts\python.exe -m aegis_agent report --name node-a

# Or target one specific persisted detection owned by node-a.
.\.venv\Scripts\python.exe -m aegis_agent report --name node-a --detection-id <detection_id>

# Resubmitting an already-reported detection with --detection-id reuses the
# exact stored signed report and returns an idempotent duplicate.
.\.venv\Scripts\python.exe -m aegis_agent report --name node-a --detection-id <detection_id>
```

`report` accepts only a detection ID that the backend returns for this node,
builds the report from the persisted detection, canonicalizes the unsigned
payload, computes its SHA-256, signs it with the local Ed25519 private key, and
submits it. There is no CLI option to sign arbitrary fields. A signed report is
cached in the agent's `state.sqlite3` per detection so retries send identical
bytes. The command prints the report ID, detection ID, rule, severity,
indicator, payload hash and signature; it never prints the private key or API
key.

Inspect stored reports:

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli list-reports
.\.venv\Scripts\python.exe -m aegis_backend.cli list-reports --node node-a --indicator 203.0.113.50
.\.venv\Scripts\python.exe -m aegis_backend.cli list-reports --detection-id <detection_id>

# HTTP read API (unauthenticated in this local prototype)
Invoke-RestMethod http://127.0.0.1:8000/api/v1/threat-reports | Format-List
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/threat-reports?node=node-a&limit=10" | Format-Table
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/threat-reports?detection_id=<detection_id>" | Format-List
Invoke-RestMethod "http://127.0.0.1:8000/api/v1/threat-reports/<report_id>" | Format-List
```

`GET /api/v1/threat-reports` supports `node` (node name; the originating
node's stored name), `detection_id`, `threat_indicator` (an IP address,
canonicalized for IPv6) and `limit` (default 100, max 500). Reports are
returned newest first.

### Sync shared threat intelligence (M5)

With the backend running and the node identities registered (after the
three `run` commands or after `replay`/`report` has registered them):

```powershell
# Fetch, independently verify and store reports authored by other nodes.
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-b
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-c

# node-a never receives its own reports (excluded server-side).
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-a
```

Typical output:

```text
Threat intelligence for node-b: 1 received, 0 rejected, 1 page(s) processed
```

Verified reports and quarantined rejections are stored in a separate local
database, `runtime/agents/<name>/intel.sqlite3` (`received_intelligence`,
`rejected_reports`, `sync_state`). Re-running `sync-intel` is idempotent.
Exit codes: `0` success (possibly with quarantined records), `1` authentication,
protocol or incomplete-sync error, `2` transient backend failure or registration
problem; on exit `2` the durable cursor is not advanced.

### Policy-driven simulated mitigation (M6)

M6 turns verified local intelligence and per-node policy into **simulated**
mitigation. A simulated block is an auditable SQLite record only; no code path
invokes a firewall, subprocess, OS network command or host configuration
change.

#### Operator authentication

Backend operator routes require a shared bearer token configured through
`AEGIS_OPERATOR_TOKEN` (see `.env.example`). When it is unset the operator API
fails closed with `503 operator_auth_not_configured`; a missing/wrong token
returns `401 invalid_operator_token`. The token is compared in constant time,
is never stored in the database, responses, audit details or logs, and is
separate from agent API keys (an agent key is not accepted as an operator
token). The backend CLI policy/approval/audit commands operate directly on the
local database and do not require the token.

#### Per-node policy and kill switch

Each node owns its policy (`mode`, `allowlist`, `kill_switch`, `version`).
Changes use optimistic version checking and write a backend audit `Event`.

```powershell
# Show and update policy via backend CLI (direct DB access)
.\.venv\Scripts\python.exe -m aegis_backend.cli show-policy --node node-b
.\.venv\Scripts\python.exe -m aegis_backend.cli set-policy --node node-b --expected-version 1 --mode auto --allowlist 203.0.113.10/32 203.0.113.50/32
.\.venv\Scripts\python.exe -m aegis_backend.cli set-policy --node node-a --expected-version 1 --mode off
.\.venv\Scripts\python.exe -m aegis_backend.cli set-kill-switch --node node-c --expected-version 1 --enable
.\.venv\Scripts\python.exe -m aegis_backend.cli set-kill-switch --node node-c --expected-version 2 --disable

# Same operations over the authenticated HTTP API
$headers = @{ Authorization = "Bearer $env:AEGIS_OPERATOR_TOKEN" }
Invoke-RestMethod -Headers $headers http://127.0.0.1:8000/api/v1/operator/nodes/node-b/policy | Format-List
Invoke-RestMethod -Method Put -Headers $headers -ContentType application/json `
  -Uri http://127.0.0.1:8000/api/v1/operator/nodes/node-b/policy `
  -Body '{"expected_version":1,"allowlist":["203.0.113.10/32","203.0.113.50/32"]}' | Format-List
Invoke-RestMethod -Method Post -Headers $headers -ContentType application/json `
  -Uri http://127.0.0.1:8000/api/v1/operator/nodes/node-c/kill-switch `
  -Body '{"expected_version":1,"enabled":true}' | Format-List
```

A stale `expected_version` returns `409 policy_version_conflict` with the
current version. Replaying unchanged values is an idempotent no-op that does not
increment the version. Allowlist entries are canonicalized CIDRs; changing
policy or the kill switch increments `policy_version`. An agent must fetch a
fresh authenticated policy snapshot before evaluating or executing mitigation
and fails closed if that fetch, validation, or monotonic-version check fails.

#### Evaluate intelligence and simulate permitted blocks

With the backend running, a registered agent, synced intelligence, and an
operator token configured for approval workflows:

```powershell
# Register identities first if needed (see above), then submit and sync reports.
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-b
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-c

# Inspect decisions, pending/executed actions, simulated blocks and audit outbox.
.\.venv\Scripts\python.exe -m aegis_agent show-mitigations --name node-a

# Dry run: fetch fresh policy and persist decisions only (no actions/blocks).
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a --dry-run
```

One `mitigate` cycle (`run_mitigation_cycle`) performs, in order:

1. Upload/refresh previously pending approval requests and operator decisions
   (before evaluation, so an explicit approval/rejection is picked up);
2. Fetch a fresh authenticated policy snapshot (`GET /api/v1/agent/policy`),
   validate it, and reject stale or conflicting versions;
3. Re-verify each locally stored `received_intelligence` row and apply the
   ordered local gates:
   unverified/non-actionable → kill switch → `off` mode → allowlist →
   duplicate existing action → `auto` execute / `approval` request;
4. Execute any previously approved action only if the fresh policy allows it
   (allowlist/off/kill switch still block execution);
5. Submit newly created approval requests and drain the local audit outbox to
   the backend. These post-evaluation syncs are best effort: failures are
   reported as `approvals.sync_error` / `audit_error` with the local outbox
   retained for retry and a nonzero exit code.

Decisions are evaluated per `(report_id, policy_version)`. Only locally
re-verified, actionable `engine=rule`, non-informational intelligence can
trigger mitigation; tampered, malformed, ML or informational records never do.
Duplicate indicators are suppressed permanently per
`(action_type, threat_indicator)` on that node (including pending, approved,
rejected and already-executed actions) via a `duplicate_action`/`no_action`
decision, so repeated reports/cycles cannot create duplicate actions or blocks.
Allowlisted indicators are never blocked. `approval` mode creates a pending
action and submits an approval request but never executes until an operator
explicitly approves it; there is no local agent approval command. A rejection
prevents execution. The kill switch prevents new and already-approved
executions until disabled.

Local mitigation state lives in `runtime/agents/<name>/mitigation.sqlite3`
(tables `policy_state`, `policy_decisions`, `mitigation_actions`,
`simulated_blocks`, `mitigation_events`). Every decision, action state change,
simulated block and approval verification outcome is persisted locally and
appended to a retryable audit outbox; the backend idempotently mirrors those
events by event UUID. `show-mitigations` prints only non-secret local state.
`mitigate` exit codes: `0` completed and synchronized, `2` transient backend or
registration failure (including deferred sync pending retry), `1`
authentication/protocol/policy/rejection or other operational failure.

#### Approvals and audit inspection

```powershell
# Backend CLI (direct DB access)
.\.venv\Scripts\python.exe -m aegis_backend.cli list-approvals --node node-c
.\.venv\Scripts\python.exe -m aegis_backend.cli decide-approval --action-id <action_id> --decision approve --reason "verified by operator"
.\.venv\Scripts\python.exe -m aegis_backend.cli list-mitigation-audit --node node-c
.\.venv\Scripts\python.exe -m aegis_backend.cli list-events --action mitigation.approval_decided

# HTTP operator API
Invoke-RestMethod -Headers $headers "http://127.0.0.1:8000/api/v1/operator/mitigation/approvals?node=node-c" | Format-List
Invoke-RestMethod -Method Post -Headers $headers -ContentType application/json `
  -Uri http://127.0.0.1:8000/api/v1/operator/mitigation/approvals/<action_id>/decision `
  -Body '{"decision":"approve","reason":"verified by operator"}' | Format-List
Invoke-RestMethod -Headers $headers "http://127.0.0.1:8000/api/v1/operator/mitigation/audit?node=node-c" | Format-List
```

Approval requests and audit uploads are idempotent by `action_id` /
`event_id`: an exact retry returns `200 duplicate=true`; reusing an ID with
different content returns `409` (`approval_request_conflict`,
`mitigation_event_conflict`). Re-deciding an already decided approval with the
same decision is idempotent; a different decision returns
`409 approval_already_decided`. Agents can read only their own approvals and
events; operator reads are global with optional `node`/`status`/`action` and
`limit` filters.

#### M6 API summary

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/v1/agent/policy` | node bearer key | Fresh `PolicySnapshot` for the authenticated node |
| `POST /api/v1/agent/mitigation/approval-requests` | node bearer key | Create an idempotent approval request for the node |
| `GET /api/v1/agent/mitigation/approvals` | node bearer key | Read only the node's own approval records |
| `POST /api/v1/agent/mitigation/events` | node bearer key | Idempotent audit-outbox upload |
| `GET /api/v1/agent/mitigation/events` | node bearer key | Read only the node's own uploaded audit events |
| `GET /api/v1/operator/nodes/{name}/policy` | operator token | Read node policy |
| `PUT /api/v1/operator/nodes/{name}/policy` | operator token | Update mode/allowlist/kill switch with `expected_version` |
| `POST /api/v1/operator/nodes/{name}/kill-switch` | operator token | Enable/disable kill switch with `expected_version` |
| `GET /api/v1/operator/mitigation/approvals` | operator token | List approvals (`node`, `status`, `limit`) |
| `POST /api/v1/operator/mitigation/approvals/{action_id}/decision` | operator token | Approve or reject one pending action |
| `GET /api/v1/operator/mitigation/audit` | operator token | List mirrored agent mitigation audit events |

M6 tables added: `mitigation_approvals` and `mitigation_audit_events` (in
addition to the existing policy columns on `nodes`). M7 tracks the cumulative
schema in transactional migrations (see the M7 section below). No existing
column is altered and the backend never executes another agent's mitigation
action.

### Central mitigation orchestration, retries and recovery (M7)

M7 keeps mitigation **simulation-only** while adding a central backend
lifecycle authority and safe recovery around the M6 agent executor. Agents
still decide locally and remain the only code that writes a simulated block;
the backend tracks every registered operation, its attempts, retry metadata,
recovery observations and audited lifecycle transitions.

#### Operations and lifecycle states

Every actionable M6 local action is registered once, idempotently, as a
`mitigation_operation` bound to its `action_id`, `decision_id`, `report_id`,
node, threat indicator, action type and decision policy version. Duplicate
registration with identical content returns the existing operation
(`duplicate=true`); conflicting content returns `409 operation_conflict`, and a
second operation for the same node/action type/indicator returns
`409 operation_duplicate_indicator`.

The explicit lifecycle states are:

`requested → policy_validation → awaiting_approval | approved | ready |
rejected | cancelled | failed`, then `awaiting_approval → approved | rejected`,
`approved → ready | rejected`, `ready → executing`, `executing → succeeded |
failed | recovery_required`, `failed → ready` (safe retry/requeue),
`recovery_required → recovered | ready | failed | cancelled`, and
`recovered` terminal. `succeeded`, `rejected`, `cancelled` and `recovered` are
terminal. Every legal transition is validated by the shared contract graph,
stamped with a UTC timestamp and actor, persisted in
`mitigation_lifecycle_transitions`, and mirrored as an audit
`mitigation.lifecycle_transition` event. Illegal transitions are rejected.

An agent cycle (`mitigate`) now:

1. refreshes approvals and fetches a fresh authenticated policy snapshot;
2. persists local M6 decisions/actions (auto actions are deferred, not executed
   inline);
3. registers actionable local actions as backend operations;
4. claims an attempt for an `approved`/`ready`/retryable-eligible action only
   through `POST .../claim`, which atomically re-verifies node ownership,
   current lifecycle state, fresh `policy_version == node.policy_version`,
   kill switch, `off` mode, allowlist, approval binding/status, retry budget,
   backoff and duplicate-execution prevention;
5. executes the local **simulated** block/journal write atomically, then
   reports the explicit attempt result;
6. reconciles any `executing` or `recovery_required` operation using persisted
   local evidence, and uploads the audit outbox.

A granted claim/acknowledgment is never treated as success: only an explicit
`result` report moves an attempt to `succeeded`/`failed`/`uncertain`. If a
transport loss or crash happens after a claim or local write, the next cycle
reconciles from persisted state instead of blindly re-executing. Local agent
state stays in `mitigation.sqlite3`, which upgrades its M6 schema in place
(versions 1→2) with `operation_links`, `local_attempts`,
`local_lifecycle_transitions` and a `cancelled` action status while preserving
all M6 rows.

#### Safe retries and failure classes

Attempt results require an explicit outcome (`succeeded`, `failed` with
`failure_class` `transient`/`permanent`, or `uncertain` with evidence/block
binding rules). Exact report/reconcile replays are idempotent
(`duplicate=true`); conflicting reports on the same attempt return
`409 attempt_result_conflict`.

- `transient` failures become retry-eligible while `attempt_count <
  max_attempts`, with exponential backoff (`base * 2^(attempt-1)`, capped at
  `max_backoff`) persisted in retry metadata (`next_retry_at`,
  `last_backoff_seconds`, `last_failure_class`, `last_failure_code`). Claims
  inside backoff are denied without creating an attempt.
- `permanent` failures and exhausted-budget failures are never automatically
  retried (`retry_eligible=false`).
- `uncertain` outcomes or interrupted operations move to `recovery_required`
  and are never retried automatically.
- Rejected/cancelled/succeeded/recovered operations can never be retried.
  Operator `retry` explicitly requeues a `failed` operation only when it is
  retry-eligible, within budget and past backoff.
- Every retry/recovery attempt re-runs the same fresh policy version, kill
  switch, `off`-mode, allowlist, approval-binding and local stored-report
  actionability checks. Changing policy, enabling the kill switch, rejecting
  an approval or tampering with stored intelligence blocks execution.
- A claim denial is returned as HTTP `200` with `claim_granted=false` and a
  stable `reason_code` (for example `stale_policy`, `kill_switch`, `mode_off`,
  `allowlisted`, `approval_pending`, `approval_rejected`,
  `approval_binding_mismatch`, `retry_limit_reached`, `retry_backoff_pending`,
  `operation_executing`, `already_succeeded`, `operation_cancelled`).

#### Recovery

On backend startup any lingering `executing` operation is moved to
`recovery_required` (`backend_restart`) with its active attempt marked
`uncertain`; stale executions also transition on configurable timeout
(`execution_timeout`). An interrupted action is never assumed successful.
Agents reconcile `executing`/`recovery_required` operations against durable
local simulated block/attempt rows (`succeeded`, `failed`, `not_executed` or
`uncertain`) and report observations only; observations may refine an initial
`uncertain` observation once, while conflicting concrete observations are
rejected with `409 recovery_observation_conflict`. Operators then choose an
explicit permitted recovery action:

| Decision | Requirement | Result |
|---|---|---|
| `confirm_succeeded` | observed `succeeded` with a valid local `block_id` | `recovered` (attempt marked `succeeded`) |
| `requeue` | observed `not_executed`/`failed` and attempt budget remains | `ready` (retryable) |
| `mark_failed` | observed not `succeeded` | `failed` (permanent unless requeued later) |
| `cancel` | always permitted in recovery | `cancelled` |

Recovery decisions are audited lifecycle transitions. A `cancelled` operation
is reflected to the agent on its next cycle and no local block is created.

#### Operator/agent M7 commands and configuration

```powershell
# Agent side: cycles now register/claim/execute/report and reconcile centrally.
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a
.\.venv\Scripts\python.exe -m aegis_agent show-mitigations --name node-a

# Backend CLI (direct DB access) for M7 operations
.\.venv\Scripts\python.exe -m aegis_backend.cli list-operations --node node-a
.\.venv\Scripts\python.exe -m aegis_backend.cli list-operations --state recovery_required
.\.venv\Scripts\python.exe -m aegis_backend.cli show-operation --action-id <action_id>
.\.venv\Scripts\python.exe -m aegis_backend.cli cancel-operation --action-id <action_id> --reason "not needed"
.\.venv\Scripts\python.exe -m aegis_backend.cli retry-operation --action-id <action_id> --reason "transient fault cleared"
.\.venv\Scripts\python.exe -m aegis_backend.cli recover-operation --action-id <action_id> --decision confirm_succeeded --reason "local block verified"

# HTTP operator API
Invoke-RestMethod -Headers $headers "http://127.0.0.1:8000/api/v1/operator/mitigation/operations?node=node-a&state=failed" | Format-List
Invoke-RestMethod -Headers $headers "http://127.0.0.1:8000/api/v1/operator/mitigation/operations/<action_id>" | Format-List
Invoke-RestMethod -Headers $headers "http://127.0.0.1:8000/api/v1/operator/mitigation/operations/<action_id>/transitions" | Format-List
Invoke-RestMethod -Method Post -Headers $headers -ContentType application/json `
  -Uri http://127.0.0.1:8000/api/v1/operator/mitigation/operations/<action_id>/retry `
  -Body '{"reason":"transient fault cleared"}' | Format-List
Invoke-RestMethod -Method Post -Headers $headers -ContentType application/json `
  -Uri http://127.0.0.1:8000/api/v1/operator/mitigation/operations/<action_id>/cancel `
  -Body '{"reason":"not needed"}' | Format-List
Invoke-RestMethod -Method Post -Headers $headers -ContentType application/json `
  -Uri http://127.0.0.1:8000/api/v1/operator/mitigation/operations/<action_id>/recovery-decision `
  -Body '{"decision":"requeue","reason":"safe to retry"}' | Format-List
```

M7 retry/recovery configuration is bounded through environment settings (see
`.env.example`): `AEGIS_MITIGATION_MAX_ATTEMPTS` (default 3, 1–10),
`AEGIS_MITIGATION_RETRY_BACKOFF_SECONDS` (default 5),
`AEGIS_MITIGATION_RETRY_MAX_BACKOFF_SECONDS` (default 300) and
`AEGIS_MITIGATION_EXECUTION_TIMEOUT_SECONDS` (default 60). For isolated tests
and demos only, the agent supports fault injection through
`AEGIS_SIMULATED_FAILURE_CLASS` (`transient`/`permanent`/`uncertain`) and
`AEGIS_SIMULATED_FAILURE_CODE`; it only changes the simulated attempt outcome.

#### M7 API summary

| Endpoint | Auth | Purpose |
|---|---|---|
| `POST /api/v1/agent/mitigation/operations` | node bearer key | Idempotently register a validated local action's operation |
| `GET /api/v1/agent/mitigation/operations` | node bearer key | List the node's operations (optional `state`) |
| `GET /api/v1/agent/mitigation/operations/{action_id}` | node bearer key | Operation detail with attempts and transitions |
| `POST /api/v1/agent/mitigation/operations/{action_id}/claim` | node bearer key | Atomically claim/deny one execution attempt |
| `POST /api/v1/agent/mitigation/operations/{action_id}/attempts/{attempt_id}/result` | node bearer key | Report explicit attempt outcome/evidence |
| `POST /api/v1/agent/mitigation/operations/{action_id}/reconcile` | node bearer key | Report observed state for an interrupted attempt |
| `GET /api/v1/operator/mitigation/operations` | operator token | List operations (`node`, `state`, `limit`) |
| `GET /api/v1/operator/mitigation/operations/{action_id}` | operator token | Per-agent status, attempts, transitions, permitted recovery actions |
| `GET /api/v1/operator/mitigation/operations/{action_id}/transitions` | operator token | Lifecycle audit history |
| `POST /api/v1/operator/mitigation/operations/{action_id}/cancel` | operator token | Cancel an eligible operation (idempotent replay) |
| `POST /api/v1/operator/mitigation/operations/{action_id}/retry` | operator token | Requeue an eligible failed operation |
| `POST /api/v1/operator/mitigation/operations/{action_id}/recovery-decision` | operator token | Explicit recovery decision (`confirm_succeeded`/`requeue`/`mark_failed`/`cancel`) |

Backend persistence is upgraded by ordered, transactional, repeatable
migrations tracked in `schema_migrations`: migration 1 captures the M1–M6
schema and migration 2 adds `mitigation_operations`,
`mitigation_operation_attempts` and `mitigation_lifecycle_transitions` without
altering existing M6 data. A failing migration rolls back completely and leaves
its version unrecorded so restart can retry safely. M6 approval routes,
statuses and evaluation precedence remain intact.

### Centralized security monitoring dashboard (M8)

M8 adds a centralized, dark-theme, responsive **read-only** monitoring UI and
the authenticated read-only backend APIs it consumes. The dashboard never
evaluates policy, executes mitigation, approves requests, changes kill switches
or writes operator state; those remain on the M6/M7 operator APIs and CLI. All
displayed values come from existing backend tables and services (nodes,
events, detections, threat reports, approvals, mirrored mitigation audit rows
and M7 operations/attempts/transitions). There is no production mock data.

#### Dashboard modules

- **Overview:** fleet and security posture summary cards, active alerts,
  agent-status and policy-mode distributions, kill-switch and approval
  summaries, recent activity and explicit data-availability notices.
- **Agent Monitoring:** registered agents with names/IDs, online/offline/
  pending/revoked status, health, communication status, last heartbeat and
  heartbeat age, registration state, policy mode/version, allowlist, kill
  switch and activity counts. Supports status filter, text search, sorting,
  pagination and an agent detail view with policy snapshot, recent operations
  and recent activity.
- **Threat Report Monitoring:** report IDs, reporting/origin agent, indicator,
  rule, severity, evidence count, payload SHA-256, key fingerprint, Ed25519
  signature-verification status and verification basis, trusted flag and
  timestamps. Supports node/severity/search filters, pagination, severity
  distribution and report detail. Verification results are read from the
  backend; the frontend performs no cryptographic or policy logic.
- **Threat Intelligence Sharing:** trusted shared-report view with origin
  agent, verification metadata, severity/agent breakdowns and explicit
  unavailable markers for data the backend does not record (rejected-report
  totals and pull-based receiver delivery receipts). Sharing uses the existing
  authenticated cursor-paginated M5 model rather than inventing delivery data.
- **Policy Decision Monitoring:** per-node policy mode/version/allowlist/kill
  switch, actionable decision outcomes (`execute`, `approval_required`),
  blocked-execution reasons, approval status counts and data-availability
  notices. Agent-local `NO_ACTION` decisions are marked unavailable rather than
  reported as zero.
- **Approval & Kill-Switch Monitoring:** pending/approved/rejected approval
  counts, approval records with node, indicator/action, status, reason and
  decision timestamps; node/status/search filters and pagination. Current
  kill-switch state is included in policy/overview monitoring. The UI is
  display-only and cannot approve, reject or toggle anything.
- **Mitigation Lifecycle Monitoring:** operation list and detail with lifecycle
  state, decision outcome, threat indicator, attempts, per-attempt outcomes,
  failure class/code, retry metadata/eligibility, observed recovery state,
  permitted recovery actions and ordered transition history. Supports
  node/state/search filters, pagination, state distribution and
  recovery-required alerts. Stale `EXECUTING` operations are displayed using
  the existing M7 stale-operation expiry semantics.
- **System Activity / Audit Timeline:** newest-first cross-system event feed
  partitioned into `agents`, `threats`, `intelligence`, `policy`, `approvals`,
  `mitigation`, `recovery` and `system`; covers registrations, derived
  offline markers, detections, signed reports, signature/intelligence events,
  policy/kill-switch changes, approval changes, mitigation lifecycle
  transitions, recovery decisions and operator actions. Supports category,
  node, action, actor type, text search, time-range and pagination filters.
- **System Analytics / Statistics:** threat-activity time-series buckets
  (detections, signed reports, blocked actions), detection/report severity
  distributions, agent availability, policy decision distribution, mitigation
  success rate and terminal outcomes, attempt/retry statistics and recovery
  indicators. `window_hours` is bounded to 1–8760 (default 168) and the
  response states the window start and bucket size.

#### M8 dashboard APIs

All routes are `GET` only under `/api/v1/operator/dashboard`, require the same
operator bearer token as M6/M7 (`503 operator_auth_not_configured` when unset,
`401 invalid_operator_token` when missing/wrong), fail closed, and return
strict `aegis_contracts.dashboard` models. List endpoints return pagination
metadata (`limit`, `offset`, `total`, `has_more`).

| Endpoint | Filters / parameters | Purpose |
|---|---|---|
| `/overview` | — | Summary cards, distributions, alerts, availability, recent activity |
| `/agents` | `status`, `search`, `sort` (`name`/`status`/`last_heartbeat`/`registered`), `limit`, `offset` | Agent monitoring list |
| `/agents/{name}` | — | Agent detail with policy, recent operations and activity |
| `/threat-reports` | `node`, `severity`, `search`, `limit`, `offset` | Threat report monitoring list + counts/distribution |
| `/threat-reports/{report_id}` | — | Threat report detail |
| `/policy` | — | Policy monitoring, decision outcomes, blocked reasons, availability |
| `/approvals` | `node`, `status`, `search`, `limit`, `offset` | Approval monitoring list + status counts |
| `/operations` | `node`, `state`, `search`, `limit`, `offset` | Mitigation operation list + state counts |
| `/operations/{action_id}` | — | Mitigation operation detail with attempts/retries/transitions |
| `/activity` | `category`, `node`, `action`, `actor_type`, `search`, `occurred_from`, `occurred_to`, `limit`, `offset` | System activity/audit timeline |
| `/analytics` | `window_hours` (1–8760, default 168) | Real-data time series, distributions and rates |

Missing data is never replaced with a fabricated zero: unavailable data
sources return `available=false` plus a human-readable `reason` (for example
rejected threat reports are not persisted, pull-based sharing has no receiver
delivery receipts, `NO_ACTION` decisions remain agent-local, and historical
disconnect events are inferred from heartbeat freshness against
`AEGIS_OFFLINE_AFTER_SECONDS`). Secret-like keys in mirrored audit `details`
are recursively replaced with `[REDACTED]`; operator tokens, seed API keys,
authorization headers and private keys are absent from dashboard responses,
logs and database bytes. Dashboard read routes only reuse M7 stale-operation
expiry so timed-out work displays as `recovery_required`; the read sweep does
not mutate operations, policy or approvals.

#### Frontend stack and real-time behaviour

- **Stack:** React 19 + TypeScript + Vite, custom inline SVG charts (no chart
  library dependency), Vitest tests, and one responsive dark-theme stylesheet.
  The SPA has hash-based section routing, a collapsible sidebar for narrow
  screens, summary cards, tables, search/filter/page controls, status
  indicators, and agent/threat/mitigation detail panels.
- **Chosen real-time model:** polling, not WebSockets/SSE. The backend is a
  stateless REST API and existing agent heartbeats are already poll-based, so
  browser polling avoids a new streaming channel while keeping data fresh.
  The interval is selectable in the UI (5/10/30/60 seconds, default 10).
- **Connection and stale-data semantics:** a global sync store records every
  request attempt/success/failure and drives top-bar states (`Waiting for
  first sync`, `Live — connected`, `Degraded — stale data`, `Backend
  unreachable`) plus last successful sync time. A failed refresh keeps the last
  successful payload visible only as explicitly stale and never advances the
  last-success timestamp; if nothing ever loaded, no data is shown. In-flight
  requests are aborted on section/parameter changes. Pausing polling or hiding
  the browser tab pauses requests and marks prior data stale; the user can
  still issue one manual refresh while paused. API 401/403/503 responses,
  network errors and unexpected non-JSON responses are shown as error states,
  never as live data.
- **Token handling:** the operator token is held in React memory only for the
  current tab and is cleared on reload/lock. It is not written to
  `localStorage`, `sessionStorage`, cookies, URLs or logs. No dashboard request
  is made before sign-in.
- **Tests/commands:** from `frontend/`, run `npm test` (Vitest) and
  `npm run build` (`tsc --noEmit && vite build`); `npm run dev` starts Vite on
  `127.0.0.1:5173` with `/api` proxied to `127.0.0.1:8000`.
- **Configuration:** `AEGIS_OPERATOR_TOKEN` (required for authenticated
  dashboard APIs), optional `AEGIS_FRONTEND_DIST_DIR` (enables same-origin
  built-SPA serving; missing/invalid directory logs a warning and leaves APIs
  untouched), and optional frontend build-time `VITE_API_BASE_URL` for a
  non-default API origin. No dashboard-specific backend polling setting is
  required.

### Phase 3 end-to-end integration, adversarial verification and hardening

Phase 3 connects the M1-M8 pieces into one verifiable path and hardens the
boundaries between them. No new product domain or enforcement capability was
added: mitigation remains simulation-only, and the dashboard remains read-only.

#### End-to-end data flow

```text
 Synthetic PCAP/PCAPNG (checked-in fixtures)
        |
        v
 [agent process: replay]  offline Scapy decode -> payload-free flow features
        |                -> rule detections (actionable) + ML alerts (informational)
        |  POST /api/v1/agent/detections        [node bearer API key]
        v
 [FastAPI backend]  validate contract/ownership/idempotency -> persist detections
        |           (SQLite) + append audit Event
        v
 [agent process: report]  select owned actionable rule detection only
        |                -> canonical unsigned payload -> SHA-256 -> sign with local Ed25519 key
        |  POST /api/v1/agent/threat-reports   [node bearer API key]
        v
 [FastAPI backend]  verify origin from key, canonical hash, Ed25519 signature,
        |           detection ownership/actionability, replay/conflict rules
        |           -> persist threat_reports + audit Event
        v
 [other agent: sync-intel]  GET /api/v1/agent/threat-reports (cursor, self-excluded)
        |                   GET /api/v1/agent/nodes/{origin}/identity (public key)
        |                   independently re-verify schema, hash, signature, fingerprint
        |                   -> local received_intelligence OR rejected_reports quarantine
        |                   -> durable local cursor (only after full page processed)
        v
 [agent: mitigate]  GET /api/v1/agent/policy (fresh snapshot + kill switch)
        |           -> local gates: verified intelligence, actionable, kill switch,
        |              mode, allowlist, duplicate action, then auto or approval
        |  POST /api/v1/agent/mitigation/operations (+ claim/result/reconcile)
        v
 [backend M7 authority]  validate lifecycle/ownership/fresh policy version/
        |                approval/retry/recovery gates -> claim attempt
        v
 [agent local execution]  write simulated_blocks row only (never a firewall/OS action)
        |                -> local attempt/action/audit persisted in mitigation.sqlite3
        |                -> report outcome; reconcile from local evidence after failures
        v
 [operator + dashboard]  authenticated operator APIs/CLI for policy, kill switch,
                         approvals, retry, cancellation, recovery decisions;
                         GET /api/v1/operator/dashboard/* for read-only aggregation,
                         live Ed25519 verification, redaction and React polling UI
```

#### Component responsibilities and communication

| Component | Owns | Does not do |
|---|---|---|
| Independent agent (`node-a`, `node-b`, `node-c`) | Offline detection/replay, Ed25519 identity/private key, signed reports, independent intelligence verification, local policy gates, local simulated-block evidence, retry/reconcile cycles | Open listening ports, contact other agents, read the backend database, execute real network/firewall changes, bypass backend operation claims |
| FastAPI backend | Agent/node auth, ingestion validation, shared-report cursor API, policy/approval storage, M7 operation lifecycle/attempt/retry/recovery authority, audit mirror, dashboard aggregation | Sign reports as an agent, execute mitigation, treat unverified reports as trusted, mutate on unauthenticated dashboard reads |
| Shared contracts (`aegis_contracts`) | Strict request/response/record schemas, canonical JSON, hash/sign/verify helpers, policy/approval/lifecycle/dashboard models | Perform I/O, make policy decisions or hold secrets |
| React dashboard SPA | Authenticated read-only display, polling/connection/stale states, filters and detail panels | Mutate policy/approvals/operations, evaluate policy, execute mitigation or hold tokens outside browser memory |

- **Communication:** agents make outbound HTTP/JSON requests only, using a
  per-node bearer API key and a loopback base URL by default. The operator
  browser uses `GET /api/v1/operator/dashboard/*` with the shared operator
  bearer token. There is no agent-to-agent channel, push channel or background
  worker; mitigation cycles and operator decisions drive progress.
- **Crypto trust chain:** private Ed25519 keys are generated and stored locally
  by each agent and never sent; the public key is registered once. Report
  envelopes are signed over a canonical unsigned payload, verified at backend
  ingest and re-verified by each receiving agent against the origin's
  registered public key/fingerprint. Policy snapshots, approvals and lifecycle
  records are authenticated by bearer-token transport and version/lifecycle
  checks, not individually backend-signed.
- **Persistence:** the backend owns `runtime/aegis.db` (nodes, events,
  detections, reports, approvals, audit mirror, operations/attempts/transitions);
  each agent owns `state.sqlite3`, `intel.sqlite3` and `mitigation.sqlite3`
  plus its `identity.json`; all runtime state is gitignored. Restarting the
  backend runs M7 reconciliation, and agents reconcile local evidence against
  backend state on later cycles without blind re-execution.
- **Boundaries and deployment:** single backend process, loopback plain HTTP,
  SQLite persistence, build-time Vite SPA optionally served by the backend,
  simulation-only mitigation. TLS, multi-worker deployment, real operator
  accounts, rate limiting and real enforcement are intentionally out of scope;
  see [`SECURITY.md`](SECURITY.md).

#### Reproducible demo and verification

The detailed startup, authentication, scenario and API commands are in
[Quick start](#quick-start-powershell-repository-root) above. A compact live
walkthrough after `init-db`, `seed-nodes`, `train-ml` and starting the backend
with an operator token (and agents in three terminals) is:

```powershell
# node-b detects and signs a port-scan report (indicator 203.0.113.50)
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-b --pcap samples\pcap\port-scan.pcap
.\.venv\Scripts\python.exe -m aegis_agent report --name node-b

# node-a (auto policy) independently verifies it, then simulates a block
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-a
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a

# node-c (approval policy) verifies it and requests operator approval
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-c
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-c
```

Inspect state with `show-mitigations`, backend CLI commands (`list-operations`,
`list-approvals`, `list-events`, etc.) and the dashboard at
`http://127.0.0.1:8000/` when started with `AEGIS_FRONTEND_DIST_DIR=frontend/dist`
and `AEGIS_OPERATOR_TOKEN`. Use the existing M6/M7 operator API/CLI commands to
approve node-c's request, enable/disable the kill switch, retry or resolve
recovery-required operations. Stop demo agents and the backend with `Ctrl+C`;
runtime state persists across restarts. To reset the demo, stop all processes
and delete the gitignored `runtime/` directory, then repeat the initialise/seed/
train steps.

For a fully automated, isolated live run (fresh DB/backend/port per scenario,
real Uvicorn and agent CLI processes, built SPA, adversarial checks and secret
scan):

```powershell
cd frontend
npm run build
cd ..
.\.venv\Scripts\python.exe scripts\verify_phase3.py
```

The harness uses `runtime/phase3_live/` (gitignored), covers scenarios A-I:
automatic simulated mitigation, approval-gated flow, multi-agent signed sharing
with pagination, invalid-signature rejection/quarantine, kill-switch block and
resume, duplicate intelligence/action suppression, agent disconnection and
stale-heartbeat reconciliation, backend restart recovery, and uncertain/
operator recovery decisions. It then checks dashboard/API auth boundaries,
request-size and input validation, CLI/local-file hardening, literal search,
and that operator tokens, API keys and private-key material never appear in
command outputs, dashboard payloads, backend logs or database bytes.

#### Phase 3 hardening summary

Confirmed findings, remediation evidence and remaining limitations are recorded
in [`SECURITY.md`](SECURITY.md). In brief:

- HTTP request bodies are bounded (`AEGIS_MAX_REQUEST_BODY_BYTES`, default
  2 MiB) with fail-closed `413`/`400` JSON errors for declared, chunked and
  invalid lengths.
- Non-finite JSON numbers (`NaN`/`Infinity`) are rejected across contracts and
  API boundaries; detection same-ID replays with changed content return `409
  detection_id_conflict` instead of silently succeeding.
- Dashboard `trusted_count` uses live Ed25519 verification matching per-item
  results, search input is matched literally (escaped `LIKE` wildcards), and
  unauthenticated dashboard reads cannot trigger stale-operation expiry.
- Agent seed/identity reads are capped at 64 KiB and convert invalid UTF-8/I/O
  failures to secret-free `IdentityError`s; CLI timeouts must be finite and
  positive and `report --limit` is bounded to 1-500.
- Dashboard usability/data-honesty polish: Escape closes the detail drawer,
  availability is labelled as a data-source status, and approval/kill-switch/
  sharing statistics no longer display fabricated values while data is
  unavailable or loading.

### Integrated end-to-end demonstration (Phase 3)

This is the concise, reproducible 5–8 minute demo sequence. It uses only
checked-in commands and is exercised in-process/real-process by the Stage B/B.2
tests below. Start from a clean `runtime/` and complete the quick start through
seeding, building/serving the SPA, starting the backend with an operator token,
and starting the three agent `run` processes (or run agents with `--once`).
The seeded policies are deliberately different: `node-a` is `auto`, `node-b`
is `auto` with `203.0.113.10/32` allowlisted, and `node-c` requires operator
approval. The port-scan capture uses indicator `203.0.113.50`.

**Step 0 — Fleet and authenticated monitoring boundary (M0/M1/M8).**

```powershell
# Terminal 1: after building frontend/dist once (see quick start)
$env:AEGIS_OPERATOR_TOKEN = "<long-random-operator-token>"
$env:AEGIS_FRONTEND_DIST_DIR = "frontend/dist"
.\.venv\Scripts\python.exe -m uvicorn aegis_backend.main:app --host 127.0.0.1 --port 8000

# Terminals 2-4:
.\.venv\Scripts\python.exe -m aegis_agent run --name node-a --seed-file runtime\seeds\node-a.json
.\.venv\Scripts\python.exe -m aegis_agent run --name node-b --seed-file runtime\seeds\node-b.json
.\.venv\Scripts\python.exe -m aegis_agent run --name node-c --seed-file runtime\seeds\node-c.json

# Terminal 5 (operator/CLI terminal):
.\.venv\Scripts\python.exe -m aegis_backend.cli list-nodes
```

Expected/observe: `/health` is `ok`/`sqlite`; `list-nodes` shows three
registered nodes with distinct modes/versions; `http://127.0.0.1:8000/` shows
the sign-in card and makes no dashboard request before sign-in.
Demonstrates: independent agent identities/heartbeats, seeded divergent
policies, and the fail-closed operator-token boundary.

**Step 1 — Benign replay (M2; optional M3 note).**

```powershell
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-c --pcap samples\pcap\benign-holdout.pcap --skip-ml
```

Expected/observe: `Flows: 80 | rule detections: 0 | ML anomaly alerts: 0` and
`Submitted under node-c: 0 accepted (0 duplicate replay(s))`.
Demonstrates: offline payload-free PCAP flow extraction and no actionable rule
false positive on the synthetic benign holdout. Optional M3 variant: after
`train-ml`, omit `--skip-ml`; replay also reports 5 informational ML alerts,
which remain `engine=ml`/`informational=true` and are never reportable or
actionable in later steps.

**Step 2 — Suspicious replay, signed report, persistence and verification (M2/M4).**

```powershell
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-a --pcap samples\pcap\port-scan.pcap --skip-ml
.\.venv\Scripts\python.exe -m aegis_agent report --name node-a
.\.venv\Scripts\python.exe -m aegis_backend.cli list-reports --node node-a
# Optional idempotency check using the printed detection_id:
.\.venv\Scripts\python.exe -m aegis_agent report --name node-a --detection-id <detection_id>
```

Expected/observe: replay shows `rule detections: 1`,
`rule_id=port_scan engine=rule severity=medium informational=False
source=203.0.113.50`, and `Submitted under node-a: 1 accepted (0 duplicate
replay(s))`. `report` prints `Threat reports for node-a: 1 submitted (0
idempotent duplicate(s))` with `report_id`, `detection_id`,
`rule=port_scan severity=medium indicator=203.0.113.50 engine=rule`,
`payload_sha256`, `signature` and `received_at`; `list-reports` shows the
stored row. The optional targeted repeat prints `1 submitted (1 idempotent
duplicate(s))`. Dashboard Threat Reports shows one trusted report with
`signature_verified` true, the origin fingerprint, and
`verification_basis=ed25519_verified_at_ingest`.
Demonstrates: canonical payload hashing, Ed25519 signing with the agent key,
backend ownership/detection-evidence checks, durable report storage, audit
event, and byte-identical idempotent retry.

**Step 3 — Cross-agent sharing and independent receiver verification (M5).**

```powershell
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-b
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-c
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-b
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-a
```

Expected/observe: node-b and node-c each print `Threat intelligence for
node-X: 1 received, 0 rejected, 1 page(s) processed`; repeating node-b prints
`0 received, 0 rejected, 0 page(s) processed`; node-a prints `0 received, 0
rejected, 0 page(s) processed` because own reports are excluded server-side.
Demonstrates: durable cursor pagination, local persistence in
`intel.sqlite3`, independent schema/hash/signature/origin/fingerprint
re-verification, idempotent replay and self-exclusion.

**Step 4 — Operator policy, allowlist and kill-switch gates (M6).**

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli show-policy --node node-b
.\.venv\Scripts\python.exe -m aegis_backend.cli set-policy --node node-b --expected-version 1 --mode auto --allowlist 203.0.113.10/32 203.0.113.50/32
.\.venv\Scripts\python.exe -m aegis_backend.cli set-kill-switch --node node-a --expected-version 1 --enable
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a
.\.venv\Scripts\python.exe -m aegis_agent show-mitigations --name node-a
.\.venv\Scripts\python.exe -m aegis_backend.cli set-kill-switch --node node-a --expected-version 2 --disable
```

Expected/observe: `show-policy` shows node-b `version: 1`, allowlist
`["203.0.113.10/32"]`; `set-policy` shows `version: 2`, both CIDRs,
`changed: true`; enabling the kill switch shows node-a `kill_switch: true`,
`version: 2`, `changed: true`. The first node-a `mitigate` is fail-closed:
`evaluation.no_action: 1`, `evaluation.actions_created: 0`,
`total_simulated_blocks: 0`; `show-mitigations` has a `kill_switch` decision,
empty `actions`/`simulated_blocks` and no operation. Disabling shows
`kill_switch: false`, `version: 3`.
Demonstrates: optimistic policy versioning/audit and the emergency kill-switch
gate refusing new simulated actions. (The backend CLI uses direct local DB
access; HTTP/UI operator routes require the bearer token.)

**Step 5 — Auto, allowlist and operator-approval outcomes (M6/M7).**

```powershell
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-b
.\.venv\Scripts\python.exe -m aegis_agent show-mitigations --name node-b
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-c
.\.venv\Scripts\python.exe -m aegis_agent show-mitigations --name node-c
.\.venv\Scripts\python.exe -m aegis_backend.cli list-approvals --node node-c --status pending
.\.venv\Scripts\python.exe -m aegis_backend.cli decide-approval --action-id <node_c_action_id> --decision approve --reason "verified by operator"
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-c
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-c
```

Expected/observe:
- node-a: operations registered/claimed/reported `1`, `approved_execution`
  `{"executed": 1, "simulated_blocks_created": 1, "blocked": 0}`,
  `total_simulated_blocks: 1`, `audit_pending: 0`; its one local
  `simulated_blocks` row is marked simulated only.
- node-b: `evaluation.no_action: 1`, `actions_created: 0`,
  `total_simulated_blocks: 0`; `show-mitigations` has an `allowlisted`
  decision and empty actions/operations/blocks.
- node-c: first cycle creates a pending approval action/operation with
  `attempts_claimed: 0`, `total_simulated_blocks: 0`; show-mitigations shows
  action `pending_approval`. Copy `action_id` from `list-approvals`. Approval
  returns `status: approved`, `duplicate: false`; the next cycle claims one
  attempt, executes the simulated block and reports `attempts_claimed: 1`,
  `results_reported: 1`, `total_simulated_blocks: 1`.
- The final repeated node-a/node-c cycles are idempotent: `attempts_claimed:
  0`, `results_reported: 0`, `approved_execution.simulated_blocks_created:
  0`, `audit_uploaded: 0`.
Demonstrates: three independent per-node policy outcomes for the same shared
signed report, operator-gated execution, simulated-only enforcement, and
idempotent M7 orchestration.

**Step 6 — M7 lifecycle, attempts, transitions and audit (M7).**

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli list-operations --node node-a
.\.venv\Scripts\python.exe -m aegis_backend.cli show-operation --action-id <node_a_action_id>
.\.venv\Scripts\python.exe -m aegis_backend.cli list-mitigation-audit --node node-a
.\.venv\Scripts\python.exe -m aegis_backend.cli list-events --action mitigation.lifecycle_transition --limit 20
```

Expected/observe: `list-operations` shows node-a `state: succeeded`,
`retry.attempt_count: 1`, indicator `203.0.113.50`; copy its `action_id`.
`show-operation` shows one succeeded attempt with `block_id`, ordered
transitions `requested -> policy_validation -> ready -> executing ->
succeeded`, `permitted_recovery_actions: []`, and node-c's detail includes
`awaiting_approval -> approved` before execution. `list-mitigation-audit`
contains mirrored local events including `action.executed`/`block.simulated`;
`list-events` shows backend lifecycle-transition audit rows.
Demonstrates: backend lifecycle authority, explicit claim/result reporting,
append-only transition history and mirrored audit, all as simulation records
rather than firewall changes.

**Step 7 — M8 dashboard state (M8).**

Open `http://127.0.0.1:8000/` and sign in with the operator token. Expected/
observe: Overview shows 3 online agents, 1 detection, 1 threat report (1
verified/trusted), 2 operations (2 succeeded, 0 recovery required), 1 approved
approval, 0 enabled kill switches, and no alerts. Threat Reports shows the
node-a report trusted/Ed25519-verified with payload hash and fingerprint;
Policy shows node-a version 3 kill switch off, node-b version 2 with both
allowlist CIDRs, node-c version 1 approval mode; Approvals shows node-c
approved; Mitigation Lifecycle lists node-a and node-c as succeeded with one
attempt and transition history each (node-b has no operation); Activity shows
registration, detection, report, policy, kill-switch, approval, lifecycle and
mitigation audit entries; Analytics shows 2 attempts, 2 succeeded and 0
recovery-required. Pause/resume and **Lock** show stale-data/token-clearing
semantics. The UI is read-only and exposes no policy/approval/recovery
mutation controls.
Demonstrates: authenticated polling dashboard aggregation with live report
signature re-verification, explicit unavailable-data markers, secret redaction
and read-only separation from operator actions.

**Optional controlled failure/recovery demonstration (M7, isolated runtime only).**
Do not inject failures into the main demo runtime. In a separate PowerShell
environment (terminals 6/7) create an isolated database/runtime on port 8001:

```powershell
# Terminal 6: isolated backend
$env:AEGIS_DATABASE_URL = "sqlite:///./runtime/demo_failure.db"
$env:AEGIS_RUNTIME_DIR = "runtime/demo_failure"
$env:AEGIS_AGENT_BACKEND_URL = "http://127.0.0.1:8001"
$env:AEGIS_OPERATOR_TOKEN = "<long-random-operator-token>"
.\.venv\Scripts\python.exe -m aegis_backend.cli init-db
.\.venv\Scripts\python.exe -m aegis_backend.cli seed-nodes
.\.venv\Scripts\python.exe -m uvicorn aegis_backend.main:app --host 127.0.0.1 --port 8001

# Terminal 7: same AEGIS_DATABASE_URL/AEGIS_RUNTIME_DIR for backend CLI;
# register both nodes and exchange one signed report in each direction.
$env:AEGIS_DATABASE_URL = "sqlite:///./runtime/demo_failure.db"
$env:AEGIS_RUNTIME_DIR = "runtime/demo_failure"
.\.venv\Scripts\python.exe -m aegis_agent run --name node-a --seed-file runtime\demo_failure\seeds\node-a.json --state-root runtime\demo_failure\agents --once
.\.venv\Scripts\python.exe -m aegis_agent run --name node-b --seed-file runtime\demo_failure\seeds\node-b.json --state-root runtime\demo_failure\agents --once
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-a --pcap samples\pcap\port-scan.pcap --skip-ml --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_agent replay --name node-b --pcap samples\pcap\port-scan.pcap --skip-ml --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_agent report --name node-a --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_agent report --name node-b --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-a --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_agent sync-intel --name node-b --state-root runtime\demo_failure\agents
```

Transient failure and backoff retry on node-a:

```powershell
$env:AEGIS_SIMULATED_FAILURE_CLASS = "transient"
$env:AEGIS_SIMULATED_FAILURE_CODE = "demo_transient"
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a --state-root runtime\demo_failure\agents
Remove-Item Env:AEGIS_SIMULATED_FAILURE_CLASS, Env:AEGIS_SIMULATED_FAILURE_CODE
.\.venv\Scripts\python.exe -m aegis_backend.cli list-operations --node node-a --state failed
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a --state-root runtime\demo_failure\agents
Start-Sleep -Seconds 6
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-a --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_backend.cli show-operation --action-id <node_a_action_id>
```

Expected/observe: first cycle registers/claims/reports 1 with
`approved_execution.executed: 0`, `simulated_blocks_created: 0`, `total
simulated_blocks: 0`; the operation is `failed` with `retry.retry_eligible:
true`, `last_failure_class: transient`, `backoff_seconds: 5` and a future
`next_retry_at`. The immediate retry is denied inside backoff with
`attempts_claimed: 0` (no attempt leak); after the 6-second wait the next cycle
claims attempt 2 and succeeds with one simulated block.

Uncertain outcome, reconciliation and explicit recovery on node-b:

```powershell
$env:AEGIS_SIMULATED_FAILURE_CLASS = "uncertain"
$env:AEGIS_SIMULATED_FAILURE_CODE = "demo_uncertain"
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-b --state-root runtime\demo_failure\agents
Remove-Item Env:AEGIS_SIMULATED_FAILURE_CLASS, Env:AEGIS_SIMULATED_FAILURE_CODE
.\.venv\Scripts\python.exe -m aegis_backend.cli list-operations --node node-b --state recovery_required
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-b --state-root runtime\demo_failure\agents --state-root runtime\demo_failure\agents
.\.venv\Scripts\python.exe -m aegis_backend.cli show-operation --action-id <node_b_action_id>
.\.venv\Scripts\python.exe -m aegis_backend.cli recover-operation --action-id <node_b_action_id> --decision requeue --reason "not executed; safe to retry"
.\.venv\Scripts\python.exe -m aegis_agent mitigate --name node-b --state-root runtime\demo_failure\agents
```

Oops: remove duplicate `--state-root` in the reconciliation command (the
command is `mitigate --name node-b --state-root runtime\demo_failure\agents`).
Expected/observe: first uncertain cycle produces `recovery_required` with
`observed_state: uncertain`, one `uncertain` attempt, no block, and initially
only `mark_failed`/`cancel` permitted; the next healthy cycle reconciles
persisted evidence as `not_executed` without re-executing (`attempts_claimed:
0`, `results_reported: 1`), after which `requeue` is permitted. The recovery
decision moves the operation to `ready`; the next cycle claims attempt 2 and
succeeds with one block. This proves interrupted/uncertain work is never
auto-confirmed or blindly re-executed; a backend restart during executing work
similarly transitions to `recovery_required` (`backend_restart`) and is covered
by the B.2 real-process crash test. For destructive tamper checks, use only an
isolated runtime: changing a stored report hash makes list/detail/overview
trusted counts drop to 0 because verification is rechecked live; tampering a
local intel row causes the next mitigation evaluation to record
`report_not_actionable_or_unverified` with no action or simulated block.

### Stage B verification evidence

Executed on the working tree based on baseline `8c2a68e` (SQLite/local
Windows environment):

- **Python suite:** `.venv\Scripts\python.exe -m pytest -p no:cacheprovider -q`
  passed all **207 tests** at Stage B (including the new concurrency,
  header/cache, non-ASCII auth, aggregate tamper-count and extended
  real-process tests). Stage B.2 then added four targeted regression tests
  (conflicting duplicate shared report IDs, report detection-evidence/timestamp
  mismatch, malformed JSON/unsupported-method handling, and real-process
  crash/retry/recovery) and expanded malformed-signature assertions; the current
  tree collects **246 tests** (contracts 63, backend 74, agent 109), and the
  full suite passed in final verification. The targeted B.2
  intel/report/health selection passed 5 tests and the real-process crash test
  passed 1; the Stage C documentation-only pass did not rerun the full suite.
- **Frontend:** locked dependency install (`npm ci --no-audit --no-fund`),
  `npm test` (**3 files / 22 tests passed**) and `npm run build`
  (`tsc --noEmit && vite build`, 37 modules) passed using the existing
  `package-lock.json`. Generated `node_modules/` and `dist/` remain ignored.
- **Real-process three-agent workflow:** the isolated test in
  `agent/tests/test_orchestration.py` starts Uvicorn on a free loopback port
  with temporary database/runtime and three independent `aegis_agent`
  processes. It verifies benign holdout replay (zero detections), two
  suspicious reports with signed Ed25519 verification and duplicate
  resubmission, all three agents syncing intelligence (own reports excluded
  server-side, so node-a receives node-b's separate report), node-b allowlist
  no-action, node-a kill-switch blocking then auto simulated block after
  disable, node-c approval then simulated block, lifecycle transitions,
  mirrored audit events, idempotent repeated cycles, and M8 dashboard
  overview/agents/reports/policy/approvals/operations/activity/analytics.
  Dashboard authentication failure, non-ASCII bearer rejection, security
  headers and `Cache-Control: no-store` are asserted live. Isolated destructive
  tampering of the backend report payload and node-b persisted intelligence
  proves report trust counts fail closed (0 trusted) and tampered local intel
  never creates an action or simulated block.
- **Concurrency/idempotency:** targeted SQLite/FastAPI tests cover simultaneous
  claims, duplicate result reporting, concurrent registration of the same
  action/indicator, and a claim-vs-cancel race. These exposed a P1 race where
  two claims could both pass the stale state check and hit a unique-constraint
  500; lifecycle and node registration mutations are now serialized with a
  write-lock no-op update followed by a refreshed state read before evaluation.
  All race tests and the full suite pass.
- **Failure/recovery coverage:** the full suite includes transient backoff and
  retry exhaustion, permanent failure, uncertain/recovery-required outcomes,
  reconciliation/operator recovery decisions, execution timeout and
  backend-restart recovery, plus agent restart/idempotent reconnect tests.
  B.2 adds real-process crash recovery: the agent is killed after persisting a
  simulated block but before reporting its result, the backend is killed and
  restarted (marking the in-flight operation `recovery_required` with
  `backend_restart`), the resumed agent reports the persisted block as
  observation without re-claiming/re-executing, and an explicit
  `confirm_succeeded` completes recovery with exactly one block and attempt.
  The browser smoke also displayed a real `recovery_required` operation with
  transitions, attempts and observed evidence from an isolated backend.
- **Browser smoke (manual, headless):** with the built SPA served via
  `AEGIS_FRONTEND_DIST_DIR`, verified login validation, no dashboard requests
  before sign-in, wrong-token 401 error state, correct-token live overview
  (3 online agents, verified report counts, simulated blocks, recovery alert),
  all monitoring sections, mitigation detail drawer, loading state, filtered
  empty state, pause polling stale/resume, and no unexpected console/runtime
  errors (only the intentional wrong-token 401s). All smoke data and
  tampering stayed in an isolated temporary database/agent directory.

**Stage C review:** the complete uncommitted diff was reviewed against
surrounding production code. No additional confirmed production defect was
found; Stage C changed documentation only. The review rechecked the SQLite
write-lock/no-op-update plus identity-map-expiry serialization, refreshed
reads, deadlock/error behavior, dashboard live signature/count verification,
UTF-8 constant-time operator token comparison, and API security/no-store
headers. PostgreSQL row-lock ordering and concurrent policy/approval/claim
races were not exercised and remain an explicit unverified portability
limitation below.

**Known limitations after Stage B/B.2/Stage C:** SQLite/local Windows is the
only exercised database configuration; PostgreSQL models/dialect support exist
but PostgreSQL was not available or tested, including migrations, locking and
concurrency (see Security notes). Real host/firewall enforcement is
intentionally absent (mitigation is simulated records only), live capture is
out of scope, and operator authentication is a prototype shared static bearer
token. Historical live harness scripts referenced below were local gitignored
artifacts from earlier phases and are not checked into the repository; only
`runtime/verify_m4.ps1` remains in the local working tree on this machine, so
those results are retained as historical evidence rather than required demo
commands. The B.2 real-process crash test now supplements the in-process
timeout/restart coverage.

### Evaluate rule and ML behaviour on the synthetic samples

```powershell
.\.venv\Scripts\python.exe scripts\evaluate_detection.py
```

Observed output with the default trained model (all data synthetic):

| Capture | Flows | Rule detection | ML flagged | ML rate |
|---|---:|---|---:|---:|
| `benign-baseline.pcap` (training) | 320 | none | 16 | 5.0% |
| `benign-holdout.pcap` (unseen benign) | 80 | none | 5 | 6.2% |
| `port-scan.pcap` | 20 | `port_scan` | 20 | 100.0% |
| `syn-scan.pcap` | 12 | `syn_scan` | 12 | 100.0% |
| `ssh-bruteforce.pcap` | 14 | `ssh_bruteforce` | 14 | 100.0% |
| `high-connection-rate.pcap` | 40 | `high_connection_rate` | 40 | 100.0% |

These are honest measurements on synthetic fixtures only; they do not estimate
real-world recall or false-positive rates.

## Flow schema and feature contract

Each PCAP/PCAPNG file is read offline. Scapy decodes headers and the loader
immediately reduces every IP/TCP/UDP packet to metadata (timestamp, IPs, ports,
protocol, TCP flags, IP length). Payload bytes are never stored in a
`CapturedPacket`, a flow or a detection. Live capture is not implemented.

**Bidirectional flow key:** protocol + unordered endpoint pair `(ip, port)`. The
sender of the first observed packet is the initiator (`source_*`, "forward");
packets in the other direction increment the `reverse_*` counters of the same
flow.

**Timeouts:** a matching packet starts a new flow if it arrives more than 30 s
after the previous packet (`idle_timeout_seconds`) or more than 120 s after the
flow's first packet (`active_timeout_seconds`).

**Determinism:** flows are returned sorted by `(start_time, flow_id)`.
`flow_id = sha256("protocol|source_ip|source_port|destination_ip|destination_port|start_time.isoformat()")[:24]`.
Replaying the same capture yields identical flow records.

**TCP flag counting** (non-overlapping categories): `syn_count` counts SYN
without ACK; `syn_ack_count` counts SYN+ACK; `ack_count` counts ACK without SYN;
`fin_count`, `rst_count`, `psh_count` and `urg_count` count packets carrying
those flags (a SYN+ACK does not also increment `ack_count`). Rates use
`max(duration_seconds, 1.0)` as the denominator, so short single-packet flows
have stable low rates.

| Field | Meaning |
|---|---|
| `flow_id` | deterministic 24-hex identifier (see formula above) |
| `source_ip`, `source_port` | initiator endpoint |
| `destination_ip`, `destination_port` | responder endpoint |
| `protocol` | `tcp` or `udp` |
| `start_time`, `end_time` | UTC timestamps of first/last packet |
| `duration_seconds` | `end_time - start_time`, rounded to 6 decimals |
| `packet_count`, `forward_packet_count`, `reverse_packet_count` | packet totals |
| `byte_count`, `forward_byte_count`, `reverse_byte_count` | sum of IP lengths |
| `syn_count`, `syn_ack_count`, `ack_count` | TCP handshake/flag categories |
| `fin_count`, `rst_count`, `psh_count`, `urg_count` | TCP flag counts |
| `packet_rate`, `byte_rate` | `packet_count` / `byte_count` divided by `max(duration_seconds, 1.0)` |

There is intentionally no payload, raw-packet, hostname or confidence field.

**ML feature vector v1** (`ML_FEATURE_NAMES` in `aegis_contracts`, 17 numeric
features, exact order used for both training and inference):

```text
duration_seconds, packet_count, forward_packet_count, reverse_packet_count,
byte_count, forward_byte_count, reverse_byte_count, source_port,
destination_port, syn_count, syn_ack_count, ack_count, fin_count, rst_count,
psh_count, packet_rate, byte_rate
```

## Rule-based detections

Rules operate on flow records only (no payload inspection) and always produce
`engine="rule"`, `informational=false`, a non-`info` severity, a unique
`detection_id`, the observing source and destination IP, a UTC `detected_at`
timestamp, an explanation quoting observed values and thresholds, structured
`details`, and at most 25 contributing flows as evidence. There is no invented
confidence score. Rule order is fixed: `port_scan`, `syn_scan`,
`ssh_bruteforce`, `high_connection_rate`.

| Rule | Scope | Condition (within one sliding window) | Severity |
|---|---|---|---|
| `port_scan` | each TCP `(source_ip, destination_ip)` pair | ≥ 15 distinct destination ports in 10 s | medium |
| `syn_scan` | each TCP `(source_ip, destination_ip)` pair | ≥ 10 SYN-only flows (no reverse packet, no SYN+ACK) to ≥ 8 distinct ports in 10 s, and SYN-only flows ≥ 80% of TCP flows in the window | high |
| `ssh_bruteforce` | each TCP `(source_ip, destination_ip)` pair | ≥ 10 flows with SYN to destination port 22 in 60 s (contents not inspected; could be legitimate automation or brute force) | high |
| `high_connection_rate` | each source IP | ≥ 25 flows with SYN in 10 s across all destinations; reported separately from scanning | medium |

For each group the highest-scoring 10 s (or 60 s) window is selected; ties keep
the earliest window. Multiple groups that each meet a rule produce separate
detections.

## Informational Isolation Forest (M3)

- **Pipeline:** scikit-learn `Pipeline(StandardScaler -> IsolationForest)` with
  `n_estimators=100`, `contamination=0.05`, `random_state=42`, default
  `decision_threshold=0.0`.
- **One preprocessing path:** `flow_feature_vector` / `flow_feature_matrix`
  read fields in `ML_FEATURE_NAMES` order for both `fit` and
  `decision_function`. The scaler and forest travel together in the persisted
  pipeline, so there is no separate scaler state to drift.
- **Persistence:** `runtime/models/isolation_forest.joblib` (gitignored) plus
  `isolation_forest.metadata.json` recording model kind, schema version,
  feature names, pipeline steps, hyperparameters, threshold, training source,
  training flow count and training anomaly count, scikit-learn version and a
  note that training data is synthetic. Loading validates the metadata,
  feature order/schema, scikit-learn version and pipeline shape before scoring.
- **Inference output:** one report per flagged flow with `engine="ml"`,
  `rule_id="isolation_forest_anomaly"`, `severity="info"`,
  `informational=true`, the single source flow as evidence, and
  `details.decision_score` / `details.decision_threshold`. Scores are
  Isolation Forest decision values, not calibrated probabilities or confidence.
- **Hard guardrail:** `DetectionReport` validation in `aegis_contracts` rejects
  ML reports that are not informational/`info`/`isolation_forest_anomaly`, and
  rejects rule reports that are `info` or `informational=true`. The backend
  re-validates every submitted report and stores `engine`, `severity` and
  `informational` separately, so M4/M5 exclude ML-only alerts from signed
  reports and shared intelligence, and M6/M7 mitigation re-verifies stored
  intelligence and excludes ML/informational input before any policy gate.
  Mitigation remains simulated only.

## Backend detection APIs

- `POST /api/v1/agent/detections` — authenticated with the node's bearer API
  key. The node is derived only from authentication (spoofed `node_id` fields
  are rejected); the node must be registered and not revoked. Returns `201`
  on first insert, `200` with `duplicate=true` for an identical retry from the
  same node, `409 detection_id_conflict` if another node claims the same
  detection ID. Writes a `detection.recorded` audit event.
- `GET /api/v1/detections?node=&engine=&rule_id=&limit=` — list persisted
  detections with node ownership (`node_id`, `node_name`), engine, rule,
  severity, informational flag, evidence and details.
- `GET /api/v1/detections/{detection_id}` — single persisted detection, `404
  detection_not_found` when absent.

The `Detection` table uses the agent-generated detection ID as UUID primary
key, a foreign key to `nodes.id`, and stores `detected_at` (agent time) and
`received_at` (backend time).

## Signed threat report contract and verification (M4)

### Report payload

`ThreatReportPayload` in `aegis_contracts` is the versioned unsigned payload.
Every field is required, unknown fields are rejected (`extra="forbid"`), and
`schema_version` is currently `1` (`THREAT_REPORT_SCHEMA_VERSION`).

| Field | Meaning |
|---|---|
| `schema_version` | Contract version (`1`) |
| `report_id` | Agent-generated UUID, unique per report |
| `detection_id` | Original persisted rule detection UUID |
| `origin_node_id` | Originating node UUID, derived from local identity |
| `origin_node_name` | Originating node name, derived from local identity |
| `engine` | Always `rule`; ML findings are not reportable |
| `threat_indicator` | Canonical source IP (IPv4 or IPv6) for the detection |
| `rule_id` | Rule that produced the detection (never `isolation_forest_anomaly`) |
| `title`, `explanation` | Detection text copied from the persisted detection |
| `severity` | `low`, `medium`, `high` or `critical`; `info` is rejected |
| `detected_at` | Original detection timestamp (UTC) |
| `evidence` | Non-empty bounded list of payload-free `FlowRecord` evidence |
| `report_created_at` | Agent signing/creation timestamp (UTC) |

`SignedThreatReport` adds `payload_sha256` (64 lowercase hex characters) and
`signature` (base64 Ed25519 signature). `ThreatReportRecord` adds
`received_at` (backend timestamp) for API reads.

No packet payload bytes, private keys, API keys, credentials or informational
flags exist in the contract. Flow evidence is metadata only (addresses, ports,
counts, flags, timing), capped at 50 flow records.

### Canonical serialization, hash and signature

`aegis_contracts.canonical` implements canonical JSON with the standard library
only (no new dependency):

- object keys sorted lexicographically, no insignificant whitespace, UTF-8 with
  non-ASCII emitted directly (`ensure_ascii=False`), `allow_nan=False`;
- UUIDs as lowercase strings, enums as values, Pydantic models dumped in Python
  mode before normalization;
- datetimes normalized to UTC and formatted with a trailing `Z`; naive
  datetimes are treated as UTC; microseconds are included only when non-zero;
- unsupported types, non-string keys and NaN/infinite floats are rejected.

The agent computes `canonical_json_bytes(unsigned_payload)`, hashes those bytes
with SHA-256 for `payload_sha256`, and signs the same canonical bytes with its
Ed25519 private key loaded from `runtime/agents/<name>/identity.json`. The
backend reconstructs the canonical bytes from the validated report fields,
recomputes SHA-256, compares hashes in constant time, and verifies the Ed25519
signature against the public key registered for the authenticated node. The
private key never leaves the agent.

### Submission API

`POST /api/v1/agent/threat-reports` (requires `Authorization: Bearer <api_key>`)

Request body: one `SignedThreatReport` JSON object (all payload fields plus
`payload_sha256` and `signature`; no extra fields).

Response body: `{"duplicate": bool, "report": ThreatReportRecord}`.

Verification order and outcomes:

| Condition | HTTP status | Error code |
|---|---|---|
| Missing, unknown or malformed bearer API key | `401` | `invalid_api_key` |
| Node revoked | `403` | `node_revoked` |
| Node has no registered public key | `409` | `node_not_registered` |
| `origin_node_id` / `origin_node_name` differs from authenticated node | `403` | `origin_node_mismatch` |
| Schema, required field, extra field, ML/info payload or malformed contract | `422` | `validation_error` |
| Recomputed canonical SHA-256 differs from `payload_sha256` | `422` | `payload_hash_mismatch` |
| Ed25519 signature does not verify with the node's registered public key | `422` | `invalid_signature` |
| `report_id` exists with different node, detection, hash or signature | `409` | `threat_report_id_conflict` |
| Exact retry of an already stored report by the same node | `200` | `duplicate: true` (no new row/event) |
| Referenced detection does not exist | `404` | `detection_not_found` |
| Referenced detection belongs to another node | `403` | `detection_ownership_mismatch` |
| Detection is ML, informational, or has `severity=info` | `422` | `detection_not_actionable` |
| Report fields do not match the persisted detection | `422` | `report_detection_mismatch` (with mismatched field names) |
| This detection already has a different report | `409` | `detection_already_reported` (with existing `report_id`) |
| First valid submission | `201` | `duplicate: false` |

Every newly stored report writes one append-only `threat_report.recorded`
audit event (actor = node, entity = report) containing the node name, key
fingerprint, detection ID, schema version, rule, severity, indicator, payload
hash and evidence count — never report secrets or private keys.

### Report read API

- `GET /api/v1/threat-reports?node=&detection_id=&threat_indicator=&limit=` —
  list verified reports, newest first. All filters are optional; `limit`
  defaults to 100 (max 500).
- `GET /api/v1/threat-reports/{report_id}` — one report, or `404
  threat_report_not_found`.

The `ThreatReport` table uses the agent-generated `report_id` as UUID primary
key, a unique foreign key to `detections.id`, a foreign key to `nodes.id`, and
stores the payload fields, evidence JSON, `payload_sha256`, `signature`,
`report_created_at` and `received_at`.

## Shared threat intelligence and receiver-side verification (M5)

### Shared-report fetch API

`GET /api/v1/agent/threat-reports?after_received_at=&after_id=&limit=` (requires
`Authorization: Bearer <api_key>`) returns stored `ThreatReportRecord` objects
authored by **other** nodes, oldest first in stable `(received_at, id)` cursor
order. The receiver's own reports are always excluded server-side. Both cursor
parameters must be supplied together (`after_received_at`, next `after_id`);
a partial cursor returns `422 invalid_cursor`. Naive cursors are treated as
UTC and offset-aware cursors are normalized to UTC before comparison. `limit`
defaults to 100 (allowed 1-500). Unknown, malformed or revoked API keys return
`401`/`403` as elsewhere. Reports added at the same timestamp after a page was
read are still delivered on the next page because `id` completes the ordering
key.

`GET /api/v1/agent/nodes/{name}/identity` (requires a valid node bearer key)
returns the public `NodePublicIdentity` shape only: `node_id`, `name`,
`public_key`, `key_fingerprint`, `registered`. An unknown node returns `404
node_not_found`. No secrets or private material are returned.

### Independent agent verification and quarantine

`sync-intel` does not trust the backend's list response. For each item it:

1. Requires the `(report_id, received_at)` cursor envelope to position the item;
   a list that is not an object array, lacks envelopes, is out of ascending
   order, or repeats a record at/before the supplied cursor raises a protocol
   error before the cursor advances.
2. Validates the full `ThreatReportRecord` schema (and classifies ML engine,
   `isolation_forest_anomaly` rule, or `severity=info` as `not_actionable`).
3. Looks up the origin node's public identity and requires it to be registered
   with a valid Ed25519 key and matching fingerprint.
4. Requires the report origin `node_id`/`name` to match that identity, recomputes
   the canonical unsigned payload hash (`payload_hash_mismatch`), and verifies
   the Ed25519 signature with the registered key (`invalid_signature`), reusing
   the shared contract helpers rather than duplicating crypto.
5. Rechecks schema version, `engine=rule` and non-informational severity, then
   stores the record and the verified origin key/fingerprint in
   `received_intelligence`.

Permanently invalid items (schema, unregistered/unknown origin, invalid key,
fingerprint/origin mismatch, hash/signature failure, not-actionable) are
recorded in `rejected_reports` with a reason code and never enter trusted
intelligence; processing continues so one bad record cannot deadlock the
cursor. Transient failures (connection errors, timeouts, `408`/`429`/`5xx`)
propagate without advancing the cursor and are retried on the next run; the
cursor is persisted only after the whole page has been handled. Verified and
rejected report IDs are deduplicated, so replaying a page or recovering a
corrupt/missing cursor is idempotent. Authentication failures (`401`/`403`) and
protocol errors abort synchronization.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Backend/contract/agent result: **246 passed** (contracts 63, backend 74, agent
109; the pre-M2/M3 baseline was 45 tests, the pre-M4 baseline was 84, the
pre-M5 baseline was 119, the pre-M6 baseline was 143, the pre-M7 baseline was
169, the pre-M8 baseline was 197 and the pre-Phase-3 baseline was 204 tests).
Frontend result: **22 passed** in 3 files via `cd frontend; npm test`, and
`npm run build` (`tsc --noEmit && vite build`, 37 modules) passed. Coverage
includes:

- Detection contracts: ML/rule disposition validation, ML feature schema,
  forbidden confidence field.
- PCAP loading: missing, empty, junk, truncated, oversized-config limit,
  unsupported linktype, pcapng, malformed packet skipping, empty valid capture.
- Flow extraction: bidirectional counting, payload-free schema, flag categories,
  idle/active timeouts, deterministic repeated extraction and feature
  invariants on all sample captures.
- Rules: each sample triggers exactly its intended rule, benign samples trigger
  none, threshold boundaries, evidence cap, distinct IDs, explanation and
  details contents.
- Backend: attribution to authenticated node, idempotency, cross-node conflict,
  validation rejecting ML escalation and spoofed node IDs, unregistered/revoked
  rejection, filters and detail endpoint, audit events.
- Replay: per-agent submission, retry safety, bad PCAP submits nothing, ML
  alerts stored separately and informational.
- ML: persist/reload in a fresh object, exact training/inference feature and
  preprocessing consistency, guardrail fields, missing/tampered model and
  metadata rejection, sanity check on synthetic attack/holdout captures.
- M4 contracts (25 tests): canonical JSON ordering/UTF-8/float rejection and
  timestamp normalization, equivalent-offset payloads yielding identical
  canonical bytes and hashes, deterministic Ed25519 signing/hash/signature
  verification, tampered payload and rehashed-bad-signature detection,
  IPv6 indicator canonicalization, no secret fields, and validation rejection
  for wrong schema version, ML engine, ML rule ID, `info` severity, bad
  indicators, empty evidence/explanation, extra fields/payloads and malformed
  hashes/signatures.
- M4 backend (8 tests): valid report acceptance/read/audit and private-key
  absence from responses, logs and SQLite bytes; wrong/malformed signatures;
  tampered payloads, hash mismatch and rehashed-old-signature rejection;
  origin mismatch, cross-node report copying, cross-node detection references
  and missing detections; ML and informational rule rejection; idempotent
  retries; repeated detection reporting and report-ID conflicts; missing,
  unknown, unregistered and revoked credentials/nodes; validation errors not
  leaking keys.
- M4 agent (2 tests): actionable rule selection, ML and informational
  exclusion, refusal to sign other nodes' or unowned detections, canonical
  hash/signature verification against the local identity, byte-identical
  retries, backend idempotency, private/API key absent from wire data, and
  refusal to silently replace a corrupted local signed report.
- M5 backend (6 tests): authenticated shared-report fetch, self-exclusion and
  empty result, equal-timestamp `(received_at, id)` tie-break pagination with a
  mid-pagination arrival, partial-cursor `422 invalid_cursor`, non-UTC cursor
  normalization, limit validation, revocation/missing-key rejection, and
  public identity endpoint shape/404/registered flags.
- M5 agent (18 tests): full verification matrix (valid, schema, hash,
  rehashed-old-signature, signature, origin, unknown/unregistered origin,
  invalid key, fingerprint mismatch, ML/info not-actionable), local store
  idempotency and cursor offset/corruption handling, quarantine of every invalid
  category while subsequent valid records still sync, duplicate idempotency,
  malformed-envelope/out-of-order/regressing-page protocol errors without cursor
  advance, transient list and identity failures with retry catch-up, fatal auth
  failure, UTC cursor formatting/URL quoting, CLI parser/show/secret omission,
  sync exit codes (`0`/`1`/`2`), and a real-backend three-agent end-to-end flow
  covering self-exclusion, persisted cursors, reopen/idempotency and catch-up.
- M6 contracts (5 tests): strict policy snapshot/update, kill-switch, approval,
  audit-event and simulated-action contracts, CIDR canonicalization/dedup and
  validation of forbidden/invalid fields.
- M6 backend (6 tests): operator token fail-closed auth (`503` unset, `401`
  missing/wrong, agent key rejected), policy version conflicts/idempotent
  updates/audit events, kill switch, approval request idempotency/conflict and
  single-decision semantics, audit mirror idempotency/ownership conflict, and
  node-scoped vs operator-scoped reads.
- M6 agent (15 tests): pure gate precedence, durable policy cache
  staleness/conflict/corruption handling, fresh authenticated policy fetch and
  fail-closed behavior, `auto` simulated block/audit/dedupe/restart, `approval`
  lifecycle/approval/rejection, kill switch, allowlist, post-restart
  persistence, dry-run and re-evaluation, unverified/tampered/ML/malformed
  intelligence exclusion, audit outbox retry/idempotent replay, approval
  sync/binding verification failures, runtime policy-cache rejection, CLI exit
  codes and new-identity state cleanup, a real-backend three-agent independent
  policy flow, and proof that execution never invokes OS/firewall primitives.
- M7 contracts (5 tests): every lifecycle state is represented, exhaustive
  legal/illegal transition graph matrix, strict operation/decision validation
  with actionable IP requirements, explicit attempt result/reconcile evidence
  validation, and strict retry metadata/recovery decision contracts.
- M7 backend (11 tests): validated/idempotent operation registration and audit,
  approval sync/claim policy gates, rejection and missing-approval handling,
  independent per-agent ownership/outcomes, transient retry/backoff/operator
  retry/idempotency/exhaustion, permanent failure non-retry, uncertain
  observation refinement and recovery decisions, report/reconcile/conflict
  guards, cancellation, execution timeout and backend-restart recovery,
  operator authz/fail-closed routes, policy/kill-switch rechecks before claims,
  and M6-only database upgrade/row preservation with repeatable atomic
  migrations.
- M7 agent (12 tests): full auto register→claim→simulate→report→audit flow and
  idempotent repeat, approval wait/approve/reject/operator-cancel lifecycle,
  transient failure backoff/restart/persisted retry then success, permanent
  failure non-retry, uncertain outcome plus reconciliation and operator requeue,
  disconnect after local execution reporting on reconnect, lost claim response
  reconciling as not executed then requeue, kill-switch change during
  orchestration, stale-policy claim denial without attempt leak, backend
  restart recovery requiring explicit `confirm_succeeded`, local M6→M7 schema
  upgrade/rollback/repeatability, agent CLI output and deferred sync-error exit
  codes, and an isolated real Uvicorn + three-agent-process integration test
  covering replay/report/sync/independent auto vs approval execution,
  lifecycle transition order and secret redaction.
- M8 backend (7 tests in `backend/tests/test_dashboard_api.py`): dashboard
  auth fail-closed (`503` unset / `401` missing or wrong / agent key rejected),
  overview and real heartbeat-derived agent statuses, Ed25519 signed/tampered
  threat-report verification data, policy decisions/approvals/kill switch and
  mitigation lifecycle list/detail consistency with M7 authority, recovery and
  analytics values including unavailable-data markers and empty-state
  behaviour, activity categories/filters/time window/pagination and recursive
  secret redaction, invalid query validation, and optional built-SPA serving
  preserving API/auth boundaries, `/assets`, deep-link fallback, path traversal
  protection and missing-directory safety.
- M8 frontend (15 Vitest tests in `frontend/src/api.test.ts` and
  `frontend/src/polling.test.ts`): dashboard URL/query building, operator
  bearer header and `no-store` GETs, error-envelope and network/non-JSON
  handling, aborted requests not counted as backend failures, sync-store
  connection states (`idle`/`connected`/`degraded`/`disconnected`), polling
  reducer idle/loading/live/failed/stale/paused transitions, last-success
  freezing on failure, auto-refresh pause/resume notifications, and formatting
  helpers.
- Phase 3 contract validation (12 tests in
  `packages/aegis_contracts/tests/test_phase3_validation.py`): non-finite
  `NaN`/`+inf`/`-inf` rejection across flow metrics, nested detection/audit/
  lifecycle details, heartbeat, report and mitigation/attempt/reconcile
  contracts while valid finite payloads still validate.
- Phase 3 backend hardening (4 tests in
  `backend/tests/test_phase3_hardening.py`): bounded declared/chunked/invalid-
  length request bodies with `413`/`400` envelopes and valid chunked pass-
  through; non-finite JSON rejection at API boundaries; same-ID detection
  content-conflict `409`; unauthenticated dashboard reads unable to trigger
  stale-operation expiry.
- Phase 3 backend adversarial (4 tests in
  `backend/tests/test_phase3_backend_adversarial.py`): hostile JSON/types/UUIDs/
  queries/policy CIDRs/SQL- and LIKE-injection searches/traversals fail closed
  without state changes or secret leaks; crypto tampering, wrong/rehashed
  signatures, malformed/empty reports, replay/conflict and ML escalation
  matrix; atomic rollback of detection and policy transactions on mid-write
  failure; real SQLite write-lock fail-closed behavior and recovery after lock
  release.
- Phase 3 agent adversarial (6 tests in
  `agent/tests/test_phase3_agent_adversarial.py`): hostile backend replies and
  HTTP error bodies never leak API keys; corrupt/oversized/invalid-UTF-8 seed
  and identity documents, hostile agent names and path traversal fail closed
  without overwriting files; corrupt local SQLite stores fail closed; CLI
  rejects non-finite/non-positive timeouts and out-of-range report limits;
  fatal runtime errors redact API/private keys from logs and local error state;
  CLI error paths never echo credentials.
- Phase 3 end-to-end integration (9 tests, scenarios A-I, in
  `agent/tests/test_phase3_integration.py`) exercising the real FastAPI app via
  `TestClient`, real agent runtime/intel/mitigation/reporting/orchestration
  modules, real per-agent SQLite stores and backend persistence: autosimulated
  mitigation; approval-gated flow; multi-agent signed sharing, self-exclusion
  and pagination; wrong-key rejection plus receiver quarantine/dashboard live
  verification; kill-switch block/resume; duplicate report/intelligence/
  mitigation suppression; agent disconnect with pending local result and
  stale-heartbeat recovery; backend restart recovery requiring evidence/
  operator confirmation; and uncertain attempts with reconcile, requeue or
  operator `mark_failed`.

Live three-process M3 verification was also run with real Uvicorn and three
agent processes: all four rules produced detections owned by the expected
nodes, every row had a `detection.recorded` event, `engine=rule`/`engine=ml`
filters returned disjoint sets and `--skip-ml` produced zero ML alerts.

Live M4 verification (`runtime/verify_m4.ps1` against the real backend and the
existing `node-a`/`node-b`/`node-c` identities) passed: Node A signed and
submitted a `port_scan` report (HTTP 201), the backend stored it with an audit
event, the stored hash and signature verified against Node A's registered
public key, Node B could not submit either Node A's report or a Node-B-signed
report claiming Node A, Node B and Node C could not reference Node A's
detection, tampered/rehashed/wrong-signature reports were rejected with `422`,
an ML detection was rejected by both the agent CLI and backend, exact API and
CLI retries returned idempotent success without new rows/events, and private
keys/API keys did not appear in responses, logs or SQLite bytes.

Live M5 verification (`runtime/verify_m5.ps1` against a real Uvicorn backend
and real agent CLI processes) passed: node-a replayed captures (with
informational ML detections present) and submitted four actionable signed
reports; node-b and node-c each independently verified the valid reports into
their own `intel.sqlite3` (re-verifying every stored row against node-a's
registered key); node-a received none of its own reports; repeat syncs were
idempotent; one stored report's signature was tampered in the backend DB and was
quarantined as `invalid_signature` by both receivers while the next valid report
still synced; the backend was stopped and `sync-intel` exited `2` with the
cursor unchanged, then after restart and a new report both receivers caught up
from the persisted cursor; and ML/informational detections were never reported
or accepted as trusted intelligence.

Live M6 verification (`runtime/verify_m6.ps1` against a real Uvicorn backend
with an isolated runtime directory and real agent CLI processes) passed 112
checks covering: operator auth fail-closed (missing/wrong token, agent key
rejected); report submission and independent shared-intel sync by all three
nodes; authenticated operator policy update (node-b allowlist adds
`203.0.113.50/32`); independent per-node outcomes (node-b allowlists, node-a
`auto` auto-blocks, node-c `approval` requests approval and suppresses a
duplicate report); persisted local decisions/actions/blocks; operator approval;
kill switch blocking a newly approved execution, then clearing and executing
exactly once; backend audit mirror completeness and per-node isolation;
idempotent repeat cycles with no duplicate actions/blocks/audit; backend
restart preserving policies, approvals, kill-switch state and local state;
repeat cycles after restart remaining idempotent; and absence of operator token
or seed API keys from logs/outputs.

Live M7 verification (`runtime/m7_live/verify_m7.py` against a real Uvicorn
backend, an isolated `runtime/m7_live/run/` database/runtime and real
`node-a`/`node-b`/`node-c` CLI processes) passed **152 checks** covering:
auto operation register/claim/execute/report and deterministic lifecycle
transitions; approval wait/approve/execute; idempotent repeat cycles with no new
attempts, blocks, transitions or audit; transient failure, exponential backoff
claim denial without an attempt, persisted retry metadata, operator CLI
`retry-operation`, then success on attempt 2; kill switch enabled after
approval blocking claims and creating no block, audited once, then disabling
and executing; operator CLI `cancel-operation` reflected locally with no
block; uncertain outcome moving to `recovery_required`, agent reconciliation
to `not_executed`, operator CLI `recover-operation --decision requeue`, then
successful attempt 2; lifecycle transition mirror/event count consistency (47
transitions); backend restart preserving operations/attempts/transitions/local
blocks and remaining idempotent; invalid retry/recovery/auth rejections; and
operator-token/seed-key absence from backend logs, backend SQLite and all
local mitigation stores.

Live M8 verification (`runtime/m8_live/verify_m8.py` against a real Uvicorn
backend built with the Vite SPA, an isolated `runtime/m8_live/run/`
database/runtime and real `node-a`/`node-b`/`node-c` CLI processes) passed
**258 checks** covering: built SPA served at `/` with hashed JS/CSS assets,
non-API deep-link fallback, missing-asset/unknown-API 404s, and unauthenticated
dashboard JSON `401` boundaries; registered/online agent monitoring, filters,
sorting, pagination and detail; four real signed threat reports with Ed25519
verification metadata, severity/node/search filters and explicit unavailable
rejected-report data; auto and approval-gated simulated mitigation, node-c
pending/approved approvals, kill-switch block/clear, transient failure/retry
then success, and uncertain outcome → `recovery_required` → reconciliation →
`failed` with real attempts/transitions; overview/policy/operations/analytics
counts matching persisted state; activity categories/filters/time window/
ordering and operator actor filtering; read-sweep non-mutation; and
operator-token/seed-API-key absence from every dashboard response, backend logs
and isolated SQLite bytes.

Live Phase 3 verification (`scripts/verify_phase3.py`, run under the isolated
gitignored `runtime/phase3_live/` directory with a fresh database and loopback
port per scenario, real Uvicorn processes, real `aegis_agent`/`aegis_backend`
CLIs and the built M8 SPA) passed **165 checks**. Scenarios A-I cover the
end-to-end flows above, including scenario G's injected transport loss/stale
heartbeat, scenario H's real backend stop/restart on the same database with
reconciliation and explicit `confirm_succeeded`, and scenario I's injected
`uncertain` outcome followed by reconcile/requeue and `mark_failed`. The
adversarial phase verifies SPA/deep-link and dashboard auth boundaries,
literal search escaping, oversized `413` rejection without mutation, malformed
operator payload `422`, non-finite CLI timeout rejection, bounded local seed
reads and credential-free `show` output; the final secret scan checks command
outputs, dashboard payloads, backend logs and every scenario database for
operator-token, API-key and private-key material.

## Why it is built this way

- **Database choice.** Docker Desktop and PostgreSQL are not installed on this
  machine, so the approved environment gate resolved to persistent SQLite
  through SQLAlchemy. Models use portable SQLAlchemy types; setting
  `AEGIS_DATABASE_URL` to a `postgresql+psycopg://...` URL switches the same
  schema to PostgreSQL. Tables are created idempotently and M7 records ordered
  schema migrations in `schema_migrations`; Alembic is deferred for the
  hackathon.
- **API keys at rest.** A node API key is a random 256-bit token, not a
  user-chosen password. It is stored only as `SHA-256(key)` and looked up by
  hash, so the raw key exists only in seed/identity files. Fast hashing is
  appropriate for high-entropy tokens; Argon2 is deferred for passwords.
- **Why registration is a separate step.** The API key proves which node is
  calling; the Ed25519 key pair is that node's signing identity for signed
  threat reports. The private key is generated locally and never sent.
  Registration binds the public key once. Replaying the same key is idempotent;
  a different key for the same node returns `409 public_key_mismatch`.
- **Heartbeats, not a scheduler.** `last_heartbeat_at` is stored on each
  heartbeat and online/offline status is calculated when read against
  `AEGIS_OFFLINE_AFTER_SECONDS`. There is no background job to maintain.
- **Transient versus fatal failures.** Connection errors, timeouts, `5xx`, `408`
  and `429` are retried with exponential backoff and jitter. `401/403`, key
  conflicts and invalid responses stop the agent with a non-zero exit code so a
  revoked or misconfigured node does not spin forever. If the backend reports
  `409 node_not_registered`, the agent re-registers the same local public key
  and retries the heartbeat once.
- **Two local files with different jobs.** `identity.json` is the durable
  identity and credential bundle (atomic replace, best-effort `0600`).
  `state.sqlite3` is a small local key/value database caching the latest policy
  snapshot, heartbeat counters and signed threat reports per detection;
  `mitigation.sqlite3` separately owns the local decisions/actions/blocks,
  operation links and retryable audit outbox.
- **Agent-generated detection IDs.** The agent owns the ID, which makes replay
  retries idempotent and lets the backend reject one node re-using another
  node's ID. The backend still owns `node_id` attribution, `received_at` and
  storage, so a compromised agent cannot file detections against another node
  or hide its own ownership.
- **Canonical JSON without a new dependency.** No canonicalization helper or
  library existed in M0-M3. `aegis_contracts.canonical` defines a small,
  deterministic profile over Python's standard `json` module and is shared by
  agent and backend, so both sides hash and verify exactly the same bytes. It
  is not claimed to be RFC 8785; changing the rules requires bumping
  `THREAT_REPORT_SCHEMA_VERSION`.
- **Sign what the backend can independently verify.** A report signs only its
  unsigned payload; `payload_sha256` and `signature` are excluded from the
  canonical bytes. The backend does not trust body-supplied ownership: it
  resolves the node from the bearer key, verifies origin, canonical hash and
  signature against that node's registered key, then checks that the referenced
  detection exists, is owned by the node, is actionable and matches the report
  fields. This prevents fabricated, tampered, replayed-by-another-node and
  ML/informational reports from being stored.
- **Idempotency at two layers.** The agent caches its signed report per
  detection in local state and reuses the exact bytes on retries; the backend
  keys reports by agent-generated `report_id` plus a unique `detection_id`, so
  an exact retry returns `200 duplicate=true` while a conflicting reuse or a
  second report for the same detection returns an explicit `409`. Signing
  only happens for backend-persisted, node-owned, actionable rule detections
  selected by ID, so the CLI cannot be used to sign arbitrary input.

## Security notes and known limitations

The Phase 3 findings, fixes, verification evidence and residual-risk register
are in [`SECURITY.md`](SECURITY.md). That assessment is a maintainer
self-assessment with automated tests, not an independent penetration test or
production-security certification. Phase 3 adds fail-closed request-body limits
(default 2 MiB, `AEGIS_MAX_REQUEST_BODY_BYTES`), non-finite number rejection,
bounded 64 KiB local identity/seed reads, strict finite CLI timeouts, bounded
`report --limit`, literal dashboard search and live `trusted_count`
verification; the limitations below still apply.

- Development traffic uses plain HTTP on `127.0.0.1`; TLS is not configured. Do
  not send these credentials over a shared network without TLS in front.
- Seed, identity and model files are on disk under gitignored `runtime/`.
  `chmod 0600` is best effort and does not enforce Windows ACLs. Keep
  `runtime/` private and never commit it.
- There is no admin login, user table or revocation API yet. `Node.revoked_at`
  exists and the backend rejects revoked nodes, but changing it currently needs
  direct database access.
- Threat reports are Ed25519-signed (M4). M6 policy snapshots are **not**
  digitally signed: the agent trusts the authenticated backend response over
  its bearer-token transport, plus monotonic version checks against its durable
  local policy cache. A compromised backend or bearer token could change
  policy; TLS and per-snapshot backend signing are out of scope for this
  prototype.
- Operator HTTP routes use a single shared static bearer token
  (`AEGIS_OPERATOR_TOKEN`) with a fixed `operator` audit actor. There are no
  per-operator accounts, roles, token rotation or login UI. Leave the token
  unset to keep operator routes disabled (`503`); the backend CLI still has
  direct local database access.
- **Mitigation is simulated only.** No firewall rule, host configuration,
  subprocess, socket or real network block is ever created. An M6
  `simulated_block_ip` record is audit evidence, not network enforcement. M6
  also keeps mitigation permanently deduplicated per node/action/indicator;
  there is no unblock/expiry/revocation command, no corroboration or reputation
  threshold, and no automatic execution on a timer (an operator/agent invokes
  `mitigate`).
- No Alembic, no rate limiting, no TLS termination and no multi-worker
  deployment. M7 adds small ordered transactional migrations tracked in
  `schema_migrations` (M1–M6 baseline, then M7 operations/attempts/transitions),
  and the local `mitigation.sqlite3` store upgrades its M6 schema in place
  (versions 1→2) while preserving rows. These migrations use idempotent DDL and
  will not alter existing M6 columns; older binaries should not open a database
  after M7 tables have been added if they assume a fixed schema. SQLite writes
  serialize, which is acceptable for local agents.
- The general detection and threat-report read endpoints are unauthenticated in
  this local prototype; submissions, shared-intelligence sync and node identity
  lookup require an agent API key. Anyone who can reach the backend can still
  read all stored reports through `/api/v1/threat-reports` (they contain no
  packet payloads or secrets, but do include indicators and flow metadata).
- **What a report signature proves.** Verification proves that the holder of
  the registered private key signed those exact canonical bytes and that they
  match a persisted detection owned by the same node. It does not prove that
  the detection is true, that the indicator is actually malicious, or that the
  agent host is uncompromised. A compromised agent can still sign fabricated
  reports about detections it submitted itself. There are no cross-node
  reputation, corroboration or reputation-decay mechanisms yet.
- **Clock and freshness.** `detected_at` and `report_created_at` are agent
  timestamps; the backend records its own `received_at` but does not enforce
  freshness windows, future-time bounds or report expiry. There is no report
  revocation endpoint and no node key rotation; revocation currently requires
  direct DB access to `Node.revoked_at`, which blocks future submissions but
  does not delete or invalidate reports already stored.
- **Canonicalization limitations.** The canonical JSON profile is a small
  custom contract over Python's `json` module (sorted keys, compact
  separators, UTC `Z` timestamps, no NaN). It is deterministic for the shared
  Pydantic contract but is not RFC 8785/JCS and is not independently verified
  against other language implementations. Version changes must bump the schema
  version.
- **Local key handling.** The agent's Ed25519 private key is stored in
  `identity.json` on disk with best-effort `0600` permissions, which is weaker
  on Windows. Local state caches signed reports and policy snapshots in
  plaintext SQLite. Backend responses, logs and SQLite storage never contain
  the private key or raw API key.
- **Concurrency edge.** Duplicate/conflict handling is transactional for normal
  single-process SQLite use, but a simultaneous race on the unique
  `detection_id`/`report_id` constraints would surface as an unhandled
  integrity error rather than a friendly `409`. Multi-worker deployment is out
  of scope for this prototype.
- PCAP replay is offline only, capped at 100 MB / 200,000 packets; packets that
  cannot be decoded are skipped and counted. PCAPNG is supported via Scapy's
  reader. Malformed/truncated files fail with a clear error and nonzero exit.
- Flow extraction is flow-metadata based: it does not reconstruct TCP streams,
  does not track UDP "connections" beyond the 5-tuple/timeout rule, and limits
  evidence to 25 flows per rule detection (the count in `details` is the full
  observed count).
- The rules are fixed thresholds tuned to the synthetic fixtures; they can be
  evaded by slow or distributed scans and can fire on legitimate traffic (for
  example repeated SSH automation). `ssh_bruteforce` infers attempts from
  connection patterns, not authentication failures.
- The Isolation Forest is trained only on 320 flows from one synthetic benign
  capture. Its held-out behaviour (5/80 flagged synthetic benign flows, 100% of
  synthetic attack flows) is not evidence of real-world accuracy; there are no
  precision, recall or confidence guarantees. Retraining requires re-running
  `train-ml`; there is no model version registry or drift detection.
- ML alerts are informational by contract and schema. M4 enforces their
  exclusion from threat reports in the report contract, the agent report
  pipeline and backend ingestion; M5 receivers reject ML/informational records
  as `not_actionable` during verification; M6 mitigation re-verifies every
  `received_intelligence` row and refuses unverified/ML/informational input
  before any policy gate.
- **What M5/M6 verification does not prove.** Receivers prove that the stored
  report bytes match the origin's registered key and schema and that the report
  is actionable; they do not prove the reported indicator is truly malicious or
  that the origin host is uncompromised. A compromised node can still sign
  fabricated detections it submitted, and M6 policy will evaluate those as
  actionable within that node's policy. There is no corroboration, reputation
  or age/freshness policy.
- **M5 cursor and quarantine semantics.** Quarantine entries are recorded with
  a reason code and counted in `sync-intel` output; there is no CLI to inspect
  or clear them yet (read `intel.sqlite3` directly). Origin identities are
  cached per sync run only, so a key revocation/rotation between runs is picked
  up on the next sync, but already-stored trusted rows are not re-verified or
  deleted if a key changes later. Shared-report paging relies on backend
  `received_at` ordering, which is stable for SQLite storage but is not a
  distributed snapshot across multiple backend workers.
- **M6 local/policy semantics.** Mitigation is local-authoritative in each
  agent's `mitigation.sqlite3` for policy decisions and simulated writes; the
  backend mirrors audit events, stores approvals and (from M7) coordinates
  operation lifecycle/attempt state but never executes actions or modifies a
  host. Audit upload drains up to 500 pending events per cycle and retains
  failures for retry; deferred approval-sync/audit errors surface in the
  `mitigate` result and exit code. Approvals are operator-explicit per action
  and still gated by the fresh policy on execution; binding mismatches or
  tampered approval records are rejected fail-closed. There is no local agent
  approval command, no approval/audit retention policy, and no approval UI.
  No real firewall is modified.
- **M7 orchestration/recovery semantics.** Lifecycle progress is driven by
  agent `mitigate` cycles and operator/API interactions; there is no background
  worker, push channel or automatic timer, so retries after backoff and
  recovery reconciliation occur on the next agent cycle. Timeout detection runs
  at startup and opportunistically during operation API activity. The backend
  coordinates the lifecycle and owns retry/backoff/recovery authority, while
  the agent remains the only simulated-block executor; local persisted block
  rows are trusted as the agent's evidence for recovery observations (a fully
  compromised agent could lie about its simulated block, though M6 local gates
  still apply before execution). Policy snapshots and operation/approval
  records are authenticated by node bearer keys/shared operator token over
  loopback HTTP rather than individually signed, and no multi-worker or
  distributed locking is provided. Operator recovery decisions are explicit
  and never auto-confirm interrupted work. M7 remains simulation-only; M8 sits
  above it as a read-only monitoring layer and cannot drive lifecycle actions.
- **M8 dashboard is read-only and poll-based.** The React SPA only issues
  authenticated `GET` requests to the dashboard aggregation APIs; it has no
  mutation controls and cannot evaluate policy or execute mitigation. There is
  no WebSocket/SSE push or background dashboard job: freshness depends on the
  browser’s polling interval, and requests pause when the tab is hidden or the
  user pauses polling. Failed or paused refreshes keep prior data only as
  explicitly stale and never advance the last-success time. The shared static
  operator token is entered per tab, held only in memory and cleared on reload
  or lock; there are still no per-operator accounts, roles, sessions, CSRF
  concerns beyond bearer auth, token rotation or viewer audit trail. Static SPA
  assets are unauthenticated when same-origin serving is enabled; all
  dashboard data routes remain authenticated and fail closed. TLS is still
  required outside loopback.
- **M8 unavailable and derived data.** Dashboard responses explicitly mark data
  the backend cannot supply (`available=false` with `reason`) rather than
  showing it as zero: rejected threat reports are not persisted, pull-based
  intelligence sharing has no receiver delivery receipts, `NO_ACTION` decisions
  remain agent-local, and historical disconnect events are inferred from
  heartbeat freshness rather than recorded as separate events. Analytics are
  computed from current backend tables/events over a bounded UTC window and
  bucket size; there is no long-term metrics store, export, threshold alerting
  or retention policy. Dashboard list APIs are capped at 200 rows per page and
  return aggregates/counts over the relevant backend data rather than loading
  unbounded result sets. Audit `details` redaction covers sensitive key names
  recursively; it is defence in depth, not permission to place secrets in
  event details.

## M5 implementation notes

- **Shared fetch, not broadcast.** The backend exposes authenticated,
  cursor-paginated `GET /api/v1/agent/threat-reports` for reports authored by
  other nodes; it does not push reports or contact agents. Agents still only
  make outbound HTTP calls on their sync schedule.
- **Reuse of shared contracts.** Verification uses
  `ThreatReportRecord`, `NodePublicIdentity`, `decode_public_key`,
  `public_key_fingerprint`, `hash_matches`, `signature_matches` and
  `signed_report_from_record` from `aegis_contracts`/`aegis_agent`; M5 did not
  add a second crypto implementation.
- **Local store separation.** Trusted intelligence lives in its own per-agent
  SQLite file (`intel.sqlite3`) separate from `state.sqlite3`, with tables
  `received_intelligence`, `rejected_reports` and `sync_state`. Only fully
  verified reports are inserted into `received_intelligence`.
- **Cursor safety.** The durable cursor is the last processed page item's
  `(received_at, id)`. It is written only after every item in the page has
  been verified or quarantined, so transient failures replay the page safely
  and invalid records cannot wedge progress. Verified/rejected IDs already
  persisted are skipped on replay, making retries and recoveries idempotent.
- **Live verification harness.** `runtime/verify_m5.ps1` (with helper
  `runtime/verify_m5_inspect.py`) runs under gitignored `runtime/` and drives
  real Uvicorn and agent CLI processes through submission, sync, tamper
  quarantine, self-exclusion, downtime/no-cursor-advance and catch-up checks.

## M6 implementation notes

- **Local authority, central mirror.** Each agent owns its local decisions,
  actions, simulated blocks and audit outbox in `mitigation.sqlite3`. The
  backend stores only explicit operator approvals and an idempotent audit
  mirror (`mitigation_approvals`, `mitigation_audit_events`); no agent trusts
  another agent's decision, and backend approvals never bypass fresh local
  policy evaluation.
- **Fail-closed policy handling.** `PolicySnapshot.allowlist` canonicalizes
  and deduplicates CIDRs and rejects invalid entries; runtime mitigation
  validates the policy, refuses stale/conflicting versions against the durable
  local version, rejects corrupt caches, and requires a fresh authenticated
  fetch before evaluation or execution. A new agent identity clears inherited
  `state.sqlite3`, `intel.sqlite3` and `mitigation.sqlite3` files.
- **One safe action type.** `simulated_block_ip` is the only action type. The
  local executor only writes a `simulated_blocks` row with `simulated=true`
  (and updates action state/audit); tests monkeypatch outbound OS/subprocess
  primitives to prove no firewall/host command is invoked.
- **Audit outbox and idempotency.** Every local transition appends a
  structured audit event (including decision outcomes, approval submit/sync
  outcomes, execution, kill-switch/allowlist blocks and verification failures)
  with a UUID. Upload marks local events `uploaded_at` only after backend
  ingestion; exact replays return `200 duplicate=true` and conflicting ID reuse
  returns `409`.
- **Live verification harness.** `runtime/verify_m6.ps1` runs under an
  isolated, gitignored `runtime/m6_live/` directory and drives real Uvicorn and
  agent CLI processes through all three policy modes, approval, kill switch,
  audit mirror, restart persistence, idempotent repeats and secret-redaction
  checks without touching the preserved default `runtime/` state.

## M7 implementation notes

- **Backend lifecycle authority.** `backend/aegis_backend/services/orchestration.py`
  owns operation registration, lifecycle transition validation/persistence,
  claim gating, result reporting, reconciliation, retry/backoff, cancellation
  and recovery decisions; shared enums/graph/models live in
  `packages/aegis_contracts/aegis_contracts/mitigation_lifecycle.py`. Every
  transition is append-only in `mitigation_lifecycle_transitions` and mirrored
  as a general backend `Event` (`mitigation.lifecycle_transition`) for
  consistent operator audit queries.
- **Claim-time safety gates.** Claim is a single transactional decision. It
  validates node ownership, active state, exact policy version freshness,
  kill switch/off/allowlist, approval binding/status and retry budget/backoff;
  denied claims return `claim_granted=false` with a reason code and create no
  attempt. Replaying the currently claimed attempt is idempotent
  (`already_claimed`) while a different attempt on an executing operation is
  denied (`operation_executing`), preventing duplicate execution.
- **Agent journaling and recovery evidence.** `agent/aegis_agent/orchestration.py`
  journals a pending local attempt before sending a claim, discards it when
  the claim is denied or transport fails, and writes the simulated block and
  attempt outcome in the same local SQLite transaction. Result uploads mark
  local attempts synchronized only after the backend confirms; any pending
  outcome is reported or reconciled on the next cycle. `_observe_local`
  treats a persisted simulated block as `succeeded`, a recorded failed attempt
  as `failed`, and an unexecuted/interrupted row as `not_executed`, so a lost
  response or crash never causes blind re-execution.
- **Startup and timeout recovery.** `main.py` runs
  `recover_incomplete_operations()` during lifespan startup, and stale
  executing operations are detected on claim/report/reconcile. Both mark the
  active attempt `uncertain`, clear retry eligibility and transition to
  `recovery_required` with an audited reason (`backend_restart`,
  `execution_timeout`). Only an operator recovery decision can resolve them.
  Concurrent lifecycle mutations (registration, claim, result report,
  reconcile, cancel, retry, recovery decision) are serialized on the affected
  node/operation row before state is re-read, preventing stale-read races and
  unique-constraint 500s under simultaneous requests.
- **Migration runner.** `backend/aegis_backend/db.py` records applied versions
  in `schema_migrations`, wraps each migration in a transaction (including the
  version marker) and treats the pre-existing M1–M6 schema as baseline
  migration 1; migration 2 creates the M7 tables with idempotent guards. The
  local agent store has an equivalent `schema_migrations` ledger for M6
  baseline and M7 local tables, with rollback-on-failure tests.
- **Isolated verification.** `agent/tests/test_orchestration.py` contains an
  isolated real-process test that starts Uvicorn on a free loopback port with a
  temporary database/runtime and drives `node-a`/`node-b`/`node-c` CLI
  processes through replay/report/sync/mitigate/approval and verifies lifecycle
  history and secret redaction; a separate live verification run under the
  gitignored `runtime/m7_live/` directory exercises retry, kill switch, crash
  recovery and restart flows against real processes.

## M8 implementation notes

- **Read-only aggregation boundary.** `backend/aegis_backend/api/routes_dashboard.py`
  registers all `/api/v1/operator/dashboard/*` routes behind the existing
  `get_current_operator` dependency (shared bearer token, fail-closed `503`
  when unset, `401` when missing/wrong). `backend/aegis_backend/services/dashboard.py`
  aggregates directly from existing M1–M7 SQLAlchemy models and services;
  strict response contracts live in
  `packages/aegis_contracts/aegis_contracts/dashboard.py`. No policy evaluation,
  approval decision, mitigation execution or lifecycle mutation exists in the
  dashboard routes or frontend. The only reused maintenance action is M7
  stale-operation expiry (`expire_stale_executing_operations`) so timed-out
  `EXECUTING` rows display accurately as `recovery_required`.
- **Explicit availability and redaction.** Responses include availability
  metadata with `source`, `available` and `reason` for data that cannot be
  derived honestly from existing tables (rejected report persistence, receiver
  delivery receipts, agent-local `NO_ACTION` decisions, inferred disconnect
  history). Report list/detail verification and aggregate verified counts
  recheck persisted payload hashes/signatures live, so tampered rows cannot be
  counted as trusted merely because they were verified at ingest. Mirrored audit
  `details` are recursively scrubbed so sensitive key fragments become
  `[REDACTED]`; operator tokens, agent API keys/authorization headers and
  private keys are never returned. Tests assert secret absence across responses,
  logs and SQLite bytes. API responses include `Cache-Control: no-store`, and
  all responses set baseline `nosniff`, frame-denial and no-referrer headers.
- **Optional same-origin SPA serving.** `Settings.frontend_dist_dir` (env
  `AEGIS_FRONTEND_DIST_DIR`) enables a catch-all SPA mount in
  `backend/aegis_backend/main.py` only when the directory contains
  `index.html`. `/assets` is served with `StaticFiles`; non-API deep links
  return `index.html`; `api`, `health`, `docs`, `redoc` and `openapi.json`
  prefixes are never rewritten and missing paths under them stay 404. Path
  traversal is rejected, and a missing/invalid bundle directory logs a warning
  and leaves API routing unaffected. The SPA bundle and `node_modules` are
  generated artifacts and remain gitignored.
- **Frontend architecture.** `frontend/` is React 19 + TypeScript + Vite with
  no UI/chart framework dependency; charts are inline SVG. `App.tsx` provides
  an in-memory operator token gate, hash-based section routing, responsive
  sidebar and top-bar connection/interval/pause/lock controls. `api.ts` issues
  only authenticated `GET` dashboard requests with `no-store`, maps error
  envelopes/network/non-JSON failures to explicit `ApiError`s and records sync
  outcomes. `polling.ts` is a pure reducer for idle/loading/live/stale/paused
  semantics; `usePolling.ts` handles timers, abort, visibility and pause;
  `pollingControl.ts` and `syncStore.ts` are small external stores used via
  React hooks. Pages/components render all nine modules, tables, detail panels,
  status indicators and charts. The operator token is never persisted.
- **Verification harnesses.** Backend dashboard tests run in-process with
  FastAPI TestClient and cover auth, aggregation, missing data, redaction and
  optional SPA serving. Frontend Vitest tests cover API/error/sync and polling
  state behavior. `runtime/m8_live/verify_m8.py` is an isolated real-process
  runner under gitignored `runtime/m8_live/` that starts Uvicorn with a
  temporary database/runtime and built SPA, runs real agent CLI flows and
  checks 258 live assertions without touching the preserved default `runtime/`
  state.
