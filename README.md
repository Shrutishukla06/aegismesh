# AegisMesh

AegisMesh is an independent collaborative cyber-defense prototype. The target
story is: **Server A detects an attack, submits signed threat intelligence, and
Servers B and C verify it and decide independently whether to simulate a
block.** This repository is a hackathon build of that idea; it is not a
production security product.

## Current status: Phase 2 M5 complete (M0-M5 complete)

Implemented and verified:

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

Not started yet (Phase 2): simulated mitigation/blocking, approvals, kill
switch, dashboard and frontend (M6+). No firewall is modified anywhere.

## How the pieces fit together

```text
  +-------------------+     +-------------------+     +-------------------+
  | node-a agent      |     | node-b agent      |     | node-c agent      |
  | identity.json     |     | identity.json     |     | identity.json     |
  | state.sqlite3     |     | state.sqlite3     |     | state.sqlite3     |
  | intel.sqlite3     |     | intel.sqlite3     |     | intel.sqlite3     |
  +---------+---------+     +---------+---------+     +---------+---------+
            |                         |                         |
            |  HTTP/JSON + Bearer API key (loopback dev)       |
            |  register, heartbeat, detections, signed reports,|
            |  shared-report sync + origin public-key lookup   |
            +-------------------------+-------------------------+
                                      v
                         +----------------------------------+
                         | FastAPI backend                  |
                         | /api/v1/agent/register           |
                         | /api/v1/agent/heartbeat          |
                         | /api/v1/agent/nodes/{name}/identity |
                         | /api/v1/agent/detections         |
                         | /api/v1/agent/threat-reports     |
                         | /api/v1/detections               |
                         | /api/v1/threat-reports           |
                         | /health                          |
                         +----------------+-----------------+
                                          | SQLAlchemy
                                          v
                         +----------------------------------+
                         | SQLite runtime/aegis.db          |
                         | nodes, events, detections,       |
                         | threat_reports                   |
                         +----------------------------------+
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

These policies are seeded values only in M2/M3. Policy editing and enforcement
arrive with mitigation in a later milestone.

## Project structure

```text
AegisMesh-Prototype/
|-- .env.example
|-- .gitignore
|-- README.md
|-- pytest.ini
|-- requirements.txt
|-- requirements-dev.txt
|-- agent/
|   |-- pyproject.toml
|   |-- aegis_agent/
|   |   |-- cli.py              # run, replay, train-ml, report, sync-intel, show
|   |   |-- client.py           # authenticated HTTP client (detections, reports, intel)
|   |   |-- pcap.py             # offline PCAP/PCAPNG loader, PcapError, stats
|   |   |-- flows.py            # bidirectional flow extraction + timeouts
|   |   |-- rules.py            # four explainable rule detectors
|   |   |-- ml.py               # Isolation Forest training, metadata, inference
|   |   |-- replay.py           # analyze PCAP -> rules + ML -> submit
|   |   |-- reports.py          # build, hash, sign and reuse threat reports
|   |   |-- intel.py            # sync shared reports, re-verify, quarantine, cursor
|   |   |-- identity.py         # seed loading, key generation, atomic storage
|   |   |-- local_state.py      # SQLite key/value state cache
|   |   |-- logging_config.py   # UTC logging without credentials
|   |   `-- runtime.py          # register -> heartbeat state machine/loop
|   `-- tests/
|-- backend/
|   |-- pyproject.toml
|   |-- aegis_backend/
|   |   |-- api/
|   |   |   |-- deps.py         # settings, DB session, node authentication
|   |   |   |-- routes_agent.py # register, heartbeat, identity lookup, detections
|   |   |   |-- routes_detections.py # GET /api/v1/detections...
|   |   |   |-- routes_threat_reports.py # submission, shared sync + report reads
|   |   |   `-- routes_health.py
|   |   |-- services/
|   |   |   |-- audit.py        # append-only event rows
|   |   |   |-- detections.py   # idempotent ingest, conflict checks, reads
|   |   |   |-- threat_reports.py # verify, persist, reads + shared-report cursor
|   |   |   `-- nodes.py        # policies, registration, heartbeat, seeding
|   |   |-- cli.py              # init-db, seed-nodes, list-nodes, list-detections, list-reports
|   |   |-- models.py           # Node, Event, Detection, ThreatReport
|   |   `-- ...
|   `-- tests/
|-- packages/
|   `-- aegis_contracts/
|       |-- aegis_contracts/
|       |   |-- canonical.py    # deterministic canonical JSON (stdlib only)
|       |   |-- crypto.py       # Ed25519 key, signing and verification helpers
|       |   |-- threat_reports.py # shared hash/sign/verify for report payloads
|       |   `-- models.py       # FlowRecord, DetectionReport, ThreatReport contracts
|       `-- tests/
|-- samples/pcap/               # deterministic SYNTHETIC demo captures
|-- scripts/
|   |-- generate_demo_pcaps.py  # reproducible fixture generator (fixed seed)
|   `-- evaluate_detection.py   # rule + ML evaluation on the synthetic samples
`-- runtime/                    # gitignored: DB, seeds, identities, models, logs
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
  `informational` separately so Phase 2 sharing/mitigation can exclude ML-only
  alerts. No sharing or blocking code exists yet.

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

Current result: **143 passed** (contracts 41, backend 37, agent 65; the
pre-M2/M3 baseline was 45 tests, the pre-M4 baseline was 84 and the pre-M5
baseline was 119 tests). Coverage includes:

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

## Why it is built this way

- **Database choice.** Docker Desktop and PostgreSQL are not installed on this
  machine, so the approved environment gate resolved to persistent SQLite
  through SQLAlchemy. Models use portable SQLAlchemy types; setting
  `AEGIS_DATABASE_URL` to a `postgresql+psycopg://...` URL switches the same
  schema to PostgreSQL. Tables are created with `Base.metadata.create_all()`;
  Alembic migrations are deferred for the hackathon.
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
  snapshot, heartbeat counters and signed threat reports per detection; it is
  the place later milestones can grow an outbox and processed-ID set.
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

- Development traffic uses plain HTTP on `127.0.0.1`; TLS is not configured. Do
  not send these credentials over a shared network without TLS in front.
- Seed, identity and model files are on disk under gitignored `runtime/`.
  `chmod 0600` is best effort and does not enforce Windows ACLs. Keep
  `runtime/` private and never commit it.
- There is no admin login, user table or revocation API yet. `Node.revoked_at`
  exists and the backend rejects revoked nodes, but changing it currently needs
  direct database access.
- Threat reports are now Ed25519-signed (M4). Policies are still seeded fields
  delivered in the heartbeat response and are not yet signed; policy/command
  signing belongs to later mitigation work.
- No Alembic migrations, no rate limiting, no TLS termination and no
  multi-worker deployment. SQLite writes serialize, which is acceptable for
  local agents. `create_all()` adds new tables (`detections`,
  `threat_reports`) to an existing runtime database but will not alter existing
  columns.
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
  pipeline and backend ingestion; M5 receivers also reject ML/informational
  records as `not_actionable` during verification, and M6+ mitigation consumers
  must keep reading only verified `received_intelligence` and/or
  `engine=rule`, `informational=false` detections.
- **What M5 verification does not prove.** Receivers prove that the stored
  report bytes match the origin's registered key and schema and that the report
  is actionable; they do not prove the reported indicator is truly malicious or
  that the origin host is uncompromised. A compromised node can still sign
  fabricated detections it submitted. There is no corroboration, reputation,
  age/freshness policy or automatic block in M5.
- **M5 cursor and quarantine semantics.** Quarantine entries are recorded with
  a reason code and counted in `sync-intel` output; there is no CLI to inspect
  or clear them yet (read `intel.sqlite3` directly). Origin identities are
  cached per sync run only, so a key revocation/rotation between runs is picked
  up on the next sync, but already-stored trusted rows are not re-verified or
  deleted if a key changes later. Shared-report paging relies on backend
  `received_at` ordering, which is stable for SQLite storage but is not a
  distributed snapshot across multiple backend workers.
- M5 stops at distribution and receiver-side independent verification. There is
  no simulated blocking, approval UI, kill switch, dashboard or frontend yet,
  and no firewall is modified.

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
