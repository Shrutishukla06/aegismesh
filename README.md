# AegisMesh

AegisMesh is an independent collaborative cyber-defense prototype. The target
story is: **Server A detects an attack, submits signed threat intelligence, and
Servers B and C verify it and decide independently whether to simulate a
block.** This repository is a hackathon build of that idea; it is not a
production security product.

## Current status: Phase 1, M0 + M1 + M2 + M3 complete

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

Not started yet (Phase 2): signed threat reports, intelligence sharing between
nodes, simulated mitigation/blocking, approvals, kill switch, dashboard and
frontend. No firewall is modified anywhere.

## How the pieces fit together

```text
  +-------------------+     +-------------------+     +-------------------+
  | node-a agent      |     | node-b agent      |     | node-c agent      |
  | identity.json     |     | identity.json     |     | identity.json     |
  | state.sqlite3     |     | state.sqlite3     |     | state.sqlite3     |
  +---------+---------+     +---------+---------+     +---------+---------+
            |                         |                         |
            |  HTTP/JSON + Bearer API key (loopback dev)       |
            |  register, heartbeat, submit detections          |
            +-------------------------+-------------------------+
                                      v
                         +--------------------------+
                         | FastAPI backend          |
                         | /api/v1/agent/register   |
                         | /api/v1/agent/heartbeat  |
                         | /api/v1/agent/detections |
                         | /api/v1/detections       |
                         | /health                  |
                         +------------+-------------+
                                      | SQLAlchemy
                                      v
                         +--------------------------+
                         | SQLite runtime/aegis.db  |
                         | nodes, events, detections|
                         +--------------------------+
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
|   |   |-- cli.py              # run, replay, train-ml, show commands
|   |   |-- client.py           # authenticated HTTP client, submit_detection
|   |   |-- pcap.py             # offline PCAP/PCAPNG loader, PcapError, stats
|   |   |-- flows.py            # bidirectional flow extraction + timeouts
|   |   |-- rules.py            # four explainable rule detectors
|   |   |-- ml.py               # Isolation Forest training, metadata, inference
|   |   |-- replay.py           # analyze PCAP -> rules + ML -> submit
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
|   |   |   |-- routes_agent.py # register, heartbeat, detection ingestion
|   |   |   |-- routes_detections.py # GET /api/v1/detections...
|   |   |   `-- routes_health.py
|   |   |-- services/
|   |   |   |-- audit.py        # append-only event rows
|   |   |   |-- detections.py   # idempotent ingest, conflict checks, reads
|   |   |   `-- nodes.py        # policies, registration, heartbeat, seeding
|   |   |-- cli.py              # init-db, seed-nodes, list-nodes, list-detections
|   |   |-- models.py           # Node, Event, Detection
|   |   `-- ...
|   `-- tests/
|-- packages/
|   `-- aegis_contracts/
|       |-- aegis_contracts/
|       |   |-- crypto.py       # Ed25519 key helpers and fingerprints
|       |   `-- models.py       # FlowRecord, DetectionReport, ML feature schema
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

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

Current result: **84 passed** (contracts 16, backend 23, agent 45; the
pre-M2/M3 baseline was 45 tests across all suites). New coverage includes:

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

Live three-process verification was also run with real Uvicorn and three agent
processes: all four rules produced detections owned by the expected nodes, the
detection API and database matched exactly, every row had a `detection.recorded`
event and zero rows were orphaned, `engine=rule` and `engine=ml` filters
returned the expected disjoint sets, benign holdout produced zero rule
detections, and `--skip-ml` produced zero ML alerts.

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
  calling; the Ed25519 key pair is that node's signing identity for later threat
  reports. The private key is generated locally and never sent. Registration
  binds the public key once. Replaying the same key is idempotent; a different
  key for the same node returns `409 public_key_mismatch`.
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
  `state.sqlite3` is a small local key/value database caching the latest signed
  policy snapshot and heartbeat counters; it is the place later milestones can
  grow an outbox and processed-ID set.
- **Agent-generated detection IDs.** The agent owns the ID, which makes replay
  retries idempotent and lets the backend reject one node re-using another
  node's ID. The backend still owns `node_id` attribution, `received_at` and
  storage, so a compromised agent cannot file detections against another node
  or hide its own ownership.

## Security notes and known limitations

- Development traffic uses plain HTTP on `127.0.0.1`; TLS is not configured. Do
  not send these credentials over a shared network without TLS in front.
- Seed, identity and model files are on disk under gitignored `runtime/`.
  `chmod 0600` is best effort and does not enforce Windows ACLs. Keep
  `runtime/` private and never commit it.
- There is no admin login, user table or revocation API yet. `Node.revoked_at`
  exists and the backend rejects revoked nodes, but changing it currently needs
  direct database access.
- Policies are seeded fields and are delivered in the heartbeat response, but
  they are not yet Ed25519-signed. Report signing, policy signing and command
  signing come with Phase 2.
- No Alembic migrations, no rate limiting, no TLS termination and no
  multi-worker deployment. SQLite writes serialize, which is acceptable for
  local agents. `create_all()` adds the `detections` table to an existing
  runtime database but will not alter existing columns.
- Detection read endpoints are unauthenticated in this local prototype; only
  submission requires an agent API key.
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
- ML alerts are informational by contract and schema, but no Phase 2 consumer of
  detections exists yet to exercise that exclusion end to end.
- No threat sharing, approvals, kill switch, simulated blocking, dashboard or
  frontend exists in this milestone.

## What to understand before Phase 2

1. **Detections are data, not actions.** Phase 2 must read actionable rule
   detections (`engine=rule`, `informational=false`) for signing/sharing and
   must exclude `engine=ml` / `informational=true` rows from automatic sharing
   or blocking. The DB stores these fields explicitly; keep that filter in
   every future consumer.
2. **Node ownership and future signatures.** `node_id` is derived from bearer
   auth and the node's Ed25519 public key is already registered in M1.
   Signed threat reports should sign the report body with the agent's private
   key and have receivers verify it against the registered public key; the
   existing `key_fingerprint` / public-key registration flow is the anchor.
3. **Stable flow/evidence schema.** `FlowRecord`, `ML_FEATURE_NAMES` and
   `FLOW_SCHEMA_VERSION` live in `aegis_contracts` and are shared by the agent
   and backend. Changing the feature list requires bumping the schema version
   and retraining the model; loading rejects mismatched metadata.
4. **Idempotency keys.** Detection IDs are agent-generated UUIDs and the
   backend handles duplicate retries; a Phase 2 sharing protocol should reuse
   the same `detection_id` (and later report IDs) for deduplication across
   nodes.
5. **Policies are not enforced yet.** The three nodes already carry different
   starting policies (`auto` vs `approval` and an allowlist on `node-b`), ready
   for simulated mitigation and approval workflows in Phase 2.
