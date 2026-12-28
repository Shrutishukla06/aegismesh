# AegisMesh

AegisMesh is an independent collaborative cyber-defense prototype. The target
story is: **Server A detects an attack, submits signed threat intelligence, and
Servers B and C verify it and decide independently whether to simulate a
block.** This repository is a hackathon build of that idea; it is not a
production security product.

## Current status: Phase 1, M0 + M1 complete

Implemented and verified:

- FastAPI backend skeleton, configuration and `/health`.
- SQLAlchemy schema for nodes and audit events.
- Operator CLI for database setup, demo node seeding and node listing.
- Three seeded demo nodes (`node-a`, `node-b`, `node-c`) with distinct API keys
  and different starting policies.
- Independent Python agent runtime: Ed25519 identity, registration, persistent
  local identity, local SQLite state cache, heartbeat loop and retry handling.
- Shared `aegis_contracts` package for wire schemas and Ed25519 key helpers.

Not started yet: PCAP replay, flow extraction, detection rules, Isolation
Forest, signed threat reports, intelligence sharing, mitigation, dashboard and
frontend. No firewall is modified anywhere; later mitigation will be simulated.

## How M0 + M1 fit together

```text
  +-------------------+     +-------------------+     +-------------------+
  | node-a agent      |     | node-b agent      |     | node-c agent      |
  | identity.json     |     | identity.json     |     | identity.json     |
  | state.sqlite3     |     | state.sqlite3     |     | state.sqlite3     |
  +---------+---------+     +---------+---------+     +---------+---------+
            |                         |                         |
            |   HTTP/JSON + Bearer API key (loopback dev)      |
            +-------------------------+-------------------------+
                                      v
                         +--------------------------+
                         | FastAPI backend          |
                         | /api/v1/agent/register   |
                         | /api/v1/agent/heartbeat  |
                         | /health                  |
                         +------------+-------------+
                                      | SQLAlchemy
                                      v
                         +--------------------------+
                         | SQLite runtime/aegis.db  |
                         | nodes, events            |
                         +--------------------------+
```

Agents only make outbound HTTP requests. They do not open listening ports,
contact each other, or read the database.

### Seeded demo nodes

| Node | Starting mode | Starting allowlist |
|---|---|---|
| `node-a` | `auto` | none |
| `node-b` | `auto` | `203.0.113.10/32` |
| `node-c` | `approval` | none |

These policies are seeded values only in M1. Policy editing, enforcement and the
kill switch arrive with mitigation in a later milestone.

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
|   |   |-- __init__.py
|   |   |-- __main__.py
|   |   |-- cli.py              # run/show commands, signals, exit codes
|   |   |-- client.py           # authenticated HTTP client and error mapping
|   |   |-- identity.py         # seed loading, key generation, atomic storage
|   |   |-- local_state.py      # SQLite key/value state cache
|   |   |-- logging_config.py   # UTC logging without credentials
|   |   `-- runtime.py          # register -> heartbeat state machine/loop
|   `-- tests/
|-- backend/
|   |-- pyproject.toml
|   |-- aegis_backend/
|   |   |-- __init__.py
|   |   |-- __main__.py         # python -m aegis_backend dev server helper
|   |   |-- api/
|   |   |   |-- deps.py         # settings, DB session, node authentication
|   |   |   |-- routes_agent.py # /api/v1/agent/register, /heartbeat
|   |   |   `-- routes_health.py
|   |   |-- services/
|   |   |   |-- audit.py        # staging append-only event rows
|   |   |   `-- nodes.py        # policies, registration, heartbeat, seeding
|   |   |-- cli.py              # init-db, seed-nodes, list-nodes
|   |   |-- config.py           # AEGIS_* environment settings
|   |   |-- db.py               # engine/session factory/table creation
|   |   |-- errors.py           # consistent JSON error envelope
|   |   |-- logging_config.py
|   |   |-- main.py             # app factory, lifespan, request IDs
|   |   |-- models.py           # Node, Event
|   |   |-- security.py         # API-key generation and SHA-256 hashing
|   |   `-- time_utils.py
|   `-- tests/
|-- packages/
|   `-- aegis_contracts/
|       |-- pyproject.toml
|       |-- aegis_contracts/
|       |   |-- crypto.py       # Ed25519 key helpers and fingerprints
|       |   `-- models.py       # Pydantic request/response contracts
|       `-- tests/
|-- docs/                       # reserved for later architecture/demo docs
`-- runtime/                    # gitignored local database, seeds and identities
```

## Quick start (PowerShell, repository root)

The virtual environment already exists at `.venv` and uses Python 3.13.3.

### Rebuild the environment from scratch (only if needed)

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
```

`pyproject.toml` files require Python `>=3.13,<3.14`, so Python 3.14 cannot be
used silently. Do not run `deactivate`/delete steps against the system Python
installations.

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
directory, then run `init-db` and `seed-nodes` again. Deleting only
`runtime/agents/node-x/identity.json` creates a new key pair for a node that is
already registered, which the backend correctly rejects.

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

Inspect the fleet from another terminal:

```powershell
.\.venv\Scripts\python.exe -m aegis_backend.cli list-nodes
.\.venv\Scripts\python.exe -m aegis_agent show --name node-a
```

`show` prints only public identity fields, cached policy and heartbeat state; it
never prints the API key or private key.

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The suite covers: health and degraded health, seeding and seed rotation, API-key
authentication, error envelopes, idempotent registration, duplicate-key
rejection, revoked nodes, heartbeats before/after registration, online/offline
status, identity persistence and corruption, local state persistence, HTTP
client error mapping, three independent identities, agent restart without
re-seeding, retry after a transient heartbeat failure, re-registration after
lost backend registration, and failure isolation when one agent cannot reach
the backend.

The three-process behaviour is also checked manually with real processes:
start Uvicorn and three agents, confirm three online rows with distinct
fingerprints and IDs, stop the backend for a few seconds (all three agents stay
alive and reconnect), stop `node-b` for longer than 15 seconds (`node-b` shows
`offline` while A and C stay `online`), then restart `node-b` without
`--seed-file` and confirm the same node ID and fingerprint return online. The
database event summary after that run is three `node.seeded`, three
`node.registered` and one row per node.

## Why it is built this way

- **Database choice.** Docker Desktop and PostgreSQL are not installed on this
  machine, so the approved 30-minute environment gate resolved immediately to
  the documented fallback: persistent SQLite through SQLAlchemy. Models use
  portable SQLAlchemy types; setting `AEGIS_DATABASE_URL` to a
  `postgresql+psycopg://...` URL switches the same schema to PostgreSQL. Tables
  are created with `Base.metadata.create_all()`; Alembic migrations are
  deferred for the hackathon.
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

## Security notes and current limitations

- Development traffic uses plain HTTP on `127.0.0.1`; TLS is not configured. Do
  not send these credentials over a shared network without TLS in front.
- Seed and identity files are plaintext on disk, protected by operating-system
  file permissions. `chmod 0600` is best effort and does not enforce Windows
  ACLs. Keep `runtime/` private and never commit it.
- There is no admin login, user table or revocation API yet. `Node.revoked_at`
  exists and the backend rejects revoked nodes, but changing it currently needs
  direct database access.
- Policies are seeded fields and are delivered in the heartbeat response, but
  they are not yet Ed25519-signed. Report signing, policy signing and command
  signing come with the collaboration/mitigation milestones.
- No Alembic migrations, no rate limiting, no TLS termination and no
  multi-worker deployment. SQLite writes serialize, which is acceptable for
  three local agents.
- `get_current_node` authenticates by API key only; there is no request signing
  yet. Registration is the only key-binding event.
- The agent's cached policy is informational in M1; no detection or mitigation
  uses it yet.
- No PCAP processing, flow extraction, rules, ML, threat sharing, approvals,
  kill switch or dashboard exists in this milestone.
