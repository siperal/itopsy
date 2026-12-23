# Architecture

Itopsy has three components and one database. Each can run on its own machine; the compose file runs them together.

| Component | Binary / image | Language | License |
|---|---|---|---|
| Agent | `itopsy-collector`, `itopsy-agent` image | Go | Apache-2.0 |
| Hub | `itopsy-server`, `itopsy-hub` image | Go | AGPL-3.0-or-later |
| UI | `itopsy-ui` image | TypeScript, Next.js | AGPL-3.0-or-later |
| Graph database | Memgraph (official image) | | Memgraph's license |
| Language model (optional) | Ollama (official image) | | Ollama's and the model's licenses |

## Data flow

```
agent round
  1. GET  /api/v1/tools/manifest      which tools does the hub offer for my platform?
  2. GET  /api/v1/tools/files/...     download changed tools, verify SHA-256
  3. run  nmap, syft, grype, ...      write ./intel/*
  4. POST /api/v1/ingest              upload ./intel as one tar.gz bundle

hub
  5. queue the bundle as a job (one worker: writes never overlap)
  6. ingest: Device → nmap → CycloneDX → Grype → SPDX → AD → correlate
  7. record the job result (per source: ok / skipped / error)

UI
  8. read the graph with read-only Cypher
  9. compute findings from a 30-second snapshot of the graph
 10. answer questions: retrieve matching nodes + findings → local model
```

## The agent

The agent is one static Go binary with no runtime dependencies. Each **round** it:

1. **Prepares tools** ([tools.md](tools.md)). It syncs the programs its `collect` setting needs from the hub, imports the Grype database if the hub provides one, and installs nmap from the OS repositories if it is missing.
2. **Collects**, running the enabled collectors in parallel:
   - `host.json`: identity of the machine (hostname, OS, kernel, memory, interfaces and addresses, user).
   - `syft` → `cyclonedx.json`, `spdx.json`; then `grype` → `grype.json`.
   - `nmap` → `nmap.json`. It scans the configured (or detected local) subnet, then follows discovered hosts with private addresses up to `nmap.depth` levels.
   - `rusthound` → `ad/*.json`.
   - `peass` → `peass.log`.
3. **Uploads** the bundle to the hub. It can also write directly to Memgraph (`graphdb.active`), which is meant for development.

A missing tool disables only its own collector; the rest of the round still runs and uploads.

## The hub

The hub is the only component that writes to the graph. It:

- authenticates requests with two bearer tokens: the **agent token** (upload results, download tools) and the **admin token** (imports, tool management, job and agent lists);
- extracts each bundle into its data directory, accepting only known file names and sizes;
- processes jobs **one at a time**. Memgraph aborts concurrent transactions that touch the same nodes, and agents scanning the same subnet touch the same hosts. Serial ingestion avoids those conflicts without retry logic;
- runs **correlation** after every job, over the whole graph, so links appear no matter which source arrives first ([correlation.md](correlation.md));
- keeps a **tool store**: verified copies of third-party tools that agents download ([tools.md](tools.md)).

Hub state (jobs, agents, tools) is kept as JSON files in its data directory. The security data itself lives only in the graph: an upload is deleted as soon as it is ingested. Uploads that failed are kept for 7 days under `uploads/`, for troubleshooting.

## The UI

A Next.js application. Users sign in through Keycloak (OpenID Connect); a proxy in front of every page and API route checks the session, and each route checks the user's role ([authentication.md](authentication.md)). Server-side routes:

- query Memgraph with **read-only sessions** and a fixed set of queries; the browser cannot send Cypher;
- proxy a small allowlist of hub endpoints, adding the admin token server-side;
- load a flat **dataset** (vulnerabilities, services, AD facts, machine links) that the findings engine, the dashboard and the assistant share;
- call Ollama, or a configured server with an OpenAI-style API, for the assistant.

`ITOPSY_DATA_SOURCE=mock` swaps Memgraph for the JSON files in `ui/mock/`, which is how the public demo runs.

## Why a graph

The questions Itopsy answers are about paths: *which users can reach Domain Admins*, *which applications pull in a vulnerable library transitively*, *which machine with a privileged session is exposed*. These are short Cypher traversals in a graph, and painful joins elsewhere. Memgraph is in-memory, speaks the Bolt protocol and Cypher (so BloodHound-style queries work largely unchanged), and runs as a single container.

## Why the hub distributes tools

Agents often run in segments without internet access, and a security team needs to know exactly which binaries run on its machines. So only the hub downloads tools, it verifies them against vendor checksums, and agents accept a file only if it matches the hash the hub announced. One place to approve, update and audit. See [tools.md](tools.md).
