# Hub API

The hub speaks JSON over HTTP on port 8090. Every endpoint except `/healthz` needs a bearer token:

```
Authorization: Bearer <token>
```

| Token | Can call |
|---|---|
| Agent token | `ingest`, `tools/manifest`, `tools/files/…` |
| Admin token | Everything |

## Endpoints

| Method | Path | Token | Purpose |
|---|---|---|---|
| GET | `/healthz` | none | Liveness and graph database status |
| POST | `/api/v1/ingest` | agent | Upload an agent bundle (`tar.gz` of the intel folder) |
| POST | `/api/v1/import?type=&device=` | admin | Upload one file; see [imports.md](imports.md) |
| GET | `/api/v1/jobs` | admin | The last 200 ingestion jobs |
| GET | `/api/v1/agents` | admin | Agents that uploaded, with their last status and tool versions |
| GET | `/api/v1/tools` | admin | Tool catalog and what the hub stores |
| POST | `/api/v1/tools/{name}/install` | admin | Download a tool from its vendor in the background |
| POST | `/api/v1/tools/{name}/upload?platform=&version=&sha256=&filename=` | admin | Store a vendor file uploaded by hand |
| DELETE | `/api/v1/tools/{name}` | admin | Remove a tool from the hub |
| GET | `/api/v1/tools/manifest?platform=os/arch` | agent | Files available for a platform |
| GET | `/api/v1/tools/files/{name}/{os_arch}/{file}` | agent | Download one file |
| POST | `/api/v1/findings/snapshot` | admin | Store the findings the UI computed and the inventory counts (`{"findings": [...], "counts": {"Host": 12, ...}}`); a snapshot identical to the latest only updates its check time |
| GET | `/api/v1/findings/snapshots` | admin | The last 100 snapshots, newest first (without their findings) |
| GET | `/api/v1/findings/diff?from=&to=` | admin | New, resolved and changed findings, and changed inventory counts (`inventory`), between two snapshots; defaults to `previous` → `latest` |
| GET | `/api/v1/tokens` | admin | API tokens for headless clients (MCP), without their secrets |
| POST | `/api/v1/tokens` | admin | Issue a token: `{"name", "role": "viewer"\|"admin", "expires"?}`; the secret is returned only once |
| DELETE | `/api/v1/tokens/{id}` | admin | Revoke a token |
| GET | `/api/v1/integrations` | admin | Jira, ServiceNow, webhook and report settings, with which secrets are set (never their values), `secretsAvailable` and `smtpConfigured` |
| PUT | `/api/v1/integrations/{jira\|servicenow\|webhook\|report\|entra\|aws\|azure\|gcp}` | admin | Save settings; `"secrets": {field: value}` sets credentials, `""` removes one, a field left out is kept. See [ticketing.md](ticketing.md) and [reports.md](reports.md) |
| DELETE | `/api/v1/integrations/{id}` | admin | Remove settings and credentials |
| POST | `/api/v1/integrations/{id}/test` | admin | Check the connection (`{"ok", "error"}`); for the webhook, send a test event; for the report, send it now; for `entra`, `azure`, `aws` and `gcp`, check the setup without contacting the cloud |
| GET | `/api/v1/report/preview` | admin | The scheduled report as HTML, as it would be sent now (404 before the first snapshot) |
| GET | `/api/v1/connectors` | admin | Per connector (`entra`, `azure`, `aws`, `gcp`): `running`, `lastRun`, `lastJob`, `lastError`, `next` |
| POST | `/api/v1/connectors/{id}/run` | admin | Start a run now (202); 409 if one is running, 400 if the setup is incomplete. See [connectors.md](connectors.md) |
| GET | `/api/v1/report/status` | admin | `smtpConfigured`, `lastSent`, `lastError` and `next` (the next scheduled time) |
| GET | `/api/v1/tickets` | admin | Tickets with their verification state |
| POST | `/api/v1/tickets` | admin | Create a ticket: `{"findingId", "provider": "jira"\|"servicenow", "createdBy"}`; the finding is taken from the latest snapshot. 409 if it already has one |
| POST | `/api/v1/tickets/sync` | admin | Read ticket statuses from the trackers now and verify |
| POST | `/api/v1/tokens/verify` | admin | Check a token (`{"token"}`) and return its name and role; the UI calls this for bearer requests |

## Ingestion

```sh
curl -H "Authorization: Bearer $ADMIN" --data-binary @scan.xml \
     "$HUB/api/v1/import?type=nmap"
```

```json
{"id":"20261217T091050-1ae01d0b","kind":"import","source":"nmap","status":"queued","bytes":5120,"created":"2026-12-17T09:10:50Z"}
```

Jobs move from `queued` to `running` to `done` or `failed`. A finished job carries a summary with one result per source:

```json
{
  "id": "20261217T091050-1ae01d0b",
  "status": "done",
  "summary": {
    "device": "",
    "results": [
      {"source": "nmap", "status": "ok", "detail": "hosts=2 services=6 skipped=0", "durationMs": 41},
      {"source": "correlate", "status": "ok", "detail": "computer-device=1 computer-host=1 host-device=1", "durationMs": 7}
    ]
  }
}
```

Sources a job did not contain are reported as `skipped`. Jobs interrupted by a hub restart are marked `failed`.

Agents send `X-Itopsy-Agent-Version` and `X-Itopsy-Tools` (for example `syft=v1.58.0 grype=v0.122.1`) with their uploads.

## Tools

Install the latest release for two platforms:

```sh
curl -X POST -H "Authorization: Bearer $ADMIN" \
     -d '{"platforms":["linux/amd64","windows/amd64"]}' \
     "$HUB/api/v1/tools/syft/install"
```

Pin a version with `"version": "v1.58.0"`. Omit `platforms` for all platforms the tool supports. Tool names are `syft`, `grype`, `grype-db`, `rusthound` and `peass`.

Upload a vendor file and have it checked against the vendor's checksum:

```sh
curl -H "Authorization: Bearer $ADMIN" --data-binary @syft_1.58.0_linux_amd64.tar.gz \
     "$HUB/api/v1/tools/syft/upload?platform=linux/amd64&version=v1.58.0&sha256=<vendor sha256>"
```

The agent manifest:

```sh
curl -H "Authorization: Bearer $AGENT" "$HUB/api/v1/tools/manifest?platform=linux/amd64"
```

```json
{
  "platform": "linux/amd64",
  "tools": [
    {"name": "grype", "kind": "binary", "version": "v0.122.1", "file": "grype",
     "sha256": "322a78…", "size": 95482016, "url": "/api/v1/tools/files/grype/linux_amd64/grype"},
    {"name": "grype-db", "kind": "data", "version": "v6.1.11", "built": "2026-12-17T06:19:49Z",
     "file": "grype-db.tar.zst", "sha256": "e0a663…", "size": 241821287,
     "url": "/api/v1/tools/files/grype-db/any/grype-db.tar.zst"}
  ]
}
```

## Limits

- Uploads: 2 GiB per request; 1 GiB per file inside a bundle, and 4 GiB or 10,000 files per bundle once extracted.
- Queue: 256 pending jobs; further uploads get `503` until the queue drains.
- Only file names the ingester knows are extracted from bundles.
