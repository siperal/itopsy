# Development

## Repository layout

```
collector/                 Go module: agent, hub and ingestion   (Apache-2.0; hub AGPL-3.0)
  cmd/                     itopsy-collector (agent) entry point
  cmd/server/              itopsy-server (hub) entry point
  internal/itopsy/         agent round: tools, collection, upload
  internal/hub/            hub HTTP server, job queue, tool store
  internal/ingest/         intel directory → graph (shared by agent and hub)
  internal/nmap|cyclonedx|spdx|grype|ad/   one ingester per source
  internal/correlate/      links machines across sources
  pkg/tools/               tool catalog, vendor downloads, verification
  pkg/...                  runners for each external tool, config, helpers
ui/                        Next.js app                           (AGPL-3.0)
  app/                     pages and API routes (api/auth: sign-in)
  components/              React components
  lib/                     graph model, queries, dataset, findings; lib/auth: OIDC and sessions;
                           lib/i18n: every UI text in English and Turkish
  proxy.ts                 sign-in check in front of every request
  mock/                    demo graph for ITOPSY_DATA_SOURCE=mock (advisories: GitHub Advisory Database, CC-BY-4.0)
config/collector.yaml      annotated agent configuration
config/keycloak/           Keycloak realm imported on first start
keycloak/                  Keycloak image with the Itopsy sign-in theme (AGPL-3.0)
samples/                   small lab dataset, one file per import type (advisories: GitHub Advisory Database, CC-BY-4.0)
demo/                      builds the static public demo from ui/ (see demo/README.md)
docs/                      this documentation
compose.yml                the whole stack
compose.build.yml          builds the Itopsy images from source instead of pulling them
compose.gpu.yml            NVIDIA GPU settings for the assistant (optional)
```

## Prerequisites

- Go 1.26+ (`go.mod` selects a patched toolchain, which Go downloads when needed)
- Node.js 22+ and npm
- Podman or Docker, for Memgraph

## Run locally

Start only Memgraph from the compose file:

```sh
cp .env.example .env
podman-compose up -d memgraph
```

Hub and agent (`test-collector.sh` builds both into `./bin`):

```sh
./test-collector.sh hub          # hub on :8090 against Memgraph on localhost
./test-collector.sh upload       # one agent round that uploads to the local hub
./test-collector.sh collect      # collect only, no upload
./test-collector.sh serialize    # ingest ./intel straight into Memgraph
```

UI with hot reload:

```sh
cd ui
npm install
ITOPSY_MEMGRAPH_URI=bolt://localhost:7687 \
ITOPSY_MEMGRAPH_USER=itopsy ITOPSY_MEMGRAPH_PASSWORD=... \
ITOPSY_HUB_URL=http://localhost:8090 ITOPSY_ADMIN_TOKEN=... \
npm run dev
```

Sign-in needs Keycloak: start it with `podman-compose up -d keycloak` and add `ITOPSY_PUBLIC_URL=http://localhost:3000 ITOPSY_AUTH_ISSUER=http://localhost:8080/realms/itopsy ITOPSY_AUTH_CLIENT_SECRET=... ITOPSY_AUTH_SECRET=...` (values from `.env`). Or, without any backend and without sign-in: `ITOPSY_AUTH=off ITOPSY_DATA_SOURCE=mock npm run dev`.

`ui/proxy.ts` runs before every page and API route (sign-in, session refresh, CSRF check). Every API route also calls `requireRole` from `lib/auth/guard.ts`; a new route must do the same. Upload routes are excluded from the proxy because Next.js would buffer their bodies; their handler passes the request to `requireRole`, which then repeats the proxy's checks.

## Tests and checks

```sh
cd collector
gofmt -l .                 # must print nothing
go vet ./...
go test ./...

cd ../ui
npx next typegen && npx tsc --noEmit
npx prettier --check app components lib

cd ../keycloak/theme       # sign-in theme, see its README.md
npx tsc && npx prettier --check .
```

The Go tests need no network or database: vendor downloads are tested against a fake release server, and correlation rules are pure functions.

The ingestion tests in `internal/ingest` are the exception: they are skipped unless `ITOPSY_TEST_GRAPHDB_URI` points to an empty, disposable Memgraph such as the one below (`ITOPSY_TEST_GRAPHDB_URI=bolt://127.0.0.1:17687 go test ./internal/ingest`).

To check graph changes end to end, start a throwaway Memgraph, run the hub against it and import the samples:

```sh
podman run -d --rm --name mg-test -p 127.0.0.1:17687:7687 docker.io/memgraph/memgraph-mage:3.12.0
ITOPSY_GRAPHDB_URI=bolt://127.0.0.1:17687 ITOPSY_HUB_DATA=/tmp/hub \
ITOPSY_AGENT_TOKEN=agent ITOPSY_ADMIN_TOKEN=admin ./bin/itopsy-server &
curl -H 'Authorization: Bearer admin' --data-binary @samples/nmap-lab.xml 'http://127.0.0.1:8090/api/v1/import?type=nmap'
curl -H 'Authorization: Bearer admin' --data-binary @samples/ad-lab.zip  'http://127.0.0.1:8090/api/v1/import?type=ad'
curl -H 'Authorization: Bearer admin' http://127.0.0.1:8090/api/v1/jobs
```

## Building images

```sh
# hub, UI, agent and Keycloak, as localhost/itopsy-*
podman-compose -f compose.yml -f compose.build.yml --profile agent build
# one image, with a version
podman build --target hub   -t itopsy-hub   --build-arg VERSION=v0.2.0 collector
podman build --target agent -t itopsy-agent --build-arg VERSION=v0.2.0 collector
```

`compose.yml` uses the published images. To run your own builds, pass the same two `-f` options to `up`: `podman-compose -f compose.yml -f compose.build.yml up -d --build`.

`VERSION` is stamped into both binaries (`pkg/buildinfo`) and reported by agents to the hub.

The images contain the license texts of their dependencies in `/licenses`. If you distribute the Go binaries without an image, ship these texts with them: run `sh licenses.sh OUTPUT_DIR` in `collector/`, with the same `GOOS` as the build.

## Common changes

- **A new finding**: see [findings.md](findings.md#adding-a-rule).
- **A UI text**: add it to `ui/lib/i18n/en.ts` and `tr.ts`, never to a component. `tr.ts` is typed after `en.ts`, so a missing translation fails the type check. Components read texts with `useI18n()`, and API routes with `serverMessages()`. Use the `num`, `percent` and `dateTime` helpers instead of `toLocaleString()`. The Turkish style rules and terms are at the top of `tr.ts`.
- **A hub message that users see**: keep it in English in the Go code and add its Turkish text to `ui/lib/i18n/hub.ts`. Without one, the English text is shown.
- **A new tool**: add an entry to `collector/pkg/tools/catalog.go` (assets per platform and how the vendor publishes checksums), a runner under `collector/pkg/`, and its collect switch in `internal/itopsy/collect.go`. The hub, the Tools page and agent sync pick it up from the catalog.
- **A new data source**: write an ingester under `collector/internal/`, add it to `ingest.Dir` before `correlate`, allow its file names in `internal/hub/bundle.go`, and add an import type to the hub and the UI's import form.
- **Correlation rules**: change `Match` in `internal/correlate` and its table-driven tests; keep the rules conservative (see [correlation.md](correlation.md)).

## License headers

Every source file starts with an SPDX header. Use `Apache-2.0` in `collector/` (except `internal/hub` and `cmd/server`) and `AGPL-3.0-or-later` everywhere else:

```go
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
```

AGPL files have a third line, for the [attribution term](../LICENSING.md#attribution):

```go
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
```

`LICENSE` and `NOTICE` have copies in `collector/internal/hub/`, `keycloak/` and `ui/public/licenses/`, because each image is built from its own directory. Change them together; `npm test` in `ui/` compares them.
