# Collector

This Go module holds the two server-side programs of Itopsy:

- **`itopsy-collector`** (`./cmd`) is the agent. On each round it:
  1. syncs the tools it needs from the hub;
  2. runs them and writes their output to `./intel`;
  3. uploads the bundle to the hub (`server.url`), or ingests it directly into Memgraph (`serialize`, `graphdb.active`), or both.
- **`itopsy-server`** (`./cmd/server`) is the hub. It downloads and serves the tools, accepts bundles and imports, queues them, and ingests them into Memgraph one at a time.

Both programs share the ingestion code in `internal/ingest`. Sources are ingested in this order: nmap, cyclonedx, grype, spdx, ad, then **correlate**, which links Active Directory computers, nmap hosts and agent devices that are the same machine (see [docs/correlation.md](../docs/correlation.md)).

## External tools

Itopsy does not ship third-party tools. The hub downloads them from their vendors and verifies them, from the UI's **Tools** page or its API. Agents then fetch them from the hub. See [docs/tools.md](../docs/tools.md).

| Tool | Collect key | Output in `intel/` |
|---|---|---|
| [Syft](https://github.com/anchore/syft) | `syft` | `cyclonedx.json`, `spdx.json` |
| [Grype](https://github.com/anchore/grype) + its vulnerability database | `grype` (runs after syft) | `grype.json` |
| [Nmap](https://nmap.org) | `nmap` | `nmap.json` (privileged scan needs root or capabilities) |
| [RustHound-CE](https://github.com/g0h4n/RustHound-CE) | `rusthound` | `ad/*.json` |
| [PEASS-ng](https://github.com/peass-ng/PEASS-ng) | `peass` | `peass.log` (stays on the agent) |

The agent looks for each tool in `./bin` first, then on `PATH`. If one is missing, its step fails with a clear error that is reported at the end of the round. The other tools still run, and the bundle is still uploaded.

Nmap is not downloaded from the hub: when it is missing and `tools.system` is on, the agent installs it with the system package manager (dnf, apt, zypper, apk, pacman or Homebrew) and grants it raw-socket capabilities.

Without a hub, install tools straight from the vendors:

```sh
itopsy-collector tools list
itopsy-collector tools install                    # syft, grype, nmap
itopsy-collector tools install --version v1.58.0 syft
itopsy-collector tools install rusthound peass grype-db
```

The host itself is always described in `host.json`, which the hub turns into the `Device` node.

## Configuration

Settings are read from `config/collector.yaml`, or from the file named by `ITOPSY_CONFIG`. Every key can be overridden with an environment variable: `ITOPSY_` + the upper-case key, with `.` replaced by `_`. For example, `ITOPSY_SERVER_URL`, `ITOPSY_NMAP_SUBNET` or `ITOPSY_AGENT_INTERVAL`.

| Key | Meaning |
|---|---|
| `collect` | Comma list of tools; `""` = all, `"!"` = none |
| `serialize` | Local ingestion: `nmap,cyclonedx,spdx,grype,ad` (or `syft`); `"!"` = none |
| `server.url` / `server.token` / `server.insecure` | Hub upload and tool sync |
| `agent.interval` | e.g. `6h`; empty = run once |
| `tools.sync` | Fetch tools from the hub before each round (default `true`) |
| `tools.system` | Install nmap with the package manager if missing (default `true`) |
| `graphdb.*` | Direct Memgraph connection for `serialize` |
| `nmap.subnet` / `nmap.depth` | Scan target (empty = detect the local subnet) |
| `syft.dir` | Directory to catalogue (empty = home directory) |

All settings, including the hub's, are described in [docs/configuration.md](../docs/configuration.md).

## Hub

| Environment variable | Default |
|---|---|
| `ITOPSY_HUB_ADDR` | `:8090` |
| `ITOPSY_HUB_DATA` | `./data` |
| `ITOPSY_AGENT_TOKEN`, `ITOPSY_ADMIN_TOKEN` | generated and persisted if unset |
| `ITOPSY_GRAPHDB_URI` / `_USERNAME` / `_PASSWORD` | `bolt://localhost:7687` (`off` disables ingestion) |

Before extracting an upload, the hub checks the bundle. It accepts only known file names and regular files, with size limits. The endpoints are listed in [docs/api.md](../docs/api.md).

## Layout

| Path | Contents |
|---|---|
| `cmd/`, `cmd/server/` | Entry points |
| `internal/itopsy/` | Agent round: tool sync, collection, upload |
| `internal/hub/` | Hub HTTP server, job queue, tool store |
| `internal/ingest/` | Runs the ingesters over an intel directory |
| `internal/nmap`, `cyclonedx`, `spdx`, `grype`, `ad/` | One ingester per source |
| `internal/correlate/` | Cross-source machine matching |
| `pkg/tools/` | Tool catalog, vendor downloads, checksum verification |
| `pkg/…` | Runners for each tool, configuration, helpers |

## Build and test

```sh
go build -ldflags "-X siperal.com/itopsy/collector/pkg/buildinfo.Version=v0.2.0" -o ../bin/itopsy-collector ./cmd
go build -o ../bin/itopsy-server ./cmd/server
go vet ./... && go test ./...
podman build --target hub -t itopsy-hub .     # or --target agent
```

## License

This module is licensed under the [Apache License 2.0](LICENSE), except `internal/hub/` and `cmd/server/`, which are part of the hub and licensed under the [GNU AGPL v3.0 or later](../LICENSE). See [LICENSING.md](../LICENSING.md).
