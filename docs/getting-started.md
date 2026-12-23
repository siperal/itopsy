# Getting started

This guide takes you from a clean machine to a populated graph. Plan for 15–30 minutes. Most of that is downloading container images and the vulnerability database.

## Requirements

- Linux (or macOS/Windows with a Linux VM) with **Podman 4+** or **Docker** and the Compose plugin.
- At least **4 GB of RAM** for Memgraph, the hub and the UI. The optional assistant needs more: about 10 GB of free RAM for the default 12B model, or a GPU with that much free memory.
- Internet access on the hub to download tools. Without it, follow [air-gapped deployment](air-gapped.md).

## 1. Configure

```sh
cp .env.example .env
```

Edit `.env` and replace every `CHANGE_ME` value. Generate tokens with:

```sh
openssl rand -hex 32
```

| Variable                                          | Purpose                                                                                    |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `MEMGRAPH_USER`, `MEMGRAPH_PASSWORD`              | Credentials of the graph database                                                          |
| `ITOPSY_AGENT_TOKEN`                              | Agents use it to upload results and download tools                                         |
| `ITOPSY_ADMIN_TOKEN`                              | The UI uses it for imports, tool management and status                                     |
| `KEYCLOAK_ADMIN_PASSWORD`, `KEYCLOAK_DB_PASSWORD` | Keycloak's administrator and database                                                      |
| `ITOPSY_AUTH_CLIENT_SECRET`, `ITOPSY_AUTH_SECRET` | Sign-in: the UI's Keycloak client secret and its session cookie key                        |
| `ITOPSY_INITIAL_ADMIN_PASSWORD`                   | Temporary password of the first Itopsy user, `itopsy-admin`                                |
| `HUB_BIND`, `UI_BIND`, `KEYCLOAK_BIND`            | Interfaces the hub (8090), UI (3000) and Keycloak (8080) listen on; `127.0.0.1` by default |

All settings are described in [configuration.md](configuration.md).

## 2. Start the stack

```sh
podman-compose up -d
podman-compose ps
```

The Itopsy images are pulled from Docker Hub (`linux/amd64`). To [build them from source](development.md#building-images) instead, for example on ARM, run `podman-compose -f compose.yml -f compose.build.yml up -d --build`.

This starts five containers: `itopsy_memgraph`, `itopsy_hub`, `itopsy_ui`, `itopsy_keycloak` and `itopsy_keycloak_db`. Keycloak needs about 30 seconds on its first start.

Open <http://localhost:3000>. You are sent to the Keycloak sign-in page: sign in as `itopsy-admin` with `ITOPSY_INITIAL_ADMIN_PASSWORD`, then choose a new password. To add more users, see [authentication.md](authentication.md#adding-users).

On the **Agents & Imports** page, the status card should show a green dot for the graph database and the hub.

## 3. Install the scanners

Itopsy does not ship third-party scanners. Open **Tools** and click **Install from vendor** for:

- **Syft**, to inventory software;
- **Grype**, to find vulnerabilities;
- **Grype vulnerability database**, so agents can scan without internet access.

Add RustHound-CE and PEASS-ng if you plan to use them. nmap is different: each agent installs it from its own OS package repository. See [tools.md](tools.md).

## 4. Collect data

Choose one or more of these options.

**A containerised agent on this machine.** It inventories the host's `/usr` (change `AGENT_SCAN_DIR`) and scans the local subnet:

```sh
podman-compose --profile agent up -d agent
podman logs -f itopsy_agent
```

**Agents on other machines.** Build or download the `itopsy-collector` binary and point it at the hub; see [agents.md](agents.md). Agents on other machines can only reach the hub if `HUB_BIND=0.0.0.0` is set in `.env`; put TLS in front of the hub first, see [security.md](security.md).

**Existing files.** On **Agents & Imports**, upload nmap XML, SBOMs, Grype reports or BloodHound/SharpHound zips. The repository contains a small lab dataset with a file for every import type, listed in [samples/README.md](../samples/README.md). Start with:

- `samples/nmap-lab.xml`: two hosts with services and reverse-DNS names
- `samples/ad-lab.zip`: a small Active Directory with Domain Admins, sessions and a Kerberoastable account

Import both. Itopsy links `SQL01.LAB.LOCAL` from the AD data to the host `sql01.lab.local` from the scan; you can see the link in the Infrastructure and Identity views.

Every upload becomes an ingestion job. The **Ingestion jobs** list shows the result of each source, including `correlate`, which reports how many machines were linked.

## 5. Explore

- **Insights**: totals and the most severe findings.
- **Mitigations**: every finding with its affected assets and remediation steps; export as Markdown.
- **Infrastructure / Identity / Applications / Compliance**: the graph views. Click a node for details, double-click to expand its neighbours.
- **Assistant**: the chip icon at the bottom of the sidebar. It needs the `ai` profile (see [assistant.md](assistant.md)).

## Demo mode

To look around without collecting anything, set this in `.env` and restart the UI:

```sh
ITOPSY_DATA_SOURCE=mock
```

The UI then serves the bundled demo graph in `ui/mock/` and needs no database or hub. Pages that manage the hub (Agents, Tools) report that the hub is not configured. For a demo on your own machine you can also set `ITOPSY_AUTH=off` to skip sign-in; never do that with real data.

## Stopping and removing

```sh
podman-compose down          # stop, keep data
podman-compose down -v       # stop and delete all volumes (graph, hub data, tools)
```
