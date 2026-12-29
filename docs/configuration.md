# Configuration

## Compose (`.env`)

`compose.yml` reads these variables from `.env` in the repository root.

| Variable | Default | Meaning |
|---|---|---|
| `TZ` | `UTC` | Time zone of the containers |
| `MEMGRAPH_USER`, `MEMGRAPH_PASSWORD` | | Graph database credentials. Leave both empty to run Memgraph without authentication (not recommended) |
| `ITOPSY_AGENT_TOKEN` | **required** | Token agents use |
| `ITOPSY_ADMIN_TOKEN` | **required** | Token the UI and operators use |
| `HUB_BIND` | `127.0.0.1` | Interface the hub's port 8090 is published on. `0.0.0.0` lets remote agents connect |
| `UI_BIND` | `127.0.0.1` | Interface the UI's port 3000 is published on |
| `ITOPSY_PUBLIC_URL` | `http://localhost:3000` | URL users open the UI at |
| `ITOPSY_AUTH` | `keycloak` | `off` disables sign-in (local demo only) |
| `KEYCLOAK_URL` | `http://localhost:8080` | URL browsers reach Keycloak at |
| `KEYCLOAK_BIND`, `KEYCLOAK_PORT` | `127.0.0.1`, `8080` | Where Keycloak is published |
| `KEYCLOAK_ADMIN_USER`, `KEYCLOAK_ADMIN_PASSWORD` | `admin`, **required** | Keycloak's bootstrap administrator |
| `KEYCLOAK_DB_PASSWORD` | **required** | Keycloak's PostgreSQL password |
| `ITOPSY_AUTH_CLIENT_SECRET` | **required** | Secret of the `itopsy-ui` client, shared by Keycloak and the UI |
| `ITOPSY_AUTH_SECRET` | **required** | Session cookie key, at least 32 characters |
| `ITOPSY_INITIAL_ADMIN_USER`, `ITOPSY_INITIAL_ADMIN_EMAIL`, `ITOPSY_INITIAL_ADMIN_PASSWORD` | `itopsy-admin`, `admin@itopsy.example`, **required** | First Itopsy administrator, created on Keycloak's first start with a temporary password |
| `ITOPSY_DATA_SOURCE` | `memgraph` | `mock` serves the bundled demo graph instead |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | `http://ollama:11434`, `gemma4:12b` | Assistant model |
| `ITOPSY_OPENAI_URL`, `ITOPSY_OPENAI_MODEL`, `ITOPSY_OPENAI_API_KEY` | | A model server with an OpenAI-style API, used instead of Ollama when the URL is set ([assistant.md](assistant.md#use-another-model-server)) |
| `ITOPSY_OPENAI_REASONING_EFFORT`, `ITOPSY_OPENAI_MAX_TOKENS` | | Optional, for that server: `none` turns reasoning off where `reasoning_effort` is supported; the longest answer in tokens |
| `ITOPSY_AI_RATE_LIMIT` | `20` | Assistant questions per IP address in 10 minutes; more pause the address for 15 minutes. `0` = no limit ([assistant.md](assistant.md#limit-per-ip-address)) |
| `AGENT_COLLECT` | `syft,grype,nmap` | Collectors of the containerised agent |
| `AGENT_SCAN_DIR` | `/usr` | Host directory the containerised agent inventories |
| `AGENT_SUBNET`, `AGENT_DEPTH` | detect, `1` | nmap target and follow depth |
| `AGENT_INTERVAL` | `6h` | Time between rounds |

## Hub (`itopsy-server`)

| Environment variable | Default | Meaning |
|---|---|---|
| `ITOPSY_HUB_ADDR` | `:8090` | Listen address |
| `ITOPSY_HUB_DATA` | `./data` | Data directory: uploads, job and agent state, tool store |
| `ITOPSY_AGENT_TOKEN`, `ITOPSY_ADMIN_TOKEN` | generated | If unset, random tokens are generated and saved as `agent.token` / `admin.token` in the data directory |
| `ITOPSY_SECRETS_KEY` | generated | Encrypts integration credentials at rest (AES-256-GCM). If unset, a random key is generated and saved as `secrets.key` in the data directory, next to the encrypted file: set it explicitly, and keep it out of that volume's backups, for real protection |
| `ITOPSY_SMTP_HOST`, `ITOPSY_SMTP_PORT`, `ITOPSY_SMTP_TLS`, `ITOPSY_SMTP_USERNAME`, `ITOPSY_SMTP_PASSWORD`, `ITOPSY_SMTP_FROM` | | Mail server for scheduled reports; `ITOPSY_SMTP_TLS` is `starttls` (default), `tls` or `none` ([reports.md](reports.md)) |
| `ITOPSY_PUBLIC_URL` | | The UI's address, used for links in reports |
| `ITOPSY_GRAPHDB_URI` | `bolt://localhost:7687` | Memgraph address; `off` accepts uploads without ingesting them |
| `ITOPSY_GRAPHDB_USERNAME`, `ITOPSY_GRAPHDB_PASSWORD` | | Memgraph credentials |
| `ITOPSY_LOG_LEVEL` | `info` | `debug` for verbose logs |
| `HTTPS_PROXY`, `NO_PROXY` | | Proxy for tool downloads |

## UI

| Environment variable | Default | Meaning |
|---|---|---|
| `ITOPSY_DATA_SOURCE` | `memgraph` | `mock` for the demo graph |
| `ITOPSY_MEMGRAPH_URI` | | Memgraph address, e.g. `bolt://memgraph:7687` |
| `ITOPSY_MEMGRAPH_USER`, `ITOPSY_MEMGRAPH_PASSWORD` | | Memgraph credentials |
| `ITOPSY_HUB_URL` | `http://localhost:8090` | Hub address, reached from the UI server |
| `ITOPSY_ADMIN_TOKEN` | | Admin token; without it, the Agents and Tools pages report that the hub is not configured |
| `OLLAMA_HOST`, `OLLAMA_MODEL` | `http://localhost:11434`, `gemma4:12b` | Assistant model |
| `ITOPSY_OPENAI_URL`, `ITOPSY_OPENAI_MODEL`, `ITOPSY_OPENAI_API_KEY` | | A model server with an OpenAI-style API, used instead of Ollama when the URL is set ([assistant.md](assistant.md#use-another-model-server)) |
| `ITOPSY_OPENAI_REASONING_EFFORT`, `ITOPSY_OPENAI_MAX_TOKENS` | | Optional, for that server: `none` turns reasoning off where `reasoning_effort` is supported; the longest answer in tokens |
| `ITOPSY_AI_RATE_LIMIT` | `20` | Assistant questions per IP address in 10 minutes; more pause the address for 15 minutes. `0` = no limit ([assistant.md](assistant.md#limit-per-ip-address)) |
| `ITOPSY_SNAPSHOTS` | on | `off` stops sending finding snapshots to the hub after each ingestion (used for **What changed**, reports, ticket verification and `findings_diff`) |
| `ITOPSY_MCP_AUDIENCE` | `itopsy-mcp` | Audience the MCP endpoint requires in Keycloak access tokens ([mcp.md](mcp.md)) |
| `ITOPSY_AUTH`, `ITOPSY_PUBLIC_URL`, `ITOPSY_AUTH_*` | | Sign-in; see [authentication.md](authentication.md#ui-settings) |

### Language

The UI is available in English and Turkish. There is nothing to configure: a first visit uses the browser's preferred language, and English if that is neither of the two. Each user can switch under their name at the bottom of the sidebar. The choice is stored in the `itopsy_lang` cookie of that browser for a year.

The language also applies to the findings and their Markdown export, error messages, the Keycloak sign-in pages (see [authentication.md](authentication.md#sign-in-language)) and the assistant's suggestions. Some texts are always shown as their source provides them: vulnerability descriptions, scanner output, names from your environment and low-level technical errors. The hub API, the agent and the logs are in English.

## Agent (`itopsy-collector`)

The agent reads `config/collector.yaml` (or the file in `ITOPSY_CONFIG`). Every key can be set with an environment variable: `ITOPSY_` + the key in upper case with `.` replaced by `_`, for example `ITOPSY_SERVER_URL` for `server.url`. The annotated default file is [`config/collector.yaml`](../config/collector.yaml).

| Key | Default | Meaning |
|---|---|---|
| `collect` | `""` (all) | Collectors to run: `syft`, `grype`, `nmap`, `rusthound`, `azurehound`, `aws`, `azure`, `gcp`, `peass`; `!` for none |
| `serialize` | `""` | Ingest `./intel` directly into Memgraph: `nmap`, `cyclonedx`, `spdx` (or `syft`), `grype`, `ad`, `azure`, `azurerm`, `aws`, `gcp`; `!` for none. Agents that upload to a hub use `!` |
| `server.url` | | Hub URL; empty disables upload and tool sync |
| `server.token` | | Agent token |
| `server.insecure` | `false` | Skip TLS verification (self-signed lab setups only) |
| `agent.interval` | `""` | Time between rounds, e.g. `6h`; empty runs once |
| `tools.sync` | `true` | Download tools from the hub before each round |
| `tools.system` | `true` | Install nmap with the package manager when missing |
| `nmap.subnet` | `""` | First scan target (CIDR); empty detects the local subnet |
| `nmap.depth` | `1` | How many levels of discovered private hosts to follow |
| `syft.dir` | `""` | Directory to inventory; empty is the agent user's home |
| `peass.stealth` | `true` | Pass `-s` to linPEAS (skip the slowest checks) |
| `rusthound.*` | | Domain, LDAP server and credentials; see the comments in `collector.yaml` |
| `azurehound.tenant`, `azurehound.app` | | Entra tenant and application (client) id ([connectors.md](connectors.md)) |
| `azurehound.secret` | | Client secret; prefer `ITOPSY_AZUREHOUND_SECRET`. Or `azurehound.cert` and `azurehound.key` |
| `azurehound.proxy` | | Proxy URL for AzureHound |
| `aws.regions` | `""` | Regions to read, comma-separated; empty is every enabled region |
| `aws.profile` | `""` | Shared-config profile; otherwise the default AWS credential chain |
| `aws.rolearn`, `aws.externalid` | | Role to assume in the target account ([connectors.md](connectors.md#aws)) |
| `azure.tenant`, `azure.app` | `""` | Directory (tenant) id and application (client) id for Azure resource collection ([connectors.md](connectors.md#azure)) |
| `azure.secret` | `""` | The application's client secret; prefer `ITOPSY_AZURE_SECRET` |
| `azure.managedidentity` | `false` | Use the managed identity of the Azure VM the agent runs on instead |
| `azure.subscriptions` | `""` | Subscription ids, comma-separated; empty is every subscription the identity sees |
| `gcp.keyfile` | `""` | Service account JSON key for GCP collection ([connectors.md](connectors.md#gcp)); empty uses `GOOGLE_APPLICATION_CREDENTIALS` |
| `gcp.metadata` | `false` | Use the service account of the GCE VM the agent runs on instead |
| `gcp.projects` | `""` | Project ids, comma-separated; empty is every project the identity sees |
| `graphdb.active`, `graphdb.uri`, `graphdb.username`, `graphdb.password` | off | Direct Memgraph connection for `serialize` |

The agent also honours `ITOPSY_LOG_LEVEL=debug` and `HTTPS_PROXY`.
