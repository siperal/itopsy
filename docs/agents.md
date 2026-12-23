# Agents

The agent, `itopsy-collector`, runs on each machine you want to inventory. It is a single static binary for Linux, Windows and macOS. Each round it prepares its tools, runs the collectors you enabled, and uploads the results to the hub.

## Get the binary

Build it from source (Go 1.26 or newer):

```sh
cd collector
go build -o ../bin/itopsy-collector ./cmd                      # this platform
GOOS=windows GOARCH=amd64 go build -o ../bin/itopsy-collector.exe ./cmd
```

Or use the container image `docker.io/siperal/itopsy:agent-0.1.0` (`linux/amd64`), or build it with `--target agent` on `collector/Dockerfile`.

## Run it

The agent reads `config/collector.yaml` from its working directory (or the file in `ITOPSY_CONFIG`). Every setting can also be given as an environment variable: `ITOPSY_` + the key in upper case, with `.` replaced by `_`.

```sh
mkdir -p /opt/itopsy && cd /opt/itopsy          # working directory: bin/, intel/, config/
export ITOPSY_SERVER_URL=https://itopsy-hub.example.internal:8090
export ITOPSY_SERVER_TOKEN=<agent token>
export ITOPSY_COLLECT=syft,grype,nmap
export ITOPSY_SYFT_DIR=/srv                     # what to inventory
export ITOPSY_AGENT_INTERVAL=6h                 # omit to run once and exit
./itopsy-collector
```

The working directory holds:

| Path                    | Contents                                                                                         |
| ----------------------- | ------------------------------------------------------------------------------------------------ |
| `bin/`                  | Tools downloaded from the hub, `tools.json` (installed versions) and the imported Grype database |
| `intel/`                | Results of the last round and `debrief.log` (the agent's log)                                    |
| `config/collector.yaml` | Optional configuration file                                                                      |

### As a service

Run the agent with `agent.interval` set under a service manager so it restarts with the machine. A minimal systemd unit:

```ini
# /etc/systemd/system/itopsy-agent.service
[Unit]
Description=Itopsy agent
After=network-online.target
Wants=network-online.target

[Service]
WorkingDirectory=/opt/itopsy
EnvironmentFile=/etc/itopsy/agent.env     # ITOPSY_SERVER_URL, ITOPSY_SERVER_TOKEN, ...
ExecStart=/opt/itopsy/itopsy-collector
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

On Windows, run it as a scheduled task or wrap it with a service manager of your choice.

### In a container

`compose.yml` has an `agent` profile that inventories the container host:

```sh
podman-compose --profile agent up -d agent
```

It uses host networking (so nmap sees the real LAN), mounts the host root read-only at `/host`, and keeps tools on the `itopsy_agent_bin` volume. Settings come from the `AGENT_*` variables in `.env`.

## Choosing collectors

`collect` is a comma-separated list. An empty value enables everything, and `!` disables collection (useful when you only want to ingest).

| Key         | Tool              | Output                        | Needs                                                               |
| ----------- | ----------------- | ----------------------------- | ------------------------------------------------------------------- |
| `syft`      | Syft              | `cyclonedx.json`, `spdx.json` | Read access to `syft.dir`                                           |
| `grype`     | Grype             | `grype.json`                  | `syft` in the same round; the Grype database                        |
| `nmap`      | Nmap              | `nmap.json`                   | Root, or the raw-socket capabilities the agent grants on install    |
| `rusthound` | RustHound-CE      | `ad/*.json`                   | A domain account (read access is enough) and network access to a DC |
| `peass`     | linPEAS / winPEAS | `peass.log`                   | Runs as the agent's user; more findings as root                     |
| `azurehound` | AzureHound       | `azure/azurehound.json`       | An Entra app registration and internet access to Microsoft Graph    |
| `aws`       | Built in          | `aws/<account>.json`          | AWS credentials with `SecurityAudit`, and access to the AWS APIs    |
| `azure`     | Built in          | `azurerm/<tenant>.json`       | An identity with `Reader` on the subscriptions, and access to Azure |
| `gcp`       | Built in          | `gcp/<service account>.json`  | A service account with Viewer and Security Reviewer, and access to Google Cloud |

The machine's own facts (`host.json`) are always collected. The hub turns them into the `Device` node, and correlation uses its hostname and addresses.

### What the nmap collector does

The scan is active and visible on the network. Per target it runs:

```
nmap -sS -sV -O -A -T4 -p <ports> <target>
```

That is a SYN scan with service and OS detection, nmap's default scripts and traceroute. The ports are nmap's 100 most common ones plus the usual ports of AI services: Ollama 11434, Ray 8265, Gradio 7860, ComfyUI 8188, Qdrant 6333-6334, Milvus 19530, LiteLLM 4000, LM Studio 1234 and Streamlit 8501. The agent first scans itself and `nmap.subnet` (empty = the subnet of its default route). It then follows each discovered host with a **private** address as a new target, up to `nmap.depth` levels. Public addresses are never followed, but a public `nmap.subnet` you set yourself is scanned.

Reverse-DNS names that nmap resolves are stored on the hosts; they are what links scanned hosts to Active Directory computers ([correlation.md](correlation.md)).

### RustHound-CE settings

Fill the `rusthound` section of `collector.yaml`: domain, LDAP FQDN or IP, and credentials (password, NT hash, certificate or Kerberos ticket cache). Use a dedicated, least-privileged account and protect the configuration file, because it contains a domain credential. You can also collect AD data with any BloodHound-compatible collector and upload the zip instead ([imports.md](imports.md)).

Each run first deletes the `.json` files in `intel/ad/`, so only the new export is uploaded (not with `rusthound.resume: true`). Keep exports of your own elsewhere.

### AzureHound

Collects Entra ID ([connectors.md](connectors.md)). Fill the `azurehound` section of `collector.yaml` with the tenant and the application id, and give the client secret in `ITOPSY_AZUREHOUND_SECRET` rather than in the file. The agent passes it to AzureHound through its environment, never on the command line, where every local user could read it. A certificate (`azurehound.cert`, `azurehound.key`) works instead of a secret. The hub can run the same collection on a schedule instead; do one or the other for a tenant.

### AWS

Reads an AWS account, read-only ([connectors.md](connectors.md#aws)). Credentials come from the standard AWS chain: `AWS_*` environment variables, the shared config (`aws.profile`), SSO, or the instance or task role, so an agent on EC2 needs nothing but its role. Set `aws.rolearn` (and `aws.externalid`) to assume a role in the target account, and `aws.regions` to limit the regions.

### Azure

Reads Azure subscriptions, read-only ([connectors.md](connectors.md#azure)). Fill the `azure` section of `collector.yaml`: `tenant` and `app`, with the client secret in `ITOPSY_AZURE_SECRET` rather than in the file; or `managedidentity: true` on an Azure VM whose managed identity has the Reader role. `azure.subscriptions` limits the subscriptions. The hub can run the same collection on a schedule instead; do one or the other for a tenant.

### GCP

Reads Google Cloud projects, read-only ([connectors.md](connectors.md#gcp)). Set `gcp.keyfile` to a service account JSON key (or leave it empty and set `GOOGLE_APPLICATION_CREDENTIALS`), protected like any credential; or `gcp.metadata: true` on a GCE VM whose service account has the roles. `gcp.projects` limits the projects. The hub can run the same collection on a schedule instead; do one or the other for an organization.

### PEASS

linPEAS and winPEAS look for privilege-escalation paths on the machine they run on. Endpoint protection products commonly flag them. Allow-list them for the agent, or leave `peass` out. `peass.stealth: true` passes linPEAS's `-s` option, which skips the slowest checks; it does not hide anything from security tools.

## Tools on the agent

Before each round the agent makes sure the tools its `collect` setting needs are present:

- With a hub (`server.url`) and `tools.sync: true` (default), it downloads what the hub offers for its platform and verifies each file against the hub's SHA-256.
- With `tools.system: true` (default) and nmap enabled but missing, it installs nmap with the system package manager. This needs root or password-less sudo, and works with internal package mirrors.
- Without a hub, install tools directly from the vendors:

  ```sh
  ./itopsy-collector tools list
  ./itopsy-collector tools install syft grype nmap
  ./itopsy-collector tools install --version v1.58.0 syft
  ```

Details: [tools.md](tools.md).

## Status and troubleshooting

The **Agents & Imports** page lists every agent that uploaded, with its address, version, tool versions, last upload and the result of its last ingestion job. An agent is marked stale after 7 days without an upload.

| Symptom                          | Check                                                                                                |
| -------------------------------- | ---------------------------------------------------------------------------------------------------- |
| Agent never appears              | `intel/debrief.log`; the hub URL and token; `HUB_BIND` on the hub; firewalls                         |
| `binary not found` for a tool    | Install it on the hub's **Tools** page; check that `collect` lists it                                |
| nmap finds only the agent itself | Privileges (run as root or keep the granted capabilities); `nmap.subnet`                             |
| Grype reports nothing            | The Grype database: install it on the hub, or let Grype download it if the agent has internet access |
| Job shows `error` for a source   | Hover the source in the job list for the message; the hub log has details                            |
