# Air-gapped deployment

Itopsy needs no internet access at runtime: no cloud services, telemetry, license checks or external AI. This guide lists everything you have to bring into an isolated network, and how to keep it up to date.

## What to transfer

| Item                                                                           | Where it comes from              | How to bring it in                          |
| ------------------------------------------------------------------------------ | -------------------------------- | ------------------------------------------- |
| Itopsy images: `siperal/itopsy` (hub, UI, agent, Keycloak)                     | Docker Hub                       | `podman save` / `podman load`               |
| `memgraph/memgraph-mage` image (and optionally `memgraph/lab`)                 | Docker Hub                       | `podman save` / `podman load`               |
| `postgres:17-alpine` image                                                     | Docker Hub                       | `podman save` / `podman load`               |
| `ollama/ollama` image and a model (optional)                                   | Docker Hub, Ollama model library | `podman save`; copy the model directory     |
| `itopsy-collector` binaries for each agent platform                            | Built from this repository       | Copy                                        |
| Tool files: Syft, Grype, RustHound-CE, PEASS                                   | Vendor release pages             | Upload on the **Tools** page                |
| Grype vulnerability database                                                   | `grype.anchore.io`               | Upload on the **Tools** page, regularly     |
| Nmap                                                                           | Your OS vendor's repositories    | Internal package mirror, or install by hand |

## 1. Prepare on a connected machine

```sh
git clone https://github.com/siperal/itopsy.git && cd itopsy
podman pull \
  docker.io/siperal/itopsy:hub-0.1.0 docker.io/siperal/itopsy:ui-0.1.0 \
  docker.io/siperal/itopsy:agent-0.1.0 docker.io/siperal/itopsy:keycloak-0.1.0 \
  docker.io/memgraph/memgraph-mage:3.12.0 docker.io/ollama/ollama:0.40.23 \
  docker.io/library/postgres:17-alpine
podman save -o itopsy-images.tar \
  docker.io/siperal/itopsy:hub-0.1.0 docker.io/siperal/itopsy:ui-0.1.0 \
  docker.io/siperal/itopsy:agent-0.1.0 docker.io/siperal/itopsy:keycloak-0.1.0 \
  docker.io/memgraph/memgraph-mage:3.12.0 docker.io/ollama/ollama:0.40.23 \
  docker.io/library/postgres:17-alpine

cd collector
GOOS=linux   GOARCH=amd64 go build -o ../dist/itopsy-collector-linux-amd64 ./cmd
GOOS=windows GOARCH=amd64 go build -o ../dist/itopsy-collector-windows-amd64.exe ./cmd
```

### Tool files

Download the vendor files for the platforms you use from each project's release page. The **Tools** page of your hub shows the same names per platform. With `X.Y.Z` the version:

| Tool         | Files                                                                                                       |
| ------------ | ----------------------------------------------------------------------------------------------------------- |
| Syft         | `syft_X.Y.Z_linux_amd64.tar.gz`, `syft_X.Y.Z_windows_amd64.zip`, … and `syft_X.Y.Z_checksums.txt`           |
| Grype        | `grype_X.Y.Z_linux_amd64.tar.gz`, `grype_X.Y.Z_windows_amd64.zip`, … and `grype_X.Y.Z_checksums.txt`        |
| RustHound-CE | `rusthound-ce-Linux-gnu-x86_64.tar.gz`, `rusthound-ce-Windows-msvc-x86_64.zip`, … and their `.sha256` files |
| PEASS-ng     | `linpeas.sh`, `winPEAS.bat`                                                                                 |

Keep the checksum files: you paste the hashes into the upload form.

### Grype database

```sh
curl -fsSL https://grype.anchore.io/databases/v6/latest.json
# {"path": "vulnerability-db_v6.….tar.zst", "checksum": "sha256:…", "built": "…"}
curl -fsSLO https://grype.anchore.io/databases/v6/<path from latest.json>
```

Keep the file name unchanged: the hub reads the schema version and build date from it.

### Assistant model (optional)

```sh
podman run -d --name ollama-prep -v ollama-models:/root/.ollama docker.io/ollama/ollama
podman exec ollama-prep ollama pull gemma4:12b
podman volume export ollama-models -o ollama-models.tar
```

## 2. Install inside the network

```sh
podman load -i itopsy-images.tar
cp .env.example .env && $EDITOR .env
podman-compose up -d                     # uses the loaded images
# optional, for the assistant:
#   podman volume create itopsy_ollama_models
#   podman volume import itopsy_ollama_models ollama-models.tar
#   podman-compose --profile ai up -d
```

Then, on **Tools**, use **Upload file** for each tool and platform, with the version and the vendor's SHA-256, and upload the Grype database file. Agents get everything from the hub from now on.

For nmap, point the agent machines at your internal package mirror (the agent installs nmap from it automatically), or install it with your configuration management.

## 3. Keep it current

| What           | How often                               | How                                                  |
| -------------- | --------------------------------------- | ---------------------------------------------------- |
| Grype database | Weekly or more often                    | Download on a connected machine, upload on **Tools** |
| Tools          | When a release fixes something you need | Same; agents update on their next round              |
| Itopsy         | With each release                       | Pull and transfer the images, rebuild agent binaries |

The Tools page flags a Grype database older than 7 days.
