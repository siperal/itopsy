# Tools

Itopsy orchestrates third-party scanners but **does not include or redistribute them**. You install them once on the hub from the **Tools** page; agents then fetch what they need. This keeps the Itopsy images small and free of third-party code, gives you one place to approve and update tool versions, and lets agents work without internet access.

## The catalog

| Tool | Kind | Platforms | Source | Integrity check |
|---|---|---|---|---|
| Syft | program | Linux, Windows, macOS (x64, ARM64) | GitHub releases of `anchore/syft` | Vendor checksums file |
| Grype | program | Linux, Windows x64, macOS | GitHub releases of `anchore/grype` | Vendor checksums file |
| Grype vulnerability database | data | all | `grype.anchore.io/databases/v6/latest.json` | Checksum in the vendor index |
| RustHound-CE | program | Linux, Windows x64, macOS | GitHub releases of `g0h4n/RustHound-CE` | Vendor `.sha256` file per asset |
| PEASS-ng (linPEAS, winPEAS) | script | Linux/macOS (`linpeas.sh`), Windows (`winPEAS.bat`) | GitHub releases of `peass-ng/PEASS-ng` | None published: the hub pins the hash it downloaded |
| Nmap | OS package | each agent's OS | The agent's package repositories | The package manager's signature checks |

The catalog lives in [`collector/pkg/tools/catalog.go`](../collector/pkg/tools/catalog.go). Download URLs are built only from it: neither the UI nor an API caller can make the hub fetch an arbitrary URL.

## Installing from the vendor

On **Tools**, pick the platforms your agents run on, optionally enter a release tag (empty means the latest release), and click **Install from vendor**. The hub then, in the background:

1. resolves the latest release tag if none was given;
2. downloads the release asset for each platform from the official location;
3. downloads the vendor's checksum and compares it with the file. **On a mismatch nothing is installed**;
4. extracts the program from the archive and stores it with its SHA-256, size and version.

The page shows each stored file with its platform, version, hash and whether it matched a vendor checksum (*vendor checksum*) or only the hub's own hash (*pinned by hub*, for PEASS). **Update from vendor** repeats the process; a failed update keeps the previous files in service.

The hub needs outbound HTTPS to `github.com`, `objects.githubusercontent.com` and `grype.anchore.io`. It honours `HTTPS_PROXY` and `NO_PROXY`.

## How agents get tools

Before each round, an agent with a hub configured:

1. asks the hub for the manifest of its platform (`GET /api/v1/tools/manifest?platform=linux/amd64`);
2. skips tools its `collect` setting does not use;
3. downloads every file whose SHA-256 differs from its local copy, verifies the hash, then atomically replaces the old file in `bin/`;
4. for the Grype database: downloads it, runs `grype db import`, and from then on runs Grype with automatic updates and the database age check turned off, so Grype never tries to reach the internet.

`bin/tools.json` records what the agent installed; the agent reports those versions with each upload, and the **Agents** page shows them.

A tool that cannot be downloaded never stops a round: the agent logs a warning and uses the copy it already has.

## Keeping the vulnerability database fresh

Grype's findings are only as current as its database, which Anchore rebuilds daily. The Tools page warns when the hub's copy is more than 7 days old, and agents log a warning too. Update it regularly: from the vendor with one click, or by uploading a newer file in an air-gapped network. Agents pick it up on their next round.

## Uploading files by hand

For networks without internet access, see [air-gapped.md](air-gapped.md). In short: download the **exact vendor file** on a connected machine (the Tools page shows the expected file name per platform), bring it in, and use **Upload file**. Paste the vendor's published SHA-256 into the form if you have it; the upload is then marked as verified, and refused if the file does not match.

## Nmap

Nmap's license restricts redistribution, and Linux has no portable nmap binary. So nmap is not stored on the hub. Instead, when `nmap` is in `collect` and missing, the agent installs it with the first package manager it finds (dnf, apt-get, zypper, apk, pacman, brew). On Linux it also grants nmap the raw-socket capabilities it needs, so the agent does not have to run as root. This needs root or password-less sudo, and uses whatever repositories the machine is configured with, including internal mirrors.

On Windows, install Nmap with Npcap from <https://nmap.org/download> yourself; Npcap's free edition cannot be installed silently. Set `tools.system: false` to stop the agent from installing packages.

## Without a hub

The agent can install tools directly from the vendors, with the same catalog and checks:

```sh
./itopsy-collector tools list
./itopsy-collector tools install                       # syft, grype, nmap
./itopsy-collector tools install rusthound peass
./itopsy-collector tools install --version v1.58.0 syft
./itopsy-collector tools install grype-db              # optional: pin an offline database
```

Tools go to `./bin`. The agent looks there first, then on `PATH`, so tools you installed another way also work.

## Licenses

Each tool keeps its own license, linked from its card on the Tools page. Review them before you deploy, see [LICENSING.md](../LICENSING.md).
