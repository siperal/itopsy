# Sample data

One small, fictional environment, in a file for every import type on **Agents & Imports**. All names, addresses and accounts are made up; the vulnerabilities in the Grype reports are real public advisories from the [GitHub Advisory Database](https://github.com/advisories) (CC-BY-4.0), a selection rather than a full report.

Upload the files in this order. Use the device name exactly as shown: it links the software to the AD computer `WS01`.

| # | Type in the UI | File | Device name | What it shows |
|---|---|---|---|---|
| 1 | Nmap scan | `nmap-lab.xml` | | Two servers with Telnet, FTP, SMB and RDP open |
| 2 | Active Directory | `ad-lab.zip` | | `LAB.LOCAL`: Domain Admin sessions, DCSync, a Kerberoastable account |
| 3 | CycloneDX SBOM | `cyclonedx-lab.json` | `ws01` | The dependencies of an internal app, `helpdesk-portal` |
| 4 | Grype report | `grype-lab.json` | `ws01` | Its vulnerabilities, including Log4Shell and Spring4Shell. A Domain Admin is logged on to `WS01`, so this becomes an attack path |
| 5 | SPDX SBOM | `spdx-lab.json` | `ws01` | The same app in the Compliance view, with GPL and AGPL packages |
| 6 | VEX statements | `vex-lab.json` | | Suppresses three of the Grype matches |
| 7 | Entra ID (AzureHound) | `azurehound-lab.json` | | The tenant the AD users are synced to: privileged roles, a guest who owns a privileged app |
| 8 | Azure subscriptions | `azure-lab.json` | | A subscription of the same tenant, controlled by accounts from 7 |
| 9 | AWS account | `aws-lab.json` | | Root, IAM, S3 and security group problems |
| 10 | Google Cloud projects | `gcp-lab.json` | | Public IAM grants, privileged service accounts, an open SSH port |
| 11 | BloodHound OpenGraph | `opengraph-lab.json` | | A GitHub organization whose members map to AD users. Find it with search |
| 12 | Agent bundle | `agent-lab.tar.gz` | | An agent on the AWS instance `shop-web-01`: an internet-facing machine with vulnerable software, plus Ollama, Jupyter and Qdrant on the network |

Only one step depends on the order: OpenGraph links to AD users that already exist, so import AD before it. The files also work on their own.

Or from the command line, in this directory:

```sh
imp() { curl -fsS -H "Authorization: Bearer $ITOPSY_ADMIN_TOKEN" --data-binary "@$2" "http://localhost:8090/api/v1/import?type=$1&device=$3"; echo; }
imp nmap nmap-lab.xml
imp ad ad-lab.zip
imp cyclonedx cyclonedx-lab.json ws01
imp grype grype-lab.json ws01
imp spdx spdx-lab.json ws01
imp vex vex-lab.json
imp azurehound azurehound-lab.json
imp azure azure-lab.json
imp aws aws-lab.json
imp gcp gcp-lab.json
imp opengraph opengraph-lab.json
imp bundle agent-lab.tar.gz
```

Import the samples into an empty installation, not next to real data: Itopsy has no button to remove them again.

## Changing the archives

`ad/` and `agent/` hold the contents of the two archives. After editing them, run in this directory:

```sh
(cd ad && zip -X ../ad-lab.zip *.json)
tar --owner=0 --group=0 --numeric-owner -czf agent-lab.tar.gz -C agent .
```
