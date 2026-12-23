# Findings

The **Mitigations** page turns the graph into a prioritised list of findings, each with the affected assets, evidence and remediation steps. **Insights** shows the most severe ones. The rules are plain TypeScript functions over a snapshot of the graph, in [`ui/lib/findings.ts`](../ui/lib/findings.ts), so they are easy to read, test and extend.

Severities are `Critical`, `High`, `Medium`, `Low` and `Negligible` (informational: inventories and suppressed matches). Findings are sorted by severity, then by the number of affected assets.

## Attack paths (across layers)

These need [correlation](correlation.md) between AD computers and scanned machines.

| Finding | Severity | Rule |
|---|---|---|
| Domain Admin sessions on machines with exploitable vulnerabilities | Critical | A computer with a Domain Admin session is linked to a device with a high or critical vulnerability, or one listed in CISA KEV |
| Domain controllers with exposed services or known vulnerabilities | Critical | A domain controller is linked to a host exposing a risky service (see Exposure) or a device with high or critical vulnerabilities |
| Exposed machines trusted for unconstrained delegation | High | A non-DC computer with unconstrained delegation is linked to a host exposing a risky service |

## Vulnerabilities (Grype)

One finding per vulnerable package and version, with the version that fixes every advisory, the devices affected and the advisory links. KEV-listed vulnerabilities are raised to Critical. Low and negligible ones are grouped into one routine-patching finding.

**VEX.** Matches that a [VEX statement](imports.md#vex) marks `not_affected` or `fixed` are left out of every finding, the Insights counts and the MCP tools. They are listed in one `Negligible` finding, *vulnerability matches suppressed by VEX*, with the justification and the source of each statement. Matches marked `under_investigation` stay, with a note in the evidence.

## Exposure (nmap)

| Finding | Severity | Ports / services |
|---|---|---|
| Clear-text remote shells | High | Telnet, rlogin, rsh (23, 512–514) |
| Data stores and daemons without a gateway | High | Redis, Elasticsearch, MongoDB, Memcached, CouchDB, Docker API |
| Unencrypted file transfer | Medium | FTP, TFTP |
| Databases directly reachable | Medium | MySQL, PostgreSQL, SQL Server, Oracle |
| Remote desktop and management | Medium | RDP, VNC, WinRM |
| SMB file sharing | Medium | 139, 445 |
| SNMP | Medium | 161 |
| Services without a version fingerprint | Low | Three or more open ports nmap could not identify |
| SMB signing not required | Medium, High when Domain Admins have sessions on one of the hosts | nmap's `smb2-security-mode` script (part of `-A`) reports signing as enabled-but-not-required or disabled: NTLM relay targets |

## Identity (Active Directory)

| Finding | Severity |
|---|---|
| Principals able to DCSync the domain | Critical |
| Kerberoastable accounts | High, Critical with a path to Domain Admins |
| AS-REP roastable accounts | High |
| Unconstrained delegation on non-DC computers | High |
| Domain Admin sessions on member computers | High, Critical when one of the computers has neither LAPS nor required SMB signing |
| Too many Domain Admins (more than 5) | Medium |
| Privileged accounts with non-expiring passwords | Medium |
| Accounts allowed to have an empty password | Medium |
| Enabled accounts inactive for 90+ days | Low |
| Computers without LAPS | Low, Medium when Domain Admins log on to one of them |

**Security controls.** The Domain Admin sessions finding lists, per computer, whether LAPS is deployed (from AD) and the SMB signing policy (from nmap, through [correlation](correlation.md)). Missing controls raise the severities shown above.

The **Identity** view also runs eight attack-path analyses as graph queries (shortest paths to Domain Admins, Kerberoastable users with a path to Domain Admins, and so on). Its **Path finder** shows the shortest attack paths from one user, computer or group to up to three targets (Domain Admins when none are given), over the same edges, including the Entra ID edges (`AZMemberOf`, `AZOwns`, `AZHasRole`, `AZRunsAs`) and the AD → Entra `SyncedToEntraUser` link; MCP clients get the same paths from `shortest_paths`.

## Identity (Entra ID)

From [AzureHound](connectors.md) data. Privileged roles are the Tier 0 roles and those that can take over privileged accounts or applications: Global, Privileged Role, Privileged Authentication, Hybrid Identity, Application, Cloud Application, Security, Conditional Access, Authentication, User, Groups, Intune, Exchange, SharePoint, Domain Name and External Identity Provider Administrator, Partner Tier2 Support and Directory Synchronization Accounts (the list is in `ui/lib/entra.ts`). Roles held through groups, up to three levels deep, count.

| Finding | Severity |
|---|---|
| Accounts synced from AD hold privileged Entra roles: AD compromise reaches the tenant | High, Critical for Global Administrator |
| Owners of applications or service principals with privileged roles (an owner can add a secret and sign in as the app) | High, Critical for Global or Privileged Role Administrator |
| Service principals hold privileged roles | High |
| Guest users hold directory roles | Medium, High for a privileged role |
| Too many Global Administrators (more than 5 enabled users) | Medium |
| Disabled accounts still hold privileged roles | Low |

## Cloud (AWS)

From [AWS](connectors.md#aws) snapshots. Ages are counted from when the findings are computed.

| Finding | Severity |
|---|---|
| Root user without MFA | Critical |
| Root user has access keys | Critical |
| IAM roles anyone can assume (`"*"` without a condition) | Critical |
| Internet-facing instance (public address and an open inbound rule) runs software with critical, high or KEV vulnerabilities, through [correlation](correlation.md#cloud-instances) with an agent's SBOM (category *Attack path*) | Critical |
| Admin and database ports (SSH, RDP, WinRM, SQL Server, MySQL, PostgreSQL, Redis, Elasticsearch, MongoDB, Docker, Kubernetes…) open to 0.0.0.0/0 on instances with a public address | High |
| Console users without MFA | High |
| Public S3 buckets (bucket policy or ACL) | High |
| Roles other AWS accounts can assume, for accounts Itopsy did not collect | Medium, High for an administrator role without an external id |
| Instances that allow IMDSv1 | Medium, High when one has a role and is internet-facing |
| IAM users with administrator rights or a way to them | Medium |
| Active access keys older than 90 days | Medium |
| No password policy, or minimum length under 14, in an account with console users | Medium |
| Passwords and access keys unused for 90 days (a never-used key counts from its creation) | Low |

## Cloud (Azure)

From [Azure](connectors.md#azure) snapshots. "Control" means the Owner, Contributor or User Access Administrator role, or a custom role that allows every action or role assignments. "Broad scope" means a subscription, a management group or the tenant root.

| Finding | Severity |
|---|---|
| Internet-facing VM (public IP and ports open through its network security groups) runs software with critical, high or KEV vulnerabilities, through [correlation](correlation.md#cloud-instances) with an agent's SBOM (category *Attack path*) | Critical |
| VMs whose managed identity has control over any scope | High, Critical when one is internet-facing |
| Service principals and guests with control at broad scope | High |
| Accounts synced from AD that are Owner or User Access Administrator at broad scope | High |
| Admin and database ports reachable from the internet on VMs with a public IP (an NSG rule from Any or Internet, or a Basic public IP without any NSG) | High |
| Storage accounts that allow anonymous blob access | High |
| Subscriptions with more than three direct Owner assignments | Medium |
| Storage accounts reachable from every network (public access on, firewall default Allow) | Medium |
| Storage accounts that allow HTTP or TLS older than 1.2 | Medium |
| Key vaults reachable from every network | Medium |
| Key vaults without purge protection | Low |

## Cloud (GCP)

From [GCP](connectors.md#gcp) snapshots. "Privileged" means Owner, Editor or an IAM admin role (Organization Administrator, Folder Admin, Project IAM Admin, Security Admin…), granted unconditionally on an organization, folder or project. Ages are counted from when the findings are computed.

| Finding | Severity |
|---|---|
| Internet-facing instance (external IP and ports open through the firewall rules) runs software with critical, high or KEV vulnerabilities, through [correlation](correlation.md#cloud-instances) with an agent's SBOM (category *Attack path*) | Critical |
| A role granted to `allUsers` or `allAuthenticatedUsers` on an organization, folder or project | Critical |
| Instances running as a privileged service account with the cloud-platform scope | High, Critical when one is internet-facing |
| Users and groups outside the organization's domains (or, without an organization, consumer Gmail accounts) with a privileged role | High |
| Admin and database ports open to 0.0.0.0/0 on instances with an external IP | High |
| Buckets that grant access to `allUsers` or `allAuthenticatedUsers` | High |
| Privileged service accounts with user-managed keys | High |
| Members with Service Account User, Token Creator or a similar role on a whole project, folder or organization | Medium |
| Default compute or App Engine service accounts that kept Editor | Medium |
| User-managed service account keys older than 90 days | Medium |
| Instances with the interactive serial console enabled | Low |

## AI infrastructure

| Finding | Severity | Rule |
|---|---|---|
| Ray dashboard or job API reachable | Critical | Port 8265, or a Ray fingerprint. The job API runs code without authentication |
| Ollama API reachable without authentication | High | Port 11434, or an Ollama fingerprint |
| Jupyter notebook server reachable | High | A Jupyter / IPython fingerprint |
| MLflow tracking server reachable | High | An MLflow fingerprint |
| LLM inference APIs on the network | Medium | vLLM, TGI, llama.cpp, LocalAI, LM Studio, LiteLLM, Triton, Open WebUI fingerprints |
| ML demo interfaces reachable | Medium | Ports 7860 and 8188, or Gradio, ComfyUI, Streamlit fingerprints |
| Vector databases reachable | Medium | Ports 6333-6334 and 19530, or Qdrant, Milvus, Chroma, Weaviate fingerprints |
| AI/ML packages with serious vulnerabilities | High, Critical with a critical or KEV-listed one | A high or critical vulnerability in an AI framework, LLM SDK, MCP library or vector store client |
| AI software inventory | Negligible | Every such package in an SBOM, with the devices that run it |

Generic web ports (8000, 8080) only count with a matching fingerprint. The package list is in [`ui/lib/ai.ts`](../ui/lib/ai.ts). The agent's nmap scan includes the AI ports above ([agents.md](agents.md)).

## Licenses (SPDX)

| Finding | Severity |
|---|---|
| Strong copyleft licenses (AGPL, GPL, SSPL, EUPL, OSL, CPAL) in use | Medium |
| More than 20% of packages without license information | Low |

## Hygiene

| Finding | Severity |
|---|---|
| Domain computers without an agent | Low |
| Devices that stopped reporting (7+ days) | Low |

## Adding a rule

Add a function that takes the `Dataset` and the language and returns `Finding[]`, and call it from `computeFindings`. If it needs data the dataset does not load yet, add a query to `Q` in [`ui/lib/dataset.ts`](../ui/lib/dataset.ts) and derive the same field from the demo graph in `loadMock`, so the rule also works in demo mode.

The title, summary and remediation steps go in [`ui/lib/i18n/findings.en.ts`](../ui/lib/i18n/findings.en.ts) and [`findings.tr.ts`](../ui/lib/i18n/findings.tr.ts), not in the rule. The type check fails until both languages have them.
