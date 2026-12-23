# Cloud connectors

Connectors collect from cloud services instead of from machines. Each one can run in three places; pick per deployment:

- **On the hub, on a schedule**: settings and credentials live in the hub, and the hub runs the collector. Needs internet access from the hub.
- **On an agent**: the agent runs the collector in its round and uploads the output with its bundle ([agents.md](agents.md#azurehound), [AWS](agents.md#aws), [Azure](agents.md#azure), [GCP](agents.md#gcp)). Useful when only some machines may reach the internet.
- **As an import**: run the collector anywhere and upload its output ([Entra ID](imports.md#entra-id-azurehound), [AWS](imports.md#aws), [Azure](imports.md#azure), [GCP](imports.md#gcp)). This is the way for air-gapped networks.

All three end in the same ingestion job, so the data and the findings are the same.

| Connector | Collector | What it brings |
|---|---|---|
| AWS | Built in (AWS SDK for Go), read-only | IAM users, groups, roles and policies, the credential report, EC2 instances, security groups, VPCs and subnets, S3 buckets |
| Azure | Built in (Resource Manager REST API), read-only | Subscriptions, resource groups, VMs and their managed identities, network interfaces, public IPs, network security groups, virtual networks, storage accounts, key vaults, RBAC role definitions and assignments |
| GCP | Built in (Google Cloud REST APIs), read-only | The organization, folders and projects with their IAM policies, service accounts with their keys and policies, Compute Engine instances, VPC firewall rules, Cloud Storage buckets |
| Entra ID | [AzureHound](https://github.com/SpecterOps/AzureHound) (`list az-ad`) | Users, groups, devices, applications, service principals, directory roles and role assignments |

## AWS

### 1. An identity for Itopsy

Itopsy only reads. Attach AWS's managed **`SecurityAudit`** policy (or `ReadOnlyAccess`) to the identity it uses. It calls:

| Service | Calls |
|---|---|
| STS | `GetCallerIdentity` (and `AssumeRole` when a role is set) |
| IAM | `GetAccountAuthorizationDetails`, `GenerateCredentialReport`, `GetCredentialReport`, `GetAccountSummary`, `GetAccountPasswordPolicy`, `ListAccountAliases` |
| EC2 | `DescribeRegions`, `DescribeVpcs`, `DescribeSubnets`, `DescribeSecurityGroups`, `DescribeInstances` |
| S3 | `ListAllMyBuckets`, `GetBucketPublicAccessBlock`, `GetBucketPolicyStatus`, `GetBucketAcl` |

Two common setups:

- **One account:** an IAM user with `SecurityAudit` and an access key; or, when the hub or agent runs on EC2/ECS in that account, its instance or task role.
- **Several accounts:** in each target account, a role (e.g. `itopsy-audit`) with `SecurityAudit` whose trust policy allows Itopsy's identity, ideally with an `sts:ExternalId` condition. Itopsy signs in and assumes the role. Configure one connector run per account (today the hub has one AWS connector; use agents or imports for more accounts).

A call that is denied, or a region that is disabled, is recorded and skipped; the rest of the account is still collected. The job result shows `collect-errors=` and the agent log names them.

### 2. Run it on the hub

On **Integrations → Cloud connectors → AWS**:

1. Either enter an **access key id** and **secret access key** (stored encrypted; needs `ITOPSY_SECRETS_KEY`), or tick **Use the hub's own AWS credentials**: the hub's environment (`AWS_*`), shared config, or its instance or task role.
2. Optionally a **role to assume** and its **external id**.
3. **Regions**: a comma-separated list, or empty for every region enabled in the account.
4. Choose an interval, enable, save. **Check setup** validates the settings without calling AWS; **Run now** collects. The run appears as a `connector` job.

The connector runs inside the hub process: there is no tool to install. The hub needs HTTPS access to the AWS APIs (`HTTPS_PROXY` is honoured).

### 3. Or on an agent

Add `aws` to `collect` and fill the `aws` section of `collector.yaml` (regions, profile, role ARN, external id). The agent uses the standard AWS credential chain, so on an EC2 instance its role is enough. The snapshot goes to `intel/aws/<account>.json` and is uploaded with the bundle. In an air-gapped network, run `itopsy-collector` with `collect: aws` and no hub on a machine that can reach AWS, and import the snapshot ([imports.md](imports.md#aws)).

### What you get

- Typed nodes for the account, VPCs, subnets, security groups, instances, IAM principals and policies, and buckets ([data-model.md](data-model.md#aws)). Each run replaces the account's objects, except in parts that could not be read.
- EC2 instances linked to the hosts nmap found and the machines agents run on, by IP address ([correlation.md](correlation.md#cloud-instances)).
- Findings in the **Cloud** category: root without MFA or with access keys, console users without MFA, old and unused access keys, IAM users with administrator rights or a way to them, roles anyone or other accounts can assume, admin and database ports open to the internet, IMDSv1, public buckets, a weak password policy; and, across layers, internet-facing instances whose software has serious vulnerabilities ([findings.md](findings.md#cloud-aws)).
- The path finder follows `AWSMemberOf`, `AWSCanAssume` and `AWSInstanceRole`: from an IAM user to the roles it can reach, and from an instance to its role.

## Azure

Azure resources and Entra ID are two connectors: Azure reads the subscriptions through Resource Manager, and Entra ID reads the directory through AzureHound. Run both: role assignments then point to named users, groups and service principals, and synced accounts link back to Active Directory. Without Entra ID data, the principals of role assignments appear as object ids (`rm_stub`), and the Entra ingestion fills them in later.

### 1. An identity for Itopsy

Itopsy only reads. Give the identity it uses the built-in **`Reader`** role on each subscription to collect, or once on a management group (or the tenant root group) above them. Reader covers every call:

| Resource provider | Lists |
|---|---|
| Resource Manager | subscriptions, resource groups |
| `Microsoft.Compute` | virtual machines, with their power state |
| `Microsoft.Network` | network interfaces, public IP addresses, network security groups, virtual networks |
| `Microsoft.Storage` | storage accounts |
| `Microsoft.KeyVault` | key vaults (their settings, not their secrets) |
| `Microsoft.Authorization` | role definitions and role assignments |

The identity is either:

- **An app registration** with a client secret: in the Entra admin center, **App registrations → New registration**, then **Certificates & secrets**. It needs no Microsoft Graph permission. The app of the Entra ID connector can be reused.
- **A managed identity**, when the hub or the agent runs on an Azure VM: enable the VM's system-assigned identity and give it Reader. No secret to store or rotate.

A call that is denied is recorded and skipped; the rest of the subscription is still collected. The job result shows `collect-errors=`.

### 2. Run it on the hub

On **Integrations → Cloud connectors → Azure**:

1. Either enter the **directory (tenant) id**, the **application (client) id** and the **client secret** (stored encrypted; needs `ITOPSY_SECRETS_KEY`), or tick **Use the managed identity of the Azure VM the hub runs on**.
2. **Subscription ids**: a comma-separated list, or empty for every subscription the identity can read in its tenant.
3. Choose an interval, enable, save. **Check setup** validates the settings without calling Azure; **Run now** collects. The run appears as a `connector` job.

The connector runs inside the hub process: there is no tool to install. The hub needs HTTPS access to `login.microsoftonline.com` and `management.azure.com` (`HTTPS_PROXY` is honoured); a managed identity also needs the VM's metadata endpoint.

### 3. Or on an agent

Add `azure` to `collect` and fill the `azure` section of `collector.yaml` ([agents.md](agents.md#azure)). The snapshot goes to `intel/azurerm/<tenant>.json` and is uploaded with the bundle. In an air-gapped network, run `itopsy-collector` with `collect: azure` and no hub on a machine that can reach Azure, and import the snapshot ([imports.md](imports.md#azure)).

### What you get

- Typed nodes for subscriptions, resource groups, VMs, network security groups, virtual networks and subnets, storage accounts and key vaults, next to the Entra ID objects ([data-model.md](data-model.md#azure-resources)). Each run replaces the subscriptions' objects, except in parts that could not be read.
- For each VM, the ports that reach its public addresses through its NIC's and subnet's network security groups (`open_ports`), with Azure's rule priorities and default rules.
- VMs linked to the hosts nmap found and the machines agents run on, by IP address ([correlation.md](correlation.md#cloud-instances)).
- Findings in the **Cloud** category: VMs whose managed identity can control resources, service principals and guests with control over subscriptions, synced on-premises accounts as subscription owners, too many owners, admin and database ports open to the internet, anonymous blob access, storage accounts and key vaults open to every network, weak storage transport, key vaults without purge protection; and, across layers, internet-facing VMs whose software has serious vulnerabilities ([findings.md](findings.md#cloud-azure)).
- The path finder follows the RBAC relationships (`AZOwner`, `AZContributor`, `AZUserAccessAdministrator`…) and `AZManagedIdentity`: from an AD account, through its synced Entra user, to the subscriptions it controls; and from a VM to what its identity can change.

## GCP

### 1. A service account for Itopsy

Itopsy only reads, with the `cloud-platform.read-only` OAuth scope. Create a service account (in any project, e.g. a security tooling project) and grant it, on the **organization** (or on each project to collect):

- **`roles/viewer`** (Viewer): projects, folders, instances, firewall rules, buckets, service accounts and their keys;
- **`roles/iam.securityReviewer`** (Security Reviewer): the IAM policies of the organization, folders, projects, service accounts and buckets.

It calls:

| API | Calls |
|---|---|
| Cloud Resource Manager v3 | `projects.search` (or `projects.get` for listed projects), `folders.get`, `organizations.get`, `getIamPolicy` on each |
| IAM v1 | `serviceAccounts.list`, `serviceAccounts.keys.list` (user-managed keys), `serviceAccounts.getIamPolicy` |
| Compute Engine v1 | `instances.aggregatedList`, `firewalls.list` |
| Cloud Storage v1 | `buckets.list`, `buckets.getIamPolicy` |

The Cloud Resource Manager and IAM APIs must be enabled in the service account's own project. In a project where the Compute Engine or Cloud Storage API is not enabled there is nothing of that kind, which is not an error. Other denied calls are recorded and skipped; the job result shows `collect-errors=`.

The identity is either:

- **A JSON key** of the service account. Itopsy uses it only to sign a token request to Google's token endpoint; the `token_uri` written in the key file is ignored.
- **The attached service account**, when the hub or the agent runs on a GCE VM (or GKE, Cloud Run): no key to store or rotate. Give the VM the `cloud-platform` scope, or at least `cloud-platform.read-only`.

### 2. Run it on the hub

On **Integrations → Cloud connectors → Google Cloud**:

1. Paste the **service account JSON key** (stored encrypted; needs `ITOPSY_SECRETS_KEY`), or tick **Use the service account of the GCE VM the hub runs on**.
2. **Project ids**: a comma-separated list, or empty for every project the service account can see.
3. Choose an interval, enable, save. **Check setup** checks the key and settings without calling Google; **Run now** collects. The run appears as a `connector` job.

The connector runs inside the hub process: there is no tool to install. The hub needs HTTPS access to `oauth2.googleapis.com`, `cloudresourcemanager.googleapis.com`, `iam.googleapis.com`, `compute.googleapis.com` and `storage.googleapis.com` (`HTTPS_PROXY` is honoured); the metadata server mode also needs the VM's metadata endpoint.

### 3. Or on an agent

Add `gcp` to `collect` and fill the `gcp` section of `collector.yaml` ([agents.md](agents.md#gcp)). The snapshot goes to `intel/gcp/<service account>.json` and is uploaded with the bundle. In an air-gapped network, run `itopsy-collector` with `collect: gcp` and no hub on a machine that can reach Google, and import the snapshot ([imports.md](imports.md#gcp)).

### What you get

- Typed nodes for the organization, folders, projects, instances, firewall rules, service accounts, buckets and IAM members ([data-model.md](data-model.md#gcp)). Each run replaces the projects' objects, except in parts that could not be read.
- For each instance with an external IP, the ports the VPC firewall rules let in from the internet (`open_ports`), with priorities, deny rules, target tags and target service accounts. Hierarchical firewall policies are not read yet.
- Instances linked to the hosts nmap found and the machines agents run on, by IP address ([correlation.md](correlation.md#cloud-instances)).
- Findings in the **Cloud** category: IAM roles granted to everyone, instances running as privileged service accounts, owners and editors from outside your organization, admin and database ports open to the internet, public buckets, keys of privileged service accounts, members who can act as every service account of a project, default service accounts that kept Editor, old keys, the interactive serial console; and, across layers, internet-facing instances whose software has serious vulnerabilities ([findings.md](findings.md#cloud-gcp)).
- The path finder follows `GCPOwner`, `GCPEditor`, `GCPIAMAdmin`, `GCPCanImpersonate` and `GCPRunsAs`: from a member to the projects it controls and the service accounts it can act as, and from an instance to its service account.

## Entra ID

### 1. Register an application

In the Entra admin center, under **App registrations → New registration**:

1. Name it, for example `itopsy-azurehound`. Keep it single-tenant; no redirect URI is needed.
2. Under **API permissions**, add the **Microsoft Graph** *application* permission `Directory.Read.All`, then **Grant admin consent**. `RoleManagement.Read.Directory` adds role assignments made through PIM eligibility.
3. Under **Certificates & secrets**, create a client secret, and note when it expires.

Note the **Directory (tenant) id** or the primary domain, and the **Application (client) id**.

The permission is read-only, but it reads the whole directory: protect the secret like an administrator password.

### 2. Run it on the hub

1. Install AzureHound on the hub: **Tools** page, `azurehound`, for the hub's own platform (usually `linux/amd64`). In an air-gapped network, upload the release zip there instead ([tools.md](tools.md)). Downloads are checked against the `.sha256` files the vendor publishes.
2. The hub needs `ITOPSY_SECRETS_KEY` to store the secret ([configuration.md](configuration.md)).
3. On **Integrations → Cloud connectors → Entra ID**, enter the tenant, the application id and the secret, choose an interval (default every 24 hours), enable it and save.
4. **Check setup** verifies the settings, the stored secret and the installed tool, without contacting Microsoft. **Run now** starts a collection; it appears as a `connector` job on the Agents page. The last run, the next run and the last error are shown in the form.

The hub starts AzureHound with a minimal environment: the secret in `AZUREHOUND_SECRET`, `PATH`, a temporary `HOME`, and the proxy and CA variables (`HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE`…) if the hub has them. The secret never appears on a command line, and none of the hub's own tokens reach the collector. A run is limited to two hours.

### What you get

- Entra objects in the graph, with `AZ` labels ([data-model.md](data-model.md#entra-id-azurehound)).
- Links between AD users and the Entra users synced from them, and between AD computers and their hybrid-joined devices ([correlation.md](correlation.md#entra-id)).
- Findings: privileged roles held by synced on-premises accounts, by service principals, by guests and by disabled accounts; owners of privileged applications; too many Global Administrators ([findings.md](findings.md#identity-entra-id)).
- The Identity **Path finder** follows Entra edges too: an AD user can lead through its synced Entra account and a group to a directory role. Give the role as target, e.g. `GLOBAL ADMINISTRATOR@CONTOSO.ONMICROSOFT.COM`.

Each run replaces the tenant's objects: an object or assignment missing from the new export is removed.
