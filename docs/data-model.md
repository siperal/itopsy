# Data model

Everything Itopsy knows is in one Memgraph graph. This page lists the node labels and relationships each source writes, with queries you can run in Memgraph Lab (`podman-compose --profile tools up -d`, then <http://127.0.0.1:3001>).

## Machines

| Label      | Written by                      | Key        | Notable properties                                                                              |
| ---------- | ------------------------------- | ---------- | ----------------------------------------------------------------------------------------------- |
| `Device`   | Agent `host.json`, SBOM imports | `id`       | `hostname`, `os`, `platform`, `kernel`, `ram`, `interfaces`, `ips`, `username`, `last_ingest`   |
| `Host`     | nmap                            | `id`       | `hostname`, `hostnames`, `os_name`, `os_accuracy`, `device_type`, `smb_signing` (`required`, `enabled` or `disabled`), `uptime_seconds`, `last_seen` |
| `Computer` | Active Directory                | `objectid` | `name`, `operatingsystem`, `enabled`, `unconstraineddelegation`, `haslaps`                      |

They are linked by correlation: `(:Computer)-[:SAME_AS]->(:Device|Host)` and `(:Host)-[:ASSIGNED_TO]->(:Device)`. See [correlation.md](correlation.md).

## Network (nmap)

```
(:Host)-[:HAS_IP]->(:IPAddress)-[:IN_SUBNET]->(:Subnet)
(:Host)-[:HAS_MAC]->(:MACAddress)
(:Host)-[:EXPOSES]->(:Service)-[:RUNS]->(:Software)
(:Host)-[:RUNS_OS]->(:OperatingSystem)
(:IPAddress)-[:NEXT_HOP]->(:IPAddress)          traceroute
(:Host)-[:ASSIGNED_TO]->(:Device)               the agent's own machine; its loopback scan is one Host per device
```

An IP address belongs to exactly one host: when a new scan sees it on another host (identified by MAC), the address moves. Services that disappear from a re-scan of the same port range are removed. Fingerprints (product, version) are only overwritten by a probed (`-sV`) observation.

## Software (Syft, Grype)

```
(:Device)-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(:Component)
(:Component)-[:DEPENDS_ON]->(:Component)
(:Component)-[:HAS_VULNERABILITY {fixed_in, fix_state, device_id, vex_status, vex_justification, vex_detail, vex_source}]->(:Vulnerability)
(:VexStatement {vuln, product, status, justification, detail, source, timestamp})
(:Device)-[:HAS_SPDX]->(:SPDXDocument)
(:SPDXElement)-[:<SPDX relationship type>]->(:SPDXElement)      Package, File, ...
```

`Component` nodes are keyed by package URL (`purl`) and shared between devices, so _"where does `log4j-core 2.14.1` run?"_ is one hop away. `Vulnerability` carries `severity`, `cvss`, `epss`, `kev` (listed in CISA's Known Exploited Vulnerabilities), `urls` and `aliases` (related ids, such as the CVE of a GHSA advisory). When a device uploads a new Grype report, vulnerability links it no longer reports are removed.

SPDX `Package` nodes have no vulnerability links of their own. The Compliance page shows the ones of the `Component` with the same package URL.

`VexStatement` nodes hold imported [VEX](imports.md#vex) statements. On every ingestion, each statement is copied onto the matching `HAS_VULNERABILITY` links (`vex_status` and the rest), by vulnerability id or alias and by package URL without qualifiers; a statement without a version covers every version.

## Identity (Active Directory)

AD data follows the BloodHound Community Edition schema, so most BloodHound CE Cypher queries work unchanged. Every object has the `Base` label plus its type: `User`, `Computer`, `Group`, `Domain`, `OU`, `GPO`, `Container`, `EnterpriseCA`, `RootCA`, `AIACA`, `NTAuthStore`, `CertTemplate`. Objects are keyed by `objectid` (SID or GUID).

Relationships include `MemberOf`, `Contains`, `GPLink`, `HasSession`, `AdminTo`, `CanRDP`, `CanPSRemote`, `ExecuteDCOM`, `AllowedToDelegate`, `AllowedToAct`, `HasSIDHistory`, `SQLAdmin`, `DumpSMSAPassword`, `TrustedBy`, every ACE right (`GenericAll`, `WriteDacl`, `Owns`, `ForceChangePassword`, …) and a derived `DCSync` edge for principals holding both replication rights.

Objects referenced but not exported (foreign SIDs, well-known principals) are stub nodes with `stub: true`.

## Entra ID (AzureHound)

Entra objects carry the `AZBase` label plus their type, keyed by `objectid` (the object id, uppercased): `AZTenant`, `AZUser`, `AZGroup`, `AZDevice`, `AZApp`, `AZServicePrincipal`, `AZRole`. Names follow BloodHound: users by their UPN, groups, applications, service principals and roles as `NAME@TENANT`. A role's `objectid` is `<role definition id>@<tenant id>`, since built-in roles have the same id in every tenant.

| Relationship | Meaning |
|---|---|
| `(:AZTenant)-[:AZContains]->(x)` | Every object of the tenant |
| `(x)-[:AZMemberOf]->(:AZGroup)` | Group membership |
| `(x)-[:AZOwns]->(y)` | Owner of a group, device, application or service principal |
| `(x)-[:AZHasRole {directoryscopeid}]->(:AZRole)` | Directory role assignment; scope `/` is the whole tenant |
| `(:AZApp)-[:AZRunsAs]->(:AZServicePrincipal)` | The application's service principal in this tenant |
| `(:User)-[:SyncedToEntraUser]->(:AZUser)`, `(:AZUser)-[:SyncedToADUser]->(:User)` | The Entra user synced from an AD user ([correlation](correlation.md#entra-id)) |
| `(:Computer)-[:ENTRA_DEVICE]->(:AZDevice)` | The hybrid-joined device of an AD computer |

Useful properties: `AZUser.usertype` (`Member`, `Guest`), `enabled`, `onpremisessecurityidentifier`; `AZGroup.isassignabletorole`; `AZDevice.trusttype` (`ServerAd` = hybrid joined); `AZRole.templateid`, `isbuiltin`. Every node and edge carries `seen_at`.

```cypher
// Who holds Global Administrator, directly or through groups
MATCH (p)-[:AZMemberOf*0..3]->(x)-[:AZHasRole]->(r:AZRole {templateid: '62E90394-69F5-4237-9190-012177145E10'})
RETURN DISTINCT p.name, labels(p)
```

## AWS

Every AWS node has the `AWSBase` label plus its type, keyed by `objectid` (the ARN; the account id for accounts), with `name` and `accountid`. IAM principals are named `NAME@ACCOUNT`, upper case.

| Label | Notable properties |
|---|---|
| `AWSAccount` | `alias`, `root_mfa`, `root_access_keys`, `pwpolicy_present`, `pwpolicy_minlength`; `external: true` for an account only named by a trust policy |
| `AWSVPC`, `AWSSubnet` | `id`, `region`, `cidr`, `mappublicip` |
| `AWSSecurityGroup` | `open_ports` (rules open to 0.0.0.0/0 or ::/0, e.g. `tcp/22`), `open_all` |
| `AWSInstance` (also `CloudInstance`) | `id`, `state`, `private_ips`, `public_ip`, `ips`, `imds_v1`, `platform` |
| `AWSIAMUser` | `password`, `mfa`, `password_last_used`, `key_rotated`, `key_last_used` (credential report), `admin`, `escalate`, `privileged_via` |
| `AWSIAMGroup`, `AWSIAMRole` | `admin`, `escalate`; roles also `trust_anyone`, `trust_accounts`, `trust_services`, `trust_external_id`, `service_linked` |
| `AWSIAMPolicy` | managed policies in use: `aws_managed`, `admin`, `escalate` |
| `AWSS3Bucket` | `public`, `policy_public`, `acl_public`, `block_public` |

`admin` means a policy allows every action on every resource without conditions (or `AdministratorAccess`); `escalate` means an IAM action that leads there (`iam:CreatePolicyVersion`, `iam:Attach*Policy`, `iam:Put*Policy`…; `iam:PassRole` alone is not counted). Users inherit from their groups. Deny statements and permission boundaries are not subtracted, so these flags can overstate, never miss.

| Relationship | Meaning |
|---|---|
| `(:AWSAccount)-[:AWSContains]->(x)` | Every object of the account |
| `(:AWSSubnet\|AWSSecurityGroup)-[:AWSInVPC]->(:AWSVPC)` | Network placement |
| `(:AWSInstance)-[:AWSInSubnet]->(:AWSSubnet)`, `-[:AWSHasSecurityGroup]->(:AWSSecurityGroup)` | Instance network |
| `(:AWSInstance)-[:AWSInstanceRole]->(:AWSIAMRole)` | The role of its instance profile: whoever controls the instance gets its credentials |
| `(:AWSIAMUser)-[:AWSMemberOf]->(:AWSIAMGroup)` | Group membership |
| `(principal)-[:AWSAttachedPolicy]->(:AWSIAMPolicy)` | Attached managed policy |
| `(principal or account)-[:AWSCanAssume]->(:AWSIAMRole)` | Allowed by the role's trust policy; an account node stands for "any principal of that account its own policies allow" |
| `(:Host\|Device)-[:CLOUD_INSTANCE]->(:CloudInstance)` | Correlation ([correlation.md](correlation.md#cloud-instances)) |

```cypher
// Internet-facing instances whose role is an administrator
MATCH (i:AWSInstance)-[:AWSInstanceRole]->(r:AWSIAMRole {admin: true})
WHERE i.public_ip <> '' RETURN i.name, i.public_ip, r.name
```

## Azure resources

Azure resources share the `AZBase` label and BloodHound CE names with the Entra ID objects, keyed by `objectid`: the ARM resource id in upper case (`/SUBSCRIPTIONS/<id>/RESOURCEGROUPS/<name>/…`). Every node has `name`, `tenantid` and, below the tenant, `subscriptionid`.

| Label | Notable properties |
|---|---|
| `AZSubscription` | `state` |
| `AZResourceGroup` | `location` |
| `AZVM` (also `CloudInstance`) | `state` (`running`, `deallocated`…), `size`, `os`, `private_ips`, `public_ips`, `ips`, `open_ports` (what reaches the public addresses through the NSGs: `tcp/22`, `all`), `internet_exposed` |
| `AZNetworkSecurityGroup` | `open_ports` (what its inbound rules let in from the internet) |
| `AZVirtualNetwork`, `AZSubnet` | `address_space`; `prefix` |
| `AZStorageAccount` | `blob_public_access`, `public_network`, `default_action`, `https_only`, `min_tls`, `shared_key` |
| `AZKeyVault` | `rbac`, `soft_delete`, `purge_protection`, `public_network`, `default_action` |
| `AZManagementGroup` | a role assignment scope above subscriptions |

A principal of a role assignment that Entra ID collection has not written yet is created with `rm_stub: true` and its object id as name.

| Relationship | Meaning |
|---|---|
| `(:AZTenant)-[:AZContains]->(:AZSubscription)-[:AZContains]->(:AZResourceGroup)-[:AZContains]->(resource)` | Containment |
| `(principal)-[:AZOwner\|AZContributor\|AZUserAccessAdministrator\|AZVMContributor\|AZKeyVaultContributor\|AZVMAdminLogin\|AZRBACRole]->(scope)` | A role assignment on a subscription, resource group, resource, management group or the tenant root; properties `role`, `roleid`, `custom`. Custom roles that allow every action count as `AZOwner` (or `AZContributor` when they exclude `Microsoft.Authorization`) |
| `(:AZVM)-[:AZManagedIdentity]->(:AZServicePrincipal)` | The VM's system- or user-assigned identity: code on the VM can act as it |
| `(:AZVM\|AZSubnet)-[:AZHasNetworkSecurityGroup]->(:AZNetworkSecurityGroup)` | NSG of the VM's network interface, or of a subnet |
| `(:AZVM)-[:AZInSubnet]->(:AZSubnet)-[:AZInVirtualNetwork]->(:AZVirtualNetwork)` | Network placement |

```cypher
// VMs reachable from the internet whose identity controls a subscription
MATCH (v:AZVM {internet_exposed: true})-[:AZManagedIdentity]->(sp)-[:AZOwner|AZContributor]->(s:AZSubscription)
RETURN v.name, v.open_ports, s.name
```

## GCP

Every GCP node has the `GCPBase` label plus its type, keyed by `objectid`, with `name`; nodes inside a project also carry `projectid`.

| Label | `objectid` | Notable properties |
|---|---|---|
| `GCPOrganization` | `organizations/<number>` | `domain` |
| `GCPFolder` | `folders/<number>` | `parent` |
| `GCPProject` | `projects/<project id>` | `number`, `state`, `parent` |
| `GCPInstance` (also `CloudInstance`) | `projects/<p>/zones/<z>/instances/<name>` | `state`, `private_ips`, `public_ips`, `ips`, `open_ports`, `internet_exposed`, `service_accounts`, `cloud_platform`, `identity_privileged`, `default_sa`, `os_login`, `serial_port` |
| `GCPFirewall` | `projects/<p>/global/firewalls/<name>` | `network`, `direction`, `priority`, `allowed`, `denied`, `source_ranges`, `target_tags`, `from_internet` |
| `GCPServiceAccount` | `serviceAccount:<email>` | `privileged`, `privileged_via`, `user_keys`, `key_created`, `default`, `disabled` |
| `GCPBucket` | `buckets/<name>` | `public` (null when its policy could not be read), `public_roles`, `pap_enforced`, `uniform` |
| `GCPUser`, `GCPGroup`, `GCPDomain`, `GCPPublic`, `GCPPrincipal` | the IAM member, e.g. `user:a@example.com`, `allUsers` | `domain` (users and groups), `stub: true` |

| Relationship | Meaning |
|---|---|
| `(:GCPOrganization\|GCPFolder)-[:GCPContains]->(:GCPFolder\|GCPProject)-[:GCPContains]->(resource)` | Hierarchy |
| `(member)-[:GCPOwner\|GCPEditor\|GCPIAMAdmin\|GCPCanImpersonate\|GCPRole]->(holder)` | An IAM binding on an organization, folder, project or service account; properties `role`, `conditional`. A binding applies to everything below its holder |
| `(:GCPInstance)-[:GCPRunsAs]->(:GCPServiceAccount)` | The instance's service account; `cloud_platform` when its scopes allow every API |
| `(:GCPFirewall)-[:GCPAppliesTo]->(:GCPInstance)` | The rule's network, target tags or target service accounts match the instance |

```cypher
// Internet-facing instances running as an Editor or Owner
MATCH (i:GCPInstance {internet_exposed: true})-[:GCPRunsAs {cloud_platform: true}]->(sa:GCPServiceAccount {privileged: true})
RETURN i.name, i.open_ports, sa.name, sa.privileged_via
```

## OpenGraph imports

```
(:OpenGraph:<kind>…:<source_kind> {og_id, og_kinds, og_source, lastseen, <payload properties>})
(start)-[:<edge kind> {og_source, lastseen, <payload properties>}]->(end)
```

Edges may end at Active Directory objects (`Base`). See [imports.md](imports.md#opengraph). For example, GitHub users mapped to AD users:

```cypher
MATCH (g:GH_User)-[r]->(u:User) RETURN g.login, type(r), u.name
```

## Example queries

Machines where a Domain Admin is logged on, with their critical vulnerabilities:

```cypher
MATCH (g:Group) WHERE g.objectid ENDS WITH '-512'
MATCH (c:Computer)-[:HasSession]->(u:User)-[:MemberOf*1..]->(g)
MATCH (c)-[:SAME_AS]->(d:Device)-[:HAS_ROOT]->()-[:CONTAINS]->(comp)-[:HAS_VULNERABILITY]->(v)
WHERE v.severity IN ['Critical', 'High'] OR v.kev
RETURN c.name, u.name, collect(DISTINCT v.id) AS vulns;
```

Services exposed by domain controllers:

```cypher
MATCH (c:Computer)-[:MemberOf*1..2]->(g:Group) WHERE g.objectid ENDS WITH '-516'
MATCH (c)-[:SAME_AS]->(h:Host)-[:EXPOSES]->(s:Service)
RETURN c.name, s.port, s.name, s.product, s.version ORDER BY c.name, s.port;
```

Every device that runs a given library, directly or transitively:

```cypher
MATCH (d:Device)-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(:Component)-[:DEPENDS_ON*0..]->(c:Component)
WHERE c.name = 'openssl'
RETURN DISTINCT d.id, c.version;
```

AD computers no agent reports on:

```cypher
MATCH (c:Computer {enabled: true})
WHERE NOT (c)-[:SAME_AS]->(:Device)
RETURN c.name ORDER BY c.name;
```
