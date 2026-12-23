# Correlation

Each source describes machines in its own terms:

| Node | Source | Identified by |
|---|---|---|
| `Computer` | Active Directory (RustHound-CE, SharpHound) | SID; name such as `SQL01.LAB.LOCAL` |
| `Host` | nmap | Internal id; IP and MAC addresses; reverse-DNS names |
| `Device` | Agent (`host.json`), or the device name of an SBOM import | Hostname; interface addresses |

Correlation links them, so a question can start in one layer and end in another: from a Domain Admin session (identity) to the machine's open ports (network) and vulnerable libraries (software).

## Links

| Relationship | Meaning | Matched by |
|---|---|---|
| `(:Computer)-[:SAME_AS]->(:Device)` | The AD computer is the machine an agent runs on | DNS name |
| `(:Computer)-[:SAME_AS]->(:Host)` | The AD computer is a host nmap found | DNS name (nmap's reverse DNS) |
| `(:Host)-[:ASSIGNED_TO]->(:Device)` | The scanned host is a machine an agent runs on | IP address |

Each link has a `method` property: `fqdn`, `hostname` or `ip`.

### Entra ID

When [AzureHound](connectors.md) data is present, two more links are made:

| Relationship | Meaning | Matched by |
|---|---|---|
| `(:User)-[:SyncedToEntraUser]->(:AZUser)` and back `SyncedToADUser` | The Entra user was synced from this AD user (Entra Connect / Cloud Sync) | The Entra user's `onPremisesSecurityIdentifier` equals the AD user's SID: exact, no guessing |
| `(:Computer)-[:ENTRA_DEVICE {method: 'hostname'}]->(:AZDevice)` | The hybrid-joined device of this AD computer | Device name equals the computer's short name, only for hybrid-joined devices (`trusttype` `ServerAd`), and only when exactly one AD computer has that short name |

The job result counts them as `entra-user=` and `entra-device=`.

### Cloud instances

When cloud data is present ([AWS](connectors.md#aws), [Azure](connectors.md#azure), [GCP](connectors.md#gcp)), EC2 instances, Azure VMs and GCP instances all carry the `CloudInstance` label:

| Relationship | Matched by |
|---|---|
| `(:Host)-[:CLOUD_INSTANCE {method: 'ip'}]->(:CloudInstance)` | The host's address is a private or public address of the instance |
| `(:Device)-[:CLOUD_INSTANCE {method: 'ip'}]->(:CloudInstance)` | The agent reports a private address of the instance |

Only running instances and VMs count. Private ranges repeat across VPCs, virtual networks, accounts, subscriptions and projects, so an address counts only when exactly one running instance has it and, for devices, exactly one device reports it. The job result counts them as `cloud-host=` and `cloud-device=`.

## Rules

Correlation is deliberately conservative. A missing link only hides a cross-layer finding, but a wrong link creates false ones. Names are compared case-insensitively, without a trailing dot.

1. **Same FQDN → link** (`fqdn`). `SQL01.LAB.LOCAL` (AD) and `sql01.lab.local` (reverse DNS) are the same machine.
2. **Different FQDNs → never link**, even if the short names agree. `web01.lab.local` is not `web01.dmz.example.com`.
3. **Only a short name on one side → link if unambiguous** (`hostname`). A Windows agent reports its NetBIOS name `WS01`; it links to `WS01.LAB.LOCAL` only if:
   - exactly one AD computer has the short name `ws01` (two domains with a `WS01` each make it ambiguous), and
   - for devices, exactly one device has that short name.
   
   A machine with two network interfaces is two `Host` nodes with the same name, so uniqueness is not required among hosts.
4. **IP addresses link a host to a device** (`ip`) only when **exactly one device** reports that address. Container bridges such as `172.17.0.1` exist on many machines at once and are ignored. Loopback and link-local addresses never count.
5. Addresses are never treated as names, and AD stub objects (referenced but not exported) are skipped.

## When it runs

After every ingestion job, over the **whole graph**: whichever source arrives second (the AD export, the scan or the agent upload) completes the link. Every run replaces the links it made before, so a link whose evidence disappears (a renamed machine, a moved address) is removed. Links written by the collectors themselves (an agent's own loopback scan) are kept.

The job list shows the counts of each run, for example `computer-device=12 computer-host=40 host-device=9`.

## Making links work

- Let nmap resolve names: do not pass `-n`, and scan from a machine that uses the domain's DNS servers.
- Keep agent hostnames equal to the AD computer names (the default on domain-joined machines).
- For SBOM imports, use the machine's hostname as the device name.

## What uses the links

- The **Infrastructure** view shows AD computers next to the hosts and devices they were linked to; the **Identity** view shows the hosts and devices next to the computers.
- **Attack path** findings combine layers, for example *Domain Admin sessions on machines with exploitable vulnerabilities* ([findings.md](findings.md)).
- The **assistant** receives the links as context.

The implementation and its tests are in [`collector/internal/correlate`](../collector/internal/correlate).
