# How Itopsy compares

Itopsy covers ground that is usually split across several tools: network discovery, Active Directory attack paths, software inventory and vulnerability management, plus a layer of exposure management on top. This page explains where it overlaps with well-known tools, where it differs, and when another tool is the better choice. Many teams run Itopsy next to some of these tools, not instead of them.

The descriptions of other products are general and based on their public documentation as of December 2026. Check each vendor's current documentation before deciding.

## In short

Itopsy's position rests on three things that are rarely found together:

1. **Network, identity and software in one graph.** The AD computer, the host a scan found and the software inventory of the same machine are [linked](correlation.md) into one machine. Findings can then follow a path across layers, for example *a Domain Admin is logged on to a server that runs a package with an exploited vulnerability*.
2. **Fully on-premises, air-gap capable.** No SaaS, telemetry or license server. Scanner downloads can be replaced by uploads ([air-gapped.md](air-gapped.md)).
3. **AI on your own hardware.** The assistant runs a local model in Ollama, and the [MCP server](mcp.md) lets your own agents query the graph. Graph data does not leave your network.

## By category

### AD attack-path tools (e.g. BloodHound Community Edition)

BloodHound defined how AD attack paths are collected and analysed, and Itopsy reads the same collector output (SharpHound, RustHound-CE) in the BloodHound CE schema ([data-model.md](data-model.md#identity-active-directory)). BloodHound goes deeper on identity: Entra ID, a large library of edges and queries, and, through OpenGraph, attack paths in other systems.

Itopsy adds what sits outside the directory: which machines the AD computers really are on the network, what they expose, and what software and vulnerabilities they run. Its identity analyses are a smaller, fixed set, plus a [path finder](findings.md#identity-active-directory). It imports [OpenGraph](imports.md#opengraph) payloads too, so the same collectors can feed both tools, but its analyses don't traverse OpenGraph edges yet.

**Choose BloodHound** for in-depth AD and Entra ID attack-path work. **Choose Itopsy** to connect AD paths to network exposure and vulnerable software, or as one tool where you would otherwise run several.

### Asset discovery (e.g. runZero)

Asset discovery products specialise in finding and fingerprinting every device on a network, often without credentials, and keep a detailed inventory with integrations into many other systems. Their fingerprinting and coverage of network types (OT, IoT, cloud) go well beyond Itopsy's nmap-based discovery.

Itopsy uses nmap for discovery, and SBOMs and AD for depth. It aims at the attack paths between assets rather than at a complete asset inventory.

**Choose an asset discovery product** when knowing every device, including unmanaged and OT devices, is the goal. **Choose Itopsy** when the question is how the assets you know can be attacked.

### Cloud and SaaS asset graphs (e.g. Cartography)

Cartography is an open-source tool that maps cloud and SaaS resources (AWS, GCP, Azure, Okta, GitHub and others) into a graph database. It is the natural choice for cloud-first organisations.

Itopsy is on-premises first: hosts, Active Directory and the software on machines. Built-in, read-only [connectors](connectors.md) add AWS, Azure, Google Cloud and Entra ID, and link cloud instances to scanned hosts and agents. They cover fewer resource types than Cartography: mainly identities and roles, instances, network rules and storage. Okta, GitHub and other SaaS data comes in through [OpenGraph](imports.md#opengraph) imports.

**Choose Cartography** for a broad inventory of cloud and SaaS resources. **Choose Itopsy** for on-premises networks and AD, and for attack paths that continue from there into the cloud, especially where internet access is restricted.

### SBOM and dependency platforms (e.g. OWASP Dependency-Track)

Dependency-Track manages SBOMs per project and version, tracks vulnerabilities and policy violations across a software portfolio, and supports VEX. It is built for software producers and their build pipelines.

Itopsy takes SBOMs (Syft, CycloneDX, SPDX) and Grype reports per machine and places them in the network and identity graph, so a vulnerable package is tied to the hosts that run it and the people who log on to them. It also imports [VEX](imports.md#vex) statements. It has no project and version portfolio, no policy engine and no CI integration.

**Choose Dependency-Track** to manage the components of the software you build. **Choose Itopsy** to see where vulnerable software runs and how it can be reached.

### Commercial exposure management (e.g. Tenable One, XM Cyber, Microsoft Security Exposure Management)

These platforms combine many data sources (their own scanners, EDR, cloud, identity) into attack-path analysis and risk prioritisation, with broad integrations, mature reporting and vendor support. They are usually delivered from the cloud or depend on the vendor's ecosystem, and are licensed commercially.

Itopsy follows the same idea (attack paths across layers, prioritised findings, ticketing with fix verification, change tracking) at a smaller scale. In exchange, it is open source (AGPL / Apache-2.0), self-hosted and works offline.

**Choose a commercial platform** for enterprise coverage, supported integrations and vendor support. **Choose Itopsy** where data must stay on-premises or offline, or where a self-hosted open-source tool fits better.

## Capabilities at a glance

| Capability | Itopsy |
|---|---|
| Network discovery | nmap: services, OS, SMB signing, AI services ([agents.md](agents.md)) |
| Active Directory | SharpHound / RustHound-CE output, BloodHound CE schema, built-in analyses and a path finder |
| Software and vulnerabilities | Syft SBOMs, Grype, CISA KEV, EPSS, VEX import |
| Other sources | BloodHound OpenGraph import: generic nodes and edges from GitHub, Okta and other collectors, linked to AD ([imports.md](imports.md#opengraph)) |
| Cross-layer correlation | AD computer ↔ scanned host ↔ agent device ([correlation.md](correlation.md)) |
| Findings | Rule-based, with remediation, in English and Turkish ([findings.md](findings.md)) |
| AI infrastructure | Exposed LLM servers, notebooks, ML platforms, vector stores; AI packages in SBOMs |
| Ticketing | Jira (Cloud, Data Center), ServiceNow, with fix verification; webhooks ([ticketing.md](ticketing.md)) |
| Change tracking and reports | Snapshot diffs, scheduled email reports ([reports.md](reports.md)) |
| AI assistant | Local model in Ollama, grounded in the graph ([assistant.md](assistant.md)) |
| Agent access | MCP server with OAuth or API tokens ([mcp.md](mcp.md)) |
| Deployment | One `compose.yml`, on-premises, air-gap capable |
| Cloud and SaaS (AWS, Azure, GCP, Okta, GitHub) | AWS, Azure and GCP built in (IAM, RBAC and IAM policies; instances and VMs; security groups, NSGs and firewall rules; S3, storage accounts, Cloud Storage and key vaults; misconfiguration findings; instances linked to scanned hosts and agents). Okta, GitHub and others through OpenGraph imports |
| Entra ID / Azure AD | Yes: AzureHound on the hub, an agent or as an import; synced-account and privileged-role findings, AD → Entra paths |
| Credentialed vulnerability scanning | No: relies on SBOMs from agents and on imports |
| OT / IoT fingerprinting | Basic (nmap) |

## Limits to know about

- **Early release (0.x).** The data model, API and configuration may still change.
- **Rule-based findings.** The rules are readable and testable, but fewer than in commercial products. Adding one is a TypeScript function ([findings.md](findings.md#adding-a-rule)).
- **Agents for software depth.** Without an agent or an SBOM import, a machine has network and AD data but no software inventory.
- **Active scanning.** The nmap collector is visible on the network: get approval before running it ([security.md](security.md)).
