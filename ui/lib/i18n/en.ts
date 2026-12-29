// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import type { AuthProblem } from "../auth/config";
import type { NodeKind } from "../graph";
import type { FindingCategory } from "../findings";
import type { IdentityInBuiltAnalysis } from "../identity";
import type { IssueLabel } from "../issue";
import type { Severity } from "../nodes/vuln";

/**
 * English messages of the UI. `Messages` is derived from this object, so
 * a message missing in another language is a type error.
 *
 * `<link>`, `<code>` and `<b>` are rendered by rich() in client.tsx.
 */

const s = (n: number, one: string, many: string) => (n === 1 ? one : many);

const severity: Record<Severity, string> = {
  Critical: "Critical",
  High: "High",
  Medium: "Medium",
  Low: "Low",
  Negligible: "Negligible",
  Unknown: "Unknown",
};

const category: Record<FindingCategory, string> = {
  "Attack path": "Attack path",
  Vulnerability: "Vulnerability",
  Exposure: "Exposure",
  Identity: "Identity",
  License: "License",
  Hygiene: "Hygiene",
  AI: "AI",
  Cloud: "Cloud",
};

const kinds: Record<NodeKind, string> = {
  device: "Device (agent)",
  host: "Host",
  ipaddr: "IP address",
  mac: "MAC address",
  subnet: "Subnet",
  os: "Operating system",
  service: "Service",
  software: "Software",
  bomroot: "Application",
  bomcomp: "Component",
  vuln: "Vulnerability",
  wuser: "User",
  wcomputer: "Computer",
  wgroup: "Group",
  wdomain: "Domain",
  wou: "OU",
  wgpo: "GPO",
  wcontainer: "Container",
  wenterpriseca: "Enterprise CA",
  wrootca: "Root CA",
  waiaca: "AIA CA",
  wntauthstore: "NTAuth store",
  wcerttemplate: "Cert template",
  file: "File",
  package: "Package",
  spdxdocument: "SPDX document",
  other: "Other",
};

/**
 * Readable names for properties whose keys are lower-case run-together words
 * (Active Directory / BloodHound, nmap, agents), which no rule can split.
 * Keys are lower case. Others are split at capitals by formatObjectKV().
 */
const props: Record<string, string> = {
  distinguishedname: "Distinguished name",
  samaccountname: "SAM account name",
  userprincipalname: "User principal name",
  serviceprincipalnames: "Service principal names",
  displayname: "Display name",
  description: "Description",
  domainsid: "Domain SID",
  objectid: "Object ID",
  objectsid: "Object SID",
  whencreated: "Created",
  lastlogon: "Last logon",
  lastlogontimestamp: "Last logon (replicated)",
  pwdlastset: "Password last set",
  pwdneverexpires: "Password never expires",
  passwordnotreqd: "Password not required",
  dontreqpreauth: "No Kerberos pre-auth",
  hasspn: "Has SPN",
  haslaps: "LAPS",
  isdc: "Domain controller",
  isaclprotected: "ACL inheritance off",
  admincount: "Admin count",
  sensitive: "Sensitive",
  trustedtoauth: "Trusted to authenticate",
  unconstraineddelegation: "Unconstrained delegation",
  allowedtodelegate: "Allowed to delegate",
  sidhistory: "SID history",
  operatingsystem: "Operating system",
  functionallevel: "Functional level",
  highvalue: "High value",
  dnshostname: "DNS host name",
  hostnames: "Host names",
  hostname: "Host name",
  osname: "OS",
  osfamily: "OS family",
  osgen: "OS generation",
  macaddress: "MAC address",
  deviceid: "Device",
  bomtimestamp: "SBOM created",
  importedat: "Imported",
  purl: "Package URL",
  cpe: "CPE",
  cvss: "CVSS",
  epss: "EPSS",
  kev: "Known exploited",
};

const weakVersion: Record<IssueLabel, string> = {
  Missing: "Missing",
  Unreleased: "Unreleased",
  Incompatible: "Incompatible",
  High: "High",
};

const analyses: Record<
  IdentityInBuiltAnalysis,
  { label: string; description: string }
> = {
  shortest_path_to_domain_admins: {
    label: "Shortest paths to Domain Admins",
    description:
      "Every enabled user's shortest attack path (membership, ACLs, sessions, admin rights) to Domain Admins.",
  },
  find_all_domain_admins: {
    label: "All Domain Admins",
    description: "Users that are direct or nested members of Domain Admins.",
  },
  users_with_dcsync: {
    label: "DCSync rights",
    description:
      "Principals that can replicate password hashes from the domain.",
  },
  kerberoastable_to_da: {
    label: "Kerberoastable → DA",
    description:
      "Service accounts whose crackable tickets lead to Domain Admins.",
  },
  domain_admin_sessions: {
    label: "DA sessions",
    description:
      "Computers where Domain Admins are logged on (credential theft targets).",
  },
  asrep_roastable: {
    label: "AS-REP roastable",
    description: "Users without Kerberos pre-authentication.",
  },
  unconstrained_delegation: {
    label: "Unconstrained delegation",
    description: "Computers and users trusted for unconstrained delegation.",
  },
  privileged_pwd_never_expires: {
    label: "Admins w/ non-expiring passwords",
    description: "Privileged (adminCount) users whose password never expires.",
  },
};

/** Status of hub jobs and their sources, by the value the hub sends. */
const status: Record<string, string> = {
  queued: "queued",
  running: "running",
  done: "done",
  failed: "failed",
  ok: "ok",
  skipped: "skipped",
  error: "error",
};

/** Suggested questions of the assistant, per page. */
const suggestions: Record<string, string[]> = {
  "/insights": [
    "What should I fix first this week?",
    "Which hosts are most exposed?",
  ],
  "/mitigations": [
    "Turn the critical findings into a 1-week plan.",
    "Which findings can be fixed by patching only?",
  ],
  "/infra": [
    "Which services are exposed without encryption?",
    "Which hosts run remote administration services?",
  ],
  "/identity": [
    "Who can reach Domain Admins and how?",
    "Which accounts are Kerberoastable?",
  ],
  "/apps": [
    "Which packages have known exploited vulnerabilities?",
    "What upgrades fix the most CVEs?",
  ],
  "/compliance": [
    "Do we ship strong copyleft licenses?",
    "Which packages have unknown licenses?",
  ],
};

/** Dataset queries that can fail, see lib/dataset.ts. */
const datasetParts = {
  devices: "devices",
  vulnerabilities: "vulnerabilities",
  services: "services",
  adUsers: "ad users",
  adComputers: "ad computers",
  domainAdmins: "domain admins",
  daSessions: "da sessions",
  dcsync: "dcsync",
  kerberoastable: "kerberoastable",
  licenses: "licenses",
  machineLinks: "machine links",
  aiComponents: "ai packages",
  aws: "aws",
  azure: "azure",
  gcp: "gcp",
  entra: "entra id",
  smbHosts: "smb signing",
};

export const en = {
  severity,
  category,
  kinds,
  props,
  weakVersion,
  analyses,
  status,

  common: {
    title: "Itopsy - Autopsy of IT",
    refresh: "Refresh",
    retry: "Retry",
    close: "Close",
    loading: "Loading…",
    unknown: "Unknown",
    more: (n: number) => `+${n} more`,
    askAi: "Ask AI",
    device: "Device",
    vulnerabilities: "Vulnerabilities",
    agentsPage: "Agents & Imports",
    loadError: "Could not load data",
    network: "Itopsy did not respond. Check your connection and try again.",
  },

  // ---------------------------------------------------------------- shell ---
  menu: {
    insights: "Insights",
    mitigations: "Mitigations",
    changes: "What changed",
    attackSurface: "Attack surface",
    infra: "Infrastructure",
    identity: "Identity",
    apps: "Applications",
    compliance: "Compliance",
    data: "Data",
    agents: "Agents & Imports",
    tools: "Tools",
    integrations: "Integrations",
    mcp: "MCP access",
  },
  sidebar: {
    demo: "<b>Demo mode</b> · sample data",
    demoTip:
      "The UI serves the sample dataset bundled with Itopsy. Set ITOPSY_DATA_SOURCE=memgraph to work on live data.",
    activeDevice: "Active device",
    layers: "LAYERS",
    risk: "RISK",
    ai: "AI",
    /** "by Siperal" under the logo. */
    by: "by <link>Siperal</link>",
    legal: "Legal",
    demoData: "Demo data",
    graphDb: "Graph DB",
    hub: "Hub",
    aiModel: "AI model",
    online: "online",
    offline: "offline",
    sevShort: { Critical: "CRIT", High: "HIGH", Medium: "MEDI", Low: "LOW" },
    sevVulns: (sev: string) => `${sev} vulnerabilities`,
    weakVersions:
      "Components with a missing or pre-release (0.x) version: harder to track for fixes, not a vulnerability in itself",
  },
  user: {
    signInOff: "Sign-in is turned off",
    account: "Account",
    admin: "Administrator",
    viewer: "Viewer (read-only)",
    signOut: "Sign out",
    signInOffLong:
      "Sign-in is turned off (ITOPSY_AUTH=off). Everyone who can reach this page has full access.",
    language: "Language",
  },

  // ---------------------------------------------------------------- graph ---
  graph: {
    layouts: {
      force: "Force",
      "hierarchical-tb": "Tree ↓",
      "hierarchical-lr": "Tree →",
      circular: "Circle",
      grid: "Grid",
    },
    summary: (nodes: string, edges: string) =>
      `${nodes} nodes · ${edges} relationships`,
    reload: "Reload from the graph database",
    search: (n: string) => `Search ${n} nodes…`,
    layout: "Layout",
    zoomIn: "Zoom in",
    zoomOut: "Zoom out",
    fit: "Fit to screen",
    isolate: "Show only the selection and its neighbours",
    isolateHint: "Select a node to isolate its neighbourhood",
    labels: {
      all: "Node labels: all",
      focus: "Node labels: focus",
      none: "Node labels: none",
    },
    edgeLabels: "Edge labels",
    freeze: "Freeze layout",
    unfreeze: "Unfreeze layout",
    exportSvg: "Export as SVG",
    relationshipsShown: (shown: string, total: string) =>
      `${shown} of ${total} relationships shown`,
    nodesShown: (shown: string, total: string) => `${shown} / ${total} nodes`,
    all: (n: number) => `All (${n})`,
    nodes: "Nodes",
    relationships: "Relationships",
    toggleKind: "Click to toggle, double-click to show only this kind",
    toggleEdge: "Click to toggle, double-click to show only this relationship",
    unnamed: "(unnamed)",
    vulnerable: "Has vulnerabilities",
    vulnerableHint: "Blinks until you select it",
    hidden: (n: string) => `${n} hidden`,
    hideIsolated: "Hide unconnected nodes",
    showAll: "Show all",
    reset: "Reset",
    allFiltered: "Everything is filtered out. Enable a type in the legend.",
  },
  panel: {
    never: "Never",
    yes: "Yes",
    no: "No",
    version: (issue: string) => `Version: ${issue}`,
    vulns: (n: number) => `${n} ${s(n, "vulnerability", "vulnerabilities")}`,
    expand: "Expand",
    mitigation: "Mitigation",
    openSbom: "Open SBOM",
    copy: "Copy",
    properties: "Properties",
    showEmpty: (n: number) => `Show ${n} empty ${s(n, "field", "fields")}`,
    hideEmpty: (n: number) => `Hide ${n} empty ${s(n, "field", "fields")}`,
    connections: (n: number) => `Connections (${n})`,
    askVuln: (name: string) =>
      `Explain ${name}: how severe is it for us and how do we fix it?`,
    askNode: (kind: string, name: string) =>
      `What is the security risk of ${kind} "${name}" and what should we do about it?`,
  },
  vuln: {
    wontFix: "Won't be fixed",
    noFix: "No fix yet",
    lessThan: (percent: string) => `less than ${percent}`,
    knownExploited: "Known exploited",
    noDescription:
      "The scanner report has no description for this one. See the advisory below.",
    kev: "Listed in CISA's Known Exploited Vulnerabilities: attackers already use it.",
    epss: (percent: string) =>
      `Estimated chance of exploitation in the next 30 days: <b>${percent}</b> (EPSS).`,
    affected: (n: number) => `Affected ${s(n, "package", "packages")}`,
    showPackage: "Show this package in the graph",
    installed: "Installed",
    fixedIn: "Fixed in",
    goToMitigation: "Go to mitigation",
    advisories: "Advisories",
  },
  devices: {
    none: "No devices have reported yet. Deploy an agent or import an SBOM on <link>Agents & Imports</link>.",
    pick: "Pick a device to inspect its software bill of materials and vulnerable components.",
    unknownOs: "unknown OS",
    kernel: (v: string) => `kernel ${v}`,
    all: "— all devices —",
  },

  // ---------------------------------------------------------------- pages ---
  insights: {
    title: "Insights",
    subtitle: (at: string) => `Snapshot of the security graph · ${at}`,
    briefMe: "Brief me",
    briefQuestion:
      "Summarise our biggest risks right now and what to fix first.",
    devices: "Devices (agents)",
    hosts: "Network hosts",
    services: "Open services",
    components: "Components",
    vulnsTip: "Distinct advisories found by grype",
    users: "Directory users",
    findingsBySeverity: "Open findings by severity",
    planLink: "Mitigation plan →",
    noFindings: "No findings — collect some data first.",
    findingsTip: (n: number, sev: Severity) =>
      `${n} ${sev.toLowerCase()} findings`,
    vulnsBySeverity: "Vulnerabilities by severity",
    noVulnData:
      "No vulnerability data. Agents report it when grype is installed.",
    advisoriesTip: (n: number, sev: Severity) =>
      `${n} distinct ${sev.toLowerCase()} advisories`,
    kev: (n: number) => `${n} known-exploited (CISA KEV)`,
    identityExposure: "Identity exposure",
    noAd: "No Active Directory data imported.",
    domainAdmins: "Domain Admins",
    domainAdminsTip: "Direct and nested members",
    kerberoastable: "Kerberoastable",
    kerberoastableTip: "Enabled users with an SPN",
    asrep: "AS-REP roastable",
    asrepTip: "Pre-authentication disabled",
    dcsync: "DCSync principals",
    dcsyncTip: "Can replicate password hashes",
    daSessions: "DA sessions",
    daSessionsTip: "Domain Admin logons on computers",
    topRisks: "Top risks",
    nothing: "Nothing to report.",
    view: "view",
    topPackages: "Most vulnerable packages",
    noPackages: "No vulnerable packages found.",
    vulnCount: (n: number) => `${n} vuln`,
    topPorts: "Most exposed ports (hosts per port)",
    noScans: "No network scans yet.",
    portTip: (n: number, port: string) => `${n} host(s) expose ${port}`,
    licenses: "Licenses (packages)",
    noSpdx: "No SPDX data yet.",
    licenseTip: (n: number, license: string) =>
      `${n} packages under ${license}`,
  },
  mitigations: {
    title: "Mitigation plan",
    subtitle: (n: number, at: string) =>
      `${n} findings, most severe first · ${at}`,
    subtitleEmpty: "Prioritised actions derived from the graph",
    layers: {
      "/apps": "Open Applications",
      "/infra": "Open Infrastructure",
      "/identity": "Open Identity",
      "/compliance": "Open Compliance",
      "/agents": "Open Agents",
    },
    emptyGroup: "No findings in this group",
    affected: "Affected",
    remediation: "Remediation",
    evidence: "Evidence",
    moreEvidence: (n: number) => `… ${n} more`,
    references: "References",
    askPlan: (title: string, summary: string, affected: string) =>
      `Give me a step-by-step mitigation plan for this finding: "${title}". ${summary} Affected: ${affected}`,
    copied: "Copied",
    copy: "Copy as ticket",
    exportTitle: "Itopsy mitigation plan",
    exportDate: (at: string) => `Generated ${at}`,
    exportFile: "itopsy-mitigation-plan.md",
    export: "Export Markdown",
    filter: "Filter by host, user, package…",
    none: "No findings. Either everything is clean or no data has been collected yet — check the Agents page.",
    noMatch: "No findings match the current filters.",
  },
  apps: {
    title: "Applications & Libraries",
    clean:
      "No known vulnerabilities in this SBOM (requires the agent to run <code>grype</code>).",
    matches: (n: number) =>
      `${n} vulnerable component ${s(n, "match", "matches")}`,
    plan: "Remediation plan →",
    severity: "Severity",
    vulnerability: "Vulnerability",
    component: "Component",
    version: "Version",
    fixedIn: "Fixed in",
    mitigation: "Mitigation",
    showDetails: "Show details and select it in the graph",
    mitigationLink: "Mitigation →",
    /** <device> is replaced by the device name. */
    empty:
      "No SBOM for <device>-</device> yet. Run the agent with <code>syft</code> (and <code>grype</code>) or import a CycloneDX file on <link>Agents & Imports</link>.",
  },
  compliance: {
    title: "Compliance & Licenses",
    risks: {
      copyleft: "Strong copyleft",
      "weak-copyleft": "Weak copyleft",
      unknown: "Unknown",
      permissive: "Permissive",
    },
    summary: (packages: number, licenses: number) =>
      `${packages} packages · ${licenses} licenses`,
    license: "License",
    category: "Category",
    packages: "Packages",
    examples: "Examples",
    allDevices: "All devices",
    empty:
      "No SPDX documents yet. The agent produces them with <code>syft</code>; you can also import an SPDX JSON on <link>Agents & Imports</link>.",
  },
  identity: {
    title: "Identity",
    domain: "Domain",
    prune: "Hide rights held by Tier Zero",
    pruneTip:
      "Domain Admins, Enterprise Admins, Administrators, domain controllers and other Tier Zero principals control every object by design. Their rights are hidden; memberships and sessions stay.",
    whole: "Whole directory",
    nothing: (analysis: string) =>
      `Nothing found for “${analysis}” — good news.`,
    empty:
      "No Active Directory data yet. Run RustHound / SharpHound and import the zip on <link>Agents & Imports</link>.",
    pathFinder: "Path finder",
    pathFinderTip:
      "Shortest attack paths from one user, computer or group to up to three targets. Without targets: Domain Admins.",
    source: "From (user, computer or group)",
    targets: "To (optional, up to 3)",
    targetsHint: "Domain Admins when empty",
    find: "Find paths",
    noPath: (source: string) => `No attack path found from “${source}”, or no principal with that name.`,
  },
  infra: {
    title: "Infrastructure",
    empty:
      "No network data yet. Run an agent with <code>nmap</code> enabled, or import an <code>nmap -oX</code> scan on <link>Agents & Imports</link>.",
  },
  agents: {
    title: "Agents & Imports",
    subtitle:
      "Agents and imports report to the hub, which merges everything into the graph.",
    importTypes: {
      nmap: {
        label: "Nmap scan",
        hint: "nmap -oX output (.xml) or Itopsy nmap.json",
      },
      cyclonedx: {
        label: "CycloneDX SBOM",
        hint: "CycloneDX JSON, e.g. syft -o cyclonedx-json",
      },
      spdx: { label: "SPDX SBOM", hint: "SPDX JSON, e.g. syft -o spdx-json" },
      grype: { label: "Grype report", hint: "grype -o json output" },
      vex: { label: "VEX statements", hint: "OpenVEX or CycloneDX VEX JSON: marks vulnerabilities as not affected or fixed" },
      ad: {
        label: "Active Directory",
        hint: "RustHound / SharpHound .zip or a single .json",
      },
      aws: {
        label: "AWS account",
        hint: "Snapshot written by itopsy-collector with collect: aws (intel/aws/*.json)",
      },
      azure: {
        label: "Azure subscriptions",
        hint: "Snapshot written by itopsy-collector with collect: azure (intel/azurerm/*.json)",
      },
      gcp: {
        label: "Google Cloud projects",
        hint: "Snapshot written by itopsy-collector with collect: gcp (intel/gcp/*.json)",
      },
      azurehound: {
        label: "Entra ID (AzureHound)",
        hint: "azurehound list az-ad -o out.json output",
      },
      opengraph: {
        label: "BloodHound OpenGraph",
        hint: "OpenGraph .json or a .zip of them (GitHub, Okta… collectors)",
      },
      bundle: {
        label: "Agent bundle",
        hint: "intel .tar.gz produced by the collector",
      },
    },
    justNow: "just now",
    minAgo: (n: number) => `${n} min ago`,
    hoursAgo: (n: number) => `${n} h ago`,
    daysAgo: (n: number) => `${n} d ago`,
    seconds: (n: string) => `${n}s`,
    queued: (id: string) =>
      `Queued as job ${id}. It appears below once ingested.`,
    type: "Type",
    deviceLabel: "Device (hostname the SBOM belongs to)",
    file: "File",
    uploading: "Uploading…",
    import: "Import",
    agents: "Agents",
    noAgents:
      "No agent has reported yet. Enroll one with the instructions on the right.",
    address: "Address",
    version: "Version",
    lastSeen: "Last seen",
    tools: "Tools",
    uploads: "Uploads",
    lastResult: "Last result",
    stale: "(stale)",
    jobs: "Ingestion jobs",
    processing: "processing…",
    jobsNoHub:
      "Imports and agent uploads are listed here once a hub is connected.",
    noJobs: "No jobs yet.",
    jobAgent: "agent",
    jobImport: "import",
    status: "Status",
    dataSource: "Data source",
    demoDataset: "demo dataset (read-only)",
    graphDb: "Graph database",
    hub: "Hub",
    aiModel: "AI model",
    checking: "checking…",
    importFile: "Import a file",
    importNoHub: "Imports go through the hub; connect one to upload files.",
    adminOnly: "Only Itopsy administrators can import files.",
    enroll: "Enroll an agent",
    step1:
      "1. Install the scanners once on the <link>Tools</link> page. Agents download them from the hub, so targets need no internet access.",
    step2:
      "2. Copy the itopsy-collector binary to the target and point it at the hub with the agent token (ITOPSY_AGENT_TOKEN in .env):",
    tokenPlaceholder: "<agent token>",
    intervalComment: "omit for a single run",
    container: "Or run the containerised agent on a Linux host:",
    collect:
      "What runs is controlled by <code>collect</code> in config/collector.yaml (e.g. <code>syft,grype,nmap</code>). Each round uploads a bundle; the hub ingests it and the views refresh within ~30 s.",
  },
  hub: {
    notResponding: "The hub is not responding",
    notConnected: "No hub connected",
    tried: (detail: string) =>
      `Itopsy tried ${detail}. Check that the hub container is running (<code>podman-compose ps</code>).`,
    needAgents:
      "The hub receives agent uploads and imports, and stores the scanners agents run. Agent status needs it. Set <code>ITOPSY_HUB_URL</code> and <code>ITOPSY_ADMIN_TOKEN</code> for the UI; the compose file does this for you.",
    needTools:
      "The hub receives agent uploads and imports, and stores the scanners agents run. Tool management needs it. Set <code>ITOPSY_HUB_URL</code> and <code>ITOPSY_ADMIN_TOKEN</code> for the UI; the compose file does this for you.",
    checkAgain: "Check again",
  },
  tools: {
    title: "Tools",
    subtitle:
      "Itopsy does not ship third-party scanners. Install them here once: the hub downloads and verifies them, and agents fetch what they need before each round.",
    intro:
      "<b>Install from vendor</b> makes the hub download the official release (GitHub or the Anchore database server) and check it before storing it. In an air-gapped network use <b>Upload file</b> with the same vendor file instead. Agents verify every file against the hub's SHA-256 and only download the tools their <code>collect</code> setting needs. Each tool keeps its own license; review it before you deploy.",
    allPlatforms: "All platforms",
    checksum: {
      list: "Verified against the vendor's published checksums",
      sidecar: "Verified against the vendor's published checksum files",
      index: "Verified against the checksum in the vendor's database index",
      none: "The vendor publishes no checksums: the hub pins the SHA-256 of what it downloaded",
    },
    byAgent: "Installed by each agent",
    failed: "Failed",
    notInstalled: "Not installed",
    installing: "Installing…",
    ready: "Ready",
    stored: "Stored. Agents pick it up on their next round.",
    offline:
      "For networks without internet access: download the vendor file on a connected machine, bring it in, and upload it here unchanged.",
    /** <link> is replaced by the address of the vendor's releases. */
    offlineFrom:
      "For networks without internet access: download the vendor file on a connected machine from <link>-</link>, bring it in, and upload it here unchanged.",
    expected: (file: string) => `Expected file: <code>${file}</code>`,
    versionPlaceholder: "Version, e.g. v1.58.0",
    shaPlaceholder: "Vendor SHA-256 (recommended)",
    uploading: "Uploading…",
    upload: "Upload",
    confirmRemove: (tool: string) =>
      `Remove ${tool} from the hub? Agents keep the copy they already have.`,
    homepage: "Project homepage",
    old: (days: number) =>
      `Built ${days} days ago. Update it so agents see recently published vulnerabilities.`,
    platform: "Platform",
    version: "Version",
    size: "Size",
    check: "Check",
    built: (date: string) => `built ${date}`,
    vendorChecksum: "vendor checksum",
    pinned: "pinned by hub",
    adminOnly:
      "Only Itopsy administrators can install, update or remove tools.",
    latest: "latest",
    latestTip: "Release tag to install; empty installs the latest release",
    downloading: "Downloading…",
    update: "Update from vendor",
    install: "Install from vendor",
    uploadFile: "Upload file",
    remove: "Remove from the hub",
  },
  changes: {
    title: "What changed",
    subtitle:
      "Findings and inventory between two snapshots. Itopsy takes a snapshot after each data collection that changes the findings or the inventory.",
    from: "From",
    to: "To",
    latest: "Latest",
    previous: "Previous",
    snapshot: (date: string, count: number) => `${date} · ${count} ${count === 1 ? "finding" : "findings"}`,
    newFindings: "New findings",
    resolved: "Resolved",
    changed: "Changed",
    unchanged: (n: number) => `${n} unchanged`,
    inventory: "Inventory",
    type: "Type",
    before: "Before",
    after: "After",
    none: "No changes between these snapshots.",
    noSnapshots: "No snapshots yet. The UI sends one to the hub after each data collection.",
    onlyOne: "Only one snapshot so far: the next data collection that changes something adds the first comparison.",
    needHub:
      "Snapshots are kept by the hub. Set <code>ITOPSY_ADMIN_TOKEN</code> for the UI so it can reach the hub.",
    affected: (n: number) => `${n} affected`,
    was: (severity: string, affected: number) => `was ${severity}, ${affected} affected`,
  },
  connectors: {
    title: "Cloud connectors",
    subtitle:
      "Collectors the hub runs on a schedule. They need internet access from the hub; in an air-gapped network, run them elsewhere and upload the output instead.",
    entraTitle: "Entra ID (AzureHound)",
    entraSubtitle: "Users, groups, devices, applications, service principals and directory roles of a tenant.",
    entraHelp:
      "Register an application in Entra ID with the Microsoft Graph application permission <code>Directory.Read.All</code> and grant admin consent. Install AzureHound on the hub under <link>Tools</link>. The secret is stored encrypted and reaches AzureHound through its environment, not its command line.",
    tenant: "Tenant (domain or id)",
    appId: "Application (client) id",
    secret: "Client secret",
    interval: "Every",
    hours: (n: number) => `${n} h`,
    check: "Check setup",
    checked: "Ready to run",
    runNow: "Run now",
    started: "Collection started; the result appears under Jobs on the Agents page.",
    running: "Running…",
    lastRun: "Last run",
    next: "Next",
    lastError: "Last error",
    awsTitle: "AWS",
    awsSubtitle: "IAM, EC2, security groups, VPCs and S3 of one account, read-only.",
    awsHelp:
      "Give Itopsy an identity with AWS's managed <code>SecurityAudit</code> policy: an IAM user's access key, or the hub's own credentials (environment, instance or task role). To read another account, create a role there with that policy and give its ARN below; add an external id if the role requires one.",
    accessKeyId: "Access key id",
    secretAccessKey: "Secret access key",
    useDefault: "Use the hub's own AWS credentials (environment, instance or task role)",
    roleArn: "Role to assume (optional)",
    externalId: "External id (optional)",
    regions: "Regions, comma-separated (empty: every enabled region)",
    azureTitle: "Azure",
    azureSubtitle: "Subscriptions, RBAC, VMs, network security groups, storage accounts and key vaults, read-only.",
    azureHelp:
      "Register an application in Entra ID and give it the <code>Reader</code> role on the subscriptions (or on a management group above them); or run the hub on an Azure VM and give its managed identity that role. The secret is stored encrypted. Run the Entra ID connector too, so role assignments show names instead of object ids.",
    tenantId: "Directory (tenant) id",
    useManagedIdentity: "Use the managed identity of the Azure VM the hub runs on",
    subscriptions: "Subscription ids, comma-separated (empty: every subscription it can read)",
    gcpTitle: "Google Cloud",
    gcpSubtitle: "Projects, IAM policies, service accounts, Compute Engine, firewall rules and Cloud Storage, read-only.",
    gcpHelp:
      "Create a service account and give it the <code>Viewer</code> and <code>Security Reviewer</code> roles on the organization (or on each project), then paste one of its JSON keys below; or run the hub on a GCE VM whose service account has those roles. The key is stored encrypted.",
    useMetadataServer: "Use the service account of the GCE VM the hub runs on",
    serviceAccountKey: "Service account JSON key",
    projects: "Project ids, comma-separated (empty: every project it can see)",
  },
  reports: {
    title: "Scheduled report",
    subtitle: "Emails a summary of the findings, what changed since the last report, and the state of tickets.",
    noSmtp:
      "SMTP is not configured on the hub: set <code>ITOPSY_SMTP_HOST</code> and <code>ITOPSY_SMTP_FROM</code> (docs/reports.md). You can still preview the report.",
    recipients: "Recipients, comma-separated",
    frequency: "Frequency",
    daily: "Daily",
    weekly: "Weekly",
    weekday: "Day",
    weekdays: ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"],
    hour: "Hour (hub time zone)",
    minSeverity: "Top findings at least",
    preview: "Preview",
    sendNow: "Send now",
    sending: "Sending…",
    sent: "Report sent",
    lastSent: "Last sent",
    next: "Next",
    lastError: "Last error",
    englishOnly: "Reports are in English.",
  },
  ticketing: {
    title: "Ticketing and notifications",
    subtitle:
      "Open tickets in Jira or ServiceNow for findings. Itopsy follows them: when a ticket is closed, the next data collection verifies the fix, and the ticket is reopened if the finding is still there.",
    adminOnly: "Only administrators can change these settings.",
    needHub:
      "Ticketing runs on the hub. Set <code>ITOPSY_ADMIN_TOKEN</code> for the UI so it can reach the hub.",
    noSecretsKey:
      "The hub has no <code>ITOPSY_SECRETS_KEY</code>, so it cannot store credentials. Set it and restart the hub.",
    notConfigured: "Not configured",
    enabled: "Enabled",
    disabled: "Disabled",
    save: "Save",
    saving: "Saving…",
    saved: "Saved",
    test: "Test",
    testing: "Testing…",
    testOk: "Connection works",
    remove: "Remove",
    removeConfirm: (name: string) => `Remove the ${name} settings and credentials? Existing tickets stay in the list but are no longer followed.`,
    secretSet: "Stored. Leave empty to keep it.",
    secretUnset: "Not set",
    url: "URL",
    jira: {
      title: "Jira",
      deployment: "Deployment",
      cloud: "Jira Cloud",
      datacenter: "Jira Data Center / Server",
      email: "Account email (Cloud)",
      token: "API token (Cloud) or personal access token (Data Center)",
      project: "Project key",
      issueType: "Issue type",
      labels: "Extra labels, comma-separated",
      priorities: "Jira priority per severity (empty: no priority is sent)",
      reopenTransition: "Reopen transition (empty: the first one that leaves Done)",
    },
    servicenow: {
      title: "ServiceNow",
      username: "User",
      password: "Password",
      token: "OAuth access token (instead of user and password)",
      table: "Table",
      tableHint: "incident, or sn_vul_vulnerable_item where Vulnerability Response is installed",
      assignmentGroup: "Assignment group",
      category: "Category",
      reopenState: "State value of a reopened record, e.g. 2 (empty: comment only)",
    },
    webhook: {
      title: "Webhook",
      subtitle: "Posts events to a chat or an automation (Slack, Mattermost, Power Automate, SOAR).",
      url: "Webhook URL (stored as a secret)",
      secret: "Signing secret: HMAC-SHA256 of the body in X-Itopsy-Signature (generic format)",
      format: "Format",
      formats: { generic: "Generic JSON", slack: "Slack-compatible text" } as Record<string, string>,
      events: "Events",
      eventNames: { new: "New findings", resolved: "Resolved findings", verified: "Verified fixes", regressed: "Regressions" } as Record<string, string>,
      minSeverity: "Only findings at least",
    },
    auto: "Create tickets automatically for findings at least",
    autoCap: "At most per day",
    sync: "Check ticket status every (minutes)",
    ticketsTitle: "Tickets",
    syncNow: "Sync now",
    syncing: "Syncing…",
    noTickets: "No tickets yet. Create one from a finding on the Mitigations page.",
    create: (tracker: string) => `Create ${tracker} ticket`,
    creating: "Creating…",
    trackers: { jira: "Jira", servicenow: "ServiceNow" } as Record<string, string>,
    states: {
      open: "Open",
      gone: "No longer detected",
      closed: "Closed, awaiting verification",
      verified: "Verified fixed",
      regressed: "Regressed",
    } as Record<string, string>,
    stateTips: {
      open: "The ticket is open and the finding is still detected.",
      gone: "The finding is no longer detected. Close the ticket once the fix is confirmed.",
      closed: "The ticket is closed. The next data collection verifies the fix.",
      verified: "The ticket is closed and the finding is gone.",
      regressed: "The finding was still detected after the ticket was closed. Itopsy reopened it, or commented if the tracker refused.",
    } as Record<string, string>,
    autoBadge: "auto",
    finding: "Finding",
    ticket: "Ticket",
    state: "State",
    trackerState: "In tracker",
    lastSync: "Last checked",
    error: "Error",
  },
  legal: {
    title: "Legal notices",
    license: "License",
    licenseText:
      "Itopsy is open source. You may use, share and change it under the Apache License 2.0.",
    warranty: "Itopsy comes with ABSOLUTELY NO WARRANTY, to the extent permitted by law.",
    notice: "Copyright and attribution notice",
    source: "Source code",
    sourceText: "The source code of Itopsy is available at:",
    thirdParty: "Third-party components",
    packages: "Packages in the web interface",
    font: (name: string) => `${name} font (SIL Open Font License 1.1)`,
  },
  mcp: {
    title: "MCP access",
    subtitle:
      "Connect AI agents and IDEs (Claude, Cursor, in-house agents) to the graph over the Model Context Protocol. Every tool is read-only.",
    endpoint: "Endpoint",
    copy: "Copy",
    copied: "Copied",
    signIn:
      "<b>Sign in with Keycloak</b>: MCP clients that support OAuth open a browser and sign in with your Itopsy account. The <code>itopsy-mcp</code> client must exist in the realm (see docs/mcp.md).",
    tokenSignIn:
      "<b>API token</b>: for agents without a browser. Send it as <code>Authorization: Bearer itp_…</code>.",
    claudeCode: "Claude Code",
    jsonConfig: "Client configuration (JSON)",
    toolsTitle: "Tools",
    tools: {
      inventory_summary: "Counts, devices and totals",
      list_findings: "Prioritised findings",
      get_finding: "One finding with remediation",
      findings_diff: "New, resolved and changed findings",
      search_nodes: "Find nodes by name, address or package",
      get_node: "All properties of a node",
      neighbors: "Connected nodes",
      host_exposure: "One machine across all layers",
      component_usage: "Where a package runs",
      identity_analysis: "Built-in AD analyses",
      shortest_paths: "AD attack paths to up to three targets",
      run_cypher: "Read-only Cypher (admins only)",
    },
    untrusted:
      "Results include text collected from scanned systems and Active Directory. The server tells clients to treat it as data, but review what an agent does with it.",
    tokensTitle: "API tokens",
    tokensAdminOnly: "Only administrators can issue API tokens.",
    name: "Name",
    namePlaceholder: "e.g. claude-desktop-alice",
    role: "Role",
    roles: { viewer: "Viewer (read-only tools)", admin: "Admin (adds run_cypher)" },
    expires: "Expires",
    expiryOptions: { 30: "In 30 days", 90: "In 90 days", 365: "In 1 year", 0: "Never" } as Record<string, string>,
    create: "Issue token",
    creating: "Issuing…",
    newToken:
      "Copy the token now: it is shown only once. It works until it expires or is revoked (a revoked token can still be accepted for up to a minute).",
    none: "No API tokens yet.",
    created: "Created",
    lastUsed: "Last used",
    never: "Never",
    by: "by",
    revoke: "Revoke",
    revokeConfirm: (name: string) => `Revoke the token "${name}"? Agents using it lose access.`,
    expired: "Expired",
    needHub:
      "API tokens are stored by the hub. Set <code>ITOPSY_ADMIN_TOKEN</code> for the UI so it can reach the hub. Keycloak sign-in works without it.",
  },
  integrations: {
    title: "Integrations",
    subtitle:
      "Tools Itopsy runs or imports. <b>Agent</b>: run by the collector, installed on the <link>Tools</link> page. <b>Import</b>: upload the tool's output on the Agents page.",
    badges: {
      agent: {
        text: "Agent",
        tip: "Run by the Itopsy agent. Install it on the Tools page.",
      },
      import: { text: "Import", tip: "Upload its output on the Agents page" },
      planned: { text: "Planned", tip: "Not available yet" },
    },
    nmap: "Discovers active devices, open ports and running services on a network.",
    nmapDetail:
      "Discovery, service versions and reverse DNS names. Also accepts nmap -oX XML imports.",
    syft: "Generates a software bill of materials (SBOM) from file systems and container images.",
    syftDetail: "Produces CycloneDX and SPDX SBOMs for the device.",
    grype:
      "Matches SBOMs against known vulnerabilities, including KEV and EPSS data.",
    grypeDetail:
      "Uses an offline vulnerability database distributed by the hub.",
    rusthound:
      "Collects Active Directory objects, ACLs and sessions over LDAP.",
    rusthoundDetail:
      "Enable with collect: rusthound and domain credentials in collector.yaml.",
    sharphoundTitle: "SharpHound / BloodHound exports",
    sharphound:
      "Active Directory data in the BloodHound JSON format, collected with any compatible tool.",
    sharphoundDetail: "Upload the .zip on the Agents page.",
    aws:
      "Reads an AWS account, read-only: IAM users, roles and policies, EC2 instances, security groups, VPCs and S3 buckets.",
    awsDetail:
      "Built in: run it on the hub on a schedule (below) or on an agent with collect: aws. Finds root, IAM, network and S3 misconfigurations.",
    azure:
      "Reads Azure subscriptions, read-only: RBAC role assignments, VMs and their managed identities, network security groups, storage accounts and key vaults.",
    azureDetail:
      "Built in: run it on the hub on a schedule (below) or on an agent with collect: azure. Finds who controls subscriptions, exposed VMs, and storage and key vault misconfigurations.",
    gcp:
      "Reads Google Cloud, read-only: the organization, folders and projects with their IAM policies, service accounts and their keys, Compute Engine instances, firewall rules and Cloud Storage buckets.",
    gcpDetail:
      "Built in: run it on the hub on a schedule (below) or on an agent with collect: gcp. Finds public and outside access, privileged instance identities, service account keys and open admin ports.",
    azurehound:
      "Collects Entra ID (Azure AD) users, groups, devices, applications, service principals and directory roles over Microsoft Graph.",
    azurehoundDetail:
      "Run it on the hub on a schedule (below), on an agent with collect: azurehound, or upload its JSON on the Agents page.",
    openGraphTitle: "BloodHound OpenGraph",
    openGraph:
      "Generic nodes and edges from any OpenGraph collector (GitHub, Okta, Jamf, databases…), linked to your Active Directory objects.",
    openGraphDetail: "Upload the .json or .zip on the Agents page as an OpenGraph import.",
    peass:
      "Audits Linux and Windows hosts for privilege-escalation paths, weak permissions and exposed credentials.",
    peassDetail:
      "The output stays in the agent's intel/ folder and is uploaded with the bundle.",
    osv: "Finds known vulnerabilities in software dependencies using the OSV database.",
    trivy:
      "Scans for vulnerabilities, misconfigurations, secrets and license issues.",
    enterprise: "Enterprise integrations",
    roadmap: "Roadmap: none of these is available yet.",
    ciTitle: "CI pipelines (GitHub Actions, GitLab CI/CD, Jenkins)",
    ci: "Check SBOMs during builds and fail pipelines that introduce critical vulnerabilities or non-compliant licenses.",
    siemTitle: "SIEM (e.g. Splunk)",
    siem: "Stream findings and attack-path alerts to your security operations platform.",
    vmTitle: "Vulnerability management (e.g. DefectDojo, Qualys)",
    vm: "Exchange findings with existing scanners and add network and identity context to them.",
    chatTitle: "Chat (e.g. Slack, Microsoft Teams)",
    chat: "Notify channels when a new critical finding appears.",
    grcTitle: "GRC platforms (e.g. OneTrust)",
    grc: "Feed license and compliance data into governance and audit dashboards.",
    disclaimer:
      "Product names are trademarks of their respective owners and are used here only to describe compatibility. Itopsy is an independent open-source project. A listing on this page does not mean that any of these vendors or projects endorses, sponsors or is affiliated with Itopsy, or that Itopsy has a partnership with them.",
  },

  // ------------------------------------------------------------ assistant ---
  ai: {
    title: "Itopsy assistant",
    suggestions,
    checking: "checking model…",
    local: (model: string) => `${model} · local`,
    unavailable: "model unavailable",
    clear: "Clear conversation",
    close: "Close (Esc)",
    intro:
      "Ask about your hosts, identities, packages or findings. Answers are grounded in your graph and generated by a model running on your own hardware.",
    /** Instead of intro and howToStart when an OpenAI-style server is configured. */
    introOpenai:
      "Ask about your hosts, identities, packages or findings. Answers are grounded in your graph and generated by the model server your administrator configured.",
    howToStartOpenai:
      "Check that the model server is running and that <code>ITOPSY_OPENAI_URL</code> and <code>ITOPSY_OPENAI_MODEL</code> are correct.",
    notRunning: "The local model is not running.",
    notReachable: "The model server is not reachable.",
    howToStart:
      "Start it with <code>podman-compose --profile ai up -d</code>, then pull a model: <code>podman exec itopsy_ollama ollama pull gemma4:12b</code>.",
    tooMany: (minutes: number) =>
      `Too many questions from your network address. The assistant is paused for you: please try again in ${minutes} ${minutes === 1 ? "minute" : "minutes"}.`,
    busy: "The assistant is answering many questions right now. Please try again in a moment.",
    about: (node: string) => `about ${node}`,
    reading: "reading the graph…",
    stopped: "(stopped)",
    /** <node> is replaced by the node's name. */
    context: "Context: <node>-</node>",
    removeContext: "Remove context",
    placeholder: "Ask a question… (Enter to send, Shift+Enter for a new line)",
    stop: "Stop",
    send: "Send",
    unreachable: (host: string, detail: string, model: string) =>
      `The local model is not reachable at ${host} (${detail}). Start it with "podman-compose --profile ai up -d" and pull a model: "podman exec itopsy_ollama ollama pull ${model}".`,
    unreachableOpenai: (url: string, detail: string) =>
      `The model server is not reachable at ${url} (${detail}). Check that it is running and that ITOPSY_OPENAI_URL is correct.`,
    upstream: (code: number, detail: string) =>
      `Model server error ${code}: ${detail}`,
    noBody: "no body",
    pullHint: (model: string) => ` (pull the model: ollama pull ${model})`,
    streamError: (detail: string) => `**Error:** ${detail}`,
  },

  // --------------------------------------------------------------- server ---
  api: {
    signInRequired: "Sign in required",
    crossSite: "Cross-site request refused",
    adminNeeded: "This action needs the Itopsy admin role",
    denied: "Access denied",
    notFound: "not found",
    invalid: (name: string) => `invalid ${name}`,
    unknownImport: "unknown import type",
    noQuestion: "no question",
    idRequired: "id required",
    hubNotConfigured:
      "Hub not configured: set ITOPSY_HUB_URL and ITOPSY_ADMIN_TOKEN for the UI.",
    hubUnreachable: (detail: string) => `Hub unreachable at ${detail}`,
    dbUnreachable: (uri: string) =>
      `Graph database unreachable at ${uri}. Start it with "podman-compose up -d memgraph".`,
    demoDataset: "demo dataset",
    hubOk: (queued: number) => `ok, ${queued} queued`,
    hubDegraded: (status: string, graphdb: string) =>
      `hub ${status}: graphdb ${graphdb}`,
    notConfigured: "not configured",
    notRunning: "not running",
    notPulled: (model: string) =>
      `model ${model} not pulled (ollama pull ${model})`,
    notServed: (model: string) =>
      model
        ? `the model server does not list ${model}`
        : "ITOPSY_OPENAI_MODEL is not set",
    modelServer: (code: number) => `the model server answered ${code}`,
    partFailed: (part: keyof typeof datasetParts, detail: string) =>
      `${datasetParts[part]}: ${detail}`,
  },
  auth: {
    crossSite: "Cross-site request refused",
    crossSiteText: "The request did not come from an Itopsy page.",
    misconfigured: "Sign-in is not configured",
    problem: (p: AuthProblem): string => {
      switch (p.code) {
        case "mode":
          return `ITOPSY_AUTH must be "keycloak" or "off", not "${p.value}"`;
        case "missing":
          return `${p.name} is not set`;
        case "url":
          return `${p.name} is not a valid http(s) URL`;
        case "short":
          return `${p.name} must be a random value of at least 32 characters`;
      }
    },
    unavailable: "Sign-in is unavailable",
    cannotRevalidate:
      "Itopsy cannot reach the identity provider to check your session. Try again in a minute.",
    cannotReach:
      "Itopsy cannot reach the identity provider. If Keycloak is still starting, try again in a minute.",
    tryAgain: "Try again",
    noAccess: "No access to Itopsy",
    noAccessText: (user: string) =>
      `You are signed in as ${user}, but your account has no Itopsy role.\nAsk an administrator to add you to the itopsy-viewers or itopsy-admins group.`,
    signOut: "Sign out",
    signInAgain: "Sign in again",
    incomplete: "Sign-in did not complete",
    expired: "Sign-in expired",
    expiredText: "The sign-in took too long or was started in another browser.",
    failed: "Sign-in failed",
    failedText:
      "Itopsy could not verify the response from the identity provider.",
    signedOut: "Signed out",
    signedOutText: "You have signed out of Itopsy.",
  },
};

export type Messages = typeof en;
