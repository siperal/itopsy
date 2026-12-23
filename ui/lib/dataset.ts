// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Server-side: loads the flat, query-friendly view of the graph that the
// findings engine, the insights dashboard and the assistant all work on.
// Live mode runs targeted Cypher aggregations; mock mode derives the same
// rows from the bundled demo graphs, so every screen works in both modes.
import { isMock, readMock, readRows } from "./db";
import type { AwsAccountRow, AwsBucketRow, AwsInstanceRow, AwsRoleRow, AwsUserRow } from "./aws";
import { EMPTY_GCP, type GcpBindingRow, type GcpBucketRow, type GcpData, type GcpInstanceRow, type GcpServiceAccountRow } from "./gcp";
import { CONTROL_EDGES, EMPTY_AZURE, type AzKeyVaultRow, type AzRbacRow, type AzStorageRow, type AzureData, type AzVmRow } from "./azure";
import { PRIVILEGED_TEMPLATES, privilegedRoleNames, type EntraOwnerRow, type EntraRoleRow } from "./entra";
import { VEX_SUPPRESS } from "./issue";
import { ItopsyNode } from "./itopsy";
import { BaseEdge } from "./graph";
import { messages, type Messages } from "./i18n";
import type { Lang } from "./i18n/lang";
import { aiPackageRegex } from "./ai";
import { normalizeSeverity, Severity } from "./nodes/vuln";

export interface VulnRow {
  vuln: string;
  severity: Severity;
  cvss: number;
  epss: number;
  kev: boolean;
  description: string;
  urls: string[];
  component: string;
  version: string;
  purl: string;
  fixedIn: string;
  fixState: string;
  /** VEX status of this match (not_affected, fixed, affected, under_investigation), if a statement covers it. */
  vex?: string;
  vexJustification?: string;
  vexSource?: string;
  devices: string[];
}

export interface ServiceRow {
  host: string; // IP address; device id for an agent's scan of itself; host id when unknown
  os: string;
  port: number;
  protocol: string;
  name: string;
  product: string;
  version: string;
}

export interface AdUserRow {
  name: string;
  enabled: boolean;
  hasspn: boolean;
  dontreqpreauth: boolean;
  pwdneverexpires: boolean;
  passwordnotreqd: boolean;
  admincount: boolean;
  unconstraineddelegation: boolean;
  lastlogontimestamp: number;
}

export interface AdComputerRow {
  name: string;
  os: string;
  enabled: boolean;
  unconstraineddelegation: boolean;
  haslaps: boolean;
  isdc: boolean;
}

/** One AD computer and the scanned machines it was linked to (correlate.Run). */
export interface MachineLinkRow {
  computer: string; // AD name, e.g. "SQL01.LAB.LOCAL"
  devices: string[]; // Device ids (agent machines): SBOM and vulnerabilities
  hosts: string[]; // IP addresses of nmap hosts: exposed services
  methods: string[]; // fqdn | hostname
}

export interface DeviceRow {
  id: string;
  os: string;
  platform: string;
  lastIngest: string;
}

type DatasetPart = Parameters<Messages["api"]["partFailed"]>[0];

/** Kept without wording: the cached dataset serves users of every language. */
export type DatasetWarning = { code: "failed"; part: DatasetPart; detail: string };

export function warningText(w: DatasetWarning, lang: Lang): string {
  return messages(lang).api.partFailed(w.part, w.detail);
}

export interface Dataset {
  source: "mock" | "memgraph";
  generatedAt: string;
  counts: Record<string, number>;
  devices: DeviceRow[];
  /** Vulnerability matches, without those VEX marks not_affected or fixed. */
  vulns: VulnRow[];
  /** Matches suppressed by VEX statements. */
  suppressedVulns: VulnRow[];
  services: ServiceRow[];
  /** SMB signing policy per scanned host (nmap smb2-security-mode): required | enabled | disabled. */
  smbHosts: { host: string; signing: string }[];
  /** AI/ML packages found in SBOMs (lib/ai.ts), with the devices that run them. */
  aiComponents: { name: string; version: string; devices: string[] }[];
  adUsers: AdUserRow[];
  adComputers: AdComputerRow[];
  /** Entra ID directory roles per principal (lib/entra.ts). */
  entraRoles: EntraRoleRow[];
  /** Owners of applications and service principals with privileged roles. */
  entraOwners: EntraOwnerRow[];
  /** AWS accounts, IAM, running instances and S3 buckets (lib/aws.ts). */
  aws: AwsData;
  /** Azure subscriptions: RBAC, VMs, storage accounts and key vaults (lib/azure.ts). */
  azure: AzureData;
  /** GCP projects: IAM bindings, instances, service accounts and buckets (lib/gcp.ts). */
  gcp: GcpData;
  daMembers: string[];
  daSessions: { computer: string; user: string }[];
  dcsync: string[];
  kerberoastableToDA: string[];
  machineLinks: MachineLinkRow[];
  licenses: { license: string; packages: number }[];
  components: number;
  warnings: DatasetWarning[];
}

export interface AwsData {
  accounts: AwsAccountRow[];
  users: AwsUserRow[];
  roles: AwsRoleRow[];
  instances: AwsInstanceRow[];
  buckets: AwsBucketRow[];
}
const EMPTY_AWS: AwsData = { accounts: [], users: [], roles: [], instances: [], buckets: [] };

/** Relationship types of Azure role assignments (collector/internal/azurerm RBACEdges). */
const AZ_RBAC_EDGES = ["AZOwner", "AZContributor", "AZUserAccessAdministrator", "AZVMContributor", "AZKeyVaultContributor", "AZVMAdminLogin", "AZRBACRole"];

/** Relationship types of GCP IAM bindings (collector/internal/gcp RoleEdges). */
const GCP_ROLE_EDGES = ["GCPOwner", "GCPEditor", "GCPIAMAdmin", "GCPCanImpersonate", "GCPRole"];

const truthy = (v: unknown) => v === true || v === "true";

// ---------------------------------------------------------------------------
// Live (Memgraph)
// ---------------------------------------------------------------------------

const Q = {
  counts: `
    MATCH (n) WITH labels(n) AS ls
    UNWIND ls AS l
    RETURN l AS label, count(*) AS c`,
  devices: `
    MATCH (d:Device)
    RETURN d.id AS id, coalesce(d.os,'') AS os, coalesce(d.platform,'') AS platform,
           coalesce(d.last_ingest, d.updated_at, '') AS lastIngest`,
  vulns: `
    MATCH (c:Component)-[e:HAS_VULNERABILITY]->(v:Vulnerability)
    OPTIONAL MATCH (d:Device)-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(c)
    RETURN v.id AS vuln, v.severity AS severity, coalesce(v.cvss,0.0) AS cvss,
           coalesce(v.epss,0.0) AS epss, coalesce(v.kev,false) AS kev,
           coalesce(v.description,'') AS description, coalesce(v.urls,[]) AS urls,
           coalesce(c.name,c.id) AS component, coalesce(c.version,'') AS version,
           coalesce(c.purl,c.id) AS purl, coalesce(e.fixed_in,'') AS fixedIn,
           coalesce(e.fix_state,'') AS fixState, coalesce(e.vex_status,'') AS vex,
           coalesce(e.vex_justification,'') AS vexJustification, coalesce(e.vex_source,'') AS vexSource,
           collect(DISTINCT d.id) AS devices`,
  smbHosts: `
    MATCH (h:Host) WHERE h.smb_signing IS NOT NULL
    OPTIONAL MATCH (h)-[:HAS_IP]->(ip:IPAddress)
    WITH h, CASE WHEN ip.address STARTS WITH '127.' OR ip.address = '::1'
                 THEN coalesce(h.device_id, ip.address) ELSE ip.address END AS address
    RETURN DISTINCT coalesce(address, h.id) AS host, h.smb_signing AS signing`,
  aiComponents: `
    MATCH (d:Device)-[:HAS_ROOT]->(:RootComponent)-[:CONTAINS]->(c:Component)
    WHERE toLower(coalesce(c.name, '')) =~ $re
    RETURN c.name AS name, coalesce(c.version, '') AS version, collect(DISTINCT d.id) AS devices
    LIMIT 2000`,
  services: `
    MATCH (h:Host)-[:EXPOSES]->(s:Service)
    OPTIONAL MATCH (h)-[:HAS_IP]->(ip:IPAddress)
    WITH h, s, CASE WHEN ip.address STARTS WITH '127.' OR ip.address = '::1'
                    THEN coalesce(h.device_id, ip.address) ELSE ip.address END AS address
    RETURN coalesce(address, h.id) AS host, coalesce(h.os_name,'') AS os,
           s.port AS port, coalesce(s.protocol,'tcp') AS protocol,
           coalesce(s.name,'') AS name, coalesce(s.product,'') AS product,
           coalesce(s.version,'') AS version`,
  adUsers: `
    MATCH (u:User)
    RETURN u.name AS name, coalesce(u.enabled,false) AS enabled,
           coalesce(u.hasspn,false) AS hasspn, coalesce(u.dontreqpreauth,false) AS dontreqpreauth,
           coalesce(u.pwdneverexpires,false) AS pwdneverexpires,
           coalesce(u.passwordnotreqd,false) AS passwordnotreqd,
           coalesce(u.admincount,false) AS admincount,
           coalesce(u.unconstraineddelegation,false) AS unconstraineddelegation,
           coalesce(u.lastlogontimestamp,0) AS lastlogontimestamp`,
  adComputers: `
    MATCH (c:Computer)
    OPTIONAL MATCH (c)-[:MemberOf*1..2]->(dc:Group) WHERE dc.objectid ENDS WITH '-516'
    WITH c, count(dc) > 0 AS isdc
    RETURN c.name AS name, coalesce(c.operatingsystem,'') AS os,
           coalesce(c.enabled,true) AS enabled,
           coalesce(c.unconstraineddelegation,false) AS unconstraineddelegation,
           coalesce(c.haslaps,false) AS haslaps, isdc OR coalesce(c.isdc,false) AS isdc`,
  daMembers: `
    MATCH (u:User)-[:MemberOf*1..]->(g:Group)
    WHERE g.objectid ENDS WITH '-512'
    RETURN DISTINCT u.name AS name`,
  daSessions: `
    MATCH (c:Computer)-[:HasSession]->(u:User)-[:MemberOf*1..]->(g:Group)
    WHERE g.objectid ENDS WITH '-512'
    RETURN DISTINCT c.name AS computer, u.name AS user`,
  dcsync: `
    MATCH (p)-[:MemberOf*0..3]->(x)-[:DCSync|GetChangesAll]->(:Domain)
    WHERE p:User OR p:Computer
    RETURN DISTINCT p.name AS name`,
  kerberoastableToDA: `
    MATCH p = (u:User {hasspn: true})-[*BFS ..8]->(g:Group)
    WHERE g.objectid ENDS WITH '-512'
    RETURN DISTINCT u.name AS name`,
  machineLinks: `
    MATCH (c:Computer)-[r:SAME_AS]->(t)
    OPTIONAL MATCH (t)-[:HAS_IP]->(ip:IPAddress)
    OPTIONAL MATCH (t)-[:ASSIGNED_TO]->(d:Device)
    RETURN c.name AS computer, coalesce(r.method, '') AS method,
           CASE WHEN t:Device THEN t.id ELSE null END AS device,
           collect(DISTINCT ip.address) AS ips, collect(DISTINCT d.id) AS hostDevices`,
  // Direct assignments, then those through (nested) groups.
  entraRoles: `
    MATCH (p)-[:AZHasRole]->(r:AZRole)
    WHERE p:AZUser OR p:AZGroup OR p:AZServicePrincipal
    RETURN p.name AS principal,
           CASE WHEN p:AZUser THEN 'user' WHEN p:AZGroup THEN 'group' ELSE 'sp' END AS type,
           coalesce(r.name, r.displayname) AS role, coalesce(r.templateid, '') AS template, '' AS via,
           coalesce(p.usertype, '') = 'Guest' AS guest,
           coalesce(p.onpremisessecurityidentifier, '') <> '' OR coalesce(p.onpremisessyncenabled, false) AS synced,
           coalesce(p.enabled, true) AS enabled
    UNION ALL
    MATCH (p)-[:AZMemberOf*1..3]->(g:AZGroup)-[:AZHasRole]->(r:AZRole)
    WHERE p:AZUser OR p:AZServicePrincipal
    RETURN DISTINCT p.name AS principal,
           CASE WHEN p:AZUser THEN 'user' ELSE 'sp' END AS type,
           coalesce(r.name, r.displayname) AS role, coalesce(r.templateid, '') AS template, g.name AS via,
           coalesce(p.usertype, '') = 'Guest' AS guest,
           coalesce(p.onpremisessecurityidentifier, '') <> '' OR coalesce(p.onpremisessyncenabled, false) AS synced,
           coalesce(p.enabled, true) AS enabled`,
  entraOwners: `
    MATCH (sp:AZServicePrincipal)-[:AZHasRole]->(r:AZRole)
    WHERE toLower(split(coalesce(r.name, ''), '@')[0]) IN $roles OR r.templateid IN $templates
    WITH sp, collect(DISTINCT split(r.name, '@')[0]) AS roles
    OPTIONAL MATCH (app:AZApp)-[:AZRunsAs]->(sp)
    WITH roles, [sp] + CASE WHEN app IS NULL THEN [] ELSE [app] END AS targets
    UNWIND targets AS t
    MATCH (o)-[:AZOwns]->(t)
    RETURN o.name AS owner, t.name AS target, roles`,
  awsAccounts: `
    MATCH (a:AWSAccount) WHERE coalesce(a.external, false) = false
    RETURN a.objectid AS id, a.name AS name, a.root_mfa AS rootMfa, a.root_access_keys AS rootKeys,
           coalesce(a.root_last_used, '') AS rootLastUsed, coalesce(a.pwpolicy_known, false) AS pwKnown,
           coalesce(a.pwpolicy_present, false) AS pwPresent, coalesce(a.pwpolicy_minlength, 0) AS pwMinLength,
           coalesce(a.pwpolicy_complexity, false) AS pwComplexity`,
  awsUsers: `
    MATCH (u:AWSIAMUser)
    RETURN u.name AS name, u.accountid AS account, coalesce(u.credential_report, false) AS report,
           coalesce(u.password, false) AS password, coalesce(u.mfa, false) AS mfa,
           coalesce(u.password_last_used, '') AS passwordLastUsed, coalesce(u.key_rotated, []) AS keyRotated,
           coalesce(u.key_last_used, []) AS keyLastUsed, coalesce(u.admin, false) AS admin,
           coalesce(u.escalate, false) AS escalate, coalesce(u.privileged_via, []) AS via`,
  awsRoles: `
    MATCH (r:AWSIAMRole)
    RETURN r.name AS name, r.accountid AS account, coalesce(r.admin, false) AS admin,
           coalesce(r.escalate, false) AS escalate, coalesce(r.trust_anyone, false) AS anyone,
           coalesce(r.trust_accounts, []) AS trustAccounts, coalesce(r.trust_external_id, false) AS externalId,
           coalesce(r.service_linked, false) AS serviceLinked`,
  awsInstances: `
    MATCH (i:AWSInstance) WHERE i.state = 'running'
    OPTIONAL MATCH (i)-[:AWSHasSecurityGroup]->(g:AWSSecurityGroup)
    WITH i, collect(coalesce(g.open_ports, [])) AS portLists
    OPTIONAL MATCH (i)-[:AWSInstanceRole]->(r:AWSIAMRole)
    OPTIONAL MATCH (d:Device)-[:CLOUD_INSTANCE]->(i)
    OPTIONAL MATCH (h:Host)-[:CLOUD_INSTANCE]->(i)
    OPTIONAL MATCH (h)-[:ASSIGNED_TO]->(d3:Device)
    RETURN i.name AS name, i.id AS id, i.accountid AS account, coalesce(i.region, '') AS region,
           coalesce(i.public_ip, '') AS publicIp, coalesce(i.imds_v1, false) AS imdsV1,
           reduce(acc = [], l IN portLists | acc + l) AS openPorts,
           coalesce(r.name, '') AS role, coalesce(r.admin, false) OR coalesce(r.escalate, false) AS roleAdmin,
           collect(DISTINCT d.id) + collect(DISTINCT d3.id) AS devices`,
  awsBuckets: `
    MATCH (b:AWSS3Bucket)
    RETURN b.name AS name, b.accountid AS account, b.public AS public, b.block_public AS blockPublic`,
  azSubscriptions: `
    MATCH (s:AZSubscription) RETURN s.name AS name, s.subscriptionid AS id ORDER BY name`,
  azRbac: `
    MATCH (p:AZBase)-[r]->(s:AZBase) WHERE type(r) IN $edges
    OPTIONAL MATCH (sub:AZSubscription {objectid: '/SUBSCRIPTIONS/' + coalesce(s.subscriptionid, '')})
    RETURN coalesce(p.name, p.objectid) AS principal,
           CASE WHEN p:AZUser THEN 'user' WHEN p:AZGroup THEN 'group' WHEN p:AZServicePrincipal THEN 'sp' ELSE 'unknown' END AS type,
           coalesce(p.usertype, '') = 'Guest' AS guest,
           coalesce(p.onpremisessecurityidentifier, '') <> '' OR coalesce(p.onpremisessyncenabled, false) AS synced,
           coalesce(p.rm_stub, false) AS stub, type(r) AS edge, coalesce(r.role, '') AS role, s.name AS scope,
           CASE WHEN s:AZTenant THEN 'tenant' WHEN s:AZManagementGroup THEN 'managementGroup'
                WHEN s:AZSubscription THEN 'subscription' WHEN s:AZResourceGroup THEN 'resourceGroup' ELSE 'resource' END AS scopeKind,
           coalesce(sub.name, '') AS subscription`,
  azVms: `
    MATCH (v:AZVM) WHERE v.state = 'running'
    OPTIONAL MATCH (v)-[:AZManagedIdentity]->(:AZBase)-[r]->(s:AZBase) WHERE type(r) IN $edges
    WITH v, collect(coalesce(r.role, type(r)) + ' on ' + s.name) AS roles,
         sum(CASE WHEN type(r) IN $control THEN 1 ELSE 0 END) AS privileged
    OPTIONAL MATCH (d:Device)-[:CLOUD_INSTANCE]->(v)
    OPTIONAL MATCH (h:Host)-[:CLOUD_INSTANCE]->(v)
    OPTIONAL MATCH (h)-[:ASSIGNED_TO]->(d3:Device)
    OPTIONAL MATCH (sub:AZSubscription {objectid: '/SUBSCRIPTIONS/' + v.subscriptionid})
    RETURN v.name AS name, v.objectid AS id, coalesce(sub.name, v.subscriptionid) AS subscription,
           coalesce(v.public_ips, []) AS publicIps, coalesce(v.open_ports, []) AS openPorts,
           roles AS identityRoles, privileged > 0 AS identityPrivileged,
           collect(DISTINCT d.id) + collect(DISTINCT d3.id) AS devices`,
  azStorage: `
    MATCH (s:AZStorageAccount)
    OPTIONAL MATCH (sub:AZSubscription {objectid: '/SUBSCRIPTIONS/' + s.subscriptionid})
    RETURN s.name AS name, coalesce(sub.name, s.subscriptionid) AS subscription, s.blob_public_access AS blobPublic,
           coalesce(s.public_network, '') AS publicNetwork, coalesce(s.default_action, '') AS defaultAction,
           s.https_only AS httpsOnly, coalesce(s.min_tls, '') AS minTls`,
  azKeyVaults: `
    MATCH (k:AZKeyVault)
    OPTIONAL MATCH (sub:AZSubscription {objectid: '/SUBSCRIPTIONS/' + k.subscriptionid})
    RETURN k.name AS name, coalesce(sub.name, k.subscriptionid) AS subscription, k.purge_protection AS purgeProtection,
           k.soft_delete AS softDelete, coalesce(k.public_network, '') AS publicNetwork, coalesce(k.default_action, '') AS defaultAction`,
  gcpOrganizations: `
    MATCH (o:GCPOrganization) RETURN o.objectid AS name, coalesce(o.domain, '') AS domain`,
  gcpProjects: `
    MATCH (p:GCPProject) RETURN p.projectid AS id ORDER BY id`,
  gcpBindings: `
    MATCH (m:GCPBase)-[r]->(h:GCPBase) WHERE type(r) IN $edges
    RETURN m.name AS member,
           CASE WHEN m:GCPUser THEN 'user' WHEN m:GCPGroup THEN 'group' WHEN m:GCPServiceAccount THEN 'sa'
                WHEN m:GCPDomain THEN 'domain' WHEN m:GCPPublic THEN 'public' ELSE 'principal' END AS type,
           coalesce(m.domain, '') AS domain, type(r) AS edge, coalesce(r.role, '') AS role, h.name AS resource,
           CASE WHEN h:GCPOrganization THEN 'organization' WHEN h:GCPFolder THEN 'folder' WHEN h:GCPProject THEN 'project'
                ELSE 'serviceAccount' END AS resourceKind,
           coalesce(r.conditional, false) AS conditional`,
  gcpInstances: `
    MATCH (i:GCPInstance) WHERE i.state = 'running'
    OPTIONAL MATCH (d:Device)-[:CLOUD_INSTANCE]->(i)
    OPTIONAL MATCH (h:Host)-[:CLOUD_INSTANCE]->(i)
    OPTIONAL MATCH (h)-[:ASSIGNED_TO]->(d3:Device)
    RETURN i.name AS name, i.projectid AS project, coalesce(i.public_ips, []) AS publicIps, coalesce(i.open_ports, []) AS openPorts,
           coalesce(i.identity_privileged, false) AS identityPrivileged, coalesce(i.default_sa, false) AS defaultSa,
           coalesce(i.service_accounts, []) AS serviceAccounts, coalesce(i.serial_port, false) AS serialPort,
           collect(DISTINCT d.id) + collect(DISTINCT d3.id) AS devices`,
  gcpServiceAccounts: `
    MATCH (s:GCPServiceAccount) WHERE s.stub IS NULL
    RETURN s.email AS email, s.projectid AS project, coalesce(s.privileged, false) AS privileged, coalesce(s.privileged_via, []) AS via,
           coalesce(s.user_keys, 0) AS userKeys, coalesce(s.key_created, []) AS keyCreated, coalesce(s.disabled, false) AS disabled,
           coalesce(s.default, false) AS default`,
  gcpBuckets: `
    MATCH (b:GCPBucket)
    RETURN b.name AS name, b.projectid AS project, b.public AS public, coalesce(b.public_roles, []) AS publicRoles`,
  licenses: `
    MATCH (p:Package)
    WITH CASE WHEN p.licenseConcluded IS NOT NULL AND p.licenseConcluded <> 'NOASSERTION'
              THEN p.licenseConcluded ELSE coalesce(p.licenseDeclared,'NOASSERTION') END AS license
    RETURN license, count(*) AS packages ORDER BY packages DESC`,
};

async function safe<T>(
  warnings: DatasetWarning[],
  part: DatasetPart,
  fn: () => Promise<T>,
  fallback: T,
): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    warnings.push({ code: "failed", part, detail: e instanceof Error ? e.message : String(e) });
    return fallback;
  }
}

async function loadLive(): Promise<Dataset> {
  const warnings: DatasetWarning[] = [];
  // Fail fast (and loudly) when the database is down.
  const countRows = await readRows<{ label: string; c: number }>(Q.counts);
  const counts: Record<string, number> = {};
  for (const r of countRows) counts[r.label] = r.c;

  const [devices, vulns, services, adUsers, adComputers] = await Promise.all([
    safe(warnings, "devices", () => readRows<DeviceRow>(Q.devices), []),
    safe(warnings, "vulnerabilities", () => readRows<Record<string, unknown>>(Q.vulns), []),
    safe(warnings, "services", () => readRows<ServiceRow>(Q.services), []),
    safe(warnings, "adUsers", () => readRows<AdUserRow>(Q.adUsers), []),
    safe(warnings, "adComputers", () => readRows<AdComputerRow>(Q.adComputers), []),
  ]);
  const [daMembers, daSessions, dcsync, kerb, licenses, links, aiComponents, smbHosts] = await Promise.all([
    safe(warnings, "domainAdmins", () => readRows<{ name: string }>(Q.daMembers), []),
    safe(warnings, "daSessions", () => readRows<{ computer: string; user: string }>(Q.daSessions), []),
    safe(warnings, "dcsync", () => readRows<{ name: string }>(Q.dcsync), []),
    safe(warnings, "kerberoastable", () => readRows<{ name: string }>(Q.kerberoastableToDA), []),
    safe(warnings, "licenses", () => readRows<{ license: string; packages: number }>(Q.licenses), []),
    safe(
      warnings,
      "machineLinks",
      () => readRows<{ computer: string; method: string; device: string | null; ips: string[]; hostDevices: string[] }>(Q.machineLinks),
      [],
    ),
    safe(warnings, "aiComponents", () => readRows<{ name: string; version: string; devices: string[] }>(Q.aiComponents, { re: aiPackageRegex() }), []),
    safe(warnings, "smbHosts", () => readRows<{ host: string; signing: string }>(Q.smbHosts), []),
  ]);
  const [entraRoles, entraOwners] = counts.AZRole
    ? await Promise.all([
        safe(warnings, "entra", () => readRows<EntraRoleRow>(Q.entraRoles), []),
        safe(
          warnings,
          "entra",
          () => readRows<EntraOwnerRow>(Q.entraOwners, { roles: privilegedRoleNames(), templates: PRIVILEGED_TEMPLATES }),
          [],
        ),
      ])
    : [[], []];
  const aws: AwsData = counts.AWSAccount
    ? await safe(
        warnings,
        "aws",
        async () => {
          const [accounts, users, roles, instances, buckets] = await Promise.all([
            readRows<AwsAccountRow>(Q.awsAccounts),
            readRows<AwsUserRow>(Q.awsUsers),
            readRows<AwsRoleRow>(Q.awsRoles),
            readRows<AwsInstanceRow>(Q.awsInstances),
            readRows<AwsBucketRow>(Q.awsBuckets),
          ]);
          return {
            accounts,
            users,
            roles,
            instances: instances.map((i) => ({
              ...i,
              openPorts: Array.from(new Set(i.openPorts)).sort(),
              devices: Array.from(new Set(i.devices.filter(Boolean))),
            })),
            buckets,
          };
        },
        EMPTY_AWS,
      )
    : EMPTY_AWS;

  const azure: AzureData = counts.AZSubscription
    ? await safe(
        warnings,
        "azure",
        async () => {
          const p = { edges: AZ_RBAC_EDGES, control: [...CONTROL_EDGES] };
          const [subscriptions, rbac, vms, storage, keyVaults] = await Promise.all([
            readRows<{ name: string; id: string }>(Q.azSubscriptions),
            readRows<AzRbacRow>(Q.azRbac, p),
            readRows<AzVmRow>(Q.azVms, p),
            readRows<AzStorageRow>(Q.azStorage),
            readRows<AzKeyVaultRow>(Q.azKeyVaults),
          ]);
          return {
            subscriptions,
            rbac,
            vms: vms.map((v) => ({ ...v, devices: Array.from(new Set(v.devices.filter(Boolean))) })),
            storage,
            keyVaults,
          };
        },
        EMPTY_AZURE,
      )
    : EMPTY_AZURE;

  const gcp: GcpData = counts.GCPProject
    ? await safe(
        warnings,
        "gcp",
        async () => {
          const [organizations, projects, bindings, instances, serviceAccounts, buckets] = await Promise.all([
            readRows<{ name: string; domain: string }>(Q.gcpOrganizations),
            readRows<{ id: string }>(Q.gcpProjects),
            readRows<GcpBindingRow>(Q.gcpBindings, { edges: GCP_ROLE_EDGES }),
            readRows<GcpInstanceRow>(Q.gcpInstances),
            readRows<GcpServiceAccountRow>(Q.gcpServiceAccounts),
            readRows<GcpBucketRow>(Q.gcpBuckets),
          ]);
          return {
            organizations,
            projects,
            bindings,
            instances: instances.map((i) => ({ ...i, devices: Array.from(new Set(i.devices.filter(Boolean))) })),
            serviceAccounts: serviceAccounts.map((s) => ({ ...s, userKeys: Number(s.userKeys) })),
            buckets,
          };
        },
        EMPTY_GCP,
      )
    : EMPTY_GCP;

  const vulnRows: VulnRow[] = vulns.map((r) => ({
    vuln: String(r.vuln),
    severity: normalizeSeverity(r.severity),
    cvss: Number(r.cvss) || 0,
    epss: Number(r.epss) || 0,
    kev: truthy(r.kev),
    description: String(r.description ?? ""),
    urls: (r.urls as string[]) ?? [],
    component: String(r.component),
    version: String(r.version ?? ""),
    purl: String(r.purl ?? ""),
    fixedIn: String(r.fixedIn ?? ""),
    fixState: String(r.fixState ?? ""),
    vex: String(r.vex ?? "") || undefined,
    vexJustification: String(r.vexJustification ?? "") || undefined,
    vexSource: String(r.vexSource ?? "") || undefined,
    devices: ((r.devices as string[]) ?? []).filter(Boolean),
  }));

  return {
    source: "memgraph",
    generatedAt: new Date().toISOString(),
    counts,
    devices,
    vulns: vulnRows.filter((v) => !VEX_SUPPRESS.has(v.vex ?? "")),
    suppressedVulns: vulnRows.filter((v) => VEX_SUPPRESS.has(v.vex ?? "")),
    services: services.map((s) => ({ ...s, port: Number(s.port) })),
    aiComponents,
    smbHosts,
    adUsers: adUsers.map((u) => ({ ...u, hasspn: truthy(u.hasspn) })),
    adComputers,
    entraRoles,
    entraOwners,
    aws,
    azure,
    gcp,
    daMembers: daMembers.map((r) => r.name),
    daSessions,
    dcsync: dcsync.map((r) => r.name),
    kerberoastableToDA: kerb.map((r) => r.name),
    machineLinks: mergeLinks(
      links.map((l) => ({
        computer: l.computer,
        devices: [l.device, ...(l.hostDevices ?? [])].filter((x): x is string => !!x),
        hosts: l.ips ?? [],
        methods: l.method ? [l.method] : [],
      })),
    ),
    licenses,
    components: counts.Component ?? 0,
    warnings,
  };
}

/** One row per computer, however many hosts and devices it links to. */
function mergeLinks(rows: MachineLinkRow[]): MachineLinkRow[] {
  const by = new Map<string, MachineLinkRow>();
  for (const r of rows) {
    const m = by.get(r.computer) ?? { computer: r.computer, devices: [], hosts: [], methods: [] };
    m.devices = Array.from(new Set([...m.devices, ...r.devices]));
    m.hosts = Array.from(new Set([...m.hosts, ...r.hosts]));
    m.methods = Array.from(new Set([...m.methods, ...r.methods]));
    by.set(r.computer, m);
  }
  return Array.from(by.values());
}

// ---------------------------------------------------------------------------
// Mock (demo dataset)
// ---------------------------------------------------------------------------

type Graph = { nodes: ItopsyNode[]; edges: BaseEdge[] };
type AnyNode = ItopsyNode & Record<string, unknown>;

/** Demo tenant: a synced admin, an over-privileged automation app, a guest. */
const MOCK_ENTRA: Pick<Dataset, "entraRoles" | "entraOwners"> = {
  entraRoles: [
    { principal: "ADMINISTRATOR@ITOPSY.ONMICROSOFT.COM", type: "user", role: "GLOBAL ADMINISTRATOR@ITOPSY", template: "62E90394-69F5-4237-9190-012177145E10", via: "", guest: false, synced: false, enabled: true },
    { principal: "JDOE@ITOPSY.LOCAL", type: "user", role: "GLOBAL ADMINISTRATOR@ITOPSY", template: "62E90394-69F5-4237-9190-012177145E10", via: "CLOUD ADMINS@ITOPSY", guest: false, synced: true, enabled: true },
    { principal: "CLOUD ADMINS@ITOPSY", type: "group", role: "GLOBAL ADMINISTRATOR@ITOPSY", template: "62E90394-69F5-4237-9190-012177145E10", via: "", guest: false, synced: false, enabled: true },
    { principal: "BACKUP AUTOMATION@ITOPSY", type: "sp", role: "PRIVILEGED ROLE ADMINISTRATOR@ITOPSY", template: "E8611AB8-C189-46E8-94E1-60213AB1F814", via: "", guest: false, synced: false, enabled: true },
    { principal: "VENDOR_EXAMPLE.COM#EXT#@ITOPSY.ONMICROSOFT.COM", type: "user", role: "HELPDESK ADMINISTRATOR@ITOPSY", template: "", via: "", guest: true, synced: false, enabled: true },
  ],
  entraOwners: [{ owner: "VENDOR_EXAMPLE.COM#EXT#@ITOPSY.ONMICROSOFT.COM", target: "BACKUP AUTOMATION@ITOPSY", roles: ["PRIVILEGED ROLE ADMINISTRATOR"] }],
};

/** Demo AWS account: the usual misconfigurations, and a web server the demo agent runs on. */
const MOCK_AWS: AwsData = {
  accounts: [
    { id: "123456789012", name: "itopsy-prod", rootMfa: false, rootKeys: true, rootLastUsed: "2026-11-01T10:00:00Z", pwKnown: true, pwPresent: false, pwMinLength: 0, pwComplexity: false },
  ],
  users: [
    { name: "ALICE@123456789012", account: "123456789012", report: true, password: true, mfa: false, passwordLastUsed: "2026-12-10T09:00:00Z", keyRotated: ["2022-03-04T05:06:07Z"], keyLastUsed: ["2026-12-01T00:00:00Z"], admin: true, escalate: false, via: ["group admins"] },
    { name: "CI@123456789012", account: "123456789012", report: true, password: false, mfa: false, passwordLastUsed: "", keyRotated: ["2026-06-01T00:00:00Z"], keyLastUsed: [""], admin: false, escalate: true, via: ["deploy (inline)"] },
  ],
  roles: [
    { name: "VENDOR-AUDIT@123456789012", account: "123456789012", admin: true, escalate: false, anyone: false, trustAccounts: ["999988887777"], externalId: false, serviceLinked: false },
  ],
  instances: [
    { name: "web01", id: "i-0a1b2c3d4e5f60718", account: "123456789012", region: "eu-west-1", publicIp: "203.0.113.10", imdsV1: true, openPorts: ["tcp/22", "tcp/443"], role: "WEB@123456789012", roleAdmin: false, devices: [] },
  ],
  buckets: [{ name: "itopsy-public-site", account: "123456789012", public: true, blockPublic: false }],
};

/** Demo Azure subscription: the usual misconfigurations, and a web server the demo agent runs on. */
const MOCK_AZURE: AzureData = {
  subscriptions: [{ name: "Production", id: "0B1F6471-1BF0-4DDA-AEC3-111122223333" }],
  rbac: [
    { principal: "DEPLOY PIPELINE@ITOPSY", type: "sp", guest: false, synced: false, stub: false, edge: "AZOwner", role: "Owner", scope: "Production", scopeKind: "subscription", subscription: "Production" },
    { principal: "VENDOR_EXAMPLE.COM#EXT#@ITOPSY.ONMICROSOFT.COM", type: "user", guest: true, synced: false, stub: false, edge: "AZContributor", role: "Contributor", scope: "Production", scopeKind: "subscription", subscription: "Production" },
    { principal: "JDOE@ITOPSY.LOCAL", type: "user", guest: false, synced: true, stub: false, edge: "AZOwner", role: "Owner", scope: "Production", scopeKind: "subscription", subscription: "Production" },
    { principal: "WEB01", type: "sp", guest: false, synced: false, stub: false, edge: "AZContributor", role: "Contributor", scope: "prod-rg", scopeKind: "resourceGroup", subscription: "Production" },
  ],
  vms: [
    { name: "web01", id: "/SUBSCRIPTIONS/0B1F6471-1BF0-4DDA-AEC3-111122223333/RESOURCEGROUPS/PROD-RG/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/WEB01", subscription: "Production", publicIps: ["20.31.0.10"], openPorts: ["tcp/22", "tcp/443"], identityRoles: ["Contributor on prod-rg"], identityPrivileged: true, devices: [] },
  ],
  storage: [{ name: "itopsypublicsa", subscription: "Production", blobPublic: true, publicNetwork: "Enabled", defaultAction: "Allow", httpsOnly: true, minTls: "TLS1_0" }],
  keyVaults: [{ name: "itopsy-prod-kv", subscription: "Production", purgeProtection: false, softDelete: true, publicNetwork: "Enabled", defaultAction: "Allow" }],
};

/** Demo GCP project: an outside owner, a public bucket and an exposed VM running as the default service account. */
const MOCK_GCP: GcpData = {
  organizations: [{ name: "organizations/9", domain: "itopsy.example" }],
  projects: [{ id: "itopsy-prod-1" }],
  bindings: [
    { member: "contractor@gmail.com", type: "user", domain: "gmail.com", edge: "GCPOwner", role: "roles/owner", resource: "itopsy-prod-1", resourceKind: "project", conditional: false },
    { member: "dev@itopsy.example", type: "user", domain: "itopsy.example", edge: "GCPCanImpersonate", role: "roles/iam.serviceAccountTokenCreator", resource: "itopsy-prod-1", resourceKind: "project", conditional: false },
  ],
  instances: [
    { name: "web-1", project: "itopsy-prod-1", publicIps: ["34.76.1.2"], openPorts: ["tcp/22", "tcp/80", "tcp/443"], identityPrivileged: true, defaultSa: true, serviceAccounts: ["111-compute@developer.gserviceaccount.com"], serialPort: false, devices: [] },
  ],
  serviceAccounts: [
    { email: "111-compute@developer.gserviceaccount.com", project: "itopsy-prod-1", privileged: true, via: ["editor on projects/itopsy-prod-1"], userKeys: 1, keyCreated: ["2024-01-01T00:00:00Z"], disabled: false, default: true },
  ],
  buckets: [{ name: "itopsy-public-assets", project: "itopsy-prod-1", public: true, publicRoles: ["roles/storage.objectViewer (allUsers)"] }],
};

async function loadMock(): Promise<Dataset> {
  const [infra, identity, bom, compliance, daSessions, dcsync, kerb, das] =
    await Promise.all([
      readMock<Graph>("infra"),
      readMock<Graph>("identity"),
      readMock<Graph>("bom"),
      readMock<Graph>("compliance"),
      readMock<Graph>("domain_admin_sessions"),
      readMock<Graph>("users_with_dcsync"),
      readMock<Graph>("kerberoastable_to_da"),
      readMock<Graph>("find_all_domain_admins"),
    ]);

  const counts: Record<string, number> = {};
  const labelOf: Record<string, string> = {
    device: "Device", host: "Host", ipaddr: "IPAddress", mac: "MACAddress", os: "OperatingSystem",
    service: "Service", software: "Software", subnet: "Subnet", bomroot: "RootComponent",
    bomcomp: "Component", wuser: "User", wcomputer: "Computer", wgroup: "Group", wdomain: "Domain",
    wou: "OU", wgpo: "GPO", wcontainer: "Container", wenterpriseca: "EnterpriseCA", wrootca: "RootCA",
    waiaca: "AIACA", wntauthstore: "NTAuthStore", wcerttemplate: "CertTemplate", file: "File",
    package: "Package", spdxdocument: "SPDXDocument", vuln: "Vulnerability",
  };
  const seen = new Set<string>();
  for (const g of [infra, identity, bom, compliance]) {
    for (const n of g.nodes) {
      const key = `${n.kind}:${n.id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const l = labelOf[n.kind] ?? n.kind;
      counts[l] = (counts[l] ?? 0) + 1;
    }
  }

  const byId = new Map(infra.nodes.map((n) => [n.id, n as AnyNode]));
  const services: ServiceRow[] = [];
  for (const e of infra.edges) {
    if (e.label !== "EXPOSES") continue;
    const h = byId.get(e.start);
    const s = byId.get(e.end);
    if (!h || !s) continue;
    const ipEdge = infra.edges.find((x) => x.start === h.id && x.label === "HAS_IP");
    const ip = ipEdge ? byId.get(ipEdge.end) : undefined;
    services.push({
      host: String(ip?.address ?? h.label),
      os: String(h.osName ?? ""),
      port: Number(s.port),
      protocol: String(s.protocol ?? "tcp"),
      name: String(s.name ?? ""),
      product: String(s.product ?? ""),
      version: String(s.version ?? ""),
    });
  }

  const nodes = identity.nodes as AnyNode[];
  const adUsers: AdUserRow[] = nodes
    .filter((n) => n.kind === "wuser")
    .map((u) => ({
      name: String(u.name ?? u.label),
      enabled: truthy(u.enabled),
      hasspn: truthy(u.hasspn),
      dontreqpreauth: truthy(u.dontreqpreauth),
      pwdneverexpires: truthy(u.pwdneverexpires),
      passwordnotreqd: truthy(u.passwordnotreqd),
      admincount: truthy(u.admincount),
      unconstraineddelegation: truthy(u.unconstraintdelegation),
      lastlogontimestamp: Number(u.lastlogontimestamp) || 0,
    }));
  const adComputers: AdComputerRow[] = nodes
    .filter((n) => n.kind === "wcomputer")
    .map((c) => ({
      name: String(c.name ?? c.label),
      os: String(c.operatingsystem ?? ""),
      enabled: c.enabled === undefined ? true : truthy(c.enabled),
      unconstraineddelegation: truthy(c.unconstraineddelegation),
      haslaps: truthy(c.haslaps),
      isdc: truthy(c.isdc),
    }));

  const names = (g: Graph, kind: string) =>
    Array.from(new Set((g.nodes as AnyNode[]).filter((n) => n.kind === kind).map((n) => String(n.name ?? n.label))));

  const sessions: { computer: string; user: string }[] = [];
  const sById = new Map(daSessions.nodes.map((n) => [n.id, n as AnyNode]));
  for (const e of daSessions.edges) {
    if (e.label !== "HasSession") continue;
    const c = sById.get(e.start);
    const u = sById.get(e.end);
    if (c && u) sessions.push({ computer: String(c.name ?? c.label), user: String(u.name ?? u.label) });
  }

  const bomById = new Map(bom.nodes.map((n) => [n.id, n]));
  const bomDevices = bom.nodes.flatMap((n) => (n.kind === "device" ? [n.hostname || n.label] : []));
  const vulnRows = bom.edges.flatMap((e): VulnRow[] => {
    const c = bomById.get(e.start);
    const v = bomById.get(e.end);
    if (e.label !== "HAS_VULNERABILITY" || c?.kind !== "bomcomp" || v?.kind !== "vuln") return [];
    const vex = e as BaseEdge & { vexJustification?: string; vexSource?: string };
    return [{
      vuln: v.vulnId, severity: v.severity, cvss: v.cvss, epss: v.epss, kev: v.kev, description: v.description, urls: v.urls,
      component: c.name, version: c.version, purl: c.purl, fixedIn: e.fixedIn ?? "", fixState: e.fixState ?? "",
      vex: vex.vexStatus, vexJustification: vex.vexJustification, vexSource: vex.vexSource, devices: bomDevices,
    }];
  });

  const licCount = new Map<string, number>();
  for (const p of compliance.nodes as AnyNode[]) {
    if (p.kind !== "package") continue;
    const concl = String(p.licenseConcluded ?? "");
    const lic = concl && concl !== "NOASSERTION" ? concl : String(p.licenseDeclared || "NOASSERTION");
    licCount.set(lic, (licCount.get(lic) ?? 0) + 1);
  }

  // SAME_AS edges in the demo infra graph link AD computers to scanned hosts.
  const linkRows: MachineLinkRow[] = [];
  for (const e of infra.edges) {
    if (e.label !== "SAME_AS") continue;
    const c = byId.get(e.start);
    const t = byId.get(e.end);
    if (!c || !t) continue;
    const ipEdge = infra.edges.find((x) => x.start === t.id && x.label === "HAS_IP");
    const ip = ipEdge ? byId.get(ipEdge.end) : undefined;
    linkRows.push({
      computer: String(c.name ?? c.label),
      devices: t.kind === "device" ? [String(t.hostname ?? t.label)] : [],
      hosts: ip ? [String(ip.address)] : [],
      methods: ["fqdn"],
    });
  }

  const devices: DeviceRow[] = (infra.nodes as AnyNode[])
    .filter((n) => n.kind === "device")
    .map((d) => ({ id: String(d.hostname ?? d.label), os: String(d.os ?? ""), platform: String(d.platform ?? ""), lastIngest: "" }));

  return {
    source: "mock",
    generatedAt: new Date().toISOString(),
    counts,
    devices,
    vulns: vulnRows.filter((v) => !VEX_SUPPRESS.has(v.vex ?? "")),
    suppressedVulns: vulnRows.filter((v) => VEX_SUPPRESS.has(v.vex ?? "")),
    services,
    aiComponents: [],
    smbHosts: [],
    adUsers,
    adComputers,
    ...MOCK_ENTRA,
    aws: MOCK_AWS,
    azure: MOCK_AZURE,
    gcp: MOCK_GCP,
    daMembers: names(das, "wuser"),
    daSessions: sessions,
    dcsync: names(dcsync, "wuser"),
    kerberoastableToDA: names(kerb, "wuser"),
    machineLinks: mergeLinks(linkRows),
    licenses: Array.from(licCount, ([license, packages]) => ({ license, packages })).sort((a, b) => b.packages - a.packages),
    components: counts.Component ?? 0,
    warnings: [],
  };
}

// Short cache: dashboards, mitigations and the assistant share one snapshot.
let cache: { at: number; data: Promise<Dataset> } | null = null;
const TTL_MS = 30_000;

export function loadDataset(force = false): Promise<Dataset> {
  if (!force && cache && Date.now() - cache.at < TTL_MS) return cache.data;
  const data = isMock() ? loadMock() : loadLive();
  cache = { at: Date.now(), data };
  data.catch(() => {
    cache = null;
  });
  return data;
}
