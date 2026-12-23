// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Importing 'neo4j-driver' pulls in Node's net/tls.
import neo4j, {
  type Node as Neo4jNode,
  type Relationship as Neo4jRelationship,
  type Record as Neo4jRecord,
} from "neo4j-driver";
import { BaseEdge, BaseNode } from "./graph";
import { DeviceNode } from "./nodes/device";
import { HostOs } from "./nodes/shared";
import { HostNode } from "./nodes/host";
import { IpAddrNode } from "./nodes/ipaddr";
import { MacNode } from "./nodes/mac";
import { OsNode } from "./nodes/os";
import { ServiceNode } from "./nodes/service";
import { SoftwareNode } from "./nodes/software";
import { SubnetNode } from "./nodes/subnet";
import { BomRootNode } from "./nodes/bom-root";
import { BomCompNode } from "./nodes/bom-comp";
import { WUserNode } from "./nodes/wuser";
import { WComputerNode } from "./nodes/wcomputer";
import { WGroupNode } from "./nodes/wgroup";
import { WDomainNode } from "./nodes/wdomain";
import { WOUNode } from "./nodes/wou";
import { WGPONode } from "./nodes/wgpo";
import { WContainerNode } from "./nodes/wcontainer";
import { WEnterpriseCANode } from "./nodes/wenterpriseca";
import { WRootCANode } from "./nodes/wrootca";
import { WNTAuthStoreNode } from "./nodes/wntauthstore";
import { WAiaCANode } from "./nodes/waiaca";
import { WCertTemplateNode } from "./nodes/wcerttemplate";
import { FileNode } from "./nodes/file";
import { PackageNode } from "./nodes/package";
import { SPDXDocumentNode } from "./nodes/spdxdocument";
import { normalizeSeverity, VulnNode } from "./nodes/vuln";
import { OtherNode } from "./nodes/other";

// identity/start/end are Integer objects, not plain numbers (Bolt ints can
// exceed Number.MAX_SAFE_INTEGER). toNumber() is fine for normal graphs; for
// huge id spaces use .toString() and make BaseCustomNode.id a string instead.
// (Newer drivers also expose a string `elementId` — simpler if your
// Memgraph/driver combo supports it, but identity+Integer works everywhere.)
const toId = (value: unknown): number =>
  neo4j.isInt(value) ? value.toNumber() : Number(value);

// Property coercion: missing values become "" / 0 / [] instead of the
// strings "undefined" / NaN / [[...]].
const s = (v: unknown): string =>
  v === null || v === undefined ? "" : String(neo4j.isInt(v) ? v.toNumber() : v);
const num = (v: unknown): number =>
  neo4j.isInt(v) ? v.toNumber() : v === null || v === undefined ? 0 : Number(v);
const arr = <T = string>(v: unknown): T[] =>
  Array.isArray(v) ? (v as T[]) : v === null || v === undefined ? [] : [v as T];
const bool = (v: unknown): boolean => v === true || v === "true";

const mapNode = (node: Neo4jNode): BaseNode => {
  const id = toId(node.identity);
  const props = node.properties;

  if (node.labels.includes("Device")) {
    return new DeviceNode({
      id: id,
      label: s(props.hostname),
      sublabel: s(props.username),
      hostname: s(props.hostname),
      platform: s(props.platform),
      kernel: s(props.kernel),
      ram: num(props.ram),
      interfaces: s(props.interfaces),
      username: s(props.username),
      home: s(props.home),
      os: s(props.os) as HostOs,
    });
  }

  if (node.labels.includes("Host")) {
    return new HostNode({
      id: id,
      label: s(props.hostname) || s(props.os_name) || s(props.device_type) || "Host",
      sublabel: s(props.hostname) ? s(props.os_name) : s(props.device_id),
      osAccuracy: num(props.os_accuracy),
      osName: s(props.os_name),
      deviceId: s(props.device_id),
      hostnames: arr(props.hostnames),
    });
  }

  if (node.labels.includes("IPAddress")) {
    return new IpAddrNode({
      id: id,
      label: s(props.address),
      sublabel: "",
      address: s(props.address),
    });
  }

  if (node.labels.includes("MACAddress")) {
    return new MacNode({
      id: id,
      label: s(props.address),
      sublabel: s(props.vendor),
      address: s(props.address),
      vendor: s(props.vendor),
    });
  }

  if (node.labels.includes("OperatingSystem")) {
    return new OsNode({
      id: id,
      label: s(props.cpe),
      sublabel: s(props.family),
      cpe: s(props.cpe),
      family: s(props.family),
      generation: s(props.generation),
      oskind: s(props.oskind),
      vendor: s(props.vendor),
    });
  }

  if (node.labels.includes("Service")) {
    return new ServiceNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.product),
      confidence: num(props.confidence),
      name: s(props.name),
      port: num(props.port),
      product: s(props.product),
      protocol: s(props.protocol),
      version: s(props.version),
    });
  }

  if (node.labels.includes("Software")) {
    return new SoftwareNode({
      id,
      label: s(props.product),
      sublabel: s(props.version),
      cpe: s(props.cpe),
      product: s(props.product),
      vendor: s(props.vendor),
      version: s(props.version),
    });
  }

  if (node.labels.includes("Subnet")) {
    return new SubnetNode({
      id: id,
      label: s(props.cidr),
      sublabel: s(props.network),
      cidr: s(props.cidr),
      network: s(props.network),
      prefixLen: num(props.prefix_len),
    });
  }

  if (node.labels.includes("RootComponent")) {
    return new BomRootNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.spec_version),
      bomRef: s(props.bom_ref),
      bomTimestamp: s(props.bom_timestamp),
      bomVersion: num(props.bom_version),
      importedAt: s(props.imported_at),
      name: s(props.name),
      serialNumber: s(props.serial_number),
      specVersion: s(props.spec_version),
      version: s(props.version),
    });
  }

  if (node.labels.includes("Component")) {
    return new BomCompNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.version),
      name: s(props.name),
      stub: bool(props.stub),
      purl: s(props.purl),
      version: s(props.version),
      cpe: s(props.cpe),
    });
  }

  if (node.labels.includes("User")) {
    return new WUserNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),

      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      admincount: bool(props.admincount),
      description: s(props.description),
      dontreqpreauth: bool(props.dontreqpreauth),
      enabled: bool(props.enabled),
      hasspn: s(props.hasspn),
      lastlogon: num(props.lastlogon),
      lastlogontimestamp: num(props.lastlogontimestamp),
      passwordnotreqd: bool(props.passwordnotreqd),
      pwdlastset: num(props.pwdlastset),
      pwdneverexpires: bool(props.pwdneverexpires),
      sensitive: bool(props.sensitive),
      serviceprincipalnames: arr(props.serviceprincipalnames),
      sidhistory: arr(props.sidhistory),
      trustedtoauth: bool(props.trustedtoauth),
      unconstraintdelegation: bool(props.unconstraineddelegation),
      displayname: s(props.displayname),
    });
  }

  if (node.labels.includes("Computer")) {
    return new WComputerNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),

      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      enabled: bool(props.enabled),
      haslaps: bool(props.haslaps),
      isdc: bool(props.isdc),
      lastlogon: num(props.lastlogon),
      lastlogontimestamp: num(props.lastlogontimestamp),
      operatingsystem: s(props.operatingsystem),
      pwdlastset: num(props.pwdlastset),
      serviceprincipalnames: arr(props.serviceprincipalnames),
      sidhistory: arr(props.sidhistory),
      trustedtoauth: bool(props.trustedtoauth),
      unconstraineddelegation: bool(props.unconstraineddelegation),
    });
  }

  if (node.labels.includes("Group")) {
    return new WGroupNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),

      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      adminaccount: bool(props.adminaccount),
      description: s(props.description),
      reconcile: bool(props.reconcile),
    });
  }

  if (node.labels.includes("Domain")) {
    return new WDomainNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),

      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      collected: bool(props.collected),
      functionallevel: num(props.functionallevel),
    });
  }

  if (node.labels.includes("OU")) {
    return new WOUNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),

      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      blocksinheritance: bool(props.blocksinheritance),
    });
  }

  if (node.labels.includes("GPO")) {
    return new WGPONode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),

      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      gpcpath: s(props.gpcpath),
    });
  }

  if (node.labels.includes("Container")) {
    return new WContainerNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),
      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
    });
  }

  if (node.labels.includes("EnterpriseCA")) {
    return new WEnterpriseCANode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),
      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      basicconstraintpathlength: num(props.basicconstraintpathlength),
      caname: s(props.caname),
      casecuritycollected: bool(props.casecuritycollected),
      certchain: arr(props.certchain),
      certname: s(props.certname),
      certthumbprint: s(props.certthumbprint),
      dnshostname: s(props.dnshostname),
      enrollmentagentrestrictionscollected: bool(props.enrollmentagentrestrictionscollected,
      ),
      flags: s(props.flags),
      hasbasicconstraints: bool(props.hasbasicconstraints),
      isuserspecifiessanenabledcollected: bool(props.isuserspecifiessanenabledcollected,
      ),
    });
  }

  if (node.labels.includes("RootCA")) {
    return new WRootCANode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),
      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      basicconstraintpathlength: num(props.basicconstraintpathlength),
      certchain: arr(props.certchain),
      certname: s(props.certname),
      certthumbprint: s(props.certthumbprint),
      hasbasicconstraints: bool(props.hasbasicconstraints),
    });
  }

  if (node.labels.includes("NTAuthStore")) {
    return new WNTAuthStoreNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),
      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      certthumbprints: arr(props.certthumbprints),
    });
  }

  if (node.labels.includes("AIACA")) {
    return new WAiaCANode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),
      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      basicconstraintpathlength: num(props.basicconstraintpathlength),
      certchain: arr(props.certchain),
      certname: s(props.certname),
      certthumbprint: s(props.certthumbprint),
      crosscertificatepair: arr(props.crosscertificatepair),
      hasbasicconstraints: bool(props.hasbasicconstraints),
      hascrosscertificatepair: bool(props.hascrosscertificatepair),
    });
  }

  if (node.labels.includes("CertTemplate")) {
    return new WCertTemplateNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.objectid),
      distinguishedname: s(props.distinguishedname),
      domain: s(props.domain),
      domainsid: s(props.domainsid),
      isaclprotected: bool(props.isaclprotected),
      name: s(props.name),
      objectid: s(props.objectid),
      samaccountname: s(props.samaccountname),
      whencreated: num(props.whencreated),

      applicationpolicies: arr(props.applicationpolicies),
      authenticationenabled: bool(props.authenticationenabled),
      authorizedsignatures: num(props.authorizedsignatures),
      certificateapplicationpolicy: arr(props.certificateapplicationpolicy),
      certificatenameflag: s(props.certificatenameflag),
      displayname: s(props.displayname),
      effectiveekus: arr(props.effectiveekus),
      ekus: arr(props.ekus),
      enrolleesuppliessubject: bool(props.enrolleesuppliessubject),
      enrollmentflag: s(props.enrollmentflag),
      issuancepolicies: arr(props.issuancepolicies),
      nosecurityextension: bool(props.nosecurityextension),
      oid: s(props.oid),
      renewalperiod: s(props.renewalperiod),
      requiresmanagerapproval: bool(props.requiresmanagerapproval),
      schemaversion: num(props.schemaversion),
      subjectaltrequiredns: bool(props.subjectaltrequiredns),
      subjectaltrequiredomaindns: bool(props.subjectaltrequiredomaindns),
      subjectaltrequireemail: bool(props.subjectaltrequireemail),
      subjectaltrequirespn: bool(props.subjectaltrequirespn),
      subjectaltrequireupn: bool(props.subjectaltrequireupn),
      subjectrequireemail: bool(props.subjectrequireemail),
      validityperiod: s(props.validityperiod),
    });
  }

  if (node.labels.includes("File")) {
    return new FileNode({
      id: id,
      label: s(props.fileName),
      sublabel: s(props.spdxID),
      copyrightText: s(props.copyrightText),
      fileName: s(props.fileName),
      fileTypes: arr(props.fileTypes),
      licenseConcluded: s(props.licenseConcluded),
      licenseInfoInFiles: arr(props.licenseInfoInFiles),
      md5: s(props.md5),
      sha1: s(props.sha1),
      sha256: s(props.sha256),
      spdxID: s(props.spdxID),
    });
  }

  if (node.labels.includes("Package")) {
    return new PackageNode({
      id: id,
      label: s(props.name),
      sublabel: s(props.version),
      copyrightText: s(props.copyrightText),
      downloadLocation: s(props.downloadLocation),
      filesAnalyzed: bool(props.filesAnalyzed),
      licenseConcluded: s(props.licenseConcluded),
      licenseDeclared: s(props.licenseDeclared),
      md5: s(props.md5),
      name: s(props.name),
      purl: s(props.purl),
      sha1: s(props.sha1),
      sha256: s(props.sha256),
      sourceInfo: s(props.sourceInfo),
      spdxID: s(props.spdxID),
      supplier: s(props.supplier),
      version: s(props.version),
    });
  }

  if (node.labels.includes("SPDXDocument")) {
    return new SPDXDocumentNode({
      id: id,
      label: s(props.name),
      sublabel: arr(props.creators).join(", "),
      created: s(props.created),
      creators: arr(props.creators),
      dataLicense: s(props.dataLicense),
      documentNamespace: s(props.documentNamespace),
      licenseListVersion: s(props.licenseListVersion),
      name: s(props.name),
      spdxID: s(props.spdxID),
      spdxVersion: s(props.spdxVersion),
    });
  }

  if (node.labels.includes("Vulnerability")) {
    return new VulnNode({
      id,
      label: s(props.id),
      sublabel: normalizeSeverity(props.severity),
      vulnId: s(props.id),
      severity: normalizeSeverity(props.severity),
      cvss: num(props.cvss),
      epss: num(props.epss),
      kev: bool(props.kev),
      description: s(props.description),
      urls: arr(props.urls),
    });
  }

  // Unknown or stub node: keep it visible instead of failing the request.
  const plain: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(props)) plain[k] = neo4j.isInt(v) ? v.toNumber() : v;
  return new OtherNode({
    id,
    label:
      s(props.name) || s(props.displayname) || s(props.objectid) || s(props.spdxID) || s(props.id) || s(props.og_id) || node.labels.join(":"),
    // OpenGraph nodes: the kinds, not the generic marker label.
    sublabel: node.labels.filter((l) => l !== "OpenGraph").join(", "),
    labels: node.labels,
    properties: plain,
  });
};

const mapEdge = (rel: Neo4jRelationship): BaseEdge => {
  return {
    id: toId(rel.identity),
    start: toId(rel.start),
    end: toId(rel.end),
    label: rel.type,
    ...(rel.type === "HAS_VULNERABILITY" && {
      fixedIn: String(rel.properties.fixed_in ?? ""),
      fixState: String(rel.properties.fix_state ?? ""),
      ...(rel.properties.vex_status != null && { vexStatus: String(rel.properties.vex_status) }),
    }),
  };
};

// Walks every record and dedupes by id — MATCH (a)-[r]->(b) returns the
// same node repeatedly, once per row.
export function extractGraph(records: Neo4jRecord[]): {
  nodes: BaseNode[];
  edges: BaseEdge[];
} {
  // Lists of nodes/relationships (e.g. collect()) are flattened as well.
  const nodesById = new Map<number, BaseNode>();
  const edgesById = new Map<number, BaseEdge>();

  for (const record of records) {
    const visit = (value: unknown) => {
      if (Array.isArray(value)) {
        value.forEach(visit);
        return;
      }
      if (neo4j.isNode(value)) {
        const n = mapNode(value);
        nodesById.set(n.id, n);
      } else if (neo4j.isRelationship(value)) {
        const e = mapEdge(value);
        edgesById.set(e.id, e);
      } else if (neo4j.isPath(value)) {
        for (const seg of value.segments) {
          const start = mapNode(seg.start);
          const end = mapNode(seg.end);
          nodesById.set(start.id, start);
          nodesById.set(end.id, end);
          const edge = mapEdge(seg.relationship);
          edgesById.set(edge.id, edge);
        }
      }
    };
    record.forEach(visit);
  }

  return {
    nodes: Array.from(nodesById.values()),
    edges: Array.from(edgesById.values()),
  };
}
