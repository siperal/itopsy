// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "./graph";
import { BomCompNode, SerializedBomCompNode } from "./nodes/bom-comp";
import { BomRootNode, SerializedBomRootNode } from "./nodes/bom-root";
import { DeviceNode, SerializedDeviceNode } from "./nodes/device";
import { FileNode, SerializedFileNode } from "./nodes/file";
import { HostNode, SerializedHostNode } from "./nodes/host";
import { IpAddrNode, SerializedIpAddrNode } from "./nodes/ipaddr";
import { MacNode, SerializedMacNode } from "./nodes/mac";
import { OsNode, SerializedOsNode } from "./nodes/os";
import { PackageNode, SerializedPackageNode } from "./nodes/package";
import {
  SerializedSPDXDocumentNode,
  SPDXDocumentNode,
} from "./nodes/spdxdocument";
import { SerializedServiceNode, ServiceNode } from "./nodes/service";
import { SerializedSoftwareNode, SoftwareNode } from "./nodes/software";
import { SerializedSubnetNode, SubnetNode } from "./nodes/subnet";
import { SerializedWAiaCANode, WAiaCANode } from "./nodes/waiaca";
import {
  SerializedWCertTemplateNode,
  WCertTemplateNode,
} from "./nodes/wcerttemplate";
import { SerializedWComputerNode, WComputerNode } from "./nodes/wcomputer";
import { SerializedWContainerNode, WContainerNode } from "./nodes/wcontainer";
import { SerializedWDomainNode, WDomainNode } from "./nodes/wdomain";
import {
  SerializedWEnterpriseCANode,
  WEnterpriseCANode,
} from "./nodes/wenterpriseca";
import { SerializedWGPONode, WGPONode } from "./nodes/wgpo";
import { SerializedWGroupNode, WGroupNode } from "./nodes/wgroup";
import {
  SerializedWNTAuthStoreNode,
  WNTAuthStoreNode,
} from "./nodes/wntauthstore";
import { SerializedWOUNode, WOUNode } from "./nodes/wou";
import { SerializedWRootCANode, WRootCANode } from "./nodes/wrootca";
import { SerializedWUserNode, WUserNode } from "./nodes/wuser";
import { SerializedVulnNode, VulnNode } from "./nodes/vuln";
import { OtherNode, SerializedOtherNode } from "./nodes/other";

export type ItopsyNode =
  | SerializedDeviceNode
  | SerializedHostNode
  | SerializedIpAddrNode
  | SerializedMacNode
  | SerializedOsNode
  | SerializedServiceNode
  | SerializedSoftwareNode
  | SerializedSubnetNode
  | SerializedBomRootNode
  | SerializedBomCompNode
  | SerializedWUserNode
  | SerializedWComputerNode
  | SerializedWGroupNode
  | SerializedWDomainNode
  | SerializedWOUNode
  | SerializedWGPONode
  | SerializedWContainerNode
  | SerializedWEnterpriseCANode
  | SerializedWRootCANode
  | SerializedWAiaCANode
  | SerializedWNTAuthStoreNode
  | SerializedWCertTemplateNode
  | SerializedFileNode
  | SerializedPackageNode
  | SerializedSPDXDocumentNode
  | SerializedVulnNode
  | SerializedOtherNode;

export function reviveNode(json: ItopsyNode): BaseNode {
  switch (json.kind) {
    case "device":
      return new DeviceNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        home: json.home,
        hostname: json.hostname,
        interfaces: json.interfaces,
        kernel: json.kernel,
        os: json.os,
        platform: json.platform,
        ram: json.ram,
        username: json.username,
      });
    case "host":
      return new HostNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        deviceId: json.deviceId,
        hostnames: json.hostnames,
        osAccuracy: json.osAccuracy,
        osName: json.osName,
      });
    case "ipaddr":
      return new IpAddrNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        address: json.address,
      });
    case "mac":
      return new MacNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        address: json.address,
        vendor: json.vendor,
      });
    case "os":
      return new OsNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        cpe: json.cpe,
        family: json.family,
        generation: json.generation,
        oskind: json.oskind,
        vendor: json.vendor,
      });
    case "service":
      return new ServiceNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        confidence: json.confidence,
        name: json.name,
        port: json.port,
        product: json.product,
        protocol: json.protocol,
        version: json.version,
      });
    case "software":
      return new SoftwareNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        cpe: json.cpe,
        product: json.product,
        vendor: json.vendor,
        version: json.version,
      });
    case "subnet":
      return new SubnetNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        cidr: json.cidr,
        network: json.network,
        prefixLen: json.prefixLen,
      });
    case "bomroot":
      return new BomRootNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        bomRef: json.bomRef,
        bomTimestamp: json.bomTimestamp,
        bomVersion: json.bomVersion,
        importedAt: json.importedAt,
        name: json.name,
        serialNumber: json.serialNumber,
        specVersion: json.specVersion,
        version: json.version,
      });
    case "bomcomp":
      return new BomCompNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        stub: json.stub,
        purl: json.purl,
        version: json.version,
        cpe: json.cpe,
      });

    case "wuser":
      return new WUserNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        admincount: json.admincount,
        description: json.description,
        displayname: json.displayname,
        dontreqpreauth: json.dontreqpreauth,
        enabled: json.enabled,
        hasspn: json.hasspn,
        lastlogon: json.lastlogon,
        lastlogontimestamp: json.lastlogontimestamp,
        passwordnotreqd: json.passwordnotreqd,
        pwdlastset: json.pwdlastset,
        pwdneverexpires: json.pwdneverexpires,
        sensitive: json.sensitive,
        serviceprincipalnames: json.serviceprincipalnames,
        sidhistory: json.sidhistory,
        trustedtoauth: json.trustedtoauth,
        unconstraintdelegation: json.unconstraintdelegation,
      });
    case "waiaca":
      return new WAiaCANode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        basicconstraintpathlength: json.basicconstraintpathlength,
        certchain: json.certchain,
        certname: json.certname,
        certthumbprint: json.certthumbprint,
        crosscertificatepair: json.crosscertificatepair,
        hasbasicconstraints: json.hasbasicconstraints,
        hascrosscertificatepair: json.hascrosscertificatepair,
      });
    case "wcerttemplate":
      return new WCertTemplateNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        applicationpolicies: json.applicationpolicies,
        authenticationenabled: json.authenticationenabled,
        authorizedsignatures: json.authorizedsignatures,
        certificateapplicationpolicy: json.certificateapplicationpolicy,
        certificatenameflag: json.certificatenameflag,
        displayname: json.displayname,
        effectiveekus: json.effectiveekus,
        ekus: json.ekus,
        enrolleesuppliessubject: json.enrolleesuppliessubject,
        enrollmentflag: json.enrollmentflag,
        issuancepolicies: json.issuancepolicies,
        nosecurityextension: json.nosecurityextension,
        oid: json.oid,
        renewalperiod: json.renewalperiod,
        requiresmanagerapproval: json.requiresmanagerapproval,
        schemaversion: json.schemaversion,
        subjectaltrequiredns: json.subjectaltrequiredns,
        subjectaltrequiredomaindns: json.subjectaltrequiredomaindns,
        subjectaltrequireemail: json.subjectaltrequireemail,
        subjectaltrequirespn: json.subjectaltrequirespn,
        subjectaltrequireupn: json.subjectaltrequireupn,
        subjectrequireemail: json.subjectrequireemail,
        validityperiod: json.validityperiod,
      });
    case "wcomputer":
      return new WComputerNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        enabled: json.enabled,
        haslaps: json.haslaps,
        isdc: json.isdc,
        lastlogon: json.lastlogon,
        lastlogontimestamp: json.lastlogontimestamp,
        operatingsystem: json.operatingsystem,
        pwdlastset: json.pwdlastset,
        serviceprincipalnames: json.serviceprincipalnames,
        sidhistory: json.sidhistory,
        trustedtoauth: json.trustedtoauth,
        unconstraineddelegation: json.unconstraineddelegation,
      });
    case "wcontainer":
      return new WContainerNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
      });
    case "wdomain":
      return new WDomainNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        collected: json.collected,
        functionallevel: json.functionallevel,
      });
    case "wenterpriseca":
      return new WEnterpriseCANode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        basicconstraintpathlength: json.basicconstraintpathlength,
        caname: json.caname,
        casecuritycollected: json.casecuritycollected,
        certchain: json.certchain,
        certname: json.certname,
        certthumbprint: json.certthumbprint,
        dnshostname: json.dnshostname,
        enrollmentagentrestrictionscollected:
          json.enrollmentagentrestrictionscollected,
        flags: json.flags,
        hasbasicconstraints: json.hasbasicconstraints,
        isuserspecifiessanenabledcollected:
          json.isuserspecifiessanenabledcollected,
      });
    case "wgroup":
      return new WGroupNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        adminaccount: json.adminaccount,
        description: json.description,
        reconcile: json.reconcile,
      });
    case "wntauthstore":
      return new WNTAuthStoreNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        certthumbprints: json.certthumbprints,
      });
    case "wou":
      return new WOUNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        blocksinheritance: json.blocksinheritance,
      });
    case "wrootca":
      return new WRootCANode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        basicconstraintpathlength: json.basicconstraintpathlength,
        certchain: json.certchain,
        certname: json.certname,
        certthumbprint: json.certthumbprint,
        hasbasicconstraints: json.hasbasicconstraints,
      });
    case "wgpo":
      return new WGPONode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        name: json.name,
        distinguishedname: json.distinguishedname,
        domain: json.domain,
        domainsid: json.domainsid,
        isaclprotected: json.isaclprotected,
        objectid: json.objectid,
        samaccountname: json.samaccountname,
        whencreated: json.whencreated,
        gpcpath: json.gpcpath,
      });

    case "file":
      return new FileNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        copyrightText: json.copyrightText,
        fileName: json.fileName,
        fileTypes: json.fileTypes,
        licenseConcluded: json.licenseConcluded,
        licenseInfoInFiles: json.licenseInfoInFiles,
        md5: json.md5,
        sha1: json.sha1,
        sha256: json.sha256,
        spdxID: json.spdxID,
      });

    case "package":
      return new PackageNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        copyrightText: json.copyrightText,
        downloadLocation: json.downloadLocation,
        filesAnalyzed: json.filesAnalyzed,
        licenseConcluded: json.licenseConcluded,
        licenseDeclared: json.licenseDeclared,
        md5: json.md5,
        name: json.name,
        purl: json.purl,
        sha1: json.sha1,
        sha256: json.sha256,
        sourceInfo: json.sourceInfo,
        spdxID: json.spdxID,
        supplier: json.supplier,
        version: json.version,
      });

    case "spdxdocument":
      return new SPDXDocumentNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        created: json.created,
        creators: json.creators,
        dataLicense: json.dataLicense,
        documentNamespace: json.documentNamespace,
        licenseListVersion: json.licenseListVersion,
        name: json.name,
        spdxID: json.spdxID,
        spdxVersion: json.spdxVersion,
      });

    case "vuln":
      return new VulnNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        vulnId: json.vulnId,
        severity: json.severity,
        cvss: json.cvss,
        epss: json.epss,
        kev: json.kev,
        description: json.description,
        urls: json.urls,
      });
    case "other":
      return new OtherNode({
        id: json.id,
        label: json.label,
        sublabel: json.sublabel,
        labels: json.labels,
        properties: json.properties,
      });
    default: {
      const exhaustive: never = json;
      throw new Error(`Unknown node kind: ${JSON.stringify(exhaustive)}`);
    }
  }
}

export function toItopsyNode(node: BaseNode | null): ItopsyNode | undefined {
  if (node === null) return undefined;
  switch (node.kind) {
    case "device":
      return node as DeviceNode;
    case "host":
      return node as HostNode;
    case "ipaddr":
      return node as IpAddrNode;
    case "mac":
      return node as MacNode;
    case "os":
      return node as OsNode;
    case "service":
      return node as ServiceNode;
    case "software":
      return node as SoftwareNode;
    case "subnet":
      return node as SubnetNode;
    case "bomroot":
      return node as BomRootNode;
    case "bomcomp":
      return node as BomCompNode;

    case "waiaca":
      return node as WAiaCANode;
    case "wcerttemplate":
      return node as WCertTemplateNode;
    case "wcomputer":
      return node as WComputerNode;
    case "wcontainer":
      return node as WContainerNode;
    case "wdomain":
      return node as WDomainNode;
    case "wenterpriseca":
      return node as WEnterpriseCANode;
    case "wgpo":
      return node as WGPONode;
    case "wgroup":
      return node as WGroupNode;
    case "wntauthstore":
      return node as WNTAuthStoreNode;
    case "wou":
      return node as WOUNode;
    case "wrootca":
      return node as WRootCANode;
    case "wuser":
      return node as WUserNode;

    case "file":
      return node as FileNode;
    case "package":
      return node as PackageNode;
    case "spdxdocument":
      return node as SPDXDocumentNode;
    case "vuln":
      return node as VulnNode;
    case "other":
      return node as OtherNode;
    default:
      return undefined;
  }
}
