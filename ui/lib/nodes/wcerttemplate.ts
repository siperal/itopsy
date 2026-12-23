// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface WCertTemplateOptions {
  id: number;
  label: string;
  sublabel: string;

  distinguishedname: string;
  domain: string;
  domainsid: string;
  isaclprotected: boolean;
  name: string;
  objectid: string;
  samaccountname: string;
  whencreated: number;

  applicationpolicies: string[];
  authenticationenabled: boolean;
  authorizedsignatures: number;
  certificateapplicationpolicy: string[];
  certificatenameflag: string;
  displayname: string;
  effectiveekus: string[];
  ekus: string[];
  enrolleesuppliessubject: boolean;
  enrollmentflag: string;
  issuancepolicies: string[];
  nosecurityextension: boolean;
  oid: string;
  renewalperiod: string;
  requiresmanagerapproval: boolean;
  schemaversion: number;
  subjectaltrequiredns: boolean;
  subjectaltrequiredomaindns: boolean;
  subjectaltrequireemail: boolean;
  subjectaltrequirespn: boolean;
  subjectaltrequireupn: boolean;
  subjectrequireemail: boolean;
  validityperiod: string;
}

export class WCertTemplateNode extends BaseNode {
  readonly kind = "wcerttemplate" as const;

  public readonly sublabel: string;

  public readonly distinguishedname: string;
  public readonly domain: string;
  public readonly domainsid: string;
  public readonly isaclprotected: boolean;
  public readonly name: string;
  public readonly objectid: string;
  public readonly samaccountname;
  public readonly whencreated;

  public readonly applicationpolicies: string[];
  public readonly authenticationenabled: boolean;
  public readonly authorizedsignatures: number;
  public readonly certificateapplicationpolicy: string[];
  public readonly certificatenameflag: string;
  public readonly displayname: string;
  public readonly effectiveekus: string[];
  public readonly ekus: string[];
  public readonly enrolleesuppliessubject: boolean;
  public readonly enrollmentflag: string;
  public readonly issuancepolicies: string[];
  public readonly nosecurityextension: boolean;
  public readonly oid: string;
  public readonly renewalperiod: string;
  public readonly requiresmanagerapproval: boolean;
  public readonly schemaversion: number;
  public readonly subjectaltrequiredns: boolean;
  public readonly subjectaltrequiredomaindns: boolean;
  public readonly subjectaltrequireemail: boolean;
  public readonly subjectaltrequirespn: boolean;
  public readonly subjectaltrequireupn: boolean;
  public readonly subjectrequireemail: boolean;
  public readonly validityperiod: string;

  constructor(options: WCertTemplateOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;

    this.distinguishedname = options.distinguishedname;
    this.domain = options.domain;
    this.domainsid = options.domainsid;
    this.isaclprotected = options.isaclprotected;
    this.name = options.name;
    this.objectid = options.objectid;
    this.samaccountname = options.samaccountname;
    this.whencreated = options.whencreated;

    this.applicationpolicies = options.applicationpolicies;
    this.authenticationenabled = options.authenticationenabled;
    this.authorizedsignatures = options.authorizedsignatures;
    this.certificateapplicationpolicy = options.certificateapplicationpolicy;
    this.certificatenameflag = options.certificatenameflag;
    this.displayname = options.displayname;
    this.effectiveekus = options.effectiveekus;
    this.ekus = options.ekus;
    this.enrolleesuppliessubject = options.enrolleesuppliessubject;
    this.enrollmentflag = options.enrollmentflag;
    this.issuancepolicies = options.issuancepolicies;
    this.nosecurityextension = options.nosecurityextension;
    this.oid = options.oid;
    this.renewalperiod = options.renewalperiod;
    this.requiresmanagerapproval = options.requiresmanagerapproval;
    this.schemaversion = options.schemaversion;
    this.subjectaltrequiredns = options.subjectaltrequiredns;
    this.subjectaltrequiredomaindns = options.subjectaltrequiredomaindns;
    this.subjectaltrequireemail = options.subjectaltrequireemail;
    this.subjectaltrequirespn = options.subjectaltrequirespn;
    this.subjectaltrequireupn = options.subjectaltrequireupn;
    this.subjectrequireemail = options.subjectrequireemail;
    this.validityperiod = options.validityperiod;
  }

  getStyle(): NodeVisualStyle {
    // Same hue as the CAs that publish it, small because there are many.
    return {
      shape: "diamond",
      color: "#b98a1d",
      size: 4,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedWCertTemplateNode = Pick<
  WCertTemplateNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "distinguishedname"
  | "domain"
  | "domainsid"
  | "isaclprotected"
  | "name"
  | "objectid"
  | "samaccountname"
  | "whencreated"
  | "applicationpolicies"
  | "authenticationenabled"
  | "authorizedsignatures"
  | "certificateapplicationpolicy"
  | "certificatenameflag"
  | "displayname"
  | "effectiveekus"
  | "ekus"
  | "enrolleesuppliessubject"
  | "enrollmentflag"
  | "issuancepolicies"
  | "nosecurityextension"
  | "oid"
  | "renewalperiod"
  | "requiresmanagerapproval"
  | "schemaversion"
  | "subjectaltrequiredns"
  | "subjectaltrequiredomaindns"
  | "subjectaltrequireemail"
  | "subjectaltrequirespn"
  | "subjectaltrequireupn"
  | "subjectrequireemail"
  | "validityperiod"
>;
