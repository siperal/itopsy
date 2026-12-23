// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface WEnterpriseCAOptions {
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

  basicconstraintpathlength: number;
  caname: string;
  casecuritycollected: boolean;
  certchain: string[];
  certname: string;
  certthumbprint: string;
  dnshostname: string;
  enrollmentagentrestrictionscollected: boolean;
  flags: string;
  hasbasicconstraints: boolean;
  isuserspecifiessanenabledcollected: boolean;
}

export class WEnterpriseCANode extends BaseNode {
  readonly kind = "wenterpriseca" as const;

  public readonly sublabel: string;

  public readonly distinguishedname: string;
  public readonly domain: string;
  public readonly domainsid: string;
  public readonly isaclprotected: boolean;
  public readonly name: string;
  public readonly objectid: string;
  public readonly samaccountname;
  public readonly whencreated;

  public readonly basicconstraintpathlength: number;
  public readonly caname: string;
  public readonly casecuritycollected: boolean;
  public readonly certchain: string[];
  public readonly certname: string;
  public readonly certthumbprint: string;
  public readonly dnshostname: string;
  public readonly enrollmentagentrestrictionscollected: boolean;
  public readonly flags: string;
  public readonly hasbasicconstraints: boolean;
  public readonly isuserspecifiessanenabledcollected: boolean;

  constructor(options: WEnterpriseCAOptions) {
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

    this.basicconstraintpathlength = options.basicconstraintpathlength;
    this.caname = options.caname;
    this.casecuritycollected = options.casecuritycollected;
    this.certchain = options.certchain;
    this.certname = options.certname;
    this.certthumbprint = options.certthumbprint;
    this.dnshostname = options.dnshostname;
    this.enrollmentagentrestrictionscollected =
      options.enrollmentagentrestrictionscollected;
    this.flags = options.flags;
    this.hasbasicconstraints = options.hasbasicconstraints;
    this.isuserspecifiessanenabledcollected =
      options.isuserspecifiessanenabledcollected;
  }

  getStyle(): NodeVisualStyle {
    // Issues the certificates: one step below the root CA.
    return {
      shape: "star",
      color: "#c2661a",
      size: 8,
      label: this.label,
      fontSize: 4,
    };
  }
}

export type SerializedWEnterpriseCANode = Pick<
  WEnterpriseCANode,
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
  | "basicconstraintpathlength"
  | "caname"
  | "casecuritycollected"
  | "certchain"
  | "certname"
  | "certthumbprint"
  | "dnshostname"
  | "enrollmentagentrestrictionscollected"
  | "flags"
  | "hasbasicconstraints"
  | "isuserspecifiessanenabledcollected"
>;
