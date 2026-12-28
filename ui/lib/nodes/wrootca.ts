// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface WRootCAOptions {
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
  certchain: string[];
  certname: string;
  certthumbprint: string;
  hasbasicconstraints: boolean;
}

export class WRootCANode extends BaseNode {
  readonly kind = "wrootca" as const;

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
  public readonly certchain: string[];
  public readonly certname: string;
  public readonly certthumbprint: string;
  public readonly hasbasicconstraints: boolean;

  constructor(options: WRootCAOptions) {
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
    this.certchain = options.certchain;
    this.certname = options.certname;
    this.certthumbprint = options.certthumbprint;
    this.hasbasicconstraints = options.hasbasicconstraints;
  }

  getStyle(): NodeVisualStyle {
    // Certificate authorities are stars, smaller and lighter down the chain.
    return {
      shape: "star",
      color: "#92400e",
      size: 9,
      label: this.label,
      fontSize: 4,
    };
  }
}

export type SerializedWRootCANode = Pick<
  WRootCANode,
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
  | "certchain"
  | "certname"
  | "certthumbprint"
  | "hasbasicconstraints"
>;
