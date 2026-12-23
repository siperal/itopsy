// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface WGPOOptions {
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

  gpcpath: string;
}

export class WGPONode extends BaseNode {
  readonly kind = "wgpo" as const;

  public readonly sublabel: string;

  public readonly distinguishedname: string;
  public readonly domain: string;
  public readonly domainsid: string;
  public readonly isaclprotected: boolean;
  public readonly name: string;
  public readonly objectid: string;
  public readonly samaccountname;
  public readonly whencreated;

  public readonly gpcpath: string;

  constructor(options: WGPOOptions) {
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

    this.gpcpath = options.gpcpath;
  }

  getStyle(): NodeVisualStyle {
    // Policies and templates are diamonds.
    return {
      shape: "diamond",
      color: "#b8488f",
      size: 6,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedWGPONode = Pick<
  WGPONode,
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
  | "gpcpath"
>;
