// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";
import { isTierZero } from "../identity";
import { PRIVILEGED_BORDER } from "./shared";

interface WGroupOptions {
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

  adminaccount: boolean;
  description: string;
  reconcile: boolean;
}

export class WGroupNode extends BaseNode {
  readonly kind = "wgroup" as const;

  public readonly sublabel: string;

  public readonly distinguishedname: string;
  public readonly domain: string;
  public readonly domainsid: string;
  public readonly isaclprotected: boolean;
  public readonly name: string;
  public readonly objectid: string;
  public readonly samaccountname;
  public readonly whencreated;

  public readonly adminaccount: boolean;
  public readonly description: string;
  public readonly reconcile: boolean;

  constructor(options: WGroupOptions) {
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

    this.adminaccount = options.adminaccount;
    this.description = options.description;
    this.reconcile = options.reconcile;
  }

  getStyle(): NodeVisualStyle {
    const tierZero = isTierZero(this.objectid);
    return {
      shape: "circle",
      color: "#6a5acd",
      size: tierZero ? 7 : 4,
      label: this.label,
      fontSize: tierZero ? 4 : 3,
      borderColor: PRIVILEGED_BORDER,
      borderWidth: tierZero ? 1 : 0,
    };
  }
}

export type SerializedWGroupNode = Pick<
  WGroupNode,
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
  | "adminaccount"
  | "description"
  | "reconcile"
>;
