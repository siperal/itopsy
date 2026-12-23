// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";
import { PRIVILEGED_BORDER } from "./shared";

interface WComputerOptions {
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

  enabled: boolean;
  haslaps: boolean;
  isdc: boolean;
  lastlogon: number;
  lastlogontimestamp: number;
  operatingsystem: string;
  pwdlastset: number;
  serviceprincipalnames: string[];
  sidhistory: string[];
  trustedtoauth: boolean;
  unconstraineddelegation: boolean;
}

export class WComputerNode extends BaseNode {
  readonly kind = "wcomputer" as const;

  public readonly sublabel: string;

  public readonly distinguishedname: string;
  public readonly domain: string;
  public readonly domainsid: string;
  public readonly isaclprotected: boolean;
  public readonly name: string;
  public readonly objectid: string;
  public readonly samaccountname;
  public readonly whencreated;

  public readonly enabled: boolean;
  public readonly haslaps: boolean;
  public readonly isdc: boolean;
  public readonly lastlogon: number;
  public readonly lastlogontimestamp: number;
  public readonly operatingsystem: string;
  public readonly pwdlastset: number;
  public readonly serviceprincipalnames: string[];
  public readonly sidhistory: string[];
  public readonly trustedtoauth: boolean;
  public readonly unconstraineddelegation: boolean;

  constructor(options: WComputerOptions) {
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

    this.enabled = options.enabled;
    this.haslaps = options.haslaps;
    this.isdc = options.isdc;
    this.lastlogon = options.lastlogon;
    this.lastlogontimestamp = options.lastlogontimestamp;
    this.operatingsystem = options.operatingsystem;
    this.pwdlastset = options.pwdlastset;
    this.serviceprincipalnames = options.serviceprincipalnames;
    this.sidhistory = options.sidhistory;
    this.trustedtoauth = options.trustedtoauth;
    this.unconstraineddelegation = options.unconstraineddelegation;
  }

  getStyle(): NodeVisualStyle {
    // Domain controllers stand out: they hold every credential of the domain.
    return {
      shape: "square",
      color: "#2b57a5",
      size: this.isdc ? 10 : 6,
      label: this.label,
      fontSize: this.isdc ? 4 : 3,
      borderColor: PRIVILEGED_BORDER,
      borderWidth: this.isdc ? 1 : 0,
    };
  }
}

export type SerializedWComputerNode = Pick<
  WComputerNode,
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
  | "enabled"
  | "haslaps"
  | "isdc"
  | "lastlogon"
  | "lastlogontimestamp"
  | "operatingsystem"
  | "pwdlastset"
  | "serviceprincipalnames"
  | "sidhistory"
  | "trustedtoauth"
  | "unconstraineddelegation"
>;
