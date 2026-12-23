// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";
import { PRIVILEGED_BORDER } from "./shared";

interface WUserOptions {
  id: number;
  label: string;
  sublabel: string;

  distinguishedname: string;
  domain: string;
  domainsid: string;
  isaclprotected: boolean;
  name: string;
  objectid: string;

  admincount: boolean;
  description: string;
  dontreqpreauth: boolean;
  enabled: boolean;
  hasspn: string;
  lastlogon: number;
  lastlogontimestamp: number;
  passwordnotreqd: boolean;
  pwdlastset: number;
  pwdneverexpires: boolean;
  samaccountname: string;
  sensitive: boolean;
  serviceprincipalnames: string[];
  sidhistory: string[];
  trustedtoauth: boolean;
  unconstraintdelegation: boolean;
  whencreated: number;
  displayname: string;
}

export class WUserNode extends BaseNode {
  readonly kind = "wuser" as const;

  public readonly sublabel: string;

  public readonly distinguishedname: string;
  public readonly domain: string;
  public readonly domainsid: string;
  public readonly isaclprotected: boolean;
  public readonly name: string;
  public readonly objectid: string;

  public readonly admincount: boolean;
  public readonly description: string;
  public readonly dontreqpreauth: boolean;
  public readonly enabled: boolean;
  public readonly hasspn: string;
  public readonly lastlogon: number;
  public readonly lastlogontimestamp: number;
  public readonly passwordnotreqd: boolean;
  public readonly pwdlastset: number;
  public readonly pwdneverexpires: boolean;
  public readonly samaccountname: string;
  public readonly sensitive: boolean;
  public readonly serviceprincipalnames: string[];
  public readonly sidhistory: string[];
  public readonly trustedtoauth: boolean;
  public readonly unconstraintdelegation: boolean;
  public readonly whencreated: number;
  public readonly displayname: string;

  constructor(options: WUserOptions) {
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

    this.admincount = options.admincount;
    this.description = options.description;
    this.dontreqpreauth = options.dontreqpreauth;
    this.enabled = options.enabled;
    this.hasspn = options.hasspn;
    this.lastlogon = options.lastlogon;
    this.lastlogontimestamp = options.lastlogontimestamp;
    this.passwordnotreqd = options.passwordnotreqd;
    this.pwdlastset = options.pwdlastset;
    this.pwdneverexpires = options.pwdneverexpires;
    this.sensitive = options.sensitive;
    this.serviceprincipalnames = options.serviceprincipalnames;
    this.sidhistory = options.sidhistory;
    this.trustedtoauth = options.trustedtoauth;
    this.unconstraintdelegation = options.unconstraintdelegation;
    this.displayname = options.displayname;
  }

  getStyle(): NodeVisualStyle {
    // Accounts protected by AdminSDHolder are, or were, privileged.
    return {
      shape: "circle",
      color: "#08797b",
      size: this.admincount ? 7 : 6,
      label: this.label,
      fontSize: 3,
      borderColor: PRIVILEGED_BORDER,
      borderWidth: this.admincount ? 1 : 0,
    };
  }
}

export type SerializedWUserNode = Pick<
  WUserNode,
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
  | "admincount"
  | "description"
  | "dontreqpreauth"
  | "enabled"
  | "hasspn"
  | "lastlogon"
  | "lastlogontimestamp"
  | "passwordnotreqd"
  | "pwdlastset"
  | "pwdneverexpires"
  | "sensitive"
  | "serviceprincipalnames"
  | "sidhistory"
  | "trustedtoauth"
  | "unconstraintdelegation"
  | "displayname"
>;
