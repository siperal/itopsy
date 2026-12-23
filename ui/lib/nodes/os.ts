// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface OsNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  cpe: string;
  family: string;
  generation: string;
  oskind: string;
  vendor: string;
}

export class OsNode extends BaseNode {
  readonly kind = "os" as const;

  public readonly sublabel: string;
  public readonly cpe: string;
  public readonly family: string;
  public readonly generation: string;
  public readonly oskind: string;
  public readonly vendor: string;

  constructor(options: OsNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.cpe = options.cpe;
    this.family = options.family;
    this.generation = options.generation;
    this.oskind = options.oskind;
    this.vendor = options.vendor;
  }

  getStyle(): NodeVisualStyle {
    return {
      shape: "circle",
      color: "#15803d",
      size: 5,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedOsNode = Pick<
  OsNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "cpe"
  | "family"
  | "generation"
  | "oskind"
  | "vendor"
>;
