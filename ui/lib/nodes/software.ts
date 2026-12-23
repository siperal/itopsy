// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface SoftwareNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  cpe: string;
  product: string;
  vendor: string;
  version: string;
}

export class SoftwareNode extends BaseNode {
  readonly kind = "software" as const;

  public readonly sublabel: string;
  public readonly cpe: string;
  public readonly product: string;
  public readonly vendor: string;
  public readonly version: string;

  constructor(options: SoftwareNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.cpe = options.cpe;
    this.product = options.product;
    this.vendor = options.vendor;
    this.version = options.version;
  }

  getStyle(): NodeVisualStyle {
    // Software is violet in every layer.
    return {
      shape: "diamond",
      color: "#7c5cc4",
      size: 6,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedSoftwareNode = Pick<
  SoftwareNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "cpe"
  | "product"
  | "vendor"
  | "version"
>;
