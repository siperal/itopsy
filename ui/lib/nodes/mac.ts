// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface MacNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  address: string;
  vendor: string;
}

export class MacNode extends BaseNode {
  readonly kind = "mac" as const;

  public readonly sublabel: string;
  public readonly address: string;
  public readonly vendor: string;

  constructor(options: MacNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.address = options.address;
    this.vendor = options.vendor;
  }

  getStyle(): NodeVisualStyle {
    // Quieter than the IP address, which says more.
    return {
      shape: "circle",
      color: "#7c8fb0",
      size: 3,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedMacNode = Pick<
  MacNode,
  "kind" | "id" | "label" | "sublabel" | "address" | "vendor"
>;
