// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface SubnetNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  cidr: string;
  network: string;
  prefixLen: number;
}

export class SubnetNode extends BaseNode {
  readonly kind = "subnet" as const;

  public readonly sublabel: string;
  public readonly cidr: string;
  public readonly network: string;
  public readonly prefixLen: number;

  constructor(options: SubnetNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.cidr = options.cidr;
    this.network = options.network;
    this.prefixLen = options.prefixLen;
  }

  getStyle(): NodeVisualStyle {
    // Scopes that contain other nodes are hexagons.
    return {
      shape: "hexagon",
      color: "#4a5872",
      size: 6,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedSubnetNode = Pick<
  SubnetNode,
  "kind" | "id" | "label" | "sublabel" | "cidr" | "network" | "prefixLen"
>;
