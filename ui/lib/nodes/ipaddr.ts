// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface IpAddrNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  address: string;
}

export class IpAddrNode extends BaseNode {
  readonly kind = "ipaddr" as const;

  public readonly sublabel: string;
  public readonly address: string;

  constructor(options: IpAddrNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.address = options.address;
  }

  getStyle(): NodeVisualStyle {
    // Addresses are small dots next to their host.
    return {
      shape: "circle",
      color: "#2a9d9f",
      size: 4,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedIpAddrNode = Pick<
  IpAddrNode,
  "kind" | "id" | "label" | "sublabel" | "address"
>;
