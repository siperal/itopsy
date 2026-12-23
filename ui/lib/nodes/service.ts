// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface ServiceNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  confidence: number;
  name: string;
  port: number;
  product: string;
  protocol: string;
  version: string;
}

export class ServiceNode extends BaseNode {
  readonly kind = "service" as const;

  public readonly sublabel: string;
  public readonly confidence: number;
  public readonly name: string;
  public readonly port: number;
  public readonly product: string;
  public readonly protocol: string;
  public readonly version: string;

  constructor(options: ServiceNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.confidence = options.confidence;
    this.name = options.name;
    this.port = options.port;
    this.product = options.product;
    this.protocol = options.protocol;
    this.version = options.version;
  }

  getStyle(): NodeVisualStyle {
    return {
      shape: "circle",
      color: "#3496d8",
      size: 5,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedServiceNode = Pick<
  ServiceNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "confidence"
  | "name"
  | "port"
  | "product"
  | "protocol"
  | "version"
>;
