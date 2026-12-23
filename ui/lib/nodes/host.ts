// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface HostNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  osAccuracy: number;
  osName: string;
  deviceId: string;
  /** Reverse-DNS names reported by nmap (used to link AD computers). */
  hostnames?: string[];
}

export class HostNode extends BaseNode {
  readonly kind = "host" as const;

  public readonly sublabel: string;
  public readonly osAccuracy: number;
  public readonly osName: string;
  public readonly deviceId: string;
  public readonly hostnames: string[];

  constructor(options: HostNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.osAccuracy = options.osAccuracy;
    this.osName = options.osName;
    this.deviceId = options.deviceId;
    this.hostnames = options.hostnames ?? [];
  }

  getStyle(): NodeVisualStyle {
    // Machines are squares; hosts seen on the network carry the brand teal.
    return {
      shape: "square",
      color: "#08797b",
      size: 7,
      label: this.label,
      fontSize: 4,
    };
  }
}

export type SerializedHostNode = Pick<
  HostNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "osAccuracy"
  | "osName"
  | "deviceId"
  | "hostnames"
>;
