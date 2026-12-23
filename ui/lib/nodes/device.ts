// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";
import { HostOs } from "./shared";

interface DeviceNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  os: HostOs;
  platform: string;
  kernel: string;
  ram: number;
  hostname: string;
  interfaces: string;
  username: string;
  home: string;
}

export class DeviceNode extends BaseNode {
  readonly kind = "device" as const;

  public readonly sublabel: string;
  public readonly os: HostOs;
  public readonly platform: string;
  public readonly kernel: string;
  public readonly ram: number;
  public readonly hostname: string;
  public readonly interfaces: string;
  public readonly username: string;
  public readonly home: string;

  constructor(options: DeviceNodeOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.os = options.os;
    this.platform = options.platform;
    this.kernel = options.kernel;
    this.ram = options.ram;
    this.hostname = options.hostname;
    this.interfaces = options.interfaces;
    this.username = options.username;
    this.home = options.home;
  }

  getStyle(): NodeVisualStyle {
    // The machine an agent runs on: anchor of the graph, in the brand ink.
    return {
      shape: "square",
      color: "#0b1b33",
      size: 10,
      label: this.label,
      fontSize: 5,
    };
  }
}

export type SerializedDeviceNode = Pick<
  DeviceNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "os"
  | "platform"
  | "kernel"
  | "ram"
  | "hostname"
  | "interfaces"
  | "username"
  | "home"
>;
