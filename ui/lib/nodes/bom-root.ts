// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

interface BomRootOptions {
  id: number;
  label: string;
  sublabel: string;
  bomRef: string;
  bomTimestamp: string;
  bomVersion: number;
  importedAt: string;
  name: string;
  serialNumber: string;
  specVersion: string;
  version: string;
}

export class BomRootNode extends BaseNode {
  readonly kind = "bomroot" as const;

  public readonly sublabel: string;
  public readonly bomRef: string;
  public readonly bomTimestamp: string;
  public readonly bomVersion: number;
  public readonly importedAt: string;
  public readonly name: string;
  public readonly serialNumber: string;
  public readonly specVersion: string;
  public readonly version: string;

  constructor(options: BomRootOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.bomRef = options.bomRef;
    this.bomTimestamp = options.bomTimestamp;
    this.bomVersion = options.bomVersion;
    this.importedAt = options.importedAt;
    this.name = options.name;
    this.serialNumber = options.serialNumber;
    this.specVersion = options.specVersion;
    this.version = options.version;
  }

  getStyle(): NodeVisualStyle {
    // The application that contains every component.
    return {
      shape: "hexagon",
      color: "#5b3fa8",
      size: 12,
      label: this.label,
      fontSize: 5,
    };
  }
}

export type SerializedBomRootNode = Pick<
  BomRootNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "bomRef"
  | "bomTimestamp"
  | "bomVersion"
  | "importedAt"
  | "name"
  | "serialNumber"
  | "specVersion"
  | "version"
>;
