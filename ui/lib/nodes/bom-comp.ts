// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { isWeakVersion } from "../issue";
import { NodeVisualStyle } from "../orb";

interface BomCompOptions {
  id: number;
  label: string;
  sublabel: string;
  name: string;
  stub: boolean;
  purl: string;
  version: string;
  cpe: string;
}

export class BomCompNode extends BaseNode {
  readonly kind = "bomcomp" as const;

  public readonly sublabel: string;
  public readonly name: string;
  public readonly stub: boolean;
  public readonly purl: string;
  public readonly version: string;
  public readonly cpe: string;

  constructor(options: BomCompOptions) {
    super(options.id, options.label);

    this.sublabel = options.sublabel;
    this.name = options.name;
    this.stub = options.stub;
    this.purl = options.purl;
    this.version = options.version;
    this.cpe = options.cpe;
  }

  getStyle(): NodeVisualStyle {
    let color = "#7186c4";
    let size = 3;

    // Version check
    if (isWeakVersion(this.version) !== null) {
      color = "#c27c0e";
      size = 4;
    }

    return {
      shape: "circle",
      color,
      size,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedBomCompNode = Pick<
  BomCompNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "name"
  | "stub"
  | "purl"
  | "version"
  | "cpe"
>;
