// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

// Any graph node without a dedicated class (AD stubs labelled only "Base",
// unresolved SPDX elements, future collectors). Keeps the UI from failing on
// data it does not know yet.
interface OtherNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  labels: string[];
  properties: Record<string, unknown>;
}

export class OtherNode extends BaseNode {
  readonly kind = "other" as const;

  public readonly sublabel: string;
  public readonly labels: string[];
  public readonly properties: Record<string, unknown>;

  constructor(o: OtherNodeOptions) {
    super(o.id, o.label);
    this.sublabel = o.sublabel;
    this.labels = o.labels;
    this.properties = o.properties;
  }

  getStyle(): NodeVisualStyle {
    return {
      shape: "dot",
      color: "#8191a8",
      size: 4,
      label: this.label,
      fontSize: 3,
    };
  }
}

export type SerializedOtherNode = Pick<
  OtherNode,
  "kind" | "id" | "label" | "sublabel" | "labels" | "properties"
>;
