// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NodeVisualStyle } from "./orb";

export type NodeKind =
  | "device"
  | "host"
  | "ipaddr"
  | "mac"
  | "subnet"
  | "os"
  | "service"
  | "software"
  | "bomroot"
  | "bomcomp"
  | "wuser"
  | "wcomputer"
  | "wgroup"
  | "wdomain"
  | "wou"
  | "wgpo"
  | "wcontainer"
  | "wenterpriseca"
  | "wrootca"
  | "waiaca"
  | "wntauthstore"
  | "wcerttemplate"
  | "file"
  | "package"
  | "spdxdocument"
  | "vuln"
  | "other";

export type NodeKindInfra =
  | "device"
  | "host"
  | "ipaddr"
  | "mac"
  | "subnet"
  | "os"
  | "service"
  | "software";

export type NodeKindIdentity =
  | "wuser"
  | "wcomputer"
  | "wgroup"
  | "wdomain"
  | "wou"
  | "wgpo"
  | "wcontainer"
  | "wenterpriseca"
  | "wrootca"
  | "waiaca"
  | "wntauthstore"
  | "wcerttemplate";

export type NodeKindBom = "bomroot" | "bomcomp" | "vuln";

export type NodeKindCompliance = "file" | "package" | "spdxdocument";

/**
 * Orb's only requirement on node data is a unique `id` field and label.
 * (INodeBase in @memgraph/orb: `{ id: any }`). Everything below that
 * is ours: a shared identity plus a rendering contract every
 * concrete node type must implement.
 */
export abstract class BaseNode {
  protected constructor(
    public readonly id: number,
    public readonly label: string,
  ) {}

  abstract readonly kind: NodeKind;

  /** Each subclass decides its own shape/color/size. */
  abstract getStyle(): NodeVisualStyle;
}

// Helper to map Neo4j Driver structure to Orb Format
/*
export const parseNode = (node: Node) => ({
  id: node.identity.toString(),
  label: node.properties.label || node.labels[0] || "?", // Primary text shown on map
  properties: {
    ...node.properties, // Dumps all custom fields into Orb
    labels: node.labels, // Keeps all labels for styling/filtering
  },
});
*/

export interface BaseEdge {
  id: number;
  start: number;
  end: number;
  label?: string;
  /** HAS_VULNERABILITY only: versions that fix it, and grype's fix state. */
  fixedIn?: string;
  fixState?: string;
  /** HAS_VULNERABILITY only: VEX status, if a statement covers the match. */
  vexStatus?: string;
}

/** What every graph API route returns (nodes are serialized ItopsyNodes). */
export interface GraphPayload {
  nodes: BaseNode[];
  edges: BaseEdge[];
}
