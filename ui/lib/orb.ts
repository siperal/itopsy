// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

export const ORB_WEBGL_THRESHOLD = 1000;

/**
 * Whether the browser can draw with WebGL 2, which Orb's WebGL renderer needs.
 * It throws without it: no GPU acceleration, some VMs and remote desktops.
 */
export function hasWebGL(): boolean {
  try {
    const gl = document.createElement("canvas").getContext("webgl2");
    // Browsers limit the number of live contexts: release this one right away.
    gl?.getExtension("WEBGL_lose_context")?.loseContext();
    return gl !== null;
  } catch {
    return false;
  }
}

// Deliberately NOT importing anything from '@memgraph/orb' here.
//
// GraphView.tsx (a Client Component) still gets server-rendered for its
// initial HTML by Next.js unless it's excluded from SSR. Orb's runtime touches
// browser-only globals, so a top-level `import { X } from '@memgraph/orb'`
// anywhere in this module graph would crash during that server pass. We defer
// the *only* real import of '@memgraph/orb' to a dynamic `import()` inside
// useEffect (browser-only, see GraphView.tsx). This file, and the node
// classes below, stay import-free so they're safe to pull into that graph.
//
// The trade-off: `shape` here is our own string union, not Orb's
// `NodeShapeType` enum. The values match 1:1 (confirmed against
// @memgraph/orb's models/node.d.ts), so the single cast at the bridge point

import { NodeShapeType as NodeShapeTypeEnum } from "@memgraph/orb";

export type NodeShapeType = typeof NodeShapeTypeEnum;

// in GraphView.tsx is safe.
export type NodeShape =
  | "circle"
  | "dot"
  | "square"
  | "diamond"
  | "triangle"
  | "triangleDown"
  | "star"
  | "hexagon";

export const getNodeShape = (
  shape: NodeShape,
  NodeShapeType: NodeShapeType,
): (typeof NodeShapeType)[keyof typeof NodeShapeType] => {
  const shapeMap: Record<NodeShape, keyof typeof NodeShapeType> = {
    circle: "CIRCLE",
    dot: "DOT",
    square: "SQUARE",
    diamond: "DIAMOND",
    triangle: "TRIANGLE",
    triangleDown: "TRIANGLE_DOWN",
    star: "STAR",
    hexagon: "HEXAGON",
  };

  return NodeShapeType[shapeMap[shape]];
};

// Polymorphic dispatch: Each nodes implement getStyle() themselves.
// Orb only ever sees the plain object this callback returns.
export interface NodeVisualStyle {
  shape: NodeShape;
  color: string;
  size: number;
  label: string;
  fontSize?: number;
  fontColor?: string;
  borderColor?: string;
  borderWidth?: number;
}

export function applyNodeStyle(style: NodeVisualStyle) {
  return {
    color: style.color,
    size: style.size,
    label: style.label,
    fontSize: style.fontSize,
    fontColor: style.fontColor ?? "#0b1b33",
    borderColor: style.borderColor ?? "#cad5e2",
    borderWidth: style.borderWidth ?? 0,
  };
}

export function applyEdgeStyle() {
  return {
    color: "#c0ccda",
    width: 0.4,
    arrowSize: 0.6,
    fontSize: 2,
    fontColor: "#62748e",
  };
}

export function defaultStrategy() {
  return {
    isDefaultSelectEnabled: true,
    isDefaultHoverEnabled: true,
    isDefaultMultiSelectEnabled: false,
    isDefaultSelectCascadeEnabled: false,
  };
}

export function defaultInteraction() {
  return {
    isDragEnabled: true,
    isZoomEnabled: true,
    backgroundDrag: {
      isEnabled: true,
    },
  };
}
