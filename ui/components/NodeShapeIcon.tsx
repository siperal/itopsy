// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NodeShape } from "@/lib/orb";

const points = (n: number, radius: (i: number) => number, start: number) =>
  Array.from({ length: n }, (_, i) => {
    const a = start + (2 * Math.PI * i) / n;
    return `${(radius(i) * Math.cos(a)).toFixed(2)},${(radius(i) * Math.sin(a)).toFixed(2)}`;
  }).join(" ");

/** Same outlines as Orb draws on the canvas, in a 20x20 box centred on 0. */
const POLYGONS: Partial<Record<NodeShape, string>> = {
  square: "-8,-8 8,-8 8,8 -8,8",
  diamond: "0,-10 10,0 0,10 -10,0",
  triangle: "0,-8.5 9.5,8 -9.5,8",
  triangleDown: "0,8.5 9.5,-8 -9.5,-8",
  hexagon: points(6, () => 9.5, 0),
  star: points(10, (i) => (i % 2 ? 4 : 10), -Math.PI / 2),
};

export default function NodeShapeIcon({ shape, color, className = "size-3.5" }: { shape: NodeShape; color: string; className?: string }) {
  const polygon = POLYGONS[shape];
  return (
    <svg viewBox="-10 -10 20 20" className={`shrink-0 ${className}`} fill={color} aria-hidden="true">
      {polygon ? <polygon points={polygon} /> : <circle r={8.5} />}
    </svg>
  );
}
