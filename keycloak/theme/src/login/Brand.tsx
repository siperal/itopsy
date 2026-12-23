// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { I18n } from "./i18n";

/** The Itopsy mark (public/itopsy.svg), in the colour of the text around it. */
export function Wordmark() {
  return (
    <span className="font-display inline-flex items-center gap-2.5 text-lg font-bold tracking-widest">
      <svg viewBox="64 64 384 384" className="size-8" aria-hidden="true">
        <g fill="currentColor">
          <path
            fillRule="evenodd"
            d="M110 131Q256 5 402 131Q256 257 110 131ZM256 80Q206 131 256 184Q306 131 256 80Z"
          />
          <rect x="210" y="222" width="92" height="227" rx="46" />
        </g>
      </svg>
      ITOPSY
    </span>
  );
}

type Shape = "square" | "circle" | "diamond" | "hexagon";
type Node = { x: number; y: number; shape: Shape; r: number };

const NODES: Node[] = [
  // The attack path, in order
  { x: 70, y: 318, shape: "diamond", r: 11 },
  { x: 168, y: 238, shape: "square", r: 11 },
  { x: 284, y: 262, shape: "circle", r: 11 },
  { x: 352, y: 158, shape: "square", r: 11 },
  { x: 462, y: 92, shape: "hexagon", r: 15 },
  // The rest of the network
  { x: 62, y: 196, shape: "square", r: 7 },
  { x: 124, y: 128, shape: "circle", r: 7 },
  { x: 222, y: 142, shape: "square", r: 8 },
  { x: 266, y: 56, shape: "circle", r: 6 },
  { x: 372, y: 48, shape: "circle", r: 7 },
  { x: 176, y: 352, shape: "circle", r: 6 },
  { x: 288, y: 362, shape: "square", r: 7 },
  { x: 398, y: 294, shape: "circle", r: 8 },
  { x: 478, y: 222, shape: "square", r: 7 },
  { x: 492, y: 330, shape: "circle", r: 6 },
  { x: 156, y: 46, shape: "square", r: 6 },
];
const PATH = [0, 1, 2, 3, 4];
const EDGES = [
  [5, 1], [5, 6], [6, 7], [7, 1], [7, 8], [8, 9], [9, 4], [7, 3], [10, 0],
  [10, 1], [10, 11], [11, 2], [11, 12], [12, 2], [12, 13], [13, 4], [13, 3],
  [12, 14], [14, 13], [15, 6], [15, 8],
]; // prettier-ignore

function outline({ x, y, shape, r }: Node): string {
  const corners: Record<Exclude<Shape, "circle">, number[][]> = {
    square: [[-0.85, -0.85], [0.85, -0.85], [0.85, 0.85], [-0.85, 0.85]],
    diamond: [[0, -1.15], [1.15, 0], [0, 1.15], [-1.15, 0]],
    hexagon: [[1, 0], [0.5, 0.87], [-0.5, 0.87], [-1, 0], [-0.5, -0.87], [0.5, -0.87]],
  }; // prettier-ignore
  return corners[shape as keyof typeof corners]
    .map(([dx, dy]) => `${x + dx * r},${y + dy * r}`)
    .join(" ");
}

function NodeMark({ node, className }: { node: Node; className: string }) {
  return node.shape === "circle" ? (
    <circle cx={node.x} cy={node.y} r={node.r} className={className} />
  ) : (
    <polygon points={outline(node)} className={className} />
  );
}

/** A network with one attack path to a privileged target, as Itopsy draws it. */
function AttackPath() {
  const target = NODES[PATH[PATH.length - 1]];
  return (
    <svg viewBox="40 24 476 356" className="kc-graph" aria-hidden="true">
      {EDGES.map(([a, b]) => (
        <line
          key={`${a}-${b}`}
          x1={NODES[a].x}
          y1={NODES[a].y}
          x2={NODES[b].x}
          y2={NODES[b].y}
          className="stroke-mist-700"
          strokeWidth={1.5}
        />
      ))}
      <polyline
        points={PATH.map((i) => `${NODES[i].x},${NODES[i].y}`).join(" ")}
        pathLength={1}
        className="kc-graph-path"
      />
      {NODES.map((node, i) => (
        <NodeMark
          key={i}
          node={node}
          className={
            node === target
              ? "fill-danger"
              : PATH.includes(i)
                ? "fill-signal"
                : "fill-mist-600"
          }
        />
      ))}
      <circle
        cx={target.x}
        cy={target.y}
        r={25}
        className="stroke-danger fill-none"
        strokeWidth={2}
      />
    </svg>
  );
}

export function BrandPanel({ i18n }: { i18n: I18n }) {
  const { msg } = i18n;
  return (
    <aside className="kc-brand">
      <Wordmark />
      <AttackPath />
      <div>
        <p className="kc-brand-headline">{msg("brandHeadline")}</p>
        <p className="mt-4 text-base text-mist-300">{msg("brandText")}</p>
        <p className="mt-10 text-sm text-mist-400">Itopsy {msg("brandBy")}</p>
      </div>
    </aside>
  );
}
