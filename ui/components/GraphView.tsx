// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

import { BaseEdge, BaseNode, NodeKind } from "@/lib/graph";
import { ItopsyNode, reviveNode } from "@/lib/itopsy";
import { useI18n } from "@/lib/i18n/client";
import { fold } from "@/lib/i18n/lang";
import { vulnerableIds } from "@/lib/issue";
import { VULNERABLE_BLINK_COLOR, VULNERABLE_COLOR } from "@/lib/nodes/shared";
import {
  applyEdgeStyle,
  applyNodeStyle,
  defaultInteraction,
  defaultStrategy,
  getNodeShape,
  NodeShape,
  hasWebGL,
  ORB_WEBGL_THRESHOLD,
} from "@/lib/orb";
import {
  INode,
  NodeShapeType,
  OrbEventType,
  OrbView,
  RendererType,
} from "@memgraph/orb";
import { select } from "d3-selection";
import "d3-transition";
import { zoomIdentity, zoomTransform } from "d3-zoom";
import {
  ArrowDownTrayIcon,
  ArrowsPointingInIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  EyeIcon,
  EyeSlashIcon,
  FunnelIcon,
  LockClosedIcon,
  LockOpenIcon,
  MagnifyingGlassIcon,
  MagnifyingGlassMinusIcon,
  MagnifyingGlassPlusIcon,
  TagIcon,
  ViewfinderCircleIcon,
} from "@heroicons/react/24/outline";
import {
  Ref,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from "react";
import NodeShapeIcon from "./NodeShapeIcon";

export type GraphHandle = {
  recenter: () => void;
  focus: (id: number) => void;
};

export type LayoutName =
  | "force"
  | "hierarchical-tb"
  | "hierarchical-lr"
  | "circular"
  | "grid";

const LAYOUTS: LayoutName[] = [
  "force",
  "hierarchical-tb",
  "hierarchical-lr",
  "circular",
  "grid",
];

export interface GraphViewProps {
  nodes: ItopsyNode[];
  edges: BaseEdge[];
  layout?: LayoutName;
  onNodeSelect: (node: ItopsyNode | null, double: boolean) => void;
  /** Node selected outside the graph (search, panel); null clears focus. */
  selectedId?: number | null;
  /** Pixels on the right covered by a panel: focused nodes are centred in the rest. */
  insetRight?: number;
  /** Ids to emphasise (e.g. attack path results). */
  highlight?: number[];
  /** Kinds hidden until the user enables them in the legend. */
  defaultHidden?: NodeKind[];
  /** Persist layout and filters in localStorage under this key. */
  storageKey?: string;
  /** Start with unconnected nodes hidden. */
  defaultHideIsolated?: boolean;
  /** Splits the graph into parts (e.g. AD domains) the user can view one at a time. */
  facet?: { label: string; value: (n: ItopsyNode) => string | undefined };
  /** Edges that are noise by default (e.g. Tier Zero rights); a checkbox shows them again. */
  prune?: { label: string; title: string; test: (e: BaseEdge, byId: Map<number, ItopsyNode>) => boolean };
  ref?: Ref<GraphHandle>;
}

interface Prefs {
  layout: LayoutName;
  hidden: NodeKind[];
  hideIsolated: boolean;
  labels: "all" | "focus" | "none";
  edgeLabels: boolean;
  /** Relationship types hidden in the legend. */
  hiddenEdges: string[];
  /** Value of the facet shown, or null for all. */
  facet: string | null;
  /** Whether the prune rule applies. */
  prune: boolean;
}

/** Edge drawn for one or more relationships between the same two nodes. */
type DrawnEdge = BaseEdge & { labels: string[] };

const DIM_NODE = "#e1e8ef";
const DIM_EDGE = "#eef2f7";
const FOCUS_EDGE = "#08797b";

/** Above this many nodes, labels start on the selection only (they overlap otherwise). */
const LABEL_ALL_MAX = 150;
/** Above this many nodes, tree layouts become unreadable; the default falls back to force. */
const TREE_MAX = 200;
/** With labels on the selection only, the most connected nodes are labelled too, as landmarks. */
const LANDMARKS = 10;
/** Up to this many selected nodes and neighbours, their labels are sized to stay readable. */
const READABLE_FOCUS = 25;
/** Vulnerable nodes are at least this large, so that they can be found among hundreds. */
const VULNERABLE_MIN_SIZE = 6;
/** Time between the two colours of a blinking node: slow enough to be safe for photosensitive users. */
const BLINK_MS = 700;

/**
 * Makes silent style changes show on the next render. The WebGL renderer caches
 * colours and Orb has no public way to drop them; the canvas renderer has no cache.
 */
function invalidateStyles(orb: OrbView<BaseNode, BaseEdge>) {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const renderer = (orb as any)._renderer;
  if (!renderer?.invalidateStyles) return;
  renderer.invalidateStyles();
  // Orb 1.1 clears its dirty flag after the edges, before it gets to the nodes.
  // A changed node count is the other thing that makes it rebuild node colours.
  renderer._lastNodeCount = -1;
}

function loadPrefs(key: string | undefined, fallback: Prefs): Prefs {
  if (!key || typeof window === "undefined") return fallback;
  try {
    const raw = localStorage.getItem(`itopsy_graph_${key}`);
    return raw ? { ...fallback, ...(JSON.parse(raw) as Partial<Prefs>) } : fallback;
  } catch {
    return fallback;
  }
}

function layoutSettings(name: LayoutName, big: boolean) {
  switch (name) {
    case "hierarchical-tb":
    case "hierarchical-lr":
      return {
        type: "hierarchical" as const,
        options: {
          orientation: name === "hierarchical-tb" ? "vertical" : "horizontal",
          nodeGap: 28,
          levelGap: 90,
          treeGap: 120,
          // Orb anchors trees at their root by default, which puts the first
          // level in the middle of the screen; fit the whole tree instead.
          anchorX: "center",
          anchorY: "center",
        },
      };
    case "circular":
      return { type: "circular" as const, options: {} };
    case "grid":
      return { type: "grid" as const, options: { rowGap: 40, colGap: 40 } };
    default:
      return {
        type: "force" as const,
        options: {
          useGPU: big,
          links: { distance: 40, iterations: 1 },
          collision: { radius: 12, strength: 0.8, iterations: 1 },
          // Orb pulls every node to the centre (0.1), which packs dense graphs
          // into one disc; a lighter pull lets clusters and domains separate.
          positioning: { forceX: { x: 0, strength: 0.03 }, forceY: { y: 0, strength: 0.03 } },
        },
      };
  }
}

export default function GraphView({
  nodes,
  edges,
  layout = "force",
  onNodeSelect,
  selectedId = null,
  insetRight = 0,
  highlight,
  defaultHidden = [],
  storageKey,
  defaultHideIsolated = false,
  facet,
  prune,
  ref,
}: GraphViewProps) {
  const { t: all, num } = useI18n();
  const t = all.graph;
  const { kinds } = all;
  const containerRef = useRef<HTMLDivElement>(null);
  const orbRef = useRef<OrbView<BaseNode, BaseEdge> | null>(null);
  const onNodeSelectRef = useRef(onNodeSelect);
  onNodeSelectRef.current = onNodeSelect;

  const [prefs, setPrefs] = useState<Prefs>(() =>
    loadPrefs(storageKey, {
      // A tree of hundreds of nodes is one long column: start large graphs as a force layout.
      layout: layout.startsWith("hierarchical") && nodes.length > TREE_MAX ? "force" : layout,
      hidden: defaultHidden,
      hideIsolated: defaultHideIsolated,
      labels: nodes.length > LABEL_ALL_MAX ? "focus" : "all",
      edgeLabels: false,
      hiddenEdges: [],
      facet: null,
      prune: true,
    }),
  );
  const [focusId, setFocusId] = useState<number | null>(selectedId);
  const [isolate, setIsolate] = useState(false);
  const [frozen, setFrozen] = useState(false);
  const [legendOpen, setLegendOpen] = useState(true);
  const [legendTab, setLegendTab] = useState<"nodes" | "edges">("nodes");
  const [query, setQuery] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [tooltip, setTooltip] = useState<{ x: number; y: number; text: string; kind: string } | null>(null);
  const [orbVersion, setOrbVersion] = useState(0);
  /** True once the user zooms or pans: from then on the view is theirs. */
  const userMoved = useRef(false);
  /** Node the view is zoomed to (search, panel): kept in view when the canvas resizes. */
  const zoomTarget = useRef<number | null>(null);
  const insetRef = useRef(insetRight);
  insetRef.current = insetRight;
  const zoomToNodeRef = useRef<(id: number) => void>(() => {});
  /** Restyles when the zoom level has changed enough to resize landmark labels. */
  const syncZoom = useCallback(() => {
    const orb = orbRef.current;
    if (!orb) return;
    const k = zoomTransform(orb.canvas).k;
    const st = styleState.current;
    if (Math.abs(k - st.zoom) / st.zoom < 0.15) return;
    st.zoom = k;
    if (st.labels !== "focus" && !st.focusSet.size) return;
    applyStylesRef.current();
    orb.render();
  }, []);
  const fit = useCallback(() => {
    if (userMoved.current) return;
    orbRef.current?.recenter();
    // Orb animates the fit (zoomFitTransitionMs) and reports no event for it.
    setTimeout(syncZoom, 450);
  }, [syncZoom]);

  useEffect(() => {
    if (storageKey) localStorage.setItem(`itopsy_graph_${storageKey}`, JSON.stringify(prefs));
  }, [prefs, storageKey]);

  // External selection (e.g. panel closed) drives the focus.
  useEffect(() => {
    setFocusId(selectedId);
    if (selectedId === null) setIsolate(false);
  }, [selectedId]);

  // ---------------------------------------------------------------- data ---

  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes]);

  const adjacency = useMemo(() => {
    const adj = new Map<number, Set<number>>();
    for (const e of edges) {
      if (!adj.has(e.start)) adj.set(e.start, new Set());
      if (!adj.has(e.end)) adj.set(e.end, new Set());
      adj.get(e.start)!.add(e.end);
      adj.get(e.end)!.add(e.start);
    }
    return adj;
  }, [edges]);

  const adjacencyRef = useRef(adjacency);
  adjacencyRef.current = adjacency;

  const kindStats = useMemo(() => {
    const m = new Map<NodeKind, { kind: NodeKind; count: number; shape: NodeShape; colors: Map<string, number> }>();
    for (const n of nodes) {
      const { shape, color } = reviveNode(n).getStyle();
      let s = m.get(n.kind);
      if (!s) m.set(n.kind, (s = { kind: n.kind, count: 0, shape, colors: new Map() }));
      s.count++;
      s.colors.set(color, (s.colors.get(color) ?? 0) + 1);
    }
    return [...m.values()]
      .sort((a, b) => b.count - a.count)
      .map(({ colors, ...s }) => ({
        ...s,
        // Some kinds have several colours (severity, weak versions): show the most common one.
        color: [...colors].reduce((a, b) => (b[1] > a[1] ? b : a))[0],
      }));
  }, [nodes]);

  const vulnerable = useMemo(() => {
    const ids = vulnerableIds(edges);
    return new Set([...ids].filter((id) => byId.has(id)));
  }, [edges, byId]);
  /** Vulnerable nodes selected once: they stay red but no longer blink. */
  const seen = useRef(new Set<number>());

  const focusSet = useMemo(() => {
    const s = new Set<number>();
    if (focusId !== null && byId.has(focusId)) {
      s.add(focusId);
      adjacency.get(focusId)?.forEach((x) => s.add(x));
    }
    highlight?.forEach((x) => s.add(x));
    return s;
  }, [focusId, highlight, adjacency, byId]);

  const facetStats = useMemo(() => {
    if (!facet) return [];
    const m = new Map<string, number>();
    for (const n of nodes) {
      const v = facet.value(n);
      if (v) m.set(v, (m.get(v) ?? 0) + 1);
    }
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [nodes, facet]);
  // A stored facet value may not exist in this dataset.
  const facetValue = prefs.facet && facetStats.some(([v]) => v === prefs.facet) ? prefs.facet : null;

  const pruned = useMemo(
    () => (prune && prefs.prune ? edges.filter((e) => !prune.test(e, byId)) : edges),
    [edges, prune, prefs.prune, byId],
  );

  const visible = useMemo(() => {
    const hidden = new Set(prefs.hidden);
    const hiddenEdges = new Set(prefs.hiddenEdges);
    let vn = nodes.filter((n) => !hidden.has(n.kind));
    if (facet && facetValue) vn = vn.filter((n) => (facet.value(n) ?? facetValue) === facetValue);
    if (isolate && focusSet.size) vn = vn.filter((n) => focusSet.has(n.id));
    const ids = new Set(vn.map((n) => n.id));
    const among = pruned.filter((e) => ids.has(e.start) && ids.has(e.end));
    // Counts per relationship type among the nodes shown, hidden types included.
    const counts = new Map<string, number>();
    for (const e of among) counts.set(e.label ?? "", (counts.get(e.label ?? "") ?? 0) + 1);
    const edgeStats = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    let ve = among.filter((e) => !hiddenEdges.has(e.label ?? ""));
    if (prefs.hideIsolated) {
      const linked = new Set(ve.flatMap((e) => [e.start, e.end]));
      vn = vn.filter((n) => linked.has(n.id) || n.id === focusId);
      const ids2 = new Set(vn.map((n) => n.id));
      ve = ve.filter((e) => ids2.has(e.start) && ids2.has(e.end));
    }
    // Several rights between the same two nodes (GenericAll, WriteDacl, Owns...)
    // are drawn as one edge that lists them all.
    const merged = new Map<string, DrawnEdge>();
    for (const e of ve) {
      const key = `${e.start}>${e.end}`;
      const m = merged.get(key);
      if (m) m.labels.push(e.label ?? "");
      else merged.set(key, { ...e, labels: [e.label ?? ""] });
    }
    const drawn = [...merged.values()].map((e) =>
      e.labels.length > 1 ? { ...e, label: `${e.labels[0]} +${e.labels.length - 1}` } : e,
    );
    return { nodes: vn, edges: drawn, relationships: ve.length, edgeStats };
  }, [nodes, pruned, facet, facetValue, prefs.hidden, prefs.hiddenEdges, prefs.hideIsolated, isolate, focusSet, focusId]);

  /** The most connected visible nodes, labelled when labels are on the selection only. */
  const landmarks = useMemo(() => {
    const deg = new Map<number, number>();
    for (const e of visible.edges) {
      deg.set(e.start, (deg.get(e.start) ?? 0) + 1);
      deg.set(e.end, (deg.get(e.end) ?? 0) + 1);
    }
    return new Set(
      [...deg.entries()]
        .sort((a, b) => b[1] - a[1])
        .slice(0, LANDMARKS)
        .map(([id]) => id),
    );
  }, [visible.edges]);

  /**
   * With every facet group shown, each group starts on its own spot of a circle
   * (a sunflower spiral around it). Forces then keep groups apart, since few
   * edges cross them. Positions are deterministic, so reloads look the same.
   */
  const seedRef = useRef(new Map<number, { x: number; y: number }>());
  seedRef.current = useMemo(() => {
    const seeds = new Map<number, { x: number; y: number }>();
    if (!facet || facetValue || facetStats.length < 2) return seeds;
    const groups = new Map<string, ItopsyNode[]>();
    for (const n of visible.nodes) {
      const v = facet.value(n);
      if (!v) continue;
      if (!groups.has(v)) groups.set(v, []);
      groups.get(v)!.push(n);
    }
    const order = [...groups.entries()].sort((a, b) => b[1].length - a[1].length);
    const spread = (count: number) => 12 * Math.sqrt(count);
    const ring = order.reduce((r, [, g]) => r + spread(g.length), 0) / Math.PI + 40;
    order.forEach(([, group], i) => {
      const a = (2 * Math.PI * i) / order.length;
      const cx = ring * Math.cos(a);
      const cy = ring * Math.sin(a);
      group.forEach((n, k) => {
        const r = 12 * Math.sqrt(k);
        const t = k * 2.39996; // golden angle
        seeds.set(n.id, { x: cx + r * Math.cos(t), y: cy + r * Math.sin(t) });
      });
    });
    return seeds;
  }, [facet, facetValue, facetStats.length, visible.nodes]);

  // -------------------------------------------------------------- styles ---

  const styleState = useRef({ focusSet, labels: prefs.labels, edgeLabels: prefs.edgeLabels, focusId, landmarks, vulnerable, zoom: 1, blinkOff: false });
  styleState.current = { ...styleState.current, focusSet, labels: prefs.labels, edgeLabels: prefs.edgeLabels, focusId, landmarks, vulnerable };

  const applyStyles = useCallback(() => {
    const orb = orbRef.current;
    if (!orb) return;
    const styles: Parameters<typeof orb.data.setDefaultStyle>[0] = {
      getNodeStyle: (node) => {
        const st = styleState.current;
        const style = node.getData().getStyle();
        const base = { shape: getNodeShape(style.shape, NodeShapeType), ...applyNodeStyle(style) };
        if (st.vulnerable.has(node.getId())) {
          base.color = st.blinkOff && !seen.current.has(node.getId()) ? VULNERABLE_BLINK_COLOR : VULNERABLE_COLOR;
          base.size = Math.max(base.size, VULNERABLE_MIN_SIZE);
        }
        const hasFocus = st.focusSet.size > 0;
        const inFocus = st.focusSet.has(node.getId());
        const showLabel =
          st.labels === "all"
            ? !hasFocus || inFocus
            : st.labels === "focus"
              ? inFocus || (!hasFocus && st.landmarks.has(node.getId()))
              : false;
        if (hasFocus && !inFocus) {
          return { ...base, color: DIM_NODE, label: showLabel ? base.label : undefined, fontColor: "#cad5e2", borderWidth: 0 };
        }
        if (node.getId() === st.focusId) {
          const fontSize = Math.max(12 / st.zoom, base.fontSize ?? 4);
          return { ...base, fontSize, label: base.label, size: (base.size ?? 6) * 1.5, borderWidth: 1.5, borderColor: "#0b1b33", zIndex: 10 };
        }
        if (showLabel && !hasFocus && st.labels === "focus") {
          // Landmarks are read from afar: keep them about 11px on screen at any zoom.
          const fontSize = Math.max(11 / st.zoom, base.fontSize ?? 4);
          return { ...base, fontSize, fontColor: "#0b1b33", zIndex: 3 };
        }
        if (inFocus && st.focusSet.size <= READABLE_FOCUS) {
          const fontSize = Math.max(10 / st.zoom, base.fontSize ?? 4);
          return { ...base, fontSize, label: showLabel ? base.label : undefined, zIndex: 5 };
        }
        return { ...base, label: showLabel ? base.label : undefined, zIndex: inFocus ? 5 : 0 };
      },
      getEdgeStyle: (edge) => {
        const st = styleState.current;
        const base = applyEdgeStyle();
        const label = st.edgeLabels ? (edge.getData().label ?? "") : undefined;
        if (!st.focusSet.size) return { ...base, label };
        const a = edge.getData().start;
        const b = edge.getData().end;
        const inFocus = st.focusSet.has(a) && st.focusSet.has(b) && (st.focusId === null || a === st.focusId || b === st.focusId || !!highlightRef.current?.length);
        return inFocus
          ? { ...base, color: FOCUS_EDGE, width: 0.8, label: edge.getData().label ?? "", fontSize: st.focusSet.size <= READABLE_FOCUS ? Math.max(8 / st.zoom, 2) : 2, fontColor: "#4a5872", zIndex: 5 }
          : { ...base, color: DIM_EDGE, label: undefined };
      },
    };
    orb.data.setDefaultStyle(styles);
    // setDefaultStyle only styles nodes and edges that have no style yet:
    // restyle the ones already drawn so focus, labels and zoom changes apply.
    for (const n of orb.data.getNodes()) n.setStyle(styles.getNodeStyle!(n) ?? {}, { isNotifySkipped: true });
    for (const e of orb.data.getEdges()) e.setStyle(styles.getEdgeStyle!(e) ?? {}, { isNotifySkipped: true });
    nodeStyleRef.current = styles.getNodeStyle;
    invalidateStyles(orb);
  }, []);
  const nodeStyleRef = useRef<Parameters<OrbView<BaseNode, BaseEdge>["data"]["setDefaultStyle"]>[0]["getNodeStyle"]>(undefined);
  const highlightRef = useRef(highlight);
  highlightRef.current = highlight;
  const applyStylesRef = useRef(applyStyles);
  applyStylesRef.current = applyStyles;

  // ------------------------------------------------------------ orb init ---

  // Decided on what is drawn: filters often bring a large dataset under the threshold.
  const big = visible.nodes.length > ORB_WEBGL_THRESHOLD;
  useEffect(() => {
    if (!containerRef.current) return;
    const orb = new OrbView<BaseNode, BaseEdge>(containerRef.current, {
      render: {
        // The canvas renderer is slower on large graphs but works everywhere.
        type: big && hasWebGL() ? RendererType.WEBGL : RendererType.CANVAS,
        backgroundColor: "#ffffff",
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
      } as any,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      layout: layoutSettings(prefs.layout, big) as any,
      strategy: { ...defaultStrategy() },
      interaction: { ...defaultInteraction() },
      zoomFitTransitionMs: 400,
      // Start each facet group (domain) in its own area so the layout keeps them apart.
      getPosition: (node) => seedRef.current.get(node.getId()),
    });

    const toItopsy = (node: INode<BaseNode, BaseEdge>) => node.getData() as unknown as ItopsyNode;
    orb.events.on(OrbEventType.NODE_CLICK, ({ node }) => {
      setFocusId(node.getId());
      onNodeSelectRef.current?.(toItopsy(node), false);
    });
    orb.events.on(OrbEventType.NODE_DOUBLE_CLICK, ({ node }) => {
      setFocusId(node.getId());
      onNodeSelectRef.current?.(toItopsy(node), true);
    });
    orb.events.on(OrbEventType.MOUSE_CLICK, (event) => {
      if (!event.subject) {
        setFocusId(null);
        setIsolate(false);
        onNodeSelectRef.current?.(null, false);
      }
    });
    orb.events.on(OrbEventType.NODE_HOVER, ({ node, globalPoint }) => {
      const d = node.getData() as unknown as ItopsyNode;
      setTooltip({ x: globalPoint.x, y: globalPoint.y, text: d.label, kind: kinds[d.kind] ?? d.kind });
    });
    orb.events.on(OrbEventType.MOUSE_MOVE, ({ subject }) => {
      if (!subject) setTooltip(null);
    });
    // The first fit happens before a force layout settles; fit again when it has.
    orb.events.on(OrbEventType.SIMULATION_END, () => {
      if (zoomTarget.current !== null) zoomToNodeRef.current(zoomTarget.current);
      else fit();
    });
    orb.events.on(OrbEventType.BACKGROUND_DRAG_START, () => {
      userMoved.current = true;
      zoomTarget.current = null;
    });
    // Landmark labels are sized for the zoom level: restyle once zooming pauses.
    let zoomTimer: ReturnType<typeof setTimeout> | undefined;
    orb.events.on(OrbEventType.TRANSFORM, () => {
      clearTimeout(zoomTimer);
      zoomTimer = setTimeout(syncZoom, 120);
    });

    orbRef.current = orb;
    styleState.current.zoom = 1;
    setFrozen(false);
    setOrbVersion((v) => v + 1);
    return () => {
      orb.destroy();
      orbRef.current = null;
    };
    // Orb is rebuilt when the layout or renderer type changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [prefs.layout, big]);

  // Feed data whenever what is visible changes.
  const dataKey = `${visible.nodes.length}:${visible.edges.length}:${visible.nodes[0]?.id}:${visible.nodes.at(-1)?.id}`;
  useEffect(() => {
    const orb = orbRef.current;
    if (!orb) return;
    orb.data.setup({ nodes: visible.nodes.map(reviveNode), edges: visible.edges });
    applyStyles();
    userMoved.current = false;
    zoomTarget.current = null;
    orb.render(() => {
      orb.recenter();
      setTimeout(syncZoom, 450);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dataKey, orbVersion, applyStyles]);

  // Refit when the canvas changes size (page header, side panels, window),
  // and stop fitting once the user zooms with the wheel.
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    let t: ReturnType<typeof setTimeout> | undefined;
    const ro = new ResizeObserver(() => {
      clearTimeout(t);
      // The node panel opening narrows the canvas: keep the zoomed node centred.
      t = setTimeout(() => (zoomTarget.current !== null ? zoomToNodeRef.current(zoomTarget.current) : fit()), 150);
    });
    ro.observe(el);
    const wheel = () => {
      userMoved.current = true;
      zoomTarget.current = null;
    };
    el.addEventListener("wheel", wheel, { passive: true });
    return () => {
      clearTimeout(t);
      ro.disconnect();
      el.removeEventListener("wheel", wheel);
    };
  }, [fit]);

  // Vulnerable nodes blink until selected (here, in the search, a table or the panel).
  useEffect(() => {
    if (focusId !== null) seen.current.add(focusId);
    const blinking = [...vulnerable].filter((id) => !seen.current.has(id));
    if (!blinking.length || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const timer = setInterval(() => {
      const orb = orbRef.current;
      const getStyle = nodeStyleRef.current;
      if (!orb || !getStyle || document.hidden) return;
      styleState.current.blinkOff = !styleState.current.blinkOff;
      let changed = false;
      for (const id of blinking) {
        const node = orb.data.getNodeById(id); // undefined while filtered out
        if (!node) continue;
        node.setStyle(getStyle(node) ?? {}, { isNotifySkipped: true });
        changed = true;
      }
      if (!changed) return;
      invalidateStyles(orb);
      orb.render();
    }, BLINK_MS);
    return () => {
      clearInterval(timer);
      styleState.current.blinkOff = false;
    };
  }, [vulnerable, focusId]);

  // Restyle on focus / label changes (no relayout).
  useEffect(() => {
    const orb = orbRef.current;
    if (!orb) return;
    applyStyles();
    orb.render();
  }, [focusSet, prefs.labels, prefs.edgeLabels, landmarks, vulnerable, applyStyles]);

  // ------------------------------------------------------------- actions ---

  const zoomToNode = useCallback((id: number) => {
    userMoved.current = true;
    zoomTarget.current = id;
    const orb = orbRef.current;
    const node = orb?.data.getNodeById(id);
    if (!orb || !node) return;
    const { x, y } = node.getPosition();
    if (x === undefined || y === undefined) return;
    const canvas = orb.canvas;
    const w = canvas.clientWidth;
    const h = canvas.clientHeight;
    const free = w - insetRef.current > 200 ? w - insetRef.current : w;
    // Close enough to read, but far enough out to show the direct connections.
    let dx = 1;
    let dy = 1;
    adjacencyRef.current.get(id)?.forEach((other) => {
      const p = orb.data.getNodeById(other)?.getPosition();
      if (p?.x === undefined || p.y === undefined) return;
      dx = Math.max(dx, Math.abs(p.x - x));
      dy = Math.max(dy, Math.abs(p.y - y));
    });
    const k = Math.min(Math.max(Math.min(free / 2 / dx, h / 2 / dy) * 0.8, 0.5), 2.5);
    // Orb keeps its d3 zoom behaviour private; driving it keeps Orb's own
    // transform state (and therefore picking) consistent.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const behaviour = (orb as any)._d3Zoom;
    if (!behaviour) return;
    select(canvas)
      .transition()
      .duration(500)
      .call(
        behaviour.transform,
        // Orb draws simulation (0, 0) at the canvas centre, before the zoom transform.
        zoomIdentity.translate(free / 2 - k * (x + w / 2), h / 2 - k * (y + h / 2)).scale(k),
      );
    setTimeout(syncZoom, 550);
  }, [syncZoom]);
  zoomToNodeRef.current = zoomToNode;

  const focusNode = useCallback(
    (id: number) => {
      const n = byId.get(id);
      if (!n) return;
      if (prefs.hidden.includes(n.kind)) {
        setPrefs((p) => ({ ...p, hidden: p.hidden.filter((k) => k !== n.kind) }));
      }
      setFocusId(id);
      onNodeSelectRef.current?.(n, false);
      setTimeout(() => zoomToNode(id), 60);
    },
    [byId, prefs.hidden, zoomToNode],
  );

  useImperativeHandle(
    ref,
    () => ({
      recenter: () => orbRef.current?.recenter(),
      focus: focusNode,
    }),
    [focusNode],
  );

  const exportSvg = () => {
    const orb = orbRef.current;
    if (!orb) return;
    // Not in the pale half of the blink.
    styleState.current.blinkOff = false;
    applyStyles();
    const blob = new Blob([orb.getSVG()], { type: "image/svg+xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `itopsy-${storageKey ?? "graph"}-${new Date().toISOString().slice(0, 10)}.svg`;
    a.click();
    URL.revokeObjectURL(a.href);
  };

  const toggleFreeze = () => {
    const orb = orbRef.current;
    if (!orb) return;
    if (frozen) orb.releaseNodes();
    else orb.fixNodes();
    setFrozen(!frozen);
  };

  const results = useMemo(() => {
    const q = fold(query.trim());
    if (q.length < 2) return [];
    const out: ItopsyNode[] = [];
    for (const n of nodes) {
      if (fold(n.label).includes(q) || (n.sublabel && fold(n.sublabel).includes(q))) out.push(n);
      if (out.length >= 12) break;
    }
    return out;
  }, [query, nodes]);

  const toggleKind = (k: NodeKind) =>
    setPrefs((p) => ({ ...p, hidden: p.hidden.includes(k) ? p.hidden.filter((x) => x !== k) : [...p.hidden, k] }));
  const toggleEdge = (k: string) =>
    setPrefs((p) => ({
      ...p,
      hiddenEdges: p.hiddenEdges.includes(k) ? p.hiddenEdges.filter((x) => x !== k) : [...p.hiddenEdges, k],
    }));
  const prunedCount = edges.length - pruned.length;

  // ------------------------------------------------------------------ UI ---

  const btn = "flex h-8 w-8 items-center justify-center rounded-md text-mist-600 hover:bg-mist-100 disabled:opacity-40";
  const active = "bg-mist-200 text-mist-900";

  return (
    <div className="relative w-full flex-1 overflow-hidden bg-white">
      <div ref={containerRef} className="absolute inset-0" />

      {/* Search + toolbar */}
      <div className="absolute top-3 left-3 z-5 flex flex-wrap items-start gap-2">
        <div className="relative">
          <div className="flex h-10 w-72 items-center gap-2 rounded-lg border border-mist-200 bg-white/95 px-2 shadow-sm backdrop-blur">
            <MagnifyingGlassIcon className="size-5 shrink-0 text-mist-400" />
            <input
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                setSearchOpen(true);
              }}
              onFocus={() => setSearchOpen(true)}
              onBlur={() => setTimeout(() => setSearchOpen(false), 150)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && results[0]) {
                  focusNode(results[0].id);
                  setSearchOpen(false);
                }
                if (e.key === "Escape") setQuery("");
              }}
              placeholder={t.search(num(nodes.length))}
              className="w-full bg-transparent text-sm text-mist-800 outline-none placeholder:text-mist-400"
            />
          </div>
          {searchOpen && results.length > 0 && (
            <ul className="absolute mt-1 max-h-80 w-72 overflow-y-auto rounded-lg border border-mist-200 bg-white py-1 text-sm shadow-lg">
              {results.map((n) => (
                <li key={n.id}>
                  <button
                    onMouseDown={(e) => e.preventDefault()}
                    onClick={() => {
                      focusNode(n.id);
                      setSearchOpen(false);
                    }}
                    className="flex w-full flex-col items-start px-3 py-1.5 text-left hover:bg-mist-50"
                  >
                    <span className="w-full truncate font-medium text-mist-800">{n.label}</span>
                    <span className="text-xs text-mist-500">{kinds[n.kind] ?? n.kind}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="flex h-10 items-center gap-0.5 rounded-lg border border-mist-200 bg-white/95 px-1 shadow-sm backdrop-blur">
          <select
            value={prefs.layout}
            onChange={(e) => setPrefs((p) => ({ ...p, layout: e.target.value as LayoutName }))}
            className="h-8 rounded-md bg-transparent px-1 text-sm text-mist-700 outline-none hover:bg-mist-100"
            title={t.layout}
          >
            {LAYOUTS.map((l) => (
              <option key={l} value={l}>
                {t.layouts[l]}
              </option>
            ))}
          </select>
          <span className="mx-1 h-5 w-px bg-mist-200" />
          <button className={btn} title={t.zoomIn} onClick={() => {
              userMoved.current = true;
              zoomTarget.current = null;
              orbRef.current?.zoomIn();
            }}>
            <MagnifyingGlassPlusIcon className="size-5" />
          </button>
          <button className={btn} title={t.zoomOut} onClick={() => {
              userMoved.current = true;
              zoomTarget.current = null;
              orbRef.current?.zoomOut();
            }}>
            <MagnifyingGlassMinusIcon className="size-5" />
          </button>
          <button
            className={btn}
            title={t.fit}
            onClick={() => {
              userMoved.current = false;
              zoomTarget.current = null;
              orbRef.current?.recenter();
            }}
          >
            <ArrowsPointingInIcon className="size-5" />
          </button>
          <span className="mx-1 h-5 w-px bg-mist-200" />
          <button
            className={`${btn} ${isolate ? active : ""}`}
            title={focusSet.size ? t.isolate : t.isolateHint}
            disabled={!focusSet.size}
            onClick={() => setIsolate(!isolate)}
          >
            <ViewfinderCircleIcon className="size-5" />
          </button>
          <button
            className={`${btn} ${prefs.labels !== "all" ? active : ""}`}
            title={t.labels[prefs.labels]}
            onClick={() =>
              setPrefs((p) => ({ ...p, labels: p.labels === "all" ? "focus" : p.labels === "focus" ? "none" : "all" }))
            }
          >
            <TagIcon className="size-5" />
          </button>
          <button
            className={`${btn} ${prefs.edgeLabels ? active : ""}`}
            title={t.edgeLabels}
            onClick={() => setPrefs((p) => ({ ...p, edgeLabels: !p.edgeLabels }))}
          >
            <span className="font-mono text-[11px] font-bold">a→b</span>
          </button>
          {prefs.layout === "force" && (
            <button className={`${btn} ${frozen ? active : ""}`} title={frozen ? t.unfreeze : t.freeze} onClick={toggleFreeze}>
              {frozen ? <LockClosedIcon className="size-5" /> : <LockOpenIcon className="size-5" />}
            </button>
          )}
          <button className={btn} title={t.exportSvg} onClick={exportSvg}>
            <ArrowDownTrayIcon className="size-5" />
          </button>
        </div>
      </div>

      {/* Legend / filters */}
      <div className="absolute bottom-3 left-3 z-5 w-64 rounded-lg border border-mist-200 bg-white/95 text-sm shadow-sm backdrop-blur">
        <button
          onClick={() => setLegendOpen(!legendOpen)}
          className="flex w-full items-center justify-between px-3 py-2 font-medium text-mist-700"
          title={t.relationshipsShown(num(visible.relationships), num(edges.length))}
        >
          <span className="flex items-center gap-2">
            <FunnelIcon className="size-4" />
            {t.nodesShown(num(visible.nodes.length), num(nodes.length))}
          </span>
          {legendOpen ? <ChevronDownIcon className="size-4" /> : <ChevronUpIcon className="size-4" />}
        </button>
        {legendOpen && (
          <div className="border-t border-mist-100 px-2 pb-2">
            {facet && facetStats.length > 1 && (
              <label className="flex items-center gap-2 px-1.5 pt-2 text-xs text-mist-600">
                {facet.label}
                <select
                  value={facetValue ?? ""}
                  onChange={(e) => setPrefs((p) => ({ ...p, facet: e.target.value || null }))}
                  className="min-w-0 flex-1 rounded-md border border-mist-200 bg-white px-1.5 py-1 text-sm text-mist-800"
                >
                  <option value="">{t.all(facetStats.length)}</option>
                  {facetStats.map(([v, c]) => (
                    <option key={v} value={v}>
                      {v} ({num(c)})
                    </option>
                  ))}
                </select>
              </label>
            )}
            <div className="mt-2 flex rounded-md bg-mist-100 p-0.5 text-xs">
              {(["nodes", "edges"] as const).map((tab) => (
                <button
                  key={tab}
                  onClick={() => setLegendTab(tab)}
                  className={`flex-1 rounded px-2 py-1 ${legendTab === tab ? "bg-white font-medium text-mist-800 shadow-sm" : "text-mist-600"}`}
                >
                  {tab === "nodes" ? t.nodes : t.relationships}
                </button>
              ))}
            </div>
            {legendTab === "nodes" ? (
              <ul className="max-h-56 overflow-y-auto py-1">
                {kindStats.map((k) => {
                  const hidden = prefs.hidden.includes(k.kind);
                  return (
                    <li key={k.kind}>
                      <button
                        onClick={() => toggleKind(k.kind)}
                        onDoubleClick={() =>
                          setPrefs((p) => ({ ...p, hidden: kindStats.map((x) => x.kind).filter((x) => x !== k.kind) }))
                        }
                        title={t.toggleKind}
                        className={`flex w-full items-center gap-2 rounded px-1.5 py-1 text-left hover:bg-mist-50 ${hidden ? "opacity-40" : ""}`}
                      >
                        <NodeShapeIcon shape={k.shape} color={k.color} />
                        <span className="flex-1 truncate text-mist-700">{kinds[k.kind] ?? k.kind}</span>
                        <span className="text-xs text-mist-500 tabular-nums">{num(k.count)}</span>
                        {hidden ? <EyeSlashIcon className="size-4 text-mist-400" /> : <EyeIcon className="size-4 text-mist-400" />}
                      </button>
                    </li>
                  );
                })}
                {vulnerable.size > 0 && (
                  <li className="flex items-center gap-2 px-1.5 py-1" title={t.vulnerableHint}>
                    <NodeShapeIcon shape="circle" color={VULNERABLE_COLOR} />
                    <span className="flex-1 truncate text-mist-700">{t.vulnerable}</span>
                    <span className="text-xs text-mist-500 tabular-nums">{num(vulnerable.size)}</span>
                    <span className="size-4" />
                  </li>
                )}
              </ul>
            ) : (
              <ul className="max-h-56 overflow-y-auto py-1">
                {visible.edgeStats.map(([label, count]) => {
                  const hidden = prefs.hiddenEdges.includes(label);
                  return (
                    <li key={label}>
                      <button
                        onClick={() => toggleEdge(label)}
                        onDoubleClick={() =>
                          setPrefs((p) => ({ ...p, hiddenEdges: visible.edgeStats.map(([x]) => x).filter((x) => x !== label) }))
                        }
                        title={t.toggleEdge}
                        className={`flex w-full items-center gap-2 rounded px-1.5 py-1 text-left hover:bg-mist-50 ${hidden ? "opacity-40" : ""}`}
                      >
                        <span className="flex-1 truncate font-mono text-xs text-mist-700">{label || t.unnamed}</span>
                        <span className="text-xs text-mist-500 tabular-nums">{num(count)}</span>
                        {hidden ? <EyeSlashIcon className="size-4 text-mist-400" /> : <EyeIcon className="size-4 text-mist-400" />}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
            <div className="flex flex-col gap-1 border-t border-mist-100 pt-2 text-xs text-mist-600">
              {prune && (
                <label className="flex items-start gap-2" title={prune.title}>
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={prefs.prune}
                    onChange={(e) => setPrefs((p) => ({ ...p, prune: e.target.checked }))}
                  />
                  <span>
                    {prune.label}
                    {prefs.prune && prunedCount > 0 && (
                      <span className="text-mist-400"> · {t.hidden(num(prunedCount))}</span>
                    )}
                  </span>
                </label>
              )}
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={prefs.hideIsolated}
                  onChange={(e) => setPrefs((p) => ({ ...p, hideIsolated: e.target.checked }))}
                />
                {t.hideIsolated}
              </label>
              <div className="flex gap-2">
                <button
                  className="underline hover:text-mist-900"
                  onClick={() => setPrefs((p) => ({ ...p, hidden: [], hiddenEdges: [], facet: null }))}
                >
                  {t.showAll}
                </button>
                <button
                  className="underline hover:text-mist-900"
                  onClick={() =>
                    setPrefs((p) => ({
                      ...p,
                      hidden: defaultHidden,
                      hiddenEdges: [],
                      facet: null,
                      prune: true,
                      hideIsolated: defaultHideIsolated,
                    }))
                  }
                >
                  {t.reset}
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      {tooltip && (
        <div
          className="pointer-events-none absolute z-6 max-w-xs rounded-md bg-mist-900/90 px-2 py-1 text-xs text-white shadow"
          style={{ left: tooltip.x + 12, top: tooltip.y + 12 }}
        >
          <div className="font-medium break-all">{tooltip.text}</div>
          <div className="text-mist-300">{tooltip.kind}</div>
        </div>
      )}

      {nodes.length > 0 && visible.nodes.length === 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-sm text-mist-500">
          {t.allFiltered}
        </div>
      )}
    </div>
  );
}
