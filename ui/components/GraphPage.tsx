// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { BaseEdge, NodeKind } from "@/lib/graph";
import { useI18n } from "@/lib/i18n/client";
import { ItopsyNode } from "@/lib/itopsy";
import { useFetch } from "@/lib/useFetch";
import { ArrowPathIcon } from "@heroicons/react/24/outline";
import dynamic from "next/dynamic";
import { ReactNode, useCallback, useRef, useState } from "react";
import Container from "./Container";
import type { GraphHandle, GraphViewProps, LayoutName } from "./GraphView";
import IssuesPeak from "./IssuesPeak";
import NodePanel from "./NodePanel";
import PageEntry from "./PageEntry";
import Sidebar from "./Sidebar";
import StateBlock from "./StateBlock";

const GraphView = dynamic(() => import("./GraphView"), { ssr: false });

export type Graph = { nodes: ItopsyNode[]; edges: BaseEdge[] };

interface GraphPageProps {
  title: string;
  icon: React.ComponentType<React.ComponentProps<"svg">>;
  subtitle?: ReactNode;
  /** API endpoint returning {nodes, edges}; null = nothing to load yet. */
  url: string | null;
  layout?: LayoutName;
  storageKey: string;
  defaultHidden?: NodeKind[];
  defaultHideIsolated?: boolean;
  facet?: GraphViewProps["facet"];
  prune?: GraphViewProps["prune"];
  /** Header row under the title (analysis chips, device picker...). */
  header?: ReactNode;
  actions?: ReactNode;
  /** Shown when the endpoint returns no nodes. */
  empty: ReactNode;
  /** Replaces the graph area (e.g. device picker when nothing is selected). */
  placeholder?: ReactNode;
  highlight?: number[];
  onSelect?: (node: ItopsyNode | null, double: boolean) => void;
  /** Extra content rendered above the graph (e.g. tables). */
  children?: (graph: Graph, selection: GraphSelection) => ReactNode;
}

export interface GraphSelection {
  selectedId: number | null;
  /** Selects a node, centres the graph on it and opens its details. */
  focus: (id: number) => void;
}

/** Width of NodePanel (w-96), which covers the right side of the graph. */
const PANEL_WIDTH = 384;

export default function GraphPage({
  title,
  icon,
  subtitle,
  url,
  layout = "force",
  storageKey,
  defaultHidden,
  defaultHideIsolated,
  facet,
  prune,
  header,
  actions,
  empty,
  placeholder,
  highlight,
  onSelect,
  children,
}: GraphPageProps) {
  const { t, num } = useI18n();
  const { data, setData, loading, error, reload } = useFetch<Graph>(url);
  const [selected, setSelected] = useState<ItopsyNode | null>(null);
  const graphRef = useRef<GraphHandle>(null);

  const select = useCallback(
    (node: ItopsyNode | null, double: boolean) => {
      setSelected(node);
      onSelect?.(node, double);
    },
    [onSelect],
  );

  const focus = useCallback((id: number) => graphRef.current?.focus(id), []);

  const expand = useCallback(
    async (node: ItopsyNode) => {
      const res = await fetch(`/api/neighbors?id=${node.id}`);
      if (!res.ok) return;
      const extra = (await res.json()) as Graph;
      setData((g) => {
        if (!g) return extra;
        const nodes = new Map(g.nodes.map((n) => [n.id, n]));
        extra.nodes.forEach((n) => nodes.set(n.id, n));
        const edges = new Map(g.edges.map((e) => [e.id, e]));
        extra.edges.forEach((e) => edges.set(e.id, e));
        return { nodes: [...nodes.values()], edges: [...edges.values()] };
      });
    },
    [setData],
  );

  const hasData = !!data && data.nodes.length > 0;

  return (
    <>
      <Sidebar>
        <IssuesPeak nodes={data?.nodes} />
      </Sidebar>
      <Container>
        <PageEntry
          title={title}
          icon={icon}
          subtitle={
            subtitle ??
            (hasData ? t.graph.summary(num(data.nodes.length), num(data.edges.length)) : undefined)
          }
          actions={
            <>
              {actions}
              {url && (
                <button
                  onClick={reload}
                  className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100"
                  title={t.graph.reload}
                >
                  <ArrowPathIcon className={`size-4 ${loading ? "animate-spin" : ""}`} /> {t.common.refresh}
                </button>
              )}
            </>
          }
        >
          {header}
        </PageEntry>

        {placeholder ?? (
          <>
            {!hasData && <StateBlock loading={loading} error={error} empty={!loading && !error ? empty : undefined} onRetry={reload} />}
            {hasData && (
              <div className="relative flex min-h-0 flex-1 flex-col overflow-hidden">
                {children && (
                  // The details panel spans the full height: keep tables clear of it.
                  <div className={`shrink-0 transition-[padding] duration-300 ${selected ? "lg:pr-96" : ""}`}>
                    {children(data, { selectedId: selected?.id ?? null, focus })}
                  </div>
                )}
                <GraphView
                  key={url ?? "none"}
                  ref={graphRef}
                  nodes={data.nodes}
                  edges={data.edges}
                  layout={layout}
                  storageKey={storageKey}
                  defaultHidden={defaultHidden}
                  defaultHideIsolated={defaultHideIsolated}
                  facet={facet}
                  prune={prune}
                  selectedId={selected?.id ?? null}
                  insetRight={selected ? PANEL_WIDTH : 0}
                  highlight={highlight}
                  onNodeSelect={select}
                />
                <NodePanel
                  node={selected}
                  reset={() => setSelected(null)}
                  nodes={data.nodes}
                  edges={data.edges}
                  onFocus={focus}
                  onExpand={expand}
                />
              </div>
            )}
          </>
        )}
      </Container>
    </>
  );
}
