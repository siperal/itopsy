// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import GraphPage from "@/components/GraphPage";
import type { GraphViewProps } from "@/components/GraphView";
import {
  IDENTITY_ANALYSES,
  IdentityInBuiltAnalysis,
  isTierZeroControl,
} from "@/lib/identity";
import { rich, useI18n } from "@/lib/i18n/client";
import type { Messages } from "@/lib/i18n";
import { MapIcon, UsersIcon } from "@heroicons/react/24/outline";
import Link from "next/link";
import { useMemo, useState } from "react";

const SEV_DOT: Record<string, string> = {
  Critical: "bg-red-600",
  High: "bg-orange-500",
  Medium: "bg-amber-500",
};

// Nodes are flat JSON: AD properties sit next to id, kind and label.
const prop = (n: object, key: string) => (n as Record<string, unknown>)[key];

/** One AD domain at a time: forests rarely need to be read all at once. */
const domainFacet = (t: Messages): GraphViewProps["facet"] => ({
  label: t.identity.domain,
  value: (n) => {
    const d = prop(n, "domain");
    return typeof d === "string" && d.includes(".")
      ? d.toUpperCase()
      : undefined;
  },
});

/** Rights held by Tier Zero are most of a directory's edges and none of its attack paths. */
const tierZeroPrune = (t: Messages): GraphViewProps["prune"] => ({
  label: t.identity.prune,
  title: t.identity.pruneTip,
  test: (e, byId) => {
    const start = byId.get(e.start);
    return !!start && isTierZeroControl(e.label, prop(start, "objectid"));
  },
});

const chip = (active: boolean) =>
  `flex items-center gap-1.5 rounded-full border px-3 py-1 text-sm ${active ? "border-cta bg-cta text-white" : "border-mist-300 bg-white text-mist-700 hover:bg-mist-100"}`;
const input = "rounded-md border border-mist-300 bg-white px-2 py-1 text-sm";

/** Source and up to three targets; submits the path query URL. */
function PathForm({
  onFind,
}: {
  onFind: (url: string, source: string) => void;
}) {
  const { t } = useI18n();
  const [source, setSource] = useState("");
  const [targets, setTargets] = useState(["", "", ""]);
  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    const q = new URLSearchParams({ source: source.trim() });
    targets
      .filter((x) => x.trim())
      .forEach((x) => q.append("target", x.trim()));
    if (source.trim()) onFind(`/api/identity/paths?${q}`, source.trim());
  };
  return (
    <form
      onSubmit={submit}
      className="flex flex-wrap items-end gap-2 text-sm text-mist-700"
    >
      <label className="flex flex-col gap-0.5">
        {t.identity.source}
        <input
          className={`${input} w-64`}
          value={source}
          onChange={(e) => setSource(e.target.value)}
          placeholder="JDOE@CORP.LOCAL"
          maxLength={300}
          required
        />
      </label>
      <fieldset className="flex flex-col gap-0.5">
        <legend>{t.identity.targets}</legend>
        <div className="flex gap-1">
          {targets.map((v, i) => (
            <input
              key={i}
              className={`${input} w-44`}
              value={v}
              onChange={(e) =>
                setTargets(
                  targets.map((x, j) => (j === i ? e.target.value : x)),
                )
              }
              placeholder={i === 0 ? t.identity.targetsHint : ""}
              maxLength={300}
              aria-label={`${t.identity.targets} ${i + 1}`}
            />
          ))}
        </div>
      </fieldset>
      <button
        type="submit"
        className="rounded-md bg-cta px-3 py-1.5 text-white hover:bg-cta-hover"
      >
        {t.identity.find}
      </button>
    </form>
  );
}

export default function IdentityView() {
  const [query, setQuery] = useState<IdentityInBuiltAnalysis | null>(null);
  const [paths, setPaths] = useState<{
    open: boolean;
    url?: string;
    source?: string;
  }>({ open: false });
  const { t } = useI18n();
  const info = query ? t.analyses[query] : undefined;
  const analysis = query !== null || paths.open;
  const select = (q: IdentityInBuiltAnalysis | null) => {
    setPaths({ open: false });
    setQuery(q);
  };
  const facet = useMemo(() => domainFacet(t), [t]);
  const prune = useMemo(() => tierZeroPrune(t), [t]);

  return (
    <GraphPage
      title={t.identity.title}
      icon={UsersIcon}
      subtitle={
        paths.open
          ? t.identity.pathFinderTip
          : info
            ? info.description
            : undefined
      }
      url={
        paths.open
          ? (paths.url ?? null)
          : query
            ? `/api/identity/query?id=${query}`
            : "/api/identity"
      }
      // Attack paths read best left to right; the full directory as a force graph.
      layout={analysis ? "hierarchical-lr" : "force"}
      storageKey={analysis ? "identity-analysis" : "identity"}
      defaultHidden={analysis ? [] : ["wcontainer"]}
      defaultHideIsolated={!analysis}
      facet={analysis ? undefined : facet}
      prune={analysis ? undefined : prune}
      placeholder={paths.open && !paths.url ? <div /> : undefined}
      header={
        <div className="flex flex-col gap-3">
          <div className="flex flex-wrap gap-2">
            <button onClick={() => select(null)} className={chip(!analysis)}>
              {t.identity.whole}
            </button>
            {IDENTITY_ANALYSES.map((a) => (
              <button
                key={a.id}
                title={t.analyses[a.id].description}
                onClick={() => select(query === a.id ? null : a.id)}
                className={chip(query === a.id && !paths.open)}
              >
                <span
                  className={`size-2 rounded-full ${SEV_DOT[a.severity]}`}
                />
                {t.analyses[a.id].label}
              </button>
            ))}
            <button
              title={t.identity.pathFinderTip}
              onClick={() => {
                setQuery(null);
                setPaths(paths.open ? { open: false } : { open: true });
              }}
              className={chip(paths.open)}
            >
              <MapIcon className="size-4" />
              {t.identity.pathFinder}
            </button>
          </div>
          {paths.open && (
            <PathForm
              onFind={(url, source) => setPaths({ open: true, url, source })}
            />
          )}
        </div>
      }
      empty={
        paths.open && paths.source
          ? t.identity.noPath(paths.source)
          : info
            ? t.identity.nothing(info.label)
            : rich(t.identity.empty, {
                link: (c) => (
                  <Link href="/agents" className="text-cta underline">
                    {c}
                  </Link>
                ),
              })
      }
    />
  );
}
