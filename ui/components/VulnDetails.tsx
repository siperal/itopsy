// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { BaseEdge } from "@/lib/graph";
import { mitigationHref } from "@/lib/findings";
import { rich, useI18n } from "@/lib/i18n/client";
import type { Messages } from "@/lib/i18n";
import { SerializedBomCompNode } from "@/lib/nodes/bom-comp";
import { SerializedPackageNode } from "@/lib/nodes/package";
import { SEVERITY_COLOR, SerializedVulnNode } from "@/lib/nodes/vuln";
import {
  ArrowTopRightOnSquareIcon,
  WrenchScrewdriverIcon,
} from "@heroicons/react/24/outline";
import Link from "next/link";

/** "Fixed in" text of a HAS_VULNERABILITY relationship. */
export function fixText(edge: BaseEdge, t: Messages): string {
  if (edge.fixedIn) return edge.fixedIn;
  if (edge.fixState === "wont-fix") return t.vuln.wontFix;
  if (edge.fixState === "not-fixed") return t.vuln.noFix;
  return t.common.unknown;
}

/** Public advisory page for an id, for reports that carry no links. */
function advisoryUrl(id: string): string | null {
  if (/^CVE-\d{4}-\d+$/i.test(id))
    return `https://nvd.nist.gov/vuln/detail/${id.toUpperCase()}`;
  if (/^GHSA(-[0-9a-z]{4}){3}$/i.test(id))
    return `https://github.com/advisories/${id}`;
  return null;
}

export default function VulnDetails({
  vuln,
  affected,
  onFocus,
}: {
  vuln: SerializedVulnNode;
  affected: { comp: SerializedBomCompNode | SerializedPackageNode; edge: BaseEdge }[];
  onFocus?: (id: number) => void;
}) {
  const { t: all, percent } = useI18n();
  const t = all.vuln;
  const epss =
    vuln.epss < 0.001 ? t.lessThan(percent(0.001, 1)) : percent(vuln.epss, 1);
  const links = Array.from(
    new Set(
      [advisoryUrl(vuln.vulnId || vuln.label), ...(vuln.urls ?? [])].filter(
        (u): u is string => !!u && /^https?:\/\//.test(u),
      ),
    ),
  );
  const heading =
    "mb-1.5 text-xs font-semibold tracking-wide text-mist-500 uppercase";

  return (
    <>
      <section className="border-b border-mist-100 px-4 py-3">
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span
            className="rounded px-2 py-0.5 font-semibold text-white"
            style={{ backgroundColor: SEVERITY_COLOR[vuln.severity] }}
          >
            {all.severity[vuln.severity]}
          </span>
          {vuln.cvss > 0 && (
            <span className="text-mist-700">
              CVSS {vuln.cvss.toFixed(1)} / 10
            </span>
          )}
          {vuln.kev && (
            <span className="rounded bg-red-700 px-2 py-0.5 text-xs font-semibold text-white">
              {t.knownExploited}
            </span>
          )}
        </div>
        <p
          className={`mt-2 text-sm break-words whitespace-pre-line ${vuln.description ? "text-mist-800" : "text-mist-500"}`}
        >
          {vuln.description || t.noDescription}
        </p>
        {vuln.kev && <p className="mt-2 text-sm text-red-700">{t.kev}</p>}
        {vuln.epss > 0 && (
          <p className="mt-2 text-sm text-mist-600">{rich(t.epss(epss))}</p>
        )}
      </section>

      {affected.length > 0 && (
        <section className="border-b border-mist-100 px-4 py-3">
          <h3 className={heading}>{t.affected(affected.length)}</h3>
          <ul className="flex flex-col gap-2">
            {affected.map(({ comp, edge }) => (
              <li
                key={edge.id}
                className="rounded-md border border-mist-200 p-2 text-sm"
              >
                <button
                  onClick={() => onFocus?.(comp.id)}
                  className="text-left font-medium break-all text-mist-800 hover:underline"
                  title={t.showPackage}
                >
                  {comp.name || comp.label}
                </button>
                <dl className="mt-1 grid grid-cols-[5.5rem_1fr] gap-x-2 text-xs">
                  <dt className="text-mist-500">{t.installed}</dt>
                  <dd className="font-mono break-all text-mist-800">
                    {comp.version || all.common.unknown}
                  </dd>
                  <dt className="text-mist-500">{t.fixedIn}</dt>
                  <dd
                    className={`break-all ${edge.fixedIn ? "font-mono font-semibold text-emerald-700" : "text-mist-700"}`}
                  >
                    {fixText(edge, all)}
                  </dd>
                </dl>
                <Link
                  href={mitigationHref(comp)}
                  className="mt-2 inline-flex items-center gap-1 rounded-md bg-cta px-2 py-1 text-xs font-medium text-white hover:bg-cta-hover"
                >
                  <WrenchScrewdriverIcon className="size-3.5" />{" "}
                  {t.goToMitigation}
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}

      {links.length > 0 && (
        <section className="border-b border-mist-100 px-4 py-3">
          <h3 className={heading}>{t.advisories}</h3>
          <ul className="flex flex-col gap-1 text-sm">
            {links.slice(0, 10).map((u) => (
              <li key={u}>
                <a
                  href={u}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="flex items-start gap-1 text-cta hover:underline"
                >
                  <ArrowTopRightOnSquareIcon className="mt-0.5 size-3.5 shrink-0" />
                  <span className="break-all">
                    {u.replace(/^https?:\/\//, "")}
                  </span>
                </a>
              </li>
            ))}
          </ul>
          {links.length > 10 && (
            <p className="mt-1 text-xs text-mist-500">
              {all.common.more(links.length - 10)}
            </p>
          )}
        </section>
      )}
    </>
  );
}
