// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import HubNotice, { isHubMissing } from "@/components/HubNotice";
import StateBlock from "@/components/StateBlock";
import { rich, useI18n } from "@/lib/i18n/client";
import { useFetch } from "@/lib/useFetch";
import { isAdmin, useMe } from "@/lib/useMe";
import ToolCard, { ToolsResponse } from "@/components/ToolCard";
import {
  ArrowPathIcon,
  WrenchScrewdriverIcon,
} from "@heroicons/react/24/outline";
import { useEffect, useRef } from "react";

export default function ToolsView() {
  const res = useFetch<ToolsResponse>("/api/hub/tools");
  const { t: all } = useI18n();
  const t = all.tools;
  const admin = isAdmin(useMe());
  const installing = Object.values(res.data?.installed ?? {}).some(
    (s) => s.status === "installing",
  );

  // Poll while a download runs on the hub.
  const reload = useRef(res.reload);
  reload.current = res.reload;
  useEffect(() => {
    if (!installing) return;
    const t = setInterval(() => reload.current(), 3000);
    return () => clearInterval(t);
  }, [installing]);

  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry
          title={t.title}
          icon={WrenchScrewdriverIcon}
          subtitle={t.subtitle}
          actions={
            <button
              onClick={res.reload}
              className="flex items-center gap-1 rounded-md border border-mist-200 bg-white px-2.5 py-1.5 text-sm text-mist-700 hover:bg-mist-100"
            >
              <ArrowPathIcon
                className={`size-4 ${res.loading ? "animate-spin" : ""}`}
              />{" "}
              {all.common.refresh}
            </button>
          }
        />
        <div className="flex flex-col gap-4 p-6">
          <div className="max-w-5xl rounded-lg border border-mist-200 bg-mist-50 px-4 py-3 text-sm text-mist-700">
            <p>{rich(t.intro)}</p>
          </div>
          {isHubMissing(res.failure) ? (
            <div className="max-w-5xl">
              <HubNotice
                failure={res.failure}
                onRetry={res.reload}
                text={all.hub.needTools}
              />
            </div>
          ) : res.error && !res.data ? (
            <StateBlock error={res.error} onRetry={res.reload} />
          ) : !res.data ? (
            <StateBlock loading />
          ) : (
            <div className="flex max-w-5xl flex-col gap-4">
              {res.data.catalog.map((t) => (
                <ToolCard
                  key={t.name}
                  tool={t}
                  st={res.data!.installed[t.name]}
                  onChange={res.reload}
                  canEdit={admin}
                />
              ))}
            </div>
          )}
        </div>
      </Container>
    </>
  );
}
