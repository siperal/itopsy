// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

import GraphPage from "@/components/GraphPage";
import { rich, useI18n } from "@/lib/i18n/client";
import { ServerStackIcon } from "@heroicons/react/24/outline";
import Link from "next/link";

export default function InfraView() {
  const { t } = useI18n();
  return (
    <GraphPage
      title={t.infra.title}
      icon={ServerStackIcon}
      url="/api/infra"
      layout="hierarchical-lr"
      storageKey="infra"
      empty={rich(t.infra.empty, {
        link: (c) => (
          <Link href="/agents" className="text-cta underline">
            {c}
          </Link>
        ),
      })}
    />
  );
}
