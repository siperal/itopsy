// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import Sidebar from "@/components/Sidebar";
import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import IntegrationCard from "@/components/IntegrationCard";
import {
  BugAntIcon,
  CloudIcon,
  ChartBarIcon,
  ChatBubbleLeftRightIcon,
  CodeBracketIcon,
  DocumentTextIcon,
  GlobeAltIcon,
  InformationCircleIcon,
  LinkIcon,
  PuzzlePieceIcon,
  ScaleIcon,
  ShareIcon,
  ShieldExclamationIcon,
  TicketIcon,
  UsersIcon,
  WrenchScrewdriverIcon,
} from "@heroicons/react/24/outline";
import Link from "next/link";
import { rich, useI18n } from "@/lib/i18n/client";
import { isAdmin, useMe } from "@/lib/useMe";
import TrackerSettings from "@/components/TrackerSettings";
import ConnectorSettings from "@/components/ConnectorSettings";

export default function IntegrationsView() {
  const { t: all } = useI18n();
  const t = all.integrations;
  const tk = all.ticketing;
  const admin = isAdmin(useMe());
  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry
          title={t.title}
          icon={PuzzlePieceIcon}
          subtitle={rich(t.subtitle, {
            link: (c) => (
              <Link href="/tools" className="underline">
                {c}
              </Link>
            ),
          })}
        />
        <div className="mt-6 grid max-w-7xl grid-cols-[repeat(auto-fill,minmax(19rem,1fr))] gap-5 px-6 pb-6">
          <IntegrationCard
            title="Nmap"
            description={t.nmap}
            icon={GlobeAltIcon}
            status="agent"
            detail={t.nmapDetail}
          />
          <IntegrationCard
            title="Syft"
            description={t.syft}
            icon={DocumentTextIcon}
            status="agent"
            detail={t.syftDetail}
          />
          <IntegrationCard
            title="Grype"
            description={t.grype}
            icon={ShieldExclamationIcon}
            status="agent"
            detail={t.grypeDetail}
          />
          <IntegrationCard
            title="RustHound-CE"
            description={t.rusthound}
            icon={UsersIcon}
            status="agent"
            detail={t.rusthoundDetail}
          />
          <IntegrationCard
            title={t.sharphoundTitle}
            description={t.sharphound}
            icon={UsersIcon}
            status="import"
            detail={t.sharphoundDetail}
          />
          <IntegrationCard
            title="AWS"
            description={t.aws}
            icon={CloudIcon}
            status="agent"
            detail={t.awsDetail}
          />
          <IntegrationCard
            title="Azure"
            description={t.azure}
            icon={CloudIcon}
            status="agent"
            detail={t.azureDetail}
          />
          <IntegrationCard
            title="Google Cloud"
            description={t.gcp}
            icon={CloudIcon}
            status="agent"
            detail={t.gcpDetail}
          />
          <IntegrationCard
            title="AzureHound"
            description={t.azurehound}
            icon={CloudIcon}
            status="agent"
            detail={t.azurehoundDetail}
          />
          <IntegrationCard
            title={t.openGraphTitle}
            description={t.openGraph}
            icon={ShareIcon}
            status="import"
            detail={t.openGraphDetail}
          />
          <IntegrationCard
            title="PEASS-ng"
            description={t.peass}
            icon={WrenchScrewdriverIcon}
            status="agent"
            detail={t.peassDetail}
          />
          <IntegrationCard
            title="OSV-Scanner"
            description={t.osv}
            icon={BugAntIcon}
            status="planned"
          />
          <IntegrationCard
            title="Trivy"
            description={t.trivy}
            icon={BugAntIcon}
            status="planned"
          />
        </div>

        <div className="my-12"></div>
        <PageEntry title={all.connectors.title} icon={CloudIcon} subtitle={all.connectors.subtitle} />
        <div className="max-w-5xl px-6 pt-6 pb-6">
          <ConnectorSettings admin={admin} />
        </div>

        <div className="my-12"></div>
        <PageEntry title={tk.title} icon={TicketIcon} subtitle={tk.subtitle} />
        <div className="max-w-5xl px-6 pt-6 pb-6">
          <TrackerSettings admin={admin} />
        </div>

        <div className="my-12"></div>
        <PageEntry title={t.enterprise} icon={LinkIcon} subtitle={t.roadmap} />
        <div className="mt-6 grid max-w-7xl grid-cols-[repeat(auto-fill,minmax(19rem,1fr))] gap-5 px-6 pb-6">
          <IntegrationCard
            title={t.ciTitle}
            description={t.ci}
            icon={CodeBracketIcon}
          />
          <IntegrationCard
            title={t.siemTitle}
            description={t.siem}
            icon={ChartBarIcon}
          />
          <IntegrationCard
            title={t.vmTitle}
            description={t.vm}
            icon={ShieldExclamationIcon}
          />
          <IntegrationCard
            title={t.chatTitle}
            description={t.chat}
            icon={ChatBubbleLeftRightIcon}
          />
          <IntegrationCard
            title={t.grcTitle}
            description={t.grc}
            icon={ScaleIcon}
          />
        </div>

        <p className="mx-6 mb-8 flex max-w-4xl items-start gap-2 rounded-lg border border-mist-200 bg-mist-50 px-4 py-3 text-xs text-mist-600">
          <InformationCircleIcon className="mt-0.5 size-4 shrink-0" />
          <span>{t.disclaimer}</span>
        </p>
      </Container>
    </>
  );
}
