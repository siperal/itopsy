// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import Container from "@/components/Container";
import PageEntry from "@/components/PageEntry";
import Sidebar from "@/components/Sidebar";
import { useI18n } from "@/lib/i18n/client";
import { ATTRIBUTION, ATTRIBUTION_URL, SOURCE_URL } from "@/lib/legal";
import { ScaleIcon } from "@heroicons/react/24/outline";

const FONTS = ["Barlow", "Inter", "SpaceGrotesk", "SpaceMono"];

function ExternalLink({
  href,
  children,
}: {
  href: string;
  children: React.ReactNode;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="text-cta underline"
    >
      {children}
    </a>
  );
}

/** The Appropriate Legal Notices of the AGPL. Modified versions must keep the attribution (see NOTICE). */
export default function LegalView() {
  const t = useI18n().t.legal;
  return (
    <>
      <Sidebar />
      <Container>
        <PageEntry title={t.title} icon={ScaleIcon} />
        <div className="flex max-w-3xl flex-col gap-6 p-6 text-sm text-mist-700">
          <section className="flex flex-col gap-2">
            <p>Copyright 2026 Siperal Bilisim LTD and contributors</p>
            <p>
              {ATTRIBUTION},{" "}
              <ExternalLink href={ATTRIBUTION_URL}>
                {ATTRIBUTION_URL}
              </ExternalLink>
            </p>
          </section>

          <section className="flex flex-col gap-2">
            <h2 className="text-base font-medium text-mist-800">{t.license}</h2>
            <p>{t.licenseText}</p>
            <p>{t.warranty}</p>
            <ul className="list-disc pl-5">
              <li>
                <ExternalLink href="/licenses/AGPL-3.0.txt">
                  GNU Affero General Public License 3.0
                </ExternalLink>
              </li>
              <li>
                <ExternalLink href="/licenses/NOTICE.txt">
                  {t.notice}
                </ExternalLink>
              </li>
            </ul>
          </section>

          <section className="flex flex-col gap-2">
            <h2 className="text-base font-medium text-mist-800">{t.source}</h2>
            <p>{t.sourceText}</p>
            <p>
              <ExternalLink href={SOURCE_URL}>{SOURCE_URL}</ExternalLink>
            </p>
          </section>

          <section className="flex flex-col gap-2">
            <h2 className="text-base font-medium text-mist-800">
              {t.thirdParty}
            </h2>
            <ul className="list-disc pl-5">
              <li>
                <ExternalLink href="/licenses/third-party.txt">
                  {t.packages}
                </ExternalLink>
              </li>
              {FONTS.map((f) => (
                <li key={f}>
                  <ExternalLink href={`/fonts/${f}-OFL.txt`}>
                    {t.font(f.replace(/([a-z])([A-Z])/, "$1 $2"))}
                  </ExternalLink>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </Container>
    </>
  );
}
