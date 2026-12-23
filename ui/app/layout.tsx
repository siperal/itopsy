// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import type { Metadata } from "next";
import { ItopsyDataProvider } from "./context";
import AiPanel from "@/components/AiPanel";
import { I18nProvider } from "@/lib/i18n/client";
import { serverLang, serverMessages } from "@/lib/i18n/server";
import { displayFont, monoFont, sansFont } from "./fonts";
import "./globals.css";

export async function generateMetadata(): Promise<Metadata> {
  return { title: (await serverMessages()).common.title };
}

export default async function RootLayout({ children }: LayoutProps<"/">) {
  const lang = await serverLang();
  return (
    <html
      lang={lang}
      className={`h-full scroll-smooth antialiased ${sansFont.variable} ${displayFont.variable} ${monoFont.variable}`}
      data-scroll-behavior="smooth"
    >
      <body className="flex min-h-full flex-col font-sans">
        <div className="relative flex min-h-screen w-screen overflow-hidden">
          <I18nProvider lang={lang}>
            <ItopsyDataProvider>
              {children}
              <AiPanel />
            </ItopsyDataProvider>
          </I18nProvider>
        </div>
      </body>
    </html>
  );
}
