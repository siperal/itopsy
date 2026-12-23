// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** The app redirects / in next.config.ts, which a static export cannot. */
export default function Home() {
  const router = useRouter();
  useEffect(() => router.replace("/insights"), [router]);
  return null;
}
