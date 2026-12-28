// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

/** The app redirects / in next.config.ts, which a static export cannot. */
export default function Home() {
  const router = useRouter();
  useEffect(() => router.replace("/insights"), [router]);
  return null;
}
