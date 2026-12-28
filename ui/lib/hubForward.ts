// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// Server-side helpers for route handlers that pass a hub response through.
import { NextResponse } from "next/server";
import { serverMessages } from "./i18n/server";

export async function forward(res: Response) {
  const body = res.status === 204 ? null : await res.text();
  return new NextResponse(body, { status: res.status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}

export async function hubDown() {
  const { api } = await serverMessages();
  return NextResponse.json({ error: api.hubNotConfigured, code: "hub_not_configured" }, { status: 503 });
}

export const TRACKERS = new Set(["jira", "servicenow"]);
export const INTEGRATION_IDS = new Set(["jira", "servicenow", "webhook", "report", "entra", "aws", "azure", "gcp"]);
