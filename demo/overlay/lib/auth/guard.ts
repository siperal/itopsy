// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Everyone is the demo user. Admin, so that every page and form is visible;
// lib/hub.ts refuses changes.
import type { NextResponse } from "next/server";
import type { Role } from "./config";
import type { Session } from "./session";

export type Caller = { mode: "off" } | { mode: "oidc"; session: Session };

const DEMO_USER: Session = {
  sub: "demo",
  username: "demo",
  name: "Demo User",
  roles: ["viewer", "admin"],
  rt: "",
  refreshAt: Infinity,
  expiresAt: Infinity,
};

export async function currentCaller(): Promise<Caller | null> {
  return { mode: "oidc", session: DEMO_USER };
}

export function hasRole(caller: Caller, role: Role): boolean {
  return caller.mode === "off" || caller.session.roles.includes(role);
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars
export async function requireRole(role: Role, outsideProxy?: Request): Promise<NextResponse | null> {
  return null;
}
