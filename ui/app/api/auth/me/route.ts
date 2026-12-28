// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { NextResponse } from "next/server";
import { currentCaller } from "@/lib/auth/guard";
import { serverMessages } from "@/lib/i18n/server";

export const dynamic = "force-dynamic";

export type Me =
  | { auth: "off"; roles: ["viewer", "admin"] }
  | {
      auth: "oidc";
      username: string;
      name: string;
      email?: string;
      roles: string[];
    };

/** Who is signed in, for the UI. Never returns tokens. */
export async function GET() {
  const caller = await currentCaller();
  if (!caller)
    return NextResponse.json(
      { error: (await serverMessages()).api.signInRequired },
      { status: 401 },
    );
  const body: Me =
    caller.mode === "off"
      ? { auth: "off", roles: ["viewer", "admin"] }
      : {
          auth: "oidc",
          username: caller.session.username,
          name: caller.session.name,
          email: caller.session.email,
          roles: caller.session.roles,
        };
  return NextResponse.json(body, { headers: { "cache-control": "no-store" } });
}
