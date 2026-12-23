// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Answers the UI's /api requests in the browser, with the app's own route
// handlers. They work on the replaced lib/db.ts, lib/hub.ts and
// lib/auth/guard.ts, so nothing leaves the page but requests for static files.
import { NextRequest } from "next/server";
import { ROUTES } from "./generated";

type Handler = (request: NextRequest, ctx: { params: Promise<Record<string, string | string[]>> }) => Promise<Response>;

/** Params of path if it matches a route such as "hub/[...path]", else null. */
function match(route: string, path: string[]): Record<string, string | string[]> | null {
  const params: Record<string, string | string[]> = {};
  const segments = route.split("/");
  for (const [i, s] of segments.entries()) {
    const rest = /^\[\.\.\.(\w+)\]$/.exec(s);
    if (rest) {
      if (path.length <= i) return null;
      params[rest[1]] = path.slice(i);
      return params;
    }
    if (path[i] === undefined) return null;
    const one = /^\[(\w+)\]$/.exec(s);
    if (one) params[one[1]] = path[i];
    else if (s !== path[i]) return null;
  }
  return segments.length === path.length ? params : null;
}

async function dispatch(url: URL, init: RequestInit = {}): Promise<Response> {
  const path = url.pathname.replace(/^\/api\//, "").split("/").map(decodeURIComponent);
  for (const [route, load] of ROUTES) {
    const params = match(route, path);
    if (!params) continue;
    const handler = ((await load()) as Record<string, Handler | undefined>)[init.method ?? "GET"];
    if (!handler) return Response.json({ error: "method not allowed" }, { status: 405 });
    const { method, headers, body } = init;
    return handler(new NextRequest(url, { method, headers, body }), { params: Promise.resolve(params) });
  }
  return Response.json({ error: "not found" }, { status: 404 });
}

const apiUrl = (href: string): URL | null => {
  const url = new URL(href, window.location.href);
  return url.origin === window.location.origin && url.pathname.startsWith("/api/") ? url : null;
};

let installed = false;

export function installDemoApi() {
  if (installed || typeof window === "undefined") return;
  installed = true;

  const realFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const url = input instanceof Request ? null : apiUrl(String(input));
    if (!url) return realFetch(input, init);
    const res = await dispatch(url, init);
    init?.signal?.throwIfAborted(); // as a cancelled request would
    return res;
  };

  // Links to API responses (the report preview) open as a document.
  document.addEventListener(
    "click",
    (e) => {
      const a = e.target instanceof Element ? e.target.closest("a") : null;
      const url = a && apiUrl(a.href);
      if (!url) return;
      e.preventDefault();
      const tab = window.open("", "_blank");
      void dispatch(url)
        .then((r) => r.blob())
        .then((b) => tab?.location.replace(URL.createObjectURL(b)));
    },
    true,
  );
  // Forms that post to the API (signing out) start the demo over.
  document.addEventListener(
    "submit",
    (e) => {
      if (!(e.target instanceof HTMLFormElement) || !e.target.hasAttribute("action") || !apiUrl(e.target.action)) return;
      e.preventDefault();
      window.location.assign("/insights");
    },
    true,
  );
}
