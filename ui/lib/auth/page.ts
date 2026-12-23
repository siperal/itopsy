// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.

/**
 * Minimal standalone pages for sign-in problems. They are plain HTML on
 * purpose: the app shell loads data from the API, which these users cannot reach.
 */

import type { Lang } from "../i18n/lang";

const escape = (s: string) =>
  s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export function authPage(
  lang: Lang,
  status: number,
  title: string,
  message: string,
  action?: { label: string; href?: string; post?: string },
): Response {
  const button = !action
    ? ""
    : action.post
      ? `<form method="post" action="${escape(action.post)}"><button>${escape(action.label)}</button></form>`
      : `<a class="button" href="${escape(action.href ?? "/")}">${escape(action.label)}</a>`;
  const html = `<!doctype html>
<html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)} · Itopsy</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f7fa;font:15px/1.5 ui-sans-serif,system-ui,sans-serif;color:#0b1b33}
main{max-width:30rem;margin:1rem;padding:2rem;background:#fff;border-radius:.75rem;box-shadow:0 1px 3px rgba(0,0,0,.12)}
h1{margin:0 0 .5rem;font-size:1.25rem}p{margin:0 0 1.25rem;white-space:pre-line;color:#4a5872}
.button,button{display:inline-block;padding:.5rem 1rem;border:0;border-radius:.375rem;background:#08797b;color:#fff;font:inherit;text-decoration:none;cursor:pointer}
</style></head>
<body><main><h1>${escape(title)}</h1><p>${escape(message)}</p>${button}</main></body></html>`;
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy":
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'",
    },
  });
}
