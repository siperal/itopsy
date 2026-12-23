// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
"use client";

import {
  ArrowRightStartOnRectangleIcon,
  UserIcon,
} from "@heroicons/react/24/outline";
import { useEffect, useRef, useState } from "react";
import { switchLang, useI18n } from "@/lib/i18n/client";
import { LANG_NAME, LANGS } from "@/lib/i18n/lang";
import { useMe } from "@/lib/useMe";

function initials(name: string, upper: (s: string) => string): string {
  const parts = name
    .trim()
    .split(/[\s._@-]+/)
    .filter(Boolean);
  return upper((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? ""));
}

export default function User() {
  const me = useMe();
  const { lang, t: all, upper } = useI18n();
  const t = all.user;
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent) => {
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);

  const signedIn = me?.auth === "oidc" ? me : null;
  const label = signedIn ? signedIn.name || signedIn.username : "";

  return (
    <div ref={box} className="relative">
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-haspopup="menu"
        aria-expanded={open}
        title={signedIn ? label : me?.auth === "off" ? t.signInOff : t.account}
        className="mt-1 mr-1 flex h-8 w-8 cursor-pointer items-center justify-center rounded-full bg-mist-400 text-xs font-semibold text-mist-900 hover:bg-mist-300"
      >
        {signedIn && initials(label, upper) ? (
          initials(label, upper)
        ) : (
          <UserIcon className="size-6" />
        )}
      </button>

      {open && (
        <div
          role="menu"
          className="absolute right-0 bottom-11 z-50 w-46 rounded-md bg-white p-3 text-sm text-mist-800 shadow-lg ring-1 ring-black/10"
        >
          <div className="mb-3 border-b border-mist-100 pb-3">
            <div className="mb-1 text-xs text-mist-500">{t.language}</div>
            <div className="flex rounded-md bg-mist-100 p-0.5 text-xs">
              {LANGS.map((l) => (
                <button
                  key={l}
                  type="button"
                  role="menuitemradio"
                  aria-checked={l === lang}
                  lang={l}
                  onClick={() => l !== lang && switchLang(l)}
                  className={`flex-1 cursor-pointer rounded px-2 py-1 ${l === lang ? "bg-white font-medium text-mist-800 shadow-sm" : "text-mist-600 hover:text-mist-900"}`}
                >
                  {LANG_NAME[l]}
                </button>
              ))}
            </div>
          </div>
          {signedIn ? (
            <>
              <div className="font-medium break-words">{label}</div>
              {signedIn.email && (
                <div className="text-xs break-words text-mist-500">
                  {signedIn.email}
                </div>
              )}
              <div className="mt-1 text-xs text-mist-500">
                {signedIn.roles.includes("admin") ? t.admin : t.viewer}
              </div>
              <form
                method="post"
                action="/api/auth/logout"
                className="mt-3 border-t border-mist-100 pt-2"
              >
                <button
                  type="submit"
                  role="menuitem"
                  className="flex w-full cursor-pointer items-center gap-2 rounded px-1 py-1 text-left hover:bg-mist-100"
                >
                  <ArrowRightStartOnRectangleIcon className="size-4" />{" "}
                  {t.signOut}
                </button>
              </form>
            </>
          ) : me?.auth === "off" ? (
            <p className="text-xs text-mist-600">{t.signInOffLong}</p>
          ) : (
            <p className="text-xs text-mist-600">{all.common.loading}</p>
          )}
        </div>
      )}
    </div>
  );
}
