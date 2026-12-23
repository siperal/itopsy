// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { kcSanitize } from "keycloakify/lib/kcSanitize";
import { getKcClsx } from "keycloakify/login/lib/kcClsx";
import { useInitialize } from "keycloakify/login/Template.useInitialize";
import type { TemplateProps } from "keycloakify/login/TemplateProps";
import { clsx } from "keycloakify/tools/clsx";
import { useSetClassName } from "keycloakify/tools/useSetClassName";
import { useEffect } from "react";
import { BrandPanel, Wordmark } from "./Brand";
import type { I18n } from "./i18n";
import type { KcContext } from "./KcContext";

/** Frame of every sign-in page: brand panel, language switch, title, message. */
export default function Template(props: TemplateProps<KcContext, I18n>) {
  const {
    displayInfo = false,
    displayMessage = true,
    displayRequiredFields = false,
    headerNode,
    socialProvidersNode = null,
    infoNode = null,
    documentTitle,
    bodyClassName,
    kcContext,
    i18n,
    doUseDefaultCss,
    classes,
    children,
  } = props;
  const { kcClsx } = getKcClsx({ doUseDefaultCss, classes });
  const { msg, msgStr, currentLanguage, enabledLanguages } = i18n;
  const { realm, auth, url, message, isAppInitiatedAction } = kcContext;

  const title =
    documentTitle ?? msgStr("loginTitle", realm.displayName || realm.name);
  useEffect(() => {
    document.title = title;
  }, [title]);

  useSetClassName({
    qualifiedName: "html",
    className: kcClsx("kcHtmlClass"),
  });
  useSetClassName({
    qualifiedName: "body",
    className: bodyClassName ?? kcClsx("kcBodyClass"),
  });

  const { isReadyToRender } = useInitialize({ kcContext, doUseDefaultCss });
  if (!isReadyToRender) return null;

  const showAccount =
    auth !== undefined && auth.showUsername && !auth.showResetCredentials;

  return (
    <div className="kc-shell">
      <BrandPanel i18n={i18n} />
      <main className="kc-main">
        <div className="kc-top">
          <div className="text-cta lg:hidden">
            <Wordmark />
          </div>
          {enabledLanguages.length > 1 && (
            <nav className="kc-languages" aria-label={msgStr("languages")}>
              {enabledLanguages.map(({ languageTag, label, href }) => (
                <a
                  key={languageTag}
                  href={href}
                  lang={languageTag}
                  hrefLang={languageTag}
                  aria-current={
                    languageTag === currentLanguage.languageTag
                      ? "true"
                      : undefined
                  }
                >
                  {label}
                </a>
              ))}
            </nav>
          )}
        </div>

        <div className="kc-card">
          <header className="mb-7">
            <h1 id="kc-page-title">{headerNode}</h1>
            {showAccount && (
              <p className="kc-account">
                <span id="kc-attempted-username">{auth.attemptedUsername}</span>
                <a id="reset-login" href={url.loginRestartFlowUrl}>
                  {msg("restartLoginTooltip")}
                </a>
              </p>
            )}
            {displayRequiredFields && (
              <p className="mt-2 text-sm text-mist-600">
                <span className="required">*</span> {msg("requiredFields")}
              </p>
            )}
          </header>

          <div id="kc-content">
            {/* App-initiated actions should not warn that the action must be completed. */}
            {displayMessage &&
              message !== undefined &&
              (message.type !== "warning" || !isAppInitiatedAction) && (
                <div
                  className={clsx("kc-alert", `kc-alert-${message.type}`)}
                  role={message.type === "error" ? "alert" : "status"}
                >
                  <span
                    dangerouslySetInnerHTML={{
                      __html: kcSanitize(message.summary),
                    }}
                  />
                </div>
              )}

            {children}

            {auth !== undefined && auth.showTryAnotherWayLink && (
              <form
                id="kc-select-try-another-way-form"
                action={url.loginAction}
                method="post"
              >
                <input type="hidden" name="tryAnotherWay" value="on" />
                <button type="submit" id="try-another-way" className="kc-link">
                  {msg("doTryAnotherWay")}
                </button>
              </form>
            )}
            {socialProvidersNode}
            {displayInfo && <div id="kc-info">{infoNode}</div>}
          </div>
        </div>
      </main>
    </div>
  );
}
