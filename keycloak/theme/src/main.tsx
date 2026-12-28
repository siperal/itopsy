// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { KcPage } from "./kc.gen";
import type { KcContext } from "./login/KcContext";

function render() {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      {window.kcContext ? (
        <KcPage kcContext={window.kcContext} />
      ) : (
        <p>This page only works inside Keycloak.</p>
      )}
    </StrictMode>,
  );
}

if (import.meta.env.DEV && !window.kcContext) {
  // Preview with mock data: http://localhost:5173/?page=login-otp.ftl&lang=tr
  // This branch is not part of the production bundle.
  import("./login/mock").then(({ mockContext }) => {
    const query = new URLSearchParams(location.search);
    window.kcContext = mockContext(
      (query.get("page") ?? "login.ftl") as KcContext["pageId"],
      query.get("lang") === "tr" ? "tr" : "en",
      query.get("error"),
    );
    render();
  });
} else {
  render();
}
