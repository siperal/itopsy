// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
export type HostOs = "linux" | "windows" | "macos";

/** Ring around principals that control the domain (Tier Zero, DCs, admins). */
export const PRIVILEGED_BORDER = "#dc2626";

/** Fill of nodes with a known vulnerability, whatever their kind. */
export const VULNERABLE_COLOR = "#dc2626";
/** The other half of the blink, until the node is selected. */
export const VULNERABLE_BLINK_COLOR = "#fca5a5";
