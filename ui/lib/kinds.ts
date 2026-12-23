// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { NodeKind } from "./graph";

/** Kinds that are noise in large graphs and hidden by default. */
export const DEFAULT_HIDDEN: NodeKind[] = ["wcontainer", "file"];
