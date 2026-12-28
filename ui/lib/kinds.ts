// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import { NodeKind } from "./graph";

/** Kinds that are noise in large graphs and hidden by default. */
export const DEFAULT_HIDDEN: NodeKind[] = ["wcontainer", "file"];
