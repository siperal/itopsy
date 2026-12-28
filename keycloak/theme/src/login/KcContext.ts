// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import type { ExtendKcContext } from "keycloakify/login";
import type { KcEnvName, ThemeName } from "../kc.gen";

export type KcContext = ExtendKcContext<
  { themeName: ThemeName; properties: Record<KcEnvName, string> },
  Record<never, never>
>;
