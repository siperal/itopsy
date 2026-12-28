// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
// Runs once when the Next.js server starts.

export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  const { startSnapshotLoop } = await import("./lib/snapshots");
  startSnapshotLoop();
}
