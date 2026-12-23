// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Minimal typings for the parts of d3 used to zoom the Orb canvas to a node.
// (d3 ships without types; @types/d3-* would pull in a lot for 3 calls.)
declare module "d3-zoom" {
  export interface ZoomTransform {
    x: number;
    y: number;
    k: number;
    translate(x: number, y: number): ZoomTransform;
    scale(k: number): ZoomTransform;
  }
  export const zoomIdentity: ZoomTransform;
  export function zoomTransform(node: Element): ZoomTransform;
}
declare module "d3-selection" {
  interface Transition {
    duration(ms: number): Transition;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    call(fn: any, ...args: any[]): Transition;
  }
  interface Selection {
    transition(): Transition;
  }
  export function select(node: Element): Selection;
}
declare module "d3-transition";
