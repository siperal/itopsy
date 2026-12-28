// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Siperal Bilisim LTD
import localFont from "next/font/local";

export const sansFont = localFont({
  src: "../public/fonts/Inter.woff2",
  weight: "100 200 300 400 500 600 700 800 900",
  style: "normal",
  variable: "--font-sans",
  display: "swap",
});

export const displayFont = localFont({
  src: "../public/fonts/SpaceGrotesk.woff2",
  weight: "300 400 500 600 700",
  style: "normal",
  variable: "--font-display",
  display: "swap",
});

export const monoFont = localFont({
  src: "../public/fonts/SpaceMono.woff2",
  weight: "400",
  style: "normal",
  variable: "--font-mono",
});
