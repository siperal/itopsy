// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
import { BaseNode } from "../graph";
import { NodeVisualStyle } from "../orb";

export type Severity =
  | "Critical"
  | "High"
  | "Medium"
  | "Low"
  | "Negligible"
  | "Unknown";

export const SEVERITY_COLOR: Record<Severity, string> = {
  Critical: "#b91c1c",
  High: "#ea580c",
  Medium: "#d97706",
  Low: "#65a30d",
  Negligible: "#62748e",
  Unknown: "#62748e",
};

export function normalizeSeverity(s: unknown): Severity {
  const v = String(s ?? "").toLowerCase();
  if (v === "critical") return "Critical";
  if (v === "high") return "High";
  if (v === "medium") return "Medium";
  if (v === "low") return "Low";
  if (v === "negligible") return "Negligible";
  return "Unknown";
}

interface VulnNodeOptions {
  id: number;
  label: string;
  sublabel: string;
  vulnId: string;
  severity: Severity;
  cvss: number;
  epss: number;
  kev: boolean;
  description: string;
  urls: string[];
}

export class VulnNode extends BaseNode {
  readonly kind = "vuln" as const;

  public readonly sublabel: string;
  public readonly vulnId: string;
  public readonly severity: Severity;
  public readonly cvss: number;
  public readonly epss: number;
  public readonly kev: boolean;
  public readonly description: string;
  public readonly urls: string[];

  constructor(o: VulnNodeOptions) {
    super(o.id, o.label);
    this.sublabel = o.sublabel;
    this.vulnId = o.vulnId;
    this.severity = o.severity;
    this.cvss = o.cvss;
    this.epss = o.epss;
    this.kev = o.kev;
    this.description = o.description;
    this.urls = o.urls;
  }

  getStyle(): NodeVisualStyle {
    const critical = this.severity === "Critical" || this.kev;
    // Triangles are reserved for vulnerabilities; the ring marks known exploitation.
    return {
      shape: "triangle",
      color: SEVERITY_COLOR[this.severity],
      size: critical ? 9 : 7,
      label: this.label,
      fontSize: 3,
      fontColor: SEVERITY_COLOR[this.severity],
      borderColor: "#450a0a",
      borderWidth: this.kev ? 1 : 0,
    };
  }
}

export type SerializedVulnNode = Pick<
  VulnNode,
  | "kind"
  | "id"
  | "label"
  | "sublabel"
  | "vulnId"
  | "severity"
  | "cvss"
  | "epss"
  | "kev"
  | "description"
  | "urls"
>;
