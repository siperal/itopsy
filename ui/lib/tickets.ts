// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Siperal Bilisim LTD
// Additional terms under AGPL section 7(b) apply: see NOTICE.
// Client-side types of the hub's tickets and integrations (collector/internal/hub).

export type TicketState = "open" | "gone" | "closed" | "verified" | "regressed";

export interface Ticket {
  id: string;
  provider: "jira" | "servicenow";
  findingId: string;
  title: string;
  severity: string;
  key: string;
  url: string;
  state: TicketState;
  remoteState?: string;
  closed: boolean;
  auto: boolean;
  createdBy?: string;
  created: string;
  lastSync?: string;
  lastError?: string;
}

export interface TicketsResponse {
  tickets: Ticket[];
  /** Enabled trackers: where tickets can be created. */
  trackers: string[];
}

export interface AutoRule {
  enabled: boolean;
  minSeverity: string;
  categories?: string[];
  maxPerDay: number;
}

export interface IntegrationView {
  id: "jira" | "servicenow" | "webhook" | "report" | "entra" | "aws" | "azure" | "gcp";
  enabled: boolean;
  url?: string;
  deployment?: string;
  email?: string;
  project?: string;
  issueType?: string;
  labels?: string[];
  priorities?: Record<string, string>;
  reopenTransition?: string;
  username?: string;
  table?: string;
  assignmentGroup?: string;
  category?: string;
  reopenState?: string;
  auto: AutoRule;
  syncMinutes?: number;
  format?: string;
  events?: string[];
  minSeverity?: string;
  recipients?: string[];
  tenant?: string;
  appId?: string;
  intervalHours?: number;
  accessKeyId?: string;
  useDefaultCredentials?: boolean;
  roleArn?: string;
  externalId?: string;
  regions?: string;
  useManagedIdentity?: boolean;
  subscriptions?: string;
  useMetadataServer?: boolean;
  projects?: string;
  frequency?: "daily" | "weekly";
  weekday?: number;
  hour?: number;
  updated?: string;
  /** Which credentials are stored; values are never returned. */
  secrets: Record<string, boolean>;
}

export interface IntegrationsResponse {
  integrations: IntegrationView[];
  secretsAvailable: boolean;
  smtpConfigured: boolean;
}

export interface ConnectorStatus {
  running: boolean;
  lastRun?: string;
  lastJob?: string;
  lastError?: string;
  next?: string;
}

export interface ReportStatus {
  smtpConfigured: boolean;
  lastSent?: string;
  lastError?: string;
  next?: string;
}

export const STATE_STYLE: Record<TicketState, string> = {
  open: "bg-blue-100 text-blue-800",
  gone: "bg-amber-100 text-amber-800",
  closed: "bg-mist-100 text-mist-700",
  verified: "bg-green-100 text-green-800",
  regressed: "bg-red-100 text-red-800",
};
