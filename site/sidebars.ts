// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

const groups = {
  "Getting started": ["index", "how-it-works", "architecture", "quick-start", "first-incident", "glossary"],
  Deployment: ["INSTALL", "enterprise-deployment", "pilot", "pilot-placements", "pilot-scorecard", "pilot-tracker", "placement-and-scanners", "deployment-operations", "local-lab", "production", "networking", "environment", "checklist"],
  "User guide": ["USER-GUIDE", "sign-in", "dashboard", "tokens", "incidents", "triage", "sources", "coverage", "client-evidence", "techniques", "breadcrumbs", "breadcrumb-list"],
  Canarytokens: ["TOKEN-TYPES", "playbook", "network-tokens", "documents", "cloud", "agent-tokens", "trigger-rules"],
  "Agents and honeypots": ["AGENT-GUIDE", "enrollment", "packages", "fleet", "honeypots", "sensors", "ssh", "smb", "rdp", "personas", "winlog", "decoys", "keystore", "host-files", "reports", "configuration", "status", "spool", "updates", "fleet-upgrade", "retirement"],
  Alerting: ["ALERTING", "channels", "notifications", "channel-config", "routing", "delivery", "health", "throttle", "system", "payload", "signatures", "editing"],
  Administration: ["settings", "SSO", "OPERATIONS", "backup", "upgrade", "doctor"],
  Security: ["SECURITY-OVERVIEW", "safety", "roles", "sessions", "audit", "secrets", "credentials", "breadcrumb-trust", "cloud-trust", "directory-trust", "agent-trust", "writes", "edge", "outbound", "containers", "releases", "limits", "verification"],
  Performance: ["sizing", "PERFORMANCE", "results", "storage", "memory", "heartbeat", "reads", "flood", "jobs", "batching", "baseline", "early-results"],
  Integrations: ["API", "reference", "scripts", "mcp"],
  "Developer guide": ["development", "maintaining-guides"],
};
const sidebars: SidebarsConfig = {
  guides: [
    ...Object.entries(groups).map(([label, items]) => ({ type: "category" as const, label, items })),
    "troubleshooting",
  ],
};
export default sidebars;
