// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

const sidebars: SidebarsConfig = {
  guides: [
    { type: "doc", id: "index", label: "Overview" },
    { type: "doc", id: "INSTALL", label: "Install" },
    { type: "doc", id: "OPERATIONS", label: "Operations" },
    { type: "doc", id: "USER-GUIDE", label: "User guide" },
    { type: "doc", id: "TOKEN-TYPES", label: "Token types" },
    { type: "doc", id: "AGENT-GUIDE", label: "Agents" },
    { type: "doc", id: "ALERTING", label: "Alerting" },
    { type: "doc", id: "SSO", label: "Single sign-on" },
    { type: "doc", id: "SECURITY-OVERVIEW", label: "Security" },
    { type: "doc", id: "PERFORMANCE", label: "Performance" },
    { type: "doc", id: "API", label: "API" },
  ],
};
export default sidebars;
