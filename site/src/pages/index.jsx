// SPDX-License-Identifier: Apache-2.0
import React from "react";
import Layout from "@theme/Layout";
import Link from "@docusaurus/Link";
import dashboard from "../../../docs/img/dashboard-demo.png";

const tasks = [
  ["Plan a network pilot", "Check readiness and report results by wave", "/pilot"],
  ["Choose a canarytoken", "Compare artifacts and triggers", "/TOKEN-TYPES"],
  ["Run a campaign", "Preview files and schedule retirement", "/coverage#first-campaign"],
  ["Validate an AI client", "Distinguish discovery from a tool call", "/client-evidence"],
  ["Deploy a honeypot", "Enroll a host and configure sensors", "/AGENT-GUIDE"],
  ["Trace a breadcrumb", "Connect a planted file to a second host", "/breadcrumbs"],
  ["Investigate an incident", "Read evidence and acknowledge a group", "/triage"],
  ["Route an alert", "Select channels and filter by tag", "/routing"],
  ["Check delivery", "Trace a notification and diagnose failures", "/delivery"],
  ["Integrate a tool", "Explore the REST API and MCP server", "/API"],
];

export default function Home() {
  return <Layout title="Documentation" description="Deploy f0_hpot and investigate your first canarytoken incident.">
    <main className="manual">
      <header>
        <div>
          <h1>Self-hosted<br/>deception<span>.</span></h1>
          <p>Plant a canarytoken or run a honeypot. Follow the first touch from a decoy to the evidence in your console.</p>
          <nav aria-label="Start here">
            <Link className="button button--primary" to="/quick-start">Get started</Link>
            <Link to="/production">Deploy</Link>
            <Link to="/how-it-works">Watch the tour →</Link>
          </nav>
        </div>
        <a href={dashboard}><img src={dashboard} alt="Enlarge the demo dashboard showing 1,216 incidents over 30 days and their geographic origins"/></a>
      </header>
      <section id="where-to-start">
        <h2>What do you want to do?</h2>
        <div className="tasks">{tasks.map(([title, detail, to]) =>
          <Link key={to} to={to}><strong>{title}</strong><span>{detail}</span></Link>
        )}</div>
      </section>
      <section>
        <h2>Two paths to one incident feed</h2>
        <p>The gateway receives public token events. Endpoint agents report directly to the API. Both paths lead to the same investigation tools.</p>
        <Link to="/architecture">Explore the architecture →</Link>
      </section>
    </main>
  </Layout>;
}
