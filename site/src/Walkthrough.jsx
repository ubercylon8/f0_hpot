// SPDX-License-Identifier: Apache-2.0
import React, { useState } from "react";
import Link from "@docusaurus/Link";

const stages = [
  ["Plant", "An operator embeds a Web Bug URL in a document.", "An operator enables an SSH sensor on an enrolled host.", "/tokens"],
  ["Observe", "A viewer loads the pixel. The gateway receives an HTTP request.", "A connection reaches the emulated service. The agent queues an event.", "/architecture"],
  ["Validate", "The API checks the live token and its trigger rules.", "The API checks the agent’s identity and token assignment.", "/agent-trust"],
  ["Record", "The API records a medium incident. A preview can also fetch the image.", "The API records the sensor report. Captured credentials go to a separate vault.", "/incidents"],
  ["Notify", "Matching channels can receive an alert or digest.", "Routing rules select which teams receive the alert.", "/routing"],
  ["Investigate", "Check the time and source against expected document previews.", "Review the reporting host and related events before acknowledging the group.", "/triage"],
];

export default function Walkthrough() {
  const [path, choose] = useState(1);
  const [step, select] = useState(0);
  return <div className="walk">
    <div role="group" aria-label="Scenario">
      {["Web Bug", "SSH sensor"].map((name, i) =>
        <button key={name} aria-pressed={path === i+1} onClick={() => choose(i+1)}>{name}</button>)}
    </div>
    <ol>{stages.map(([name], i) => <li key={name}>
      <button aria-current={i === step ? "step" : undefined} onClick={() => select(i)}>{i+1}. {name}</button>
    </li>)}</ol>
    <div aria-live="polite">
      <strong>{stages[step][0]}</strong>
      <p>{stages[step][path]}</p>
      <Link to={stages[step][3]}>Read the guide →</Link>
    </div>
  </div>;
}
