// SPDX-License-Identifier: Apache-2.0
import React, { useEffect, useState } from "react";
import Link from "@docusaurus/Link";
import styles from "./Walkthrough.module.css";

const stages = [
  ["Plant", "An operator embeds a Web Bug URL in a document.", "An operator enables an SSH sensor on an enrolled host.", "/tokens"],
  ["Observe", "A reader opens the document. The viewer requests the tracking pixel from the gateway.", "A client attempts to sign in to the emulated service with a public key. The agent queues a report.", "/architecture"],
  ["Validate", "The API checks that the token is active and the request matches its trigger rules.", "The API checks the agent’s identity and confirms the sensor token belongs to that agent.", "/agent-trust"],
  ["Record", "The API records a medium incident. A preview service can also fetch the pixel.", "The API records a medium incident with the public key fingerprint and source address.", "/incidents"],
  ["Notify", "A matching channel receives the alert. The team can open the incident from the console.", "The routing rules send an alert to the team responsible for this host.", "/routing"],
  ["Investigate", "Compare the request time and source with expected document previews before acknowledging the group.", "Review the reporting host and related events before acknowledging the group.", "/triage"],
];

function eventLabel(step, ssh, quiet) {
  return [
    ssh ? "SSH sensor enabled" : "Tracking pixel placed",
    ssh ? "publickey_attempt" : "GET /…/pixel.gif",
    ssh ? "Agent assignment verified" : "Token rule matched",
    "Medium · 1 incident recorded",
    quiet ? "1 incident · 0 alerts" : "1 incident · 1 alert",
    quiet ? "1 group · suppressed" : "1 group · unacknowledged",
  ][step];
}

const icons = {
  document: "M5 2h9l5 5v15H5z M14 2v6h5M9 12h6M9 16h4",
  terminal: "M2 4h20v16H2z M6 9l3 3-3 3M12 15h5",
  gateway: "M2 12h20M12 2a10 10 0 1 0 0 20 10 10 0 1 0 0-20M12 2q-9 10 0 20 9-10 0-20",
  agent: "M3 3h18v14H3zM8 21h8M12 17v4M7 10h3l2-4 2 7 2-3h2",
  check: "M12 2l9 4v6q0 6-9 10-9-4-9-10V6zM8 12l3 3 5-6",
  record: "M3 6a9 4 0 1 0 18 0 9 4 0 1 0-18 0v12a9 4 0 0 0 18 0V6M3 12a9 4 0 0 0 18 0",
  bell: "M4 17h16l-2-4V9a6 6 0 0 0-12 0v4zM10 21h4",
  muted: "M3 3l18 18M6 7v6l-2 4h13M10 21h4M10 4q8-2 8 6v3",
  review: "M2 3h20v18H2zM6 16v-4M12 16V7M18 16v-6",
};

const coordinates = [[84,94], [300,94], [516,94], [516,224], [300,224], [84,224]];
const routes = ["M122 94H262", "M338 94H478", "M516 132V186", "M478 224H338", "M262 224H122"];

function Flow({ step, ssh, quiet, running }) {
  const nodes = [
    ssh ? ["terminal", "SSH sensor"] : ["document", "Web Bug"],
    ssh ? ["agent", "Agent"] : ["gateway", "Gateway"],
    ["check", "API"], ["record", "Incident"],
    quiet ? ["muted", "Suppressed"] : ["bell", "Alert"],
    ["review", "Console"],
  ];
  return <svg className={styles.flow} viewBox="0 0 600 312" aria-hidden="true">
    {routes.map((d, i) => <g key={d}>
      <path d={d} stroke={i < step ? "currentColor" : "#385146"} strokeWidth="2" />
      {running && step === i + 1 && <circle r="6" fill="#d2ffe5">
        <animateMotion dur="1.5s" repeatCount="indefinite" path={d} />
      </circle>}
    </g>)}
    {nodes.map(([icon, label], i) => {
      const [x, y] = coordinates[i];
      const active = step === i;
      return <g key={icon} transform={`translate(${x} ${y})`}
        color={i > step ? "#9ab5a6" : icon === "muted" ? "#ffcb66" : "#3ef08a"}>
        {active && <circle className={running ? styles.pulse : undefined} r="45" stroke="currentColor" fill="none" />}
        <circle r="37" stroke="currentColor" strokeWidth={active ? 3 : 1} fill={active ? "#193526" : "#0c1710"} />
        <path transform="translate(-18 -18) scale(1.5)" d={icons[icon]} fill="none" stroke="currentColor"
          strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.6"/>
        <text y={i < 3 ? -62 : 73} textAnchor="middle" fill="currentColor" fontSize="22" fontWeight="600">{label}</text>
      </g>;
    })}
  </svg>;
}

export default function Walkthrough() {
  const [path, choose] = useState(1);
  const [step, select] = useState(0);
  const [quiet, suppress] = useState(false);
  const [running, play] = useState(false);
  const last = step === stages.length - 1;

  useEffect(() => {
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    const pause = () => play(false);
    play(!motion.matches && !document.hidden);
    motion.addEventListener("change", pause);
    document.addEventListener("visibilitychange", pause);
    return () => {
      motion.removeEventListener("change", pause);
      document.removeEventListener("visibilitychange", pause);
    };
  }, []);

  useEffect(() => {
    if (!running) return;
    const id = setTimeout(() => {
      if (last) play(false);
      else select(step + 1);
    }, 4500);
    return () => clearTimeout(id);
  }, [running, step, last, path, quiet]);

  const stage = stages[step];
  const muted = quiet && step === 4;
  return <div className={styles.walk}>
    <div className={styles.bar}>
      <div role="group" aria-label="Scenario">
        {["Web Bug", "SSH sensor"].map((name, i) =>
          <button key={name} aria-pressed={path === i + 1} onClick={() => { choose(i + 1); select(0); }}>{name}</button>)}
      </div>
      <label><input type="checkbox" checked={quiet} onChange={e => {
        suppress(e.target.checked);
        select(4);
        play(false);
      }}/> Apply a matching suppression</label>
      <button className={styles.play} onClick={() => {
        if (!running && last) select(0);
        play(!running);
      }}>{running ? "Pause" : last ? "Replay" : "Play"}</button>
    </div>
    <div className={styles.scene}>
      <div className={styles.caption} aria-live={running ? "off" : "polite"}>
        <strong>{muted ? "Alert suppressed" : stage[0]}</strong>
        <p data-testid="stage-description">{muted ? "The source matches a live suppression. The API keeps the incident in its group and skips alert delivery." : stage[path]}</p>
        <Link to={muted ? "/sources" : stage[3]}>Read the guide →</Link>
      </div>
      <Flow ssh={path === 2} step={step} quiet={quiet} running={running}/>
    </div>
    <div className={styles.event}>
      <span key={step} className={running ? styles.timer : undefined}/>
      <code>{eventLabel(step, path === 2, quiet)}</code>
    </div>
    <ol>{stages.map(([name], i) => <li key={name}>
      <button aria-current={i === step ? "step" : undefined} onClick={() => { play(false); select(i); }}>{i+1}. {name}</button>
    </li>)}</ol>
  </div>;
}
