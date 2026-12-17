// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { Link } from "react-router-dom";
import { RefreshCw } from "lucide-react";
import type { Coverage, CoverageTechnique } from "@f0/deception-shared";
import { collectorSnapshotSchema } from "@f0/deception-shared";
import { api } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { InertText } from "@/lib/inert-text";
import {
  clampRows,
  hostSampleTitle,
  hostsLine,
  isCovered,
  moreText,
  sortTechniques,
  staleMark,
  tacticsText,
  techniqueUrl,
} from "@/lib/coverage";
import { localDateTime, timeAgo } from "@/lib/time";
import { TOKEN_TYPES } from "@/lib/token-types";
import { PageHeader } from "@/components/layout/PageHeader";
import { ClampedText } from "@/components/ClampedText";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";

/*
 * Coverage: which ATT&CK techniques the decoys would witness and on which
 * hosts, the hosts and known networks without a decoy, and the tokens due
 * for review. Read-only; every list is capped by the API and cut shorter
 * here until opened, and says how many it leaves out. Host names, memos,
 * owners and network labels are someone's own words: shown inert.
 */

/** Rows a list shows until opened. */
const LIST_SHOWN = 10;
/** Techniques the table shows until opened: more than the table has today, so all show. */
const TECHNIQUES_SHOWN = 25;
/** Host names a technique's row names; the rest are in its title. */
const HOST_NAMES_SHOWN = 3;

const LINK = "text-accent underline-offset-4 hover:underline";

const typeLabel = (type: string) => TOKEN_TYPES.find((t) => t.id === type)?.label ?? type;

/** A clamped list's last line: "N more" (a button while opening shows more of them), and "show fewer" once open. */
function MoreLine({
  more,
  canOpen,
  open,
  onOpen,
}: {
  more: string | null;
  canOpen: boolean;
  open: boolean;
  onOpen: (open: boolean) => void;
}) {
  if (more === null && !open) return null;
  return (
    <div className="flex items-center gap-3 border-t border-border px-4 py-2 text-xs text-faint" data-testid="coverage-more">
      {more !== null &&
        (canOpen ? (
          <Button variant="ghost" size="sm" onClick={() => onOpen(true)}>
            {more}
          </Button>
        ) : (
          <span>{more}, not listed here</span>
        ))}
      {open && (
        <Button variant="ghost" size="sm" onClick={() => onOpen(false)}>
          show fewer
        </Button>
      )}
    </div>
  );
}

/** A clamped list's rows and its last line, with its own open state. */
function useClamp<T>(rows: readonly T[], total: number, limit: number) {
  const [open, setOpen] = useState(false);
  const clamp = clampRows(rows, total, limit, open);
  return {
    shown: clamp.shown,
    footer: <MoreLine more={clamp.more} canOpen={clamp.canOpen} open={open} onOpen={setOpen} />,
  };
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="px-4 pb-4 text-sm text-faint">{children}</p>;
}

// ---- Techniques -------------------------------------------------------------

function TechniqueHosts({ t }: { t: CoverageTechnique }) {
  if (t.hosts === 0) return <span className="text-faint">0</span>;
  const names = t.hostSample.slice(0, HOST_NAMES_SHOWN);
  const more = moreText(names.length, t.hosts);
  return (
    <span className="flex min-w-0 flex-col" title={hostSampleTitle(t)}>
      <span className="tabular-nums">{t.hosts}</span>
      {names.length > 0 && (
        <span className="text-xs text-muted wrap-anywhere">
          {names.map((h, i) => (
            <span key={h.agentId}>
              {i > 0 && ", "}
              <Link to={`/agents?agent=${encodeURIComponent(h.agentId)}`} className={LINK}>
                <InertText value={h.hostname} />
              </Link>
            </span>
          ))}
          {more !== null && <span className="text-faint"> and {more}</span>}
        </span>
      )}
    </span>
  );
}

function TechniquesCard({ techniques }: { techniques: Coverage["techniques"] }) {
  const sorted = sortTechniques(techniques);
  const { shown, footer } = useClamp(sorted, sorted.length, TECHNIQUES_SHOWN);
  const covered = sorted.filter(isCovered).length;
  return (
    <Card data-testid="coverage-techniques">
      <CardHeader>
        <CardTitle>ATT&amp;CK techniques</CardTitle>
        <CardDescription>
          {covered} of {sorted.length} techniques have a decoy that would witness them: an active token (a cloud key
          once armed; a domain account only through a domain controller&apos;s winlog sensor) or an enabled sensor that
          has not failed, reporting against an active token, on a host seen within the last day. A technique is a label for what a hit means, never a reason for its severity.
        </CardDescription>
      </CardHeader>
      {sorted.length === 0 ? (
        <Empty>No techniques in this answer.</Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Technique</TableHead>
              <TableHead>Name</TableHead>
              <TableHead>Tactics</TableHead>
              <TableHead className="text-right">Tokens</TableHead>
              <TableHead className="text-right">Sensors</TableHead>
              <TableHead>Hosts</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((t) => {
              const url = techniqueUrl(t.id);
              const on = isCovered(t);
              return (
                <TableRow
                  key={t.id}
                  data-testid="coverage-technique"
                  data-covered={on ? "true" : "false"}
                  className={cn(!on && "bg-warning-dim/40")}
                >
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    {url !== null ? (
                      <a href={url} target="_blank" rel="noreferrer noopener" className={LINK}>
                        {t.id}
                      </a>
                    ) : (
                      <InertText value={t.id} />
                    )}
                  </TableCell>
                  <TableCell className="text-sm">
                    <InertText value={t.name} />
                    {!on && (
                      <Badge variant="medium" className="ml-2" data-testid="uncovered">
                        no decoy
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-xs text-muted">{tacticsText(t.tactics)}</TableCell>
                  <TableCell className={cn("text-right tabular-nums", t.tokens === 0 && "text-faint")}>{t.tokens}</TableCell>
                  <TableCell className={cn("text-right tabular-nums", t.sensors === 0 && "text-faint")}>{t.sensors}</TableCell>
                  <TableCell className="max-w-72">
                    <TechniqueHosts t={t} />
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
      {footer}
    </Card>
  );
}

// ---- Hosts ------------------------------------------------------------------

function AgentLink({ agentId, hostname }: { agentId: string; hostname: string }) {
  return (
    <Link to={`/agents?agent=${encodeURIComponent(agentId)}`} className={cn(LINK, "font-mono text-xs wrap-anywhere")}>
      <InertText value={hostname} />
    </Link>
  );
}

function HostsCard({ coverage }: { coverage: Coverage }) {
  const { hosts } = coverage;
  const without = useClamp(hosts.without, hosts.withoutTotal, LIST_SHOWN);
  const noSensor = useClamp(coverage.agentsWithoutEnabledSensor, coverage.agentsWithoutEnabledSensorTotal, LIST_SHOWN);
  return (
    <Card data-testid="coverage-hosts">
      <CardHeader>
        <CardTitle>Hosts without a decoy</CardTitle>
        <CardDescription data-testid="coverage-hosts-line">
          {hostsLine(hosts, coverage.pendingAgents, coverage.staleAgents)} A host has a decoy when its agent was seen
          within the last day and runs an enabled sensor that has not failed and reports against an active token, holds
          a delivered file of an active token, or carries a planted breadcrumb.
        </CardDescription>
      </CardHeader>
      {hosts.withoutTotal === 0 ? (
        <Empty>{hosts.total === 0 ? "No agent to list." : "Every approved agent has a decoy."}</Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Host</TableHead>
              <TableHead>Last seen</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {without.shown.map((h) => {
              const mark = staleMark(h);
              return (
                <TableRow key={h.agentId} data-testid="coverage-host" data-stale={h.stale ? "true" : "false"}>
                  <TableCell className="max-w-72">
                    <AgentLink agentId={h.agentId} hostname={h.hostname} />
                    {mark !== null && (
                      <Badge variant="medium" className="ml-2" title={mark.title} data-testid="coverage-host-stale">
                        {mark.label}
                      </Badge>
                    )}
                  </TableCell>
                  <TableCell className="text-xs text-muted" title={h.lastSeenAt !== null ? localDateTime(h.lastSeenAt) : undefined}>
                    {h.lastSeenAt !== null ? timeAgo(h.lastSeenAt) : "never"}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      )}
      {without.footer}

      <div className="border-t border-border" data-testid="coverage-no-sensor">
        <CardHeader>
          <CardTitle className="text-xs">Agents with no enabled sensor</CardTitle>
          <CardDescription>They may still hold a token or a breadcrumb, but run no honeypot or watcher.</CardDescription>
        </CardHeader>
        {coverage.agentsWithoutEnabledSensorTotal === 0 ? (
          <Empty>Every approved agent runs an enabled sensor.</Empty>
        ) : (
          <ul className="space-y-1 px-4 pb-3">
            {noSensor.shown.map((h) => (
              <li key={h.agentId} data-testid="coverage-no-sensor-agent">
                <AgentLink agentId={h.agentId} hostname={h.hostname} />
              </li>
            ))}
          </ul>
        )}
        {noSensor.footer}
      </div>
    </Card>
  );
}

// ---- Networks ---------------------------------------------------------------

function NetworksCard({ networks }: { networks: Coverage["networks"] }) {
  const { shown, footer } = useClamp(networks, networks.length, LIST_SHOWN);
  return (
    <Card data-testid="coverage-networks">
      <CardHeader>
        <CardTitle>Known networks</CardTitle>
        <CardDescription>
          The agents whose last heartbeat came from inside each network, and how many of them have a decoy.
        </CardDescription>
      </CardHeader>
      {networks.length === 0 ? (
        <Empty>
          No known networks yet: name them on the{" "}
          <Link to="/sources" className={LINK}>
            Sources
          </Link>{" "}
          page.
        </Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Network</TableHead>
              <TableHead>Label</TableHead>
              <TableHead className="text-right">Agents</TableHead>
              <TableHead className="text-right">With a decoy</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((n) => (
              <TableRow key={n.id} data-testid="coverage-network">
                <TableCell className="font-mono text-xs">
                  <InertText value={n.cidr} />
                </TableCell>
                <TableCell className="max-w-56">
                  <ClampedText value={n.label} />
                </TableCell>
                <TableCell className="text-right tabular-nums" data-testid="coverage-network-agents">
                  {n.agents}
                </TableCell>
                <TableCell
                  className={cn("text-right tabular-nums", n.agentsWithDecoy < n.agents && "text-warning")}
                  data-testid="coverage-network-decoys"
                >
                  {n.agentsWithDecoy}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {footer}
    </Card>
  );
}

// ---- Review -----------------------------------------------------------------

function ReviewCard({ review }: { review: Coverage["reviewDue"] }) {
  const { shown, footer } = useClamp(review.tokens, review.total, LIST_SHOWN);
  return (
    <Card data-testid="coverage-review">
      <CardHeader className="flex-wrap items-start justify-between gap-3 sm:flex-row">
        <div className="space-y-1">
          <CardTitle>Tokens due for review</CardTitle>
          <CardDescription>Active tokens whose review date has come, oldest first.</CardDescription>
        </div>
        <Link to="/tokens?review=due" className={cn(LINK, "shrink-0 text-xs")} data-testid="coverage-review-link">
          show on the Tokens page
        </Link>
      </CardHeader>
      {review.total === 0 ? (
        <Empty>No token is due for review.</Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Token</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Memo</TableHead>
              <TableHead>Owner</TableHead>
              <TableHead>Review date</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((t) => (
              <TableRow key={t.id} data-testid="coverage-review-token">
                <TableCell className="font-mono text-xs">
                  <Link to={`/tokens?id=${encodeURIComponent(t.id)}`} className={LINK}>
                    <InertText value={t.id} />
                  </Link>
                </TableCell>
                <TableCell className="text-xs text-muted whitespace-nowrap">{typeLabel(t.type)}</TableCell>
                <TableCell className="max-w-80 text-xs">{t.memo !== null ? <ClampedText value={t.memo} /> : "—"}</TableCell>
                <TableCell className="max-w-48 text-xs text-muted">
                  {t.owner !== null ? <ClampedText value={t.owner} /> : "—"}
                </TableCell>
                <TableCell className="text-xs text-warning whitespace-nowrap">{localDateTime(t.reviewAt)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {footer}
    </Card>
  );
}

// ---- Page -------------------------------------------------------------------

export function CoveragePage() {
  const { data, error, loading, reload } = usePoll<Coverage>(() => api.getCoverage(), 30_000);
  return (
    <section className="space-y-4">
      <PageHeader title="Coverage" description="Which ATT&CK techniques, hosts and networks your decoys watch">
        {data !== null && <span className="text-xs text-faint">as of {localDateTime(data.generatedAt)}</span>}
        <Button variant="ghost" size="icon" title="refresh coverage" onClick={() => void reload()}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </PageHeader>
      {error && (
        <p role="alert" className="text-sm text-danger wrap-anywhere">
          Coverage could not be read: <InertText value={error} />
        </p>
      )}
      {data === null ? (
        loading && <p className="text-sm text-faint">Loading coverage…</p>
      ) : (
        <>
          {data.operations && <Operations metrics={data.operations} />}
          {data.validation && <Card className="p-4">
            <h2 className="font-semibold">Validation across {data.validation.active} active tokens</h2>
            <p className="mb-4 text-xs text-muted">Latest operator check per token. Stale checks are older than 90 days. Fixture results are separate from observed client events.</p>
            <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
              {(["observed", "fixture", "blocked", "missed", "stale", "unchecked"] as const).map(key =>
                <div key={key}><div className="text-xs capitalize text-muted">{key}</div>
                  <div className={cn("text-xl font-semibold tabular-nums", key === "missed" && data.validation?.missed && "text-danger")}>{data.validation?.[key]}</div></div>)}
            </div>
          </Card>}
          <TechniquesCard techniques={data.techniques} />
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <HostsCard coverage={data} />
            <NetworksCard networks={data.networks} />
          </div>
          <ReviewCard review={data.reviewDue} />
        </>
      )}
    </section>
  );
}

function Operations({ metrics }: { metrics: NonNullable<Coverage["operations"]> }) {
  const [snapshots, setSnapshots] = useState<string[]>([]);
  async function read(files: File[]) {
    const results = [];
    for (const file of files.slice(0, 50)) {
      try {
        if (file.size > 8192) throw Error();
        const row = collectorSnapshotSchema.parse(JSON.parse(await file.text()));
        const lag = Date.now() - Math.min(row.lastSuccess, row.through);
        const state = row.lastSuccess > Date.now() || row.through > row.lastSuccess ? "check clock"
          : lag > 900000 ? "stale" : "recent";
        results.push([row.id, state, "through " + localDateTime(new Date(row.through).toISOString()),
          row.seen + " records", row.imported + " imported", row.duplicates + " duplicates"].join(" · "));
      } catch { results.push("Unreadable checkpoint"); }
    }
    setSnapshots(results);
  }
  return <Card className="space-y-3 p-4">
    <h2 className="font-semibold">Detection health</h2>
    <div className="grid gap-3 text-sm sm:grid-cols-2 lg:grid-cols-4">
      <div>Active file deployments<strong className="block text-xl">{metrics.activeFiles}</strong></div>
      <div>MCP discovery / calls<strong className="block text-xl">{metrics.discovery} / {metrics.calls}</strong></div>
      <div>Mean event-to-receipt delay<strong className="block text-xl">{metrics.delayMs === null ? "No sample" : metrics.delayMs + " ms"}</strong></div>
      <div>Deliveries sent / total<strong className="block text-xl">{metrics.sent} / {metrics.deliverySample}</strong>{metrics.dead} permanently failed</div>
    </div>
    <p className="text-xs text-muted">Latest {metrics.incidentSample} incidents and {metrics.deliverySample} delivery rows, each capped at 500.
      Event clocks can be inaccurate. Negative delays are excluded. Delivery totals include pending work.</p>
    <details>
      <summary className="cursor-pointer text-sm">Check collector snapshots</summary>
      <p className="my-2 text-xs text-muted">Read up to 50 local checkpoint files. Results reflect import time. A checkpoint older than 15 minutes is stale.</p>
      <input type="file" aria-label="Collector checkpoints" multiple accept=".json" className="max-w-full text-sm"
        onChange={e => void read(Array.from(e.target.files ?? []))}/>
      <ul className="text-sm wrap-anywhere">{snapshots.map((s,i) => <li key={i}>{s}</li>)}</ul>
    </details>
  </Card>;
}
