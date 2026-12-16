// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useId } from "react";
import { useSearchParams } from "react-router-dom";
import { RefreshCw, X } from "lucide-react";
import { breadcrumbStateSchema, type BreadcrumbState } from "@f0/deception-shared";
import { api, type AgentSummary, type Breadcrumb } from "../api.js";
import { useSession } from "@/lib/session";
import { usePoll } from "@/lib/use-poll";
import { InertText } from "@/lib/inert-text";
import { PageHeader } from "@/components/layout/PageHeader";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { BreadcrumbTable, STATES } from "./agents/breadcrumbs-section.js";
import { selectClass } from "./agents/sensor-form.js";

/** The states whose file stays on its host with no agent asked to remove it. */
const LEFT_ON_HOSTS = ["orphaned", "abandoned"] as const satisfies readonly BreadcrumbState[];

/** The `state` filter of the URL: one state, `left` (orphaned and abandoned), or none. */
function statesOf(param: string | null): readonly BreadcrumbState[] | undefined {
  if (param === "left") return LEFT_ON_HOSTS;
  const parsed = breadcrumbStateSchema.safeParse(param);
  return parsed.success ? [parsed.data] : undefined;
}

/**
 * Every agent's breadcrumbs, newest first: where an orphaned breadcrumb
 * (its agent removed) or an abandoned one (its removal given up) can still
 * be found, with the host its file stays on, or may. Read-only apart from
 * the drawer's own actions: Reveal is offered on every row, orphaned ones
 * included (the password stays in the vault); Retire and Abandon need the
 * agent, and are offered only while it exists. `?agent=` narrows to one
 * agent, `?state=` to a state,
 * `?breadcrumb=` marks one row (an incident's link).
 */
export function BreadcrumbsPage() {
  const { can } = useSession();
  const [params, setParams] = useSearchParams();
  const agent = params.get("agent");
  const stateParam = params.get("state");
  const focusId = params.get("breadcrumb");
  const states = statesOf(stateParam);
  const stateId = useId();

  const list = usePoll(
    () => api.listBreadcrumbs({ ...(agent !== null ? { agent } : {}), ...(states !== undefined ? { states } : {}) }),
    15_000,
  );
  // Which agents still exist (each row's actions are its agent's): counts only, never a sensor's config.
  const fleet = usePoll<AgentSummary[]>(() => api.listAgentSummaries(), 30_000);
  const { reload } = list;
  useEffect(() => {
    void reload();
  }, [agent, stateParam, reload]);

  const rows: Breadcrumb[] = list.data?.rows ?? [];
  const total = list.data?.total ?? null;
  const agents = new Map((fleet.data ?? []).map((a) => [a.id, a] as const));

  function setParam(key: string, value: string | null) {
    const next = new URLSearchParams(params);
    if (value === null || value === "") next.delete(key);
    else next.set(key, value);
    setParams(next, { replace: true });
  }

  return (
    <section className="space-y-4">
      <PageHeader
        title="Breadcrumbs"
        description="Decoy credentials planted on hosts by every agent, and the files left on hosts"
      >
        <Button variant="ghost" size="icon" title="refresh breadcrumbs" onClick={() => void reload()}>
          <RefreshCw className="h-4 w-4" />
        </Button>
      </PageHeader>

      <Card className="flex flex-wrap items-center gap-3 p-3 text-xs">
        <label htmlFor={stateId} className="font-medium text-muted">
          State
        </label>
        <select
          id={stateId}
          value={states === undefined ? "" : stateParam ?? ""}
          onChange={(e) => setParam("state", e.target.value)}
          className={`${selectClass} max-w-full`}
        >
          <option value="">all states</option>
          <option value="left">files left on hosts (orphaned, abandoned)</option>
          {breadcrumbStateSchema.options.map((s) => (
            <option key={s} value={s}>
              {STATES[s].label}
            </option>
          ))}
        </select>
        {agent !== null && (
          <span className="flex min-w-0 items-center gap-1 rounded-md border border-border px-2 py-1">
            planted by <InertText value={agent} className="font-mono" />
            <Button
              variant="ghost"
              size="icon"
              className="h-5 w-5"
              title="show every agent's breadcrumbs"
              onClick={() => setParam("agent", null)}
            >
              <X className="h-3 w-3" />
            </Button>
          </span>
        )}
        <span className="ml-auto text-faint" role="status">
          {list.data === null
            ? ""
            : total !== null && total > rows.length
              ? `the newest ${rows.length} of ${total}: filter by state to see the others`
              : `${rows.length} breadcrumb${rows.length === 1 ? "" : "s"}`}
        </span>
      </Card>

      {fleet.error && (
        <p role="alert" className="text-sm text-danger wrap-anywhere">
          The agents could not be read, so no row offers an action: <InertText value={fleet.error} />
        </p>
      )}
      {list.error && (
        <p role="alert" className="text-sm text-danger wrap-anywhere">
          Breadcrumbs could not be read: <InertText value={list.error} />
        </p>
      )}
      {focusId !== null && list.data !== null && !rows.some((r) => r.id === focusId) && (
        <p className="text-xs text-warning">
          The breadcrumb this link names (<InertText value={focusId} className="font-mono" />) is not in this list
          {agent !== null || states !== undefined ? ": clear the filters to look for it." : "."}
        </p>
      )}

      <Card className="overflow-x-auto">
        {(list.data === null || fleet.data === null) && !list.error && !fleet.error ? (
          <p className="p-4 text-xs text-faint">Loading breadcrumbs…</p>
        ) : rows.length === 0 ? (
          <p className="p-4 text-xs text-faint">No breadcrumbs match.</p>
        ) : (
          <BreadcrumbTable
            rows={rows}
            canRetire={can("agents:write")}
            canReveal={can("credentials:reveal")}
            onChanged={reload}
            fleet={agents}
            focusId={focusId}
          />
        )}
      </Card>
    </section>
  );
}
