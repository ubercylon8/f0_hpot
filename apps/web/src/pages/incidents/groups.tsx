// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useRef, useState, type ComponentType } from "react";
import { Link } from "react-router-dom";
import { CheckCheck, ChevronDown, ChevronRight } from "lucide-react";
import { toast } from "sonner";
import { INCIDENT_GROUP_NOTES_MAX, type IncidentGroup } from "@f0/deception-shared";
import { api, errorText, UnauthorizedError, type Incident } from "../../api.js";
import { incidentSummary } from "@/lib/incident";
import { InertText, inertString } from "@/lib/inert-text";
import { localDateTime } from "@/lib/time";
import { startPolling } from "@/lib/use-poll";
import {
  ackShownGroup,
  ackShownGroups,
  groupCountLine,
  groupLatestIncident,
  groupQuietLine,
  groupSourceText,
  GROUP_PAGE,
  refreshGroupList,
  sourceLabelAgentLines,
  sourceLabelText,
} from "@/lib/triage";
import { SeverityBadge } from "@/components/SeverityBadge";
import { TechniqueList } from "@/components/TechniqueList";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { WorkflowEditor, WorkflowFilters, WorkflowSummary } from "./Workflow.js";
import { cn } from "@/lib/utils";

/*
 * The incidents page's groups view: one row per token and source while the
 * hits keep coming (a group closes 24 hours after its last hit), its latest
 * incident's summary, its counts and its suppressions; expanded, its
 * incidents with the single view's panel. Every value an attacker or an
 * operator chose (addresses, event fields, labels, reasons, notes) is shown
 * inert and cut short.
 */

/** The filters the incidents page shares between its two views. */
export interface IncidentFilters {
  severity: string;
  type: string;
  acked: string;
  sourceIp: string;
  q: string;
}

/** The single view's incident panel, given by the page (it lives there). */
export type IncidentPanelComponent = ComponentType<{ incident: Incident; canTriage: boolean; onSaved: () => void }>;

/** The most incidents an expanded group lists. */
const GROUP_INCIDENTS_MAX = 200;


/**
 * The groups under the filters, read a page at a time: the first when the
 * filters change, the next on `loadMore`, and every 15 seconds (or on
 * `reload`) as many as are shown, from the start, at most
 * GROUP_REFRESH_MAX (refreshGroupList: a longer list is cut back to that
 * many, "load more" going on from there). `loadedAt` is when the
 * shown list was asked for, by this browser's clock: the "now" of the
 * active/quiet line, never an acknowledgement's bound.
 */
function useGroupPages(query: Record<string, string | undefined>) {
  const key = JSON.stringify(query);
  const [groups, setGroups] = useState<IncidentGroup[] | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<string>(() => new Date().toISOString());
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const generation = useRef(0);
  const shown = useRef(0);
  const queryRef = useRef(query);
  queryRef.current = query;

  const fail = (err: unknown) => {
    if (!(err instanceof UnauthorizedError)) setError(errorText(err));
  };

  const reload = useCallback(async () => {
    const mine = ++generation.current;
    const asked = new Date().toISOString();
    try {
      const r = await refreshGroupList(
        (limit, cursor) =>
          api.listIncidentGroups({ ...queryRef.current, limit: String(limit), ...(cursor !== null ? { cursor } : {}) }),
        shown.current,
      );
      if (mine !== generation.current) return;
      shown.current = r.items.length;
      setGroups(r.items);
      setNextCursor(r.nextCursor);
      setLoadedAt(asked);
      setError(null);
    } catch (err) {
      if (mine === generation.current) fail(err);
    }
  }, []);

  async function loadMore() {
    if (nextCursor === null || groups === null) return;
    const mine = ++generation.current;
    setLoadingMore(true);
    try {
      const page = await api.listIncidentGroups({ ...query, limit: String(GROUP_PAGE), cursor: nextCursor });
      if (mine !== generation.current) return;
      const next = [...groups, ...page.groups];
      shown.current = next.length;
      setGroups(next);
      setNextCursor(page.nextCursor);
      setError(null);
    } catch (err) {
      if (mine === generation.current) fail(err);
    } finally {
      setLoadingMore(false);
    }
  }

  useEffect(() => {
    shown.current = 0;
    setGroups(null);
    setNextCursor(null);
    // Every 15 s, paused while the tab is hidden.
    return startPolling(() => void reload(), 15_000, { immediate: true });
  }, [key, reload]);

  return { groups, nextCursor, loadedAt, error, loadingMore, reload, loadMore };
}

/** The group's notes, edited with incidents:triage. */
function GroupNotesEditor({ group, onSaved }: { group: IncidentGroup; onSaved: () => void }) {
  const [value, setValue] = useState(group.notes ?? "");
  const [busy, setBusy] = useState(false);
  const dirty = value !== (group.notes ?? "");
  return (
    <div className="space-y-2" onClick={(e) => e.stopPropagation()}>
      <Textarea
        value={value}
        onChange={(e) => setValue(e.target.value)}
        placeholder="notes on this group…"
        maxLength={INCIDENT_GROUP_NOTES_MAX}
        rows={2}
        className="text-xs"
        aria-label="group notes"
      />
      {dirty && (
        <Button
          size="sm"
          disabled={busy}
          onClick={() => {
            setBusy(true);
            void api
              .setIncidentGroupNotes(group.id, value.trim() === "" ? null : value)
              .then(onSaved)
              .then(() => toast.success("Notes saved"))
              .catch((err: unknown) => toast.error(errorText(err)))
              .finally(() => setBusy(false));
          }}
        >
          {busy ? "saving…" : "save notes"}
        </Button>
      )}
    </div>
  );
}

/** "suppressed: <reason>", the reason as the operator wrote it, cut short. */
export function SuppressedBadge({ reason }: { reason: string }) {
  return (
    <Badge variant="medium" className="max-w-72" title={inertString(`suppressed: ${reason}`)} data-testid="suppressed-badge">
      <span className="truncate">
        suppressed: <InertText value={reason} />
      </span>
    </Badge>
  );
}

/** An expanded group: its incidents, newest first, each opening the single view's panel. */
function GroupIncidents({
  group,
  canTriage,
  Panel,
  onChanged,
}: {
  group: IncidentGroup;
  canTriage: boolean;
  Panel: IncidentPanelComponent;
  onChanged: () => void;
}) {
  const [incidents, setIncidents] = useState<Incident[] | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const load = useCallback(() => {
    api
      .listIncidents({ group_id: group.id, limit: String(GROUP_INCIDENTS_MAX) })
      .then((rows) => {
        setIncidents(rows);
        setFailed(null);
      })
      .catch((err: unknown) => {
        if (!(err instanceof UnauthorizedError)) setFailed(errorText(err));
      });
  }, [group.id]);
  // Read again when the group moves on (a new hit, an acknowledgement).
  useEffect(load, [load, group.lastReceivedAt, group.unacknowledgedCount, group.count]);

  const agents = sourceLabelAgentLines(group.sourceLabels);
  return (
    <div className="mt-3 space-y-2" onClick={(e) => e.stopPropagation()} data-testid="group-incidents">
      {agents.length > 0 && (
        <ul className="space-y-0.5 text-xs text-muted">
          {agents.map((line) => (
            <li key={line} className="wrap-anywhere">
              <InertText value={line} />
            </li>
          ))}
        </ul>
      )}
      {canTriage && group.workflow && group.latest ? (
        <WorkflowEditor group={group} workflow={group.workflow} onChanged={onChanged} />
      ) : canTriage ? (
        <GroupNotesEditor group={group} onSaved={onChanged} />
      ) : (
        group.notes && (
          <p className="whitespace-pre-wrap text-xs text-warning/80 wrap-anywhere">
            <InertText value={group.notes} />
          </p>
        )
      )}
      {failed && <p className="text-xs text-danger wrap-anywhere"><InertText value={failed} /></p>}
      {incidents === null && !failed && <p className="text-xs text-faint">loading…</p>}
      {incidents !== null && group.count > incidents.length && (
        <p className="text-xs text-faint">
          showing the {incidents.length} most recent of {group.count}
        </p>
      )}
      {(incidents ?? []).map((i) => {
        const { label, sourceIp } = incidentSummary(i);
        const isOpen = open === i.id;
        return (
          <div
            key={i.id}
            className={cn("rounded-md border border-border bg-background p-2.5", i.acknowledged && "border-dashed")}
            data-testid="group-incident"
          >
            <button
              type="button"
              className="flex w-full min-w-0 cursor-pointer flex-wrap items-center gap-x-2.5 gap-y-1.5 text-left text-xs"
              aria-expanded={isOpen}
              onClick={() => setOpen(isOpen ? null : i.id)}
            >
              <SeverityBadge severity={i.severity} />
              <span className="min-w-0 flex-[1_1_8rem] truncate text-foreground">
                <InertText value={label} />
              </span>
              {i.suppression && <SuppressedBadge reason={i.suppression.reason} />}
              <span className="max-w-full truncate font-mono text-muted sm:max-w-40">
                <InertText value={sourceIp} />
              </span>
              <span className="text-faint">{localDateTime(i.seenAt)}</span>
              <span className="shrink-0 text-faint">{i.acknowledged ? "acknowledged" : "unacknowledged"}</span>
            </button>
            {isOpen && <Panel key={i.id} incident={i} canTriage={canTriage} onSaved={load} />}
          </div>
        );
      })}
    </div>
  );
}

function GroupCard({
  group: g,
  now,
  canTriage,
  selected,
  onToggle,
  expanded,
  onExpand,
  Panel,
  onChanged,
}: {
  group: IncidentGroup;
  now: number;
  canTriage: boolean;
  selected: boolean;
  onToggle: () => void;
  expanded: boolean;
  onExpand: () => void;
  Panel: IncidentPanelComponent;
  onChanged: () => void;
}) {
  const latest = groupLatestIncident(g);
  const summary = latest !== null ? incidentSummary(latest) : null;
  const labels = sourceLabelText(g.sourceLabels);
  const agentLines = sourceLabelAgentLines(g.sourceLabels);
  const [busy, setBusy] = useState(false);

  async function ack() {
    setBusy(true);
    try {
      // Only what this row showed: incidents received up to its last hit.
      const r = await ackShownGroup(api, g);
      toast.success(`${r.acknowledged} incident(s) acknowledged`);
      onChanged();
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      className={cn("flex flex-col items-start justify-between gap-4 p-4 sm:flex-row", g.unacknowledgedCount === 0 && "border-dashed")}
      data-testid="incident-group"
    >
      <div className="flex w-full min-w-0 flex-1 items-start gap-3">
        {canTriage && g.unacknowledgedCount > 0 && (
          <input
            type="checkbox"
            aria-label={`select group ${g.id}`}
            className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent"
            checked={selected}
            onChange={onToggle}
          />
        )}
        <div className="min-w-0 flex-1">
          <div className="cursor-pointer" onClick={onExpand}>
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <button type="button" className="inline-flex size-8 items-center justify-center rounded-md hover:bg-raised"
                aria-label={expanded ? "Collapse investigation" : "Expand investigation"} aria-expanded={expanded}
                onClick={(e) => { e.stopPropagation(); onExpand(); }}>
                {expanded ? (
                  <ChevronDown className="h-3.5 w-3.5 text-faint" aria-hidden="true" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5 text-faint" aria-hidden="true" />
                )}
              </button>
              <SeverityBadge severity={g.maxSeverity} />
              <Badge variant="outline">{g.tokenType}</Badge>
              <Link
                to={`/tokens?id=${encodeURIComponent(g.tokenId)}`}
                className="font-mono text-xs text-faint underline-offset-4 hover:underline"
                onClick={(e) => e.stopPropagation()}
              >
                {g.tokenId}
              </Link>
              {g.suppressions.map((s) => (
                <SuppressedBadge key={s.id} reason={s.reason} />
              ))}
            </div>
            <div className="mt-1.5 truncate text-sm text-foreground" data-testid="group-summary">
              {summary !== null ? <InertText value={summary.label} /> : <span className="text-faint">its latest incident is gone</span>}
            </div>
            <div className="mt-0.5 flex min-w-0 flex-wrap items-baseline gap-x-2 text-xs text-muted">
              <span className="max-w-72 truncate font-mono">
                <InertText value={groupSourceText(g)} />
              </span>
              {labels !== null && (
                <span
                  className="max-w-96 truncate text-faint"
                  title={agentLines.length > 0 ? inertString(agentLines.join("\n")) : undefined}
                  data-testid="source-label"
                >
                  <InertText value={labels} />
                </span>
              )}
            </div>
            <div className="mt-0.5 text-xs text-muted" data-testid="group-counts">
              {groupCountLine(g)}
            </div>
            {g.attack !== undefined && g.attack.techniques.length > 0 && (
              <div className="mt-1" data-testid="group-techniques">
                <TechniqueList techniques={g.attack.techniques} />
              </div>
            )}
            <div className="mt-0.5 text-xs text-faint">
              first {localDateTime(g.firstSeenAt)} · last {localDateTime(g.lastSeenAt)} · {groupQuietLine(g, now)}
            </div>
            {g.workflow && <WorkflowSummary workflow={g.workflow} />}
            {g.notes && !expanded && (
              <div className="mt-0.5 truncate text-xs text-warning/80">
                📝 <InertText value={g.notes} />
              </div>
            )}
          </div>
          {expanded && <GroupIncidents group={g} canTriage={canTriage} Panel={Panel} onChanged={onChanged} />}
        </div>
      </div>
      {canTriage && g.unacknowledgedCount > 0 && (
        <Button variant="outline" size="sm" disabled={busy} onClick={() => void ack()}>
          ack
        </Button>
      )}
    </Card>
  );
}

/** The groups view of the incidents page. */
export function IncidentGroupsView({
  filters,
  hideSuppressed,
  canTriage,
  Panel,
}: {
  filters: IncidentFilters;
  hideSuppressed: boolean;
  canTriage: boolean;
  Panel: IncidentPanelComponent;
}) {
  const [workflowFilters, setWorkflowFilters] = useState<Record<string, string | undefined>>({});
  const query: Record<string, string | undefined> = {
    ...workflowFilters,
    severity: filters.severity === "all" ? undefined : filters.severity,
    type: filters.type === "all" ? undefined : filters.type,
    acknowledged: filters.acked === "all" ? undefined : filters.acked,
    source_ip: filters.sourceIp || undefined,
    q: filters.q || undefined,
    suppressed: hideSuppressed ? "exclude" : undefined,
  };
  const { groups, nextCursor, loadedAt, error, loadingMore, reload, loadMore } = useGroupPages(query);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const list = groups ?? [];
  const now = Date.parse(loadedAt);

  const selectable = canTriage ? list.filter((g) => g.unacknowledgedCount > 0) : [];
  const allSelected = selectable.length > 0 && selectable.every((g) => selected.has(g.id));

  // A selection names only groups still shown with something to acknowledge.
  useEffect(() => {
    const live = new Set(selectable.map((g) => g.id));
    if ([...selected].some((id) => !live.has(id))) setSelected(new Set([...selected].filter((id) => live.has(id))));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groups]);

  function toggleOne(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  }

  async function bulkAck() {
    setBusy(true);
    try {
      // Up to the newest hit shown among them: a hit received after the list
      // was read stays unacknowledged, whatever this browser's clock says.
      const acknowledged = await ackShownGroups(api, list, [...selected]);
      if (acknowledged === null) return;
      toast.success(`${acknowledged} incident(s) acknowledged`);
      setSelected(new Set());
      void reload();
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4" data-testid="incident-groups">
      <WorkflowFilters onApply={setWorkflowFilters} />
      {error && <p className="text-sm text-danger wrap-anywhere"><InertText value={error} /></p>}
      {(selectable.length > 0 || selected.size > 0) && (
        <div className="flex flex-wrap items-center gap-3">
          {selectable.length > 0 && (
            <label className="flex items-center gap-2 text-xs text-muted">
              <input
                type="checkbox"
                className="h-3.5 w-3.5 accent-accent"
                checked={allSelected}
                onChange={() => setSelected(allSelected ? new Set() : new Set(selectable.map((g) => g.id)))}
              />
              select all visible unacknowledged groups ({selectable.length})
            </label>
          )}
          {selected.size > 0 && (
            <Button size="sm" disabled={busy} onClick={() => void bulkAck()}>
              <CheckCheck className="h-4 w-4" />
              ack {selected.size} selected group{selected.size === 1 ? "" : "s"}
            </Button>
          )}
        </div>
      )}
      {groups === null && !error && <p className="text-sm text-faint">Loading incident groups…</p>}
      {groups !== null && list.length === 0 && <p className="text-sm text-faint">No incident groups match the current filters.</p>}
      {list.map((g) => (
        <GroupCard
          key={g.id}
          group={g}
          now={now}
          canTriage={canTriage}
          selected={selected.has(g.id)}
          onToggle={() => toggleOne(g.id)}
          expanded={expanded === g.id}
          onExpand={() => setExpanded(expanded === g.id ? null : g.id)}
          Panel={Panel}
          onChanged={() => void reload()}
        />
      ))}
      {nextCursor !== null && (
        <div className="flex items-center gap-3 text-xs text-faint">
          <span>showing the {list.length} most recent groups</span>
          <Button variant="outline" size="sm" disabled={loadingMore} onClick={() => void loadMore()}>
            {loadingMore ? "loading…" : "load more"}
          </Button>
        </div>
      )}
    </div>
  );
}
