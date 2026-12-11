/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { ChevronRight, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import {
  auditActionSchema,
  auditOutcomeSchema,
  type AuditAction,
  type AuditEntry,
  type AuditOutcome,
  type AuditQuery,
} from "@f0/deception-shared";
import { api, ForbiddenError, UnauthorizedError } from "../api.js";
import { InertText, inertString } from "@/lib/inert-text";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/layout/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const PAGE_SIZE = 50;
const ALL = "all";
/** How long typing in a text filter waits before the list reloads. */
const TYPING_MS = 400;

/** The filters, one per query parameter of GET /audit (`limit` and `before` are the page's). */
type Filters = Pick<AuditQuery, "action" | "actor" | "outcome" | "since" | "until">;

/**
 * A loaded list. `key` names its filters (and refresh); `seq` names the
 * request that loaded it, so a Load more answer is appended only to the
 * list it was asked for, even when the filters have since come back to the
 * same values.
 */
type Loaded = { key: string; seq: number } & (
  | { state: "ok"; entries: AuditEntry[]; nextBefore: number | null }
  | { state: "forbidden" }
  | { state: "error"; message: string }
);

/**
 * A `datetime-local` value (the viewer's local time) as an ISO instant;
 * undefined when empty or invalid. The field has minute precision and the
 * API's `until` is inclusive, so `end` takes the last millisecond of the
 * chosen minute (or second, when the value carries seconds).
 */
function localToIso(value: string, end = false): string | undefined {
  if (!value) return undefined;
  const t = new Date(value).getTime();
  if (Number.isNaN(t)) return undefined;
  const last = end ? (value.length <= 16 ? 59_999 : 999) : 0;
  return new Date(t + last).toISOString();
}

const OUTCOME_BADGE: Record<AuditOutcome, "accent" | "medium" | "high"> = {
  ok: "accent",
  denied: "medium",
  error: "high",
};

/**
 * A value from the API, shown as text and cut to the cell's width; the
 * whole value is on hover and in the expanded row. Actor labels, targets
 * and addresses can come from an attacker: React escapes them, nothing
 * here renders them as HTML, and InertText shows bidirectional and
 * invisible characters as code points in an isolate of their own.
 */
function Clipped({ value, className }: { value: string; className?: string }) {
  return (
    <span className={cn("block truncate", className)} title={inertString(value)}>
      <InertText value={value} />
    </span>
  );
}

function actorName(e: AuditEntry): string {
  return e.actorLabel ?? e.actorId ?? e.actorKind;
}

function targetText(e: AuditEntry): string {
  if (e.targetType === null && e.targetId === null) return "—";
  return [e.targetType, e.targetId].filter((v) => v !== null).join(" ");
}

function EntryDetail({ e }: { e: AuditEntry }) {
  const fields: [string, string][] = [
    ["time (UTC)", e.at],
    ["action", e.action],
    ["outcome", e.outcome],
    ["actor kind", e.actorKind],
    ["actor id", e.actorId ?? "—"],
    ["actor label", e.actorLabel ?? "—"],
    ["role", e.role ?? "—"],
    ["target", targetText(e)],
    ["source address", e.sourceIp ?? "—"],
  ];
  return (
    <div className="space-y-2 py-1 text-xs">
      <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1">
        {fields.map(([k, v]) => (
          <Fragment key={k}>
            <dt className="text-faint">{k}</dt>
            <dd className="break-all font-mono text-muted">
              <InertText value={v} />
            </dd>
          </Fragment>
        ))}
      </dl>
      {e.detail && (
        <pre className="overflow-x-auto whitespace-pre-wrap break-all rounded-md border border-border bg-background p-3 font-mono text-xs text-muted">
          <InertText value={JSON.stringify(e.detail, null, 2)} />
        </pre>
      )}
    </div>
  );
}

export function AuditPage() {
  const [action, setAction] = useState<AuditAction | undefined>(undefined);
  const [outcome, setOutcome] = useState<AuditOutcome | undefined>(undefined);
  // Text filters: what is typed, and what the list was last loaded with.
  const [actorDraft, setActorDraft] = useState("");
  const [sinceDraft, setSinceDraft] = useState("");
  const [untilDraft, setUntilDraft] = useState("");
  const [typed, setTyped] = useState({ actor: "", since: "", until: "" });
  const [generation, setGeneration] = useState(0);
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  /** The `seq` of the list a Load more is running for, if any. */
  const [loadingMoreFor, setLoadingMoreFor] = useState<number | null>(null);
  const lastSeq = useRef(0);
  const [expanded, setExpanded] = useState<number | null>(null);

  const commitTyped = () => setTyped({ actor: actorDraft.trim(), since: sinceDraft, until: untilDraft });

  useEffect(() => {
    if (typed.actor === actorDraft.trim() && typed.since === sinceDraft && typed.until === untilDraft) return;
    const t = setTimeout(() => setTyped({ actor: actorDraft.trim(), since: sinceDraft, until: untilDraft }), TYPING_MS);
    return () => clearTimeout(t);
  }, [actorDraft, sinceDraft, untilDraft, typed]);

  const filters = useMemo<Filters>(
    () => ({
      action,
      outcome,
      actor: typed.actor || undefined,
      since: localToIso(typed.since),
      until: localToIso(typed.until, true),
    }),
    [action, outcome, typed],
  );
  // A change of filter, or a refresh, is a new list: rows already shown
  // belong to the old one.
  const listKey = `${JSON.stringify(filters)}#${generation}`;

  useEffect(() => {
    let live = true;
    const seq = ++lastSeq.current;
    api.listAudit({ ...filters, limit: PAGE_SIZE }).then(
      (page) =>
        live && setLoaded({ key: listKey, seq, state: "ok", entries: page.entries, nextBefore: page.nextBefore }),
      (err: unknown) => {
        if (!live || err instanceof UnauthorizedError) return;
        setLoaded(
          err instanceof ForbiddenError
            ? { key: listKey, seq, state: "forbidden" }
            : { key: listKey, seq, state: "error", message: err instanceof Error ? err.message : String(err) },
        );
      },
    );
    return () => {
      live = false;
    };
    // listKey covers filters and generation.
  }, [listKey]);

  const current = loaded?.key === listKey ? loaded : null;
  const loadingMore = current !== null && loadingMoreFor === current.seq;
  const loading = current === null || loadingMore;

  function loadMore() {
    if (current?.state !== "ok" || current.nextBefore === null) return;
    const seq = current.seq;
    setLoadingMoreFor(seq);
    api
      .listAudit({ ...filters, limit: PAGE_SIZE, before: current.nextBefore })
      .then((page) =>
        setLoaded((prev) =>
          prev && prev.seq === seq && prev.state === "ok"
            ? { ...prev, entries: [...prev.entries, ...page.entries], nextBefore: page.nextBefore }
            : prev,
        ),
      )
      .catch((err: unknown) => {
        if (!(err instanceof UnauthorizedError)) toast.error(err instanceof Error ? err.message : String(err));
      })
      .finally(() => setLoadingMoreFor((cur) => (cur === seq ? null : cur)));
  }

  const filtered =
    action !== undefined || outcome !== undefined || actorDraft !== "" || sinceDraft !== "" || untilDraft !== "";

  function clearFilters() {
    setAction(undefined);
    setOutcome(undefined);
    setActorDraft("");
    setSinceDraft("");
    setUntilDraft("");
    setTyped({ actor: "", since: "", until: "" });
  }

  const onEnter = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") commitTyped();
  };

  return (
    <section className="space-y-4">
      <PageHeader title="Audit log" description="Who did what, from where, newest first">
        <Button variant="outline" size="sm" onClick={() => setGeneration((g) => g + 1)}>
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </Button>
      </PageHeader>

      <div className="flex flex-wrap items-center gap-3">
        <Select value={action ?? ALL} onValueChange={(v) => setAction(v === ALL ? undefined : auditActionSchema.parse(v))}>
          <SelectTrigger className="w-52" aria-label="Action">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>all actions</SelectItem>
            {auditActionSchema.options.map((a) => (
              <SelectItem key={a} value={a}>
                {a}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          aria-label="Actor"
          placeholder="actor id or label"
          maxLength={256}
          value={actorDraft}
          onChange={(e) => setActorDraft(e.target.value)}
          onKeyDown={onEnter}
          className="w-56"
        />
        <Select
          value={outcome ?? ALL}
          onValueChange={(v) => setOutcome(v === ALL ? undefined : auditOutcomeSchema.parse(v))}
        >
          <SelectTrigger className="w-36" aria-label="Outcome">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>all outcomes</SelectItem>
            {auditOutcomeSchema.options.map((o) => (
              <SelectItem key={o} value={o}>
                {o}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <label className="flex items-center gap-2 text-xs text-muted">
          from
          <Input
            type="datetime-local"
            aria-label="From"
            value={sinceDraft}
            onChange={(e) => setSinceDraft(e.target.value)}
            onKeyDown={onEnter}
            className="w-52"
          />
        </label>
        <label className="flex items-center gap-2 text-xs text-muted">
          to
          <Input
            type="datetime-local"
            aria-label="To"
            value={untilDraft}
            onChange={(e) => setUntilDraft(e.target.value)}
            onKeyDown={onEnter}
            className="w-52"
          />
        </label>
        {filtered && (
          <Button variant="ghost" size="sm" onClick={clearFilters}>
            clear filters
          </Button>
        )}
      </div>

      {current?.state === "forbidden" && (
        <p className="text-sm text-muted" data-testid="audit-forbidden">
          Your role cannot read the audit log. Ask an admin for access.
        </p>
      )}
      {current?.state === "error" && <p className="text-sm text-danger">{current.message}</p>}
      {current?.state === "ok" && current.entries.length === 0 && (
        <p className="text-sm text-faint" data-testid="audit-empty">
          {filtered ? "No audit entries match these filters." : "The audit log is empty."}
        </p>
      )}

      {current?.state === "ok" && current.entries.length > 0 && (
        <Table className="table-fixed">
          <TableHeader>
            <TableRow>
              <TableHead className="w-44">Time</TableHead>
              <TableHead className="w-48">Actor</TableHead>
              <TableHead className="w-48">Action</TableHead>
              <TableHead>Target</TableHead>
              <TableHead className="w-24">Outcome</TableHead>
              <TableHead className="w-40">Source</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {current.entries.map((e) => {
              const open = expanded === e.id;
              const toggle = () => setExpanded(open ? null : e.id);
              const detailId = `audit-detail-${e.id}`;
              const when = new Date(e.at).toLocaleString();
              return (
                <Fragment key={e.id}>
                  <TableRow
                    data-testid="audit-row"
                    data-audit-id={e.id}
                    className="cursor-pointer text-xs"
                    // A convenience for the mouse; the button in the first cell
                    // is the control (keyboard, screen reader).
                    onClick={toggle}
                  >
                    <TableCell data-col="time">
                      <button
                        type="button"
                        aria-expanded={open}
                        aria-controls={detailId}
                        aria-label={`Details of ${e.action} by ${inertString(actorName(e))}, ${when}`}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-sm text-left focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                        onClick={(ev) => {
                          ev.stopPropagation();
                          toggle();
                        }}
                      >
                        <ChevronRight
                          aria-hidden
                          className={cn("h-3 w-3 shrink-0 text-faint transition-transform", open && "rotate-90")}
                        />
                        <time dateTime={e.at} title={e.at} className="whitespace-nowrap">
                          {when}
                        </time>
                      </button>
                    </TableCell>
                    <TableCell data-col="actor">
                      <Clipped value={actorName(e)} className="text-foreground" />
                      <span className="font-mono text-[11px] text-muted">{e.role ?? e.actorKind}</span>
                    </TableCell>
                    <TableCell data-col="action">
                      <Clipped value={e.action} className="font-mono" />
                    </TableCell>
                    <TableCell data-col="target">
                      <Clipped value={targetText(e)} className="font-mono text-muted" />
                    </TableCell>
                    <TableCell data-col="outcome">
                      <Badge variant={OUTCOME_BADGE[e.outcome]}>{e.outcome}</Badge>
                    </TableCell>
                    <TableCell data-col="source">
                      <Clipped value={e.sourceIp ?? "—"} className="font-mono text-muted" />
                    </TableCell>
                  </TableRow>
                  <TableRow id={detailId} hidden={!open} data-testid="audit-detail" className="hover:bg-transparent">
                    <TableCell colSpan={6}>{open && <EntryDetail e={e} />}</TableCell>
                  </TableRow>
                </Fragment>
              );
            })}
          </TableBody>
        </Table>
      )}

      {loading && (
        <p className="text-sm text-faint" data-testid="audit-loading">
          Loading…
        </p>
      )}
      {current?.state === "ok" && current.nextBefore !== null && !loadingMore && (
        <div className="flex items-center gap-3 text-xs text-faint">
          <span>showing the {current.entries.length} most recent</span>
          <Button variant="outline" size="sm" onClick={loadMore}>
            Load more
          </Button>
        </div>
      )}
    </section>
  );
}
