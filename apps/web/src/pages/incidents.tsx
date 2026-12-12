import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CheckCheck, Copy, Eye, EyeOff, Search, X } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, ForbiddenError, type CapturedEntry, type Incident, type IncidentAlert } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { Can, useSession } from "@/lib/session";
import { capturedEntries, capturedLine, geoLabel, geoTitle, incidentSummary } from "@/lib/incident";
import { InertText, inertSegments, inertString } from "@/lib/inert-text";
import { SEVERITIES_HIGHEST_FIRST } from "@/lib/severity";
import { clockTimeSec, formatDuration } from "@/lib/time";
import { TOKEN_TYPES } from "@/lib/token-types";
import { PageHeader } from "@/components/layout/PageHeader";
import { SeverityBadge } from "@/components/SeverityBadge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

function NotesEditor({ incident, onSaved }: { incident: Incident; onSaved: () => void }) {
  const [value, setValue] = useState(incident.notes ?? "");
  const [busy, setBusy] = useState(false);
  const dirty = value !== (incident.notes ?? "");
  return (
    <div className="mt-2 space-y-2" onClick={(e) => e.stopPropagation()}>
      <Textarea
        value={value}
        onChange={(e) => setValue(e.target.value)}
        placeholder="triage notes…"
        rows={2}
        className="text-xs"
      />
      {dirty && (
        <Button
          size="sm"
          disabled={busy}
          onClick={() => {
            setBusy(true);
            void api
              .setIncidentNotes(incident.id, value.trim() === "" ? null : value)
              .then(onSaved)
              .then(() => toast.success("Notes saved"))
              .catch((err: unknown) =>
                toast.error(err instanceof Error ? err.message : String(err)),
              )
              .finally(() => setBusy(false));
          }}
        >
          {busy ? "saving…" : "save notes"}
        </Button>
      )}
    </div>
  );
}

/** One line of the Alerts block, from the delivery row's state. */
function alertLine(a: IncidentAlert): string {
  const who = `${a.channelLabel} (${a.channelKind})`;
  switch (a.status) {
    case "sent":
      return `${who}  delivered ${a.sentAt ? clockTimeSec(a.sentAt) : "?"} · ${a.attempts} attempt${a.attempts === 1 ? "" : "s"}`;
    case "pending":
    case "sending": {
      const retry = a.nextAttemptAt
        ? ` · retry in ${formatDuration(new Date(a.nextAttemptAt).getTime() - Date.now())}`
        : "";
      return `${who}  queued${retry}${a.lastError ? ` · ${a.lastError}` : ""}`;
    }
    case "dead":
      return `${who}  expired`;
    case "summarized":
      return `${who}  summarized`;
    default:
      return `${who}  ${a.status}`;
  }
}

/**
 * GET /incidents/:id for an open panel (the list omits its deliveries and
 * the reporting agent), read on open and every 15 seconds while open.
 */
function useIncidentDetail(id: string): { detail: Incident | null; failed: string | null } {
  const [detail, setDetail] = useState<Incident | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    const load = () =>
      api
        .getIncident(id)
        .then((d) => {
          if (live) {
            setDetail(d);
            setFailed(null);
          }
        })
        .catch((err: unknown) => {
          if (live) setFailed(err instanceof Error ? err.message : String(err));
        });
    void load();
    const t = setInterval(() => void load(), 15_000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, [id]);
  return { detail, failed };
}

/** Delivery state of an incident, from its detail. */
function AlertsBlock({
  incident,
  detail,
  failed,
}: {
  incident: Incident;
  detail: Incident | null;
  failed: string | null;
}) {
  const delayMs = new Date(incident.receivedAt).getTime() - new Date(incident.seenAt).getTime();
  const alerts = detail?.alerts ?? [];
  return (
    <div className="mt-3 space-y-0.5 text-xs text-muted" data-testid="incident-alerts">
      <div className="text-[11px] font-medium uppercase tracking-wider text-faint">Alerts</div>
      {failed && <div className="text-danger">{failed}</div>}
      {detail &&
        alerts.map((a, n) => (
          <div key={n} className="wrap-anywhere">
            <InertText value={alertLine(a)} />
          </div>
        ))}
      {detail?.throttled && (
        <div>suppressed by throttle on throttled channels · counted in a digest</div>
      )}
      {detail && alerts.length === 0 && !detail.throttled && (
        <div>no alert on record: no channel took it, or its delivery records were swept</div>
      )}
      {delayMs > 60_000 && (
        <div>
          Happened {clockTimeSec(incident.seenAt)} · received {clockTimeSec(incident.receivedAt)}{" "}
          (delayed {formatDuration(delayMs)})
        </div>
      )}
    </div>
  );
}

/**
 * Which agent reported the incident: its hostname, linking to it on the
 * Agents page. Nothing for the gateway's and a console key's events.
 */
function ReporterLine({ incident, detail }: { incident: Incident; detail: Incident | null }) {
  const agent = detail?.agent;
  if (agent) {
    return (
      <div className="mt-3 min-w-0 text-xs text-muted wrap-anywhere" data-testid="incident-reporter">
        Reported by agent{" "}
        <Link
          to={`/agents?agent=${encodeURIComponent(agent.id)}`}
          className="font-mono text-accent underline-offset-4 wrap-anywhere hover:underline"
          onClick={(e) => e.stopPropagation()}
        >
          <InertText value={agent.hostname ?? agent.id} />
        </Link>
      </div>
    );
  }
  if (detail && incident.agentId) {
    return (
      <div className="mt-3 min-w-0 text-xs text-muted wrap-anywhere" data-testid="incident-reporter">
        Reported by an agent that is no longer enrolled (<span className="font-mono">{incident.agentId}</span>)
      </div>
    );
  }
  return null;
}

/** What a failed Reveal means, in words; `allExpired` when the API said 410. */
function revealFailure(err: unknown): { message: string; allExpired?: true } {
  if (err instanceof ForbiddenError) {
    return { message: "Your role does not allow revealing captured credentials." };
  }
  if (err instanceof ApiError) {
    if (err.status === 410) {
      return { message: "Every captured value of this incident has expired: retention deleted it.", allExpired: true };
    }
    if (err.status === 404 && err.code === "nothing_captured") {
      return { message: "Nothing was captured for this incident: there is no value to reveal." };
    }
    if (err.status === 404 && err.code === "not_found") {
      return { message: "This incident no longer exists." };
    }
    if (err.status === 500 && err.code === "secret_unreadable") {
      return {
        message:
          "The server cannot read the stored value: check that the API runs with the master key (F0_MASTER_KEY) it was sealed with.",
      };
    }
    if (err.status === 500 && err.code === "audit_unavailable") {
      return {
        message:
          "Nothing was revealed: the reveal could not be recorded in the audit log. Check the API's log and its database, then try again.",
      };
    }
    if (err.status === 429) {
      return { message: "Too many reveals: at most 30 a minute. Wait a minute and try again." };
    }
  }
  return { message: `Reveal failed: ${err instanceof Error ? err.message : String(err)}` };
}

/**
 * A revealed value: inert (invisible characters shown as code points), in
 * a monospace field, with a copy button. Copying uses the Clipboard API;
 * where that is unavailable the field is selected for a manual copy.
 */
function RevealedValue({ value }: { value: string }) {
  const field = useRef<HTMLElement>(null);
  const [copy, setCopy] = useState<"idle" | "copied" | "selected">("idle");
  // A selection of the field copies what it shows, so a value with hidden
  // characters copies right only through the Clipboard API.
  const hidden = inertSegments(value).some((s) => "codePoint" in s);

  async function copyValue() {
    try {
      await navigator.clipboard.writeText(value);
      setCopy("copied");
    } catch {
      const el = field.current;
      const selection = window.getSelection();
      if (el && selection) {
        const range = document.createRange();
        range.selectNodeContents(el);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      setCopy("selected");
    }
  }

  return (
    <span className="flex min-w-0 max-w-full items-center gap-2">
      {/* A long value wraps anywhere and scrolls inside the field. */}
      <code
        ref={field}
        className="max-h-32 min-w-0 overflow-y-auto rounded border border-border bg-background px-2 py-1 font-mono text-xs text-foreground wrap-anywhere"
      >
        {value === "" ? <span className="text-faint">(empty)</span> : <InertText value={value} />}
      </code>
      <Button variant="ghost" size="sm" className="h-7 shrink-0 px-2" onClick={() => void copyValue()}>
        <Copy className="h-3.5 w-3.5" />
        copy
      </Button>
      {/* Always present, so a screen reader announces what lands in it. */}
      <span role="status" aria-live="polite" className="shrink-0 text-faint">
        {copy === "copied"
          ? "copied"
          : copy === "selected"
            ? hidden
              ? "selected: copying it by hand gives the code points as text"
              : "selected: press Ctrl+C to copy"
            : ""}
      </span>
    </span>
  );
}

/**
 * What the incident captured, by entry name and length, and (with
 * `credentials:reveal`) the values on request. A revealed value lives in
 * this component's state only: never storage, the URL, the title, a toast
 * or a log. It goes when the panel closes or another incident opens (this
 * component unmounts), on sign-out and on leaving the page (so does the
 * page), and on Hide.
 */
function CapturedBlock({ incident }: { incident: Incident }) {
  const entries = capturedEntries(incident);
  const { can } = useSession();
  const [revealed, setRevealed] = useState<ReadonlyMap<string, string> | null>(null);
  // Names the API said have expired since the list was read.
  const [expiredNow, setExpiredNow] = useState<ReadonlySet<string>>(new Set());
  const [failure, setFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const isExpired = (e: CapturedEntry) => e.expired === true || expiredNow.has(e.name);
  const live = entries.filter((e) => !isExpired(e));
  const canReveal = can("credentials:reveal");

  async function reveal() {
    setBusy(true);
    setFailure(null);
    try {
      const r = await api.revealIncident(incident.id);
      setRevealed(new Map(Object.entries(r.secrets)));
      if (r.expired && r.expired.length > 0) setExpiredNow(new Set([...expiredNow, ...r.expired]));
    } catch (err) {
      const f = revealFailure(err);
      if (f.allExpired) setExpiredNow(new Set(entries.map((e) => e.name)));
      setFailure(f.message);
    } finally {
      setBusy(false);
    }
  }

  // Names the API reported that the event's list does not describe.
  const unlisted = revealed ? [...revealed.keys()].filter((n) => !entries.some((e) => e.name === n)) : [];

  return (
    <div
      className="mt-3 min-w-0 space-y-1.5 text-xs text-muted"
      data-testid="incident-captured"
      onClick={(e) => e.stopPropagation()}
    >
      <div className="text-[11px] font-medium uppercase tracking-wider text-faint">Captured</div>
      {entries.map((e) => {
        const value = revealed?.get(e.name);
        return (
          <div key={e.name} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
            {/* A long name is cut short here; the raw event below holds all of it. */}
            <span className="flex min-w-0 max-w-full items-baseline gap-1">
              <span className="min-w-0 truncate" title={inertString(e.name)}>
                <InertText value={e.name} />
              </span>
              <span className="shrink-0"> captured ({e.length} character{e.length === 1 ? "" : "s"})</span>
            </span>
            {value !== undefined ? (
              <RevealedValue value={value} />
            ) : isExpired(e) ? (
              revealed ? (
                <span className="flex min-w-0 max-w-full items-baseline gap-1 text-warning">
                  <span className="min-w-0 truncate">
                    <InertText value={e.name} />
                  </span>
                  <span className="shrink-0"> has expired</span>
                </span>
              ) : (
                <span className="text-faint">expired</span>
              )
            ) : null}
          </div>
        );
      })}
      {unlisted.map((name) => (
        <div key={name} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
          <span className="min-w-0 max-w-full truncate" title={inertString(name)}>
            <InertText value={name} />
          </span>
          <RevealedValue value={revealed?.get(name) ?? ""} />
        </div>
      ))}
      {canReveal && (live.length > 0 || revealed) && (
        <div className="space-y-1 pt-1">
          {revealed ? (
            <Button variant="outline" size="sm" onClick={() => setRevealed(null)}>
              <EyeOff className="h-3.5 w-3.5" />
              Hide
            </Button>
          ) : (
            <Button variant="outline" size="sm" disabled={busy} onClick={() => void reveal()}>
              <Eye className="h-3.5 w-3.5" />
              {busy ? "revealing…" : "Reveal"}
            </Button>
          )}
          <p className="text-[11px] text-faint">
            Each reveal is recorded in the audit log, with who revealed it and when.
          </p>
        </div>
      )}
      {failure && (
        <p role="alert" className="text-danger">
          {failure}
        </p>
      )}
    </div>
  );
}

/** The open panel of one incident. */
function IncidentPanel({
  incident,
  canTriage,
  onSaved,
}: {
  incident: Incident;
  canTriage: boolean;
  onSaved: () => void;
}) {
  const { detail, failed } = useIncidentDetail(incident.id);
  return (
    <>
      {capturedEntries(incident).length > 0 && <CapturedBlock incident={incident} />}
      <ReporterLine incident={incident} detail={detail} />
      <pre className="mt-3 overflow-x-auto rounded-md border border-border bg-background p-3 font-mono text-xs text-muted">
        <InertText value={JSON.stringify(incident.event, null, 2)} />
      </pre>
      <AlertsBlock incident={incident} detail={detail} failed={failed} />
      {canTriage ? (
        <NotesEditor incident={incident} onSaved={onSaved} />
      ) : (
        incident.notes && (
          <p className="mt-2 whitespace-pre-wrap text-xs text-warning/80 wrap-anywhere">
            <InertText value={incident.notes} />
          </p>
        )
      )}
    </>
  );
}

export function IncidentsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  // Deep-linkable filter state (dashboard widgets link here with params).
  const [severity, setSeverity] = useState(() => searchParams.get("severity") ?? "all");
  const [type, setType] = useState(() => searchParams.get("type") ?? "all");
  const [acked, setAcked] = useState(() => searchParams.get("acknowledged") ?? "all");
  const [sourceIp, setSourceIp] = useState(() => searchParams.get("source_ip") ?? "");
  const [search, setSearch] = useState(() => searchParams.get("q") ?? "");
  const [q, setQ] = useState(() => searchParams.get("q") ?? "");

  // Debounce the free-text filter (server matches raw event JSON).
  useEffect(() => {
    const t = setTimeout(() => setQ(search.trim()), 300);
    return () => clearTimeout(t);
  }, [search]);

  // The server caps at 500 and defaults to 200. The list used to send no
  // limit at all and had no pagination, so past 200 incidents it silently
  // truncated — the operator believed they were seeing everything.
  const PAGE = 100;
  const MAX_LIMIT = 500;
  const [limit, setLimit] = useState(PAGE);

  const { data: incidents, error, loading, reload } = usePoll<Incident[]>(() =>
    api.listIncidents({
      severity: severity === "all" ? undefined : severity,
      type: type === "all" ? undefined : type,
      acknowledged: acked === "all" ? undefined : acked,
      source_ip: sourceIp || undefined,
      q: q || undefined,
      limit: String(limit),
    }),
  );

  // Refetch immediately when a filter changes (the 15s interval continues).
  useEffect(() => {
    void reload();
  }, [severity, type, acked, sourceIp, q, limit, reload]);

  // A filter change starts a fresh page.
  useEffect(() => {
    setLimit(PAGE);
  }, [severity, type, acked, sourceIp, q]);

  // Mirror the filters into the URL. They were read at mount but never
  // written back, so copying the address bar after changing a dropdown
  // reproduced the *old* filter set and a refresh silently reset the view.
  useEffect(() => {
    const next = new URLSearchParams(searchParams);
    const sync = (key: string, value: string, empty: string) => {
      if (value === empty) next.delete(key);
      else next.set(key, value);
    };
    sync("severity", severity, "all");
    sync("type", type, "all");
    sync("acknowledged", acked, "all");
    sync("source_ip", sourceIp, "");
    sync("q", q, "");
    if (next.toString() !== searchParams.toString()) {
      setSearchParams(next, { replace: true });
    }
  }, [severity, type, acked, sourceIp, q, searchParams, setSearchParams]);

  const list = useMemo(() => incidents ?? [], [incidents]);
  const [expanded, setExpanded] = useState<string | null>(
    () => searchParams.get("expanded"),
  );
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const { can } = useSession();
  const canTriage = can("incidents:triage");

  // Selection exists only to acknowledge in bulk.
  const selectable = canTriage ? list.filter((i) => !i.acknowledged) : [];
  const allSelected = selectable.length > 0 && selectable.every((i) => selected.has(i.id));

  function toggleAll() {
    setSelected(allSelected ? new Set() : new Set(selectable.map((i) => i.id)));
  }

  function toggleOne(id: string) {
    const next = new Set(selected);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSelected(next);
  }

  async function bulkAck() {
    const ids = [...selected];
    try {
      const r = await api.bulkAckIncidents(ids);
      toast.success(`${r.updated} incident(s) acknowledged`);
      setSelected(new Set());
      void reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <section className="space-y-4">
      <PageHeader title="Incidents" description="Trigger events across tokens and sensors">
        {canTriage && selected.size > 0 && (
          <Button onClick={() => void bulkAck()}>
            <CheckCheck className="h-4 w-4" />
            ack {selected.size} selected
          </Button>
        )}
      </PageHeader>
      {error && <p className="text-sm text-danger">{error}</p>}

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-56 flex-1">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
          <Input
            id="page-search"
            placeholder="search raw event (path, UA, DNS name)…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9"
          />
        </div>
        <Select value={severity} onValueChange={setSeverity}>
          <SelectTrigger className="w-36">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all severities</SelectItem>
            {SEVERITIES_HIGHEST_FIRST.map((s) => (
              <SelectItem key={s} value={s}>
                {s}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={type} onValueChange={setType}>
          <SelectTrigger className="w-44">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all types</SelectItem>
            {TOKEN_TYPES.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {t.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={acked} onValueChange={setAcked}>
          <SelectTrigger className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all states</SelectItem>
            <SelectItem value="false">unacknowledged</SelectItem>
            <SelectItem value="true">acknowledged</SelectItem>
          </SelectContent>
        </Select>
      </div>

      {sourceIp && (
        <div className="flex items-center gap-2">
          <Badge variant="accent" className="gap-1.5">
            ip: <InertText value={sourceIp} />
            <button
              className="cursor-pointer hover:text-foreground"
              title="clear IP filter"
              onClick={() => {
                setSourceIp("");
                setSearchParams((prev) => {
                  prev.delete("source_ip");
                  return prev;
                });
              }}
            >
              <X className="h-3 w-3" />
            </button>
          </Badge>
        </div>
      )}

      {selectable.length > 0 && (
        <label className="flex items-center gap-2 text-xs text-muted">
          <input
            type="checkbox"
            className="h-3.5 w-3.5 accent-accent"
            checked={allSelected}
            onChange={toggleAll}
          />
          select all visible unacknowledged ({selectable.length})
        </label>
      )}

      {list.length === 0 && !loading && (
        <p className="text-sm text-faint">No incidents match the current filters.</p>
      )}
      {list.length === 0 && loading && (
        <p className="text-sm text-faint">Loading incidents…</p>
      )}
      {list.length >= limit && (
        <div className="flex items-center gap-3 pt-1 text-xs text-faint">
          <span>
            showing the {list.length} most recent
            {limit >= MAX_LIMIT ? " (server maximum)" : ""}
          </span>
          {limit < MAX_LIMIT && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setLimit((l) => Math.min(l + PAGE, MAX_LIMIT))}
            >
              load more
            </Button>
          )}
          {limit >= MAX_LIMIT && <span>narrow the filters to see older events</span>}
        </div>
      )}
      {list.map((i) => {
        const { label, detail, sourceIp } = incidentSummary(i);
        const geo = geoLabel(i);
        const isOpen = expanded === i.id;
        return (
          <Card
            key={i.id}
            className={cn(
              "flex items-start justify-between gap-4 p-4",
              i.acknowledged && "opacity-55",
            )}
          >
            <div className="flex min-w-0 flex-1 items-start gap-3">
              {canTriage && !i.acknowledged && (
                <input
                  type="checkbox"
                  className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent"
                  checked={selected.has(i.id)}
                  onChange={() => toggleOne(i.id)}
                />
              )}
              <div className="min-w-0 flex-1 cursor-pointer" onClick={() => setExpanded(isOpen ? null : i.id)}>
                <div className="flex items-center gap-3">
                  <SeverityBadge severity={i.severity} />
                  <Badge variant="outline">{i.tokenType ?? "token"}</Badge>
                  <span className="font-mono text-xs text-faint">{i.tokenId}</span>
                </div>
                <div className="mt-1.5 truncate text-sm text-foreground">
                  <InertText value={label} />
                </div>
                {detail && (
                  <div className="mt-0.5 truncate text-xs text-muted">
                    <InertText value={detail} />
                  </div>
                )}
                {i.notes && !isOpen && (
                  <div className="mt-0.5 truncate text-xs text-warning/80">
                    📝 <InertText value={i.notes} />
                  </div>
                )}
                {isOpen && (
                  <IncidentPanel
                    key={i.id}
                    incident={i}
                    canTriage={canTriage}
                    onSaved={() => void reload()}
                  />
                )}
              </div>
            </div>
            <div className="flex shrink-0 items-center gap-4 text-xs text-muted">
              <Tooltip>
                <TooltipTrigger asChild>
                  <span className="inline-block max-w-56 cursor-default truncate align-bottom font-mono">
                    <InertText value={sourceIp} />
                    {geo && (
                      <span className="text-faint">
                        {" "}
                        · <InertText value={geo} />
                      </span>
                    )}
                  </span>
                </TooltipTrigger>
                <TooltipContent>
                  <InertText value={geoTitle(i)} />
                </TooltipContent>
              </Tooltip>
              <span>{new Date(i.seenAt).toLocaleString()}</span>
              {!i.acknowledged && (
                <Can permission="incidents:triage">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      void api
                        .ackIncident(i.id)
                        .then(() => void reload())
                        .catch((err: unknown) =>
                          toast.error(err instanceof Error ? err.message : String(err)),
                        )
                    }
                  >
                    ack
                  </Button>
                </Can>
              )}
            </div>
          </Card>
        );
      })}
    </section>
  );
}
