import { Investigation } from "./incidents/Investigation.js";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CheckCheck, Eye, EyeOff, Footprints, Search, X } from "lucide-react";
import { toast } from "sonner";
import { incidentBreadcrumbSentence, incidentIdSchema } from "@f0/deception-shared";
import {
  api,
  ApiError,
  errorText,
  ForbiddenError,
  incidentBreadcrumbOf,
  StepUpRequiredError,
  UnauthorizedError,
  type Incident,
  type IncidentAlert,
  type IncidentPage,
  type IncidentBreadcrumb,
} from "../api.js";
import { Can, useSession } from "@/lib/session";
import {
  alertStatusLines,
  CAPTURED_LOST_WORDS,
  capturedEntries,
  capturedEntryState,
  capturedLine,
  geoLabel,
  geoTitle,
  appendIncidentPage,
  incidentPageQuery,
  incidentSummary,
  refreshIncidentList,
  revealableEntries,
  type IncidentList,
  type IncidentListFilters,
} from "@/lib/incident";
import { cloudIncidentWords, type CloudIncidentWords } from "@/lib/cloud";
import { techniquesOf } from "@/lib/coverage";
import { InertText, inertString } from "@/lib/inert-text";
import { SEVERITIES_HIGHEST_FIRST } from "@/lib/severity";
import { withStepUp } from "@/lib/step-up";
import { sourceLabelAgentLines, sourceLabelText } from "@/lib/triage";
import { clockTimeSec, formatDuration } from "@/lib/time";
import { TOKEN_TYPES } from "@/lib/token-types";
import { startPolling } from "@/lib/use-poll";
import { PageHeader } from "@/components/layout/PageHeader";
import { ClampedText } from "@/components/ClampedText";
import { CLIPBOARD_STILL_HOLDS, RevealedValue } from "@/components/RevealedValue";
import { SeverityBadge } from "@/components/SeverityBadge";
import { TechniqueList } from "@/components/TechniqueList";
import { useStepUp } from "@/components/StepUpDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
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
import { IncidentGroupsView, SuppressedBadge, type IncidentFilters } from "./incidents/groups.js";

function NotesEditor({ incident, onSaved }: { incident: Incident; onSaved: () => void }) {
  const [value, setValue] = useState(incident.notes ?? "");
  const [busy, setBusy] = useState(false);
  const dirty = value !== (incident.notes ?? "");
  return (
    <div className="mt-2 space-y-2" onClick={(e) => e.stopPropagation()}>
      <Textarea
        value={value}
        onChange={(e) => setValue(e.target.value)}
        aria-label="Triage notes" placeholder="triage notes…"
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
                toast.error(errorText(err)),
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
          if (live) setFailed(errorText(err));
        });
    // Every 15 s, paused while the tab is hidden.
    const stop = startPolling(() => void load(), 15_000, { immediate: true });
    return () => {
      live = false;
      stop();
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
      {detail &&
        alertStatusLines(detail, alerts.length).map((line) => (
          <div key={line} className="wrap-anywhere">
            <InertText value={line} />
          </div>
        ))}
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
  if (err instanceof StepUpRequiredError) {
    return { message: "Nothing was revealed: your access key was not confirmed." };
  }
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
  return { message: `Reveal failed: ${errorText(err)}` };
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
  // Whether a revealed value went to the clipboard: said when the values are
  // forgotten (Hide, or the panel closing), as the breadcrumb reveal says it.
  const copied = useRef(false);
  useEffect(
    () => () => {
      if (copied.current) toast.warning(CLIPBOARD_STILL_HOLDS);
    },
    [],
  );
  function hide() {
    setRevealed(null);
    if (copied.current) {
      copied.current = false;
      toast.warning(CLIPBOARD_STILL_HOLDS);
    }
  }

  const live = revealableEntries(entries, expiredNow);
  const canReveal = can("credentials:reveal");
  // A session that last confirmed its key over 5 minutes ago is asked for it.
  const stepUp = useStepUp("reveal");

  async function reveal() {
    setBusy(true);
    setFailure(null);
    try {
      const r = await withStepUp(() => api.revealIncident(incident.id), stepUp.ask);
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
        const state = capturedEntryState(e, expiredNow);
        return (
          <div key={e.name} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
            {/* A long name is cut short here; the raw event below holds all of it. */}
            <span className="flex min-w-0 max-w-full items-baseline gap-1">
              <span className="min-w-0 truncate" title={inertString(e.name)}>
                <InertText value={e.name} />
              </span>
              {state === "lost" ? (
                <span className="shrink-0">: {CAPTURED_LOST_WORDS}</span>
              ) : (
                <span className="shrink-0"> captured ({e.length} character{e.length === 1 ? "" : "s"})</span>
              )}
            </span>
            {state === "lost" ? null : value !== undefined ? (
              <RevealedValue value={value} onCopied={() => (copied.current = true)} />
            ) : state === "expired" ? (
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
          <RevealedValue value={revealed?.get(name) ?? ""} onCopied={() => (copied.current = true)} />
        </div>
      ))}
      {canReveal && (live.length > 0 || revealed) && (
        <div className="space-y-1 pt-1">
          {revealed ? (
            <Button variant="outline" size="sm" onClick={hide}>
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
      {stepUp.dialog}
    </div>
  );
}

/** How sure a breadcrumb link is, as a mark: distinct in word and tone. */
const LINK_MARKS: Readonly<Record<IncidentBreadcrumb["confidence"], { label: string; variant: "critical" | "medium"; title: string }>> = {
  confirmed: {
    label: "breadcrumb: confirmed",
    variant: "critical",
    title: "The credential used is a breadcrumb's: its password matched",
  },
  likely: {
    label: "breadcrumb: likely",
    variant: "medium",
    title: "A breadcrumb's user name was tried; its password was not shown to match",
  },
};

/** The list's compact mark on an incident linked to a breadcrumb. */
function BreadcrumbMark({ link }: { link: IncidentBreadcrumb }) {
  const mark = LINK_MARKS[link.confidence];
  return (
    <Badge variant={mark.variant} title={mark.title} data-testid="breadcrumb-mark" data-confidence={link.confidence}>
      <Footprints className="mr-1 h-3 w-3" aria-hidden="true" />
      {mark.label}
    </Badge>
  );
}

/**
 * Which breadcrumb the credential came from, in the words the alerts use
 * (incidentBreadcrumbSentence, packages/shared): what, planted where, how
 * it matched or what the password check found, and the breadcrumb's state
 * then; a link to its row on the Breadcrumbs page. Never a password. The
 * host name in it is the agent's: shown inert, cut short.
 */
function BreadcrumbBlock({ link }: { link: IncidentBreadcrumb }) {
  const words = incidentBreadcrumbSentence(link);
  const to = `/breadcrumbs?agent=${encodeURIComponent(link.plantedOn.agentId)}&breadcrumb=${encodeURIComponent(link.id)}`;
  return (
    <div
      className="mt-3 min-w-0 space-y-1 text-xs text-muted"
      data-testid="incident-breadcrumb"
      onClick={(e) => e.stopPropagation()}
    >
      <div className="flex items-center gap-2">
        <span className="text-[11px] font-medium uppercase tracking-wider text-faint">Breadcrumb</span>
        <BreadcrumbMark link={link} />
      </div>
      <div className="text-foreground wrap-anywhere">
        <ClampedText value={`${words.subject}: ${words.outcome}.`} className="block" />
      </div>
      {words.notes.length > 0 && (
        <ul className="list-disc pl-4">
          {words.notes.map((n) => (
            <li key={n} className="wrap-anywhere">
              <InertText value={n} />
            </li>
          ))}
        </ul>
      )}
      <Link to={to} className="text-accent underline-offset-4 hover:underline">
        show this breadcrumb
      </Link>
    </div>
  );
}

/**
 * A cloud decoy's event, one fact a line (lib/cloud.ts): the secret's
 * verdict, the key, the body, and for a probe what the request claims.
 * Every value is text a request carried: shown inert.
 */
function CloudEventBlock({ words }: { words: CloudIncidentWords }) {
  return (
    <div className="mt-3 min-w-0 space-y-1 text-xs text-muted" data-testid="incident-cloud" onClick={(e) => e.stopPropagation()}>
      <span className="text-[11px] font-medium uppercase tracking-wider text-faint">Cloud event</span>
      <div className="text-foreground wrap-anywhere">
        <InertText value={words.label} />
      </div>
      <ul className="list-disc pl-4">
        {words.facts.map((f) => (
          <li key={f} className="wrap-anywhere">
            <InertText value={f} />
          </li>
        ))}
        <li className="wrap-anywhere">
          source <InertText value={words.sourceIp} className="font-mono" />
        </li>
      </ul>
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
  return <IncidentContents {...{ incident, canTriage, onSaved, detail, failed }} />;
}

function IncidentContents({ incident, canTriage, onSaved, detail, failed }: {
  incident: Incident;
  canTriage: boolean;
  onSaved: () => void;
  detail: Incident | null;
  failed: string | null;
}) {
  const link = incidentBreadcrumbOf(detail ?? incident);
  const cloud = cloudIncidentWords(incident);
  const techniques = techniquesOf((detail ?? incident).attack);
  return (
    <>
      <Investigation incident={detail ? { ...incident, alerts: detail.alerts } : incident}>
        {cloud !== null && <CloudEventBlock words={cloud} />}
        {link !== null && <BreadcrumbBlock link={link} />}
        {capturedEntries(incident).length > 0 && <CapturedBlock incident={incident} />}
        <ReporterLine incident={incident} detail={detail} />
        {techniques.length > 0 && (
          <div className="mt-3 space-y-1 text-xs" data-testid="incident-techniques">
            <div className="text-[11px] font-medium uppercase tracking-wider text-faint">ATT&amp;CK techniques</div>
            <TechniqueList techniques={techniques} />
          </div>
        )}
      </Investigation>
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

/** Which view the address asks for: `view=incidents`, or a link to one incident; the groups otherwise. */
function viewOf(params: URLSearchParams): "groups" | "incidents" {
  const v = params.get("view");
  if (v === "incidents" || v === "groups") return v;
  return params.get("expanded") !== null ? "incidents" : "groups";
}

export function IncidentsPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [view, setView] = useState<"groups" | "incidents">(() => viewOf(searchParams));
  // Deep-linkable filter state (dashboard widgets link here with params).
  const [severity, setSeverity] = useState(() => searchParams.get("severity") ?? "all");
  const [type, setType] = useState(() => searchParams.get("type") ?? "all");
  const [acked, setAcked] = useState(() => searchParams.get("acknowledged") ?? "all");
  const [sourceIp, setSourceIp] = useState(() => searchParams.get("source_ip") ?? "");
  const [search, setSearch] = useState(() => searchParams.get("q") ?? "");
  const [q, setQ] = useState(() => searchParams.get("q") ?? "");
  const [hideSuppressed, setHideSuppressed] = useState(() => searchParams.get("suppressed") === "exclude");

  // Debounce the free-text filter (server matches raw event JSON).
  useEffect(() => {
    const t = setTimeout(() => setQ(search.trim()), 300);
    return () => clearTimeout(t);
  }, [search]);

  // Mirror the filters into the URL. They were read at mount but never
  // written back, so copying the address bar after changing a dropdown
  // reproduced the *old* filter set and a refresh silently reset the view.
  useEffect(() => {
    const next = new URLSearchParams(searchParams);
    const sync = (key: string, value: string, empty: string) => {
      if (value === empty) next.delete(key);
      else next.set(key, value);
    };
    sync("view", view, "groups");
    sync("severity", severity, "all");
    sync("type", type, "all");
    sync("acknowledged", acked, "all");
    sync("source_ip", sourceIp, "");
    sync("q", q, "");
    sync("suppressed", view === "groups" && hideSuppressed ? "exclude" : "", "");
    if (next.toString() !== searchParams.toString()) {
      setSearchParams(next, { replace: true });
    }
  }, [view, severity, type, acked, sourceIp, q, hideSuppressed, searchParams, setSearchParams]);

  const filters: IncidentFilters = { severity, type, acked, sourceIp, q };
  const { can } = useSession();
  const canTriage = can("incidents:triage");

  return (
    <section className="space-y-4">
      <PageHeader title="Incidents" description="Trigger events across tokens and sensors">
        <div className="flex rounded-md border border-border p-0.5" role="group" aria-label="Show incidents as">
          {(["groups", "incidents"] as const).map((v) => (
            <Button
              key={v}
              size="sm"
              variant={view === v ? "outline" : "ghost"}
              aria-pressed={view === v}
              onClick={() => setView(v)}
            >
              {v === "groups" ? "Groups" : "Single incidents"}
            </Button>
          ))}
        </div>
      </PageHeader>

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
          <SelectTrigger aria-label="Severity" className="w-36">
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
          <SelectTrigger aria-label="Token type" className="w-44">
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
          <SelectTrigger aria-label="Acknowledgement status" className="w-40">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all states</SelectItem>
            <SelectItem value="false">unacknowledged</SelectItem>
            <SelectItem value="true">acknowledged</SelectItem>
          </SelectContent>
        </Select>
        {view === "groups" && (
          <label className="flex items-center gap-2 text-xs text-muted">
            <Switch checked={hideSuppressed} onCheckedChange={setHideSuppressed} aria-label="hide suppressed" />
            hide suppressed
          </label>
        )}
      </div>

      {sourceIp && (
        <div className="flex items-center gap-2">
          <Badge variant="accent" className="max-w-96 gap-1.5">
            ip: <span className="truncate"><InertText value={sourceIp} /></span>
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

      {view === "groups" ? (
        <IncidentGroupsView filters={filters} hideSuppressed={hideSuppressed} canTriage={canTriage} Panel={IncidentPanel} />
      ) : (
        <SingleIncidents filters={filters} canTriage={canTriage} />
      )}
    </section>
  );
}

/** Incidents a page of the single view shows at first, and adds on "load more". */
const INCIDENT_PAGE = 100;

/**
 * The single view's incidents under `filters`, read a page at a time: the
 * first page when the filters change, the next on `loadMore` (by its
 * cursor; a search's page may hold fewer matches than asked, or none, and
 * load more then searches older incidents). Every 15 seconds, and on
 * `reload` (after an acknowledge or a note), the span shown is read again
 * from the start (refreshIncidentList): as many rows as are shown, at most
 * 500, so every row shown is read again within one refresh (one
 * acknowledged in another console is shown so); a longer list is cut back
 * to 500 with its cursor. A search list read in more than 5 requests
 * keeps what it found and its cursor: the refresh (its newest 5 steps) is
 * merged into it. A load more answer goes on from the list only
 * while the list still has the cursor it was sent from; a refresh answered
 * after a load more changed the list is read again over the longer list.
 * An answer for filters no longer shown is dropped, and so is a refresh
 * answered after a newer one was sent.
 */
function useIncidentPages(filters: IncidentListFilters) {
  const key = JSON.stringify(filters);
  const [list, setList] = useState<IncidentList | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  // Bumped by new filters: every answer sent before is dropped.
  const filterGen = useRef(0);
  // Bumped by each refresh or reload: an older one's answer is dropped.
  const headGen = useRef(0);
  // Bumped by each load more answered: a refresh sent before it reads again.
  const moreGen = useRef(0);
  const listRef = useRef<IncidentList | null>(null);
  listRef.current = list;
  const filtersRef = useRef(filters);
  filtersRef.current = filters;

  const fail = (err: unknown) => {
    if (!(err instanceof UnauthorizedError)) setError(errorText(err));
  };

  /** Reads the list again from its start: the first page, or the span shown. */
  const readHead = useCallback(async (): Promise<void> => {
    const gen = filterGen.current;
    const mine = ++headGen.current;
    const more = moreGen.current;
    try {
      const next = await refreshIncidentList(api.listIncidentsPage, filtersRef.current, listRef.current, INCIDENT_PAGE);
      if (gen !== filterGen.current || mine !== headGen.current) return;
      // A load more landed meanwhile: this answer is for the shorter list.
      if (more !== moreGen.current) return void readHead();
      setList(next);
      setError(null);
    } catch (err) {
      if (gen === filterGen.current && mine === headGen.current) fail(err);
    }
  }, []);

  const reload = useCallback(() => readHead(), [readHead]);

  async function loadMore() {
    const cursor = list?.nextCursor ?? null;
    if (cursor === null || loadingMore) return;
    const gen = filterGen.current;
    setLoadingMore(true);
    try {
      const page = await api.listIncidentsPage(incidentPageQuery(filters, INCIDENT_PAGE, cursor));
      if (gen !== filterGen.current) return;
      moreGen.current++;
      setList((now) => (now === null ? now : appendIncidentPage(now, page, cursor, INCIDENT_PAGE)));
      setError(null);
    } catch (err) {
      if (gen === filterGen.current) fail(err);
    } finally {
      if (gen === filterGen.current) setLoadingMore(false);
    }
  }

  // New filters: from the first page again.
  useEffect(() => {
    filterGen.current++;
    listRef.current = null;
    setList(null);
    setLoadingMore(false);
    // Every 15 s, paused while the tab is hidden.
    return startPolling(() => void readHead(), 15_000, { immediate: true });
  }, [key, readHead]);

  const incidents = list?.incidents ?? null;
  const nextCursor = list?.nextCursor ?? null;
  const searchStopped = list?.searchStopped ?? false;
  return { incidents, nextCursor, searchStopped, error, loading: incidents === null && error === null, loadingMore, reload, loadMore };
}

// An email can be opened long after its incident has left the first page.
// Keep it separate from the filtered list and its bulk acknowledgement selection.
function LinkedIncident({ id, canTriage, close }: { id: string; canTriage: boolean; close: () => void }) {
  const { detail, failed } = useIncidentDetail(id);
  const [acked, setAcked] = useState(false);
  return (
    <Card className="min-w-0 p-4" data-testid="linked-incident">
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-medium wrap-anywhere">Linked incident · {id}</h2>
        <Button variant="outline" size="sm" onClick={close}>Close</Button>
      </div>
      {detail ? (
        <>
          <div className="my-3">
            {canTriage && !acked && !detail.acknowledged && (
              <Button variant="outline" className="min-h-11" onClick={() => void api.ackIncident(id)
                .then(() => setAcked(true)).catch((err: unknown) => toast.error(errorText(err)))}>
                Acknowledge incident
              </Button>
            )}
          </div>
          <IncidentContents incident={acked ? { ...detail, acknowledged: true } : detail} detail={detail} failed={failed} canTriage={canTriage} onSaved={close} />
        </>
      ) : <p className="text-sm text-muted">{failed ?? "Loading incident…"}</p>}
    </Card>
  );
}

/** The single-incidents view: every incident under the filters, newest first. */
function SingleIncidents({ filters, canTriage }: { filters: IncidentFilters; canTriage: boolean }) {
  const [searchParams] = useSearchParams();
  const { severity, type, acked, sourceIp, q } = filters;

  // A page at a time by the list's cursor: every older incident can be
  // reached with "load more", none is silently left out.
  const { incidents, nextCursor, searchStopped, error, loading, loadingMore, reload, loadMore } = useIncidentPages({ severity, type, acked, sourceIp, q });

  const list = useMemo(() => incidents ?? [], [incidents]);
  const [expanded, setExpanded] = useState<string | null>(
    () => searchParams.get("expanded"),
  );
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());

  // Bring an email or related-incident link into view once, without
  // interrupting the operator when the list refreshes.
  const target = useRef<HTMLDivElement>(null);
  const pendingLink = useRef(searchParams.get("expanded"));
  useEffect(() => {
    if (loading || !expanded || expanded !== pendingLink.current || !target.current) return;
    pendingLink.current = null;
    target.current.scrollIntoView({ block: "start" });
  }, [expanded, loading, list]);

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
      toast.error(errorText(err));
    }
  }

  return (
    <div className="space-y-4" data-testid="single-incidents">
      {error && <p className="text-sm text-danger">{error}</p>}
      {expanded && expanded === searchParams.get("expanded") && incidentIdSchema.safeParse(expanded).success &&
        !loading && !list.some(i => i.id === expanded) && (
          <div ref={target} className="scroll-mt-16">
            <LinkedIncident key={expanded} id={expanded} canTriage={canTriage} close={() => setExpanded(null)} />
          </div>
        )}
      {canTriage && selected.size > 0 && (
        <div>
          <Button onClick={() => void bulkAck()}>
            <CheckCheck className="h-4 w-4" />
            ack {selected.size} selected
          </Button>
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

      {list.length === 0 && !loading && nextCursor === null && (
        <p className="text-sm text-faint">No incidents match the current filters.</p>
      )}
      {list.length === 0 && loading && (
        <p className="text-sm text-faint">Loading incidents…</p>
      )}
      {nextCursor !== null && searchStopped && (
        // A search reads a bounded number of incidents a request: it stopped
        // there, and goes on into older incidents when asked.
        <div className="flex items-center gap-3 pt-1 text-xs text-faint">
          <span>
            {list.length === 0 ? "no match among the newest incidents searched so far" : `${list.length} found among the newest incidents searched so far`}
          </span>
          <Button variant="outline" size="sm" disabled={loadingMore} onClick={() => void loadMore()}>
            {loadingMore ? "searching older incidents…" : "search older incidents"}
          </Button>
        </div>
      )}
      {nextCursor !== null && !searchStopped && list.length > 0 && (
        <div className="flex items-center gap-3 pt-1 text-xs text-faint">
          <span>showing the {list.length} most recent</span>
          <Button variant="outline" size="sm" disabled={loadingMore} onClick={() => void loadMore()}>
            load more
          </Button>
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
              "grid min-w-0 grid-cols-1 items-start gap-3 p-4 lg:grid-cols-[minmax(0,1fr)_auto]",
              i.acknowledged && "border-dashed",
            )}
          >
            <div ref={isOpen ? target : undefined} className="flex min-w-0 flex-1 scroll-mt-16 items-start gap-3">
              {canTriage && !i.acknowledged && (
                <input
                  type="checkbox"
                  aria-label={`Select incident ${i.id}`}
                  className="mt-1 h-3.5 w-3.5 shrink-0 accent-accent"
                  checked={selected.has(i.id)}
                  onChange={() => toggleOne(i.id)}
                />
              )}
              <div className="min-w-0 flex-1 cursor-pointer rounded-sm" role="button" tabIndex={0} aria-expanded={isOpen}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    setExpanded(isOpen ? null : i.id);
                  }
                }} onClick={() => setExpanded(isOpen ? null : i.id)}>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <SeverityBadge severity={i.severity} />
                  <Badge variant="outline">{i.tokenType ?? "token"}</Badge>
                  <span className="font-mono text-xs text-faint">{i.tokenId}</span>
                  {(() => {
                    const link = incidentBreadcrumbOf(i);
                    return link !== null ? <BreadcrumbMark link={link} /> : null;
                  })()}
                  {i.suppression && <SuppressedBadge reason={i.suppression.reason} />}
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
              </div>
            </div>
            <div className="flex min-w-0 flex-wrap items-center gap-3 text-xs text-muted lg:max-w-md lg:justify-end">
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
              {(() => {
                const labels = sourceLabelText(i.sourceLabels);
                if (labels === null) return null;
                const seen = sourceLabelAgentLines(i.sourceLabels);
                return (
                  <span
                    className="inline-block max-w-56 truncate align-bottom text-faint"
                    title={seen.length > 0 ? inertString(seen.join("\n")) : undefined}
                    data-testid="source-label"
                  >
                    <InertText value={labels} />
                  </span>
                );
              })()}
              <span>{new Date(i.seenAt).toLocaleString()}</span>
              {!i.acknowledged && (
                <Can permission="incidents:triage">
                  <Button
                    variant="outline"
                    size="sm"
                    className="min-h-11 min-w-11"
                    onClick={() =>
                      void api
                        .ackIncident(i.id)
                        .then(() => void reload())
                        .catch((err: unknown) =>
                          toast.error(errorText(err)),
                        )
                    }
                  >
                    ack
                  </Button>
                </Can>
              )}
            </div>
            {isOpen && (
              <div className="min-w-0 border-t border-border pt-4 lg:col-span-2">
                <IncidentPanel key={i.id} incident={i} canTriage={canTriage} onSaved={() => void reload()} />
              </div>
            )}
          </Card>
        );
      })}
    </div>
  );
}
