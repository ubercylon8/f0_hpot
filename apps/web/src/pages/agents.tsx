import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { DownloadCloud, Hammer, KeyRound, Plus, RefreshCw, RotateCcw, ShieldCheck, Terminal, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import {
  api,
  ApiError,
  downloadFile,
  errorText,
  StepUpRequiredError,
  type AgentGroup,
  type AgentRow,
  type Capabilities,
  type CodeSignCertRow,
  type DeploymentRow,
  type EnrollApproval,
  type EnrollmentTokenRow,
  type ReleaseKeyRow,
  type SensorRow,
  type TokenListQueryInput,
} from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { ENROLL_FILE_PATH, enrollFileProblem, enrollFileText, enrollServerProblem, packageCommands } from "@/lib/enroll";
import { useTokenPicker } from "@/lib/token-picker";
import {
  approvalLabel,
  bootstrapApprovalText,
  editorCurrent,
  enrolledWithLabel,
  orphanWarning,
  rejectOrphanWarning,
  type LiveCounts,
} from "@/lib/fleet";
import { Switch } from "@/components/ui/switch";
import { Can, useSession } from "@/lib/session";
import { InertText, inertString } from "@/lib/inert-text";
import { clockTime, localDateTime, timeAgo } from "@/lib/time";
import { PageHeader } from "@/components/layout/PageHeader";
import { CopyButton } from "@/components/CopyButton";
import { ConfirmButton } from "@/components/ConfirmButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Separator } from "@/components/ui/separator";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";
import {
  DEPLOY_TARGET_DIR_MAX,
  HOST_WRITE_MAX_ENTRIES,
  FINAL_BREADCRUMB_STATES,
  breadcrumbStateSchema,
  hostPlatformOf,
  isDirectoryTokenType,
  type BreadcrumbState,
  type HostPathRefusal,
} from "@f0/deception-shared";
import {
  CREATE_ONLY_HINT,
  HOST_PATH_REFUSAL_WORDS,
  hostWriteRefusalWords,
  NO_HOST_WRITE_RECORD,
  PLATFORM_UNKNOWN,
  deployDirIssue,
  exampleDirectory,
  writeRefusalIn,
} from "@/lib/host-writes";
import { ClampedText } from "@/components/ClampedText";
import { useStepUp } from "@/components/StepUpDialog";
import { withStepUp } from "@/lib/step-up";
import { AD_NOT_DEPLOYED } from "@/lib/directory";
import { CLOUD_REFUSAL_WORDS, cloudProviderOf, cloudRefusalWords } from "@/lib/cloud";
import { BreadcrumbsSection } from "./agents/breadcrumbs-section.js";
import { SensorEditor, groupHref } from "./agents/sensor-editor.js";
import { AgentGroupControl, GroupsTab } from "./agents/groups.js";
import { sensorSummary } from "./agents/sensor-form.js";

/** Checkbox selection state shared by the four removable lists on this page. */
function useSelection() {
  const [sel, setSel] = useState<ReadonlySet<string>>(new Set());
  const [confirm, setConfirm] = useState(false);
  const toggle = (id: string) => {
    const next = new Set(sel);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setSel(next);
    setConfirm(false);
  };
  const toggleAll = (ids: string[]) => {
    setSel((cur) =>
      ids.length > 0 && ids.every((i) => cur.has(i)) ? new Set() : new Set(ids),
    );
    setConfirm(false);
  };
  const clear = () => {
    setSel(new Set());
    setConfirm(false);
  };
  return { sel, confirm, setConfirm, toggle, toggleAll, clear };
}

function SelectionBar({
  count,
  label,
  confirm,
  setConfirm,
  onDelete,
  onClear,
  busy,
  twoStep = true,
  warning,
}: {
  count: number;
  label: string;
  confirm: boolean;
  setConfirm: (v: boolean) => void;
  onDelete: () => void;
  onClear: () => void;
  busy: boolean;
  twoStep?: boolean;
  /** Said while the confirmation is shown. */
  warning?: string;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-raised px-3 py-2 text-xs">
      {confirm && warning !== undefined && (
        <p role="status" className="w-full text-warning" data-testid="retire-agents-warning">
          {warning}
        </p>
      )}
      <span className="font-medium">{count} selected</span>
      {confirm || !twoStep ? (
        <Button variant={twoStep ? "destructive" : "outline"} size="sm" disabled={busy} onClick={onDelete}>
          <Trash2 className="h-3.5 w-3.5" />
          {busy ? "deleting…" : twoStep ? `confirm ${label}` : label}
        </Button>
      ) : null}
      {confirm && (
        <Button variant="ghost" size="sm" onClick={() => setConfirm(false)}>
          cancel
        </Button>
      )}
      {!confirm && twoStep && (
        <Button
          variant="ghost"
          size="sm"
          className="text-danger hover:text-danger"
          onClick={() => setConfirm(true)}
        >
          <Trash2 className="h-3.5 w-3.5" />
          {label}…
        </Button>
      )}
      <Button variant="ghost" size="sm" className="ml-auto" onClick={onClear}>
        clear
      </Button>
    </div>
  );
}

/** The states whose file is (or may still be) on the host, with an agent asked to keep or remove it. */
const LIVE_BREADCRUMB_STATES = breadcrumbStateSchema.options.filter(
  (s) => !(FINAL_BREADCRUMB_STATES as readonly BreadcrumbState[]).includes(s),
);

/**
 * The most per-agent reads one count makes, and how many run at once: the
 * console shares the API's per-address request budget with everything else
 * it reads.
 */
const COUNT_READS_MAX = 20;
const COUNT_READS_AT_ONCE = 5;

/**
 * How many breadcrumbs that are not final each of `agentIds` planted, and
 * whether a count is only a lower bound (`cut`). Null when it could not be
 * read.
 *
 * One fleet-wide read of the live states first: when it holds all of them
 * (its x-total-count is no more than its rows) the counts are exact from it
 * alone. Otherwise each agent's own x-total-count, with the same state
 * filter, is exact: one read per agent, at most COUNT_READS_MAX; agents past
 * that keep what the fleet-wide read found, a lower bound.
 */
async function liveBreadcrumbCounts(agentIds: readonly string[]): Promise<LiveCounts> {
  try {
    const counts = new Map<string, number>();
    let fleetRows: readonly { agentId: string }[] = [];
    if (agentIds.length > 1) {
      const { rows, total } = await api.listBreadcrumbs({ states: LIVE_BREADCRUMB_STATES });
      fleetRows = rows;
      if (total !== null && total <= rows.length) {
        for (const r of rows) if (agentIds.includes(r.agentId)) counts.set(r.agentId, (counts.get(r.agentId) ?? 0) + 1);
        return { counts, cut: false };
      }
    }
    const exact = agentIds.slice(0, COUNT_READS_MAX);
    let cut = false;
    for (let i = 0; i < exact.length; i += COUNT_READS_AT_ONCE) {
      const batch = exact.slice(i, i + COUNT_READS_AT_ONCE);
      const answers = await Promise.all(
        batch.map((agent) => api.listBreadcrumbs({ agent, states: LIVE_BREADCRUMB_STATES })),
      );
      answers.forEach(({ rows, total }, j) => {
        const agent = batch[j];
        if (agent === undefined) return;
        // Without the header, the rows are all that is known.
        if (total === null) cut = true;
        const n = total ?? rows.length;
        if (n > 0) counts.set(agent, n);
      });
    }
    const rest = new Set(agentIds.slice(COUNT_READS_MAX));
    if (rest.size > 0) {
      cut = true;
      for (const r of fleetRows) if (rest.has(r.agentId)) counts.set(r.agentId, (counts.get(r.agentId) ?? 0) + 1);
    }
    return { counts, cut };
  } catch {
    return null;
  }
}

/**
 * The toast for a retired agent: how many of its breadcrumbs it left on its
 * host (orphaned), when any.
 */
function retiredWords(orphaned: number | null): string {
  if (orphaned === null || orphaned === 0) return "agent retired";
  return `agent retired; ${orphaned} breadcrumb file${orphaned === 1 ? "" : "s"} left on its host: see Breadcrumbs`;
}

/** Delete a list of ids with per-item delete calls; report the tally. */
async function deleteMany(
  ids: string[],
  del: (id: string) => Promise<unknown>,
): Promise<{ ok: number; failed: number }> {
  const results = await Promise.allSettled(ids.map((id) => del(id)));
  return {
    ok: results.filter((r) => r.status === "fulfilled").length,
    failed: results.filter((r) => r.status === "rejected").length,
  };
}

function OnlineDot({ agent }: { agent: AgentRow }) {
  // The API derives `status` from lastSeenAt on every read (agent-status.ts),
  // so trust it rather than re-deriving liveness against a second threshold.
  const online = agent.status === "online";
  return (
    <span className={cn("flex items-center gap-1.5 text-xs", online ? "text-accent" : "text-danger")}>
      <span className={cn("inline-block h-1.5 w-1.5 rounded-full", online ? "bg-accent" : "bg-danger")} />
      {online ? "online" : "offline"}
    </span>
  );
}

/**
 * How far a sensor's report may trail its agent's last heartbeat before it
 * is marked old. Every heartbeat carries the state of each running sensor,
 * and the API writes `stateAt` and `lastSeenAt` from one clock in one
 * transaction, so a sensor the agent still reports trails by nothing. A gap
 * means heartbeats came without it: the agent no longer runs it, or it is
 * past the 64 states one heartbeat takes. Five minutes is five heartbeats at
 * the default interval (60 s; the console is not told the configured one),
 * and leaves room for an enrollment, which also sets lastSeenAt, before
 * the first heartbeat after it.
 */
const OLD_REPORT_MS = 5 * 60_000;

/** Whether the sensor's report trails the agent's last heartbeat by more than OLD_REPORT_MS. */
function reportIsOld(sensor: SensorRow, lastSeenAt: string | null): boolean {
  if (!sensor.stateAt || !lastSeenAt) return false;
  return Date.parse(lastSeenAt) - Date.parse(sensor.stateAt) > OLD_REPORT_MS;
}

const OLD_REPORT_NOTE =
  "older than the agent's last heartbeat by more than five minutes: the agent has stopped reporting this sensor";

/**
 * When the state was reported. In the table: the relative time, a focusable
 * control whose name and tooltip carry the exact time. In the drawer: both
 * as text.
 */
function ReportTime({ stateAt, old, full }: { stateAt: string; old: boolean; full: boolean }) {
  const exact = localDateTime(stateAt);
  if (full) {
    return (
      <span className={old ? "text-[11px] text-warning" : "text-[11px] text-faint"}>
        reported {timeAgo(stateAt)} ({exact}){old ? `, ${OLD_REPORT_NOTE}` : ""}
      </span>
    );
  }
  return (
    <>
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            aria-label={`reported ${timeAgo(stateAt)} (${exact})${old ? `, ${OLD_REPORT_NOTE}` : ""}`}
            className="cursor-help rounded-sm text-[11px] text-faint underline decoration-dotted underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
          >
            {timeAgo(stateAt)}
          </button>
        </TooltipTrigger>
        <TooltipContent>
          reported {exact}
          {old ? `, ${OLD_REPORT_NOTE}` : ""}
        </TooltipContent>
      </Tooltip>
      {old && (
        <Badge variant="medium" className="text-[10px]" aria-hidden>
          old
        </Badge>
      )}
    </>
  );
}

/**
 * A sensor's state as its agent last reported it: "running", "failed" or
 * "unknown" (explained in a tooltip), when it was reported (marked old when
 * it trails the agent's last heartbeat, see OLD_REPORT_MS), its panic count
 * when above zero, and a failure's text (the agent's words, shown inert).
 * In the table (`full` false) the failure text is cut to three lines; the
 * drawer (`full`) shows all of it.
 */
function SensorStateLine({
  sensor,
  lastSeenAt,
  full = false,
}: {
  sensor: SensorRow;
  lastSeenAt: string | null;
  full?: boolean;
}) {
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-xs">
      {sensor.state === "running" && <span className="text-accent">running</span>}
      {sensor.state === "failed" && <span className="text-danger">failed</span>}
      {sensor.state === "unknown" && (
        <Tooltip>
          <TooltipTrigger asChild>
            <span tabIndex={0} className="cursor-help text-faint underline decoration-dotted underline-offset-2">
              unknown
            </span>
          </TooltipTrigger>
          <TooltipContent>
            The agent has not reported this sensor&apos;s state yet, or the sensors were just saved: it reports
            on its next heartbeat.
          </TooltipContent>
        </Tooltip>
      )}
      {sensor.stateAt && <ReportTime stateAt={sensor.stateAt} old={reportIsOld(sensor, lastSeenAt)} full={full} />}
      {sensor.panics > 0 && (
        <span className="text-warning">
          {sensor.panics} panic{sensor.panics === 1 ? "" : "s"}
        </span>
      )}
      {sensor.state === "failed" && sensor.stateError && (
        <span
          className={
            full
              ? "min-w-0 basis-full text-danger/80 wrap-anywhere"
              : "line-clamp-3 min-w-0 basis-full text-danger/80 wrap-anywhere"
          }
        >
          <InertText value={sensor.stateError} />
        </span>
      )}
    </span>
  );
}

/** Whether the agent's re-enrollment window is open now. */
function reenrollOpen(agent: AgentRow): agent is AgentRow & { reenrollUntil: string } {
  return agent.reenrollUntil !== null && Date.parse(agent.reenrollUntil) > Date.now();
}

/**
 * "Allow re-enrollment": one enrollment under this agent's hostname, within
 * the hour, replaces its key. The API's refusal to a host that enrolls
 * again names this control, so its label stays exactly that.
 */
function ReenrollSection({ agent, onChanged }: { agent: AgentRow; onChanged: () => void }) {
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  // A refusal to show in the confirmation (breadcrumbs_delivered), in the API's words.
  const [refusal, setRefusal] = useState<string | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  // A session that last confirmed its key over 5 minutes ago is asked for
  // it: the window lets the next enrollment take this agent's breadcrumbs.
  const stepUp = useStepUp("reenroll");

  useEffect(() => {
    setConfirming(false);
    setRefusal(null);
  }, [agent.id]);

  // Opening puts focus on cancel, the choice that changes nothing; closing
  // by cancel or by success gives it back to the trigger.
  useEffect(() => {
    if (confirming) cancel.current?.focus();
    else if (returnFocus.current) {
      returnFocus.current = false;
      trigger.current?.focus();
    }
  }, [confirming]);

  function close() {
    returnFocus.current = true;
    setConfirming(false);
    setRefusal(null);
  }

  async function allow() {
    setBusy(true);
    try {
      await withStepUp(() => api.allowReenroll(agent.id), stepUp.ask);
      toast.success("re-enrollment allowed for one hour");
      close();
      onChanged();
    } catch (err) {
      if (err instanceof StepUpRequiredError) {
        setRefusal("Not allowed: your access key was not confirmed.");
      } else if (err instanceof ApiError && err.code === "breadcrumbs_delivered") {
        // The agent's heartbeat delivers breadcrumb files, which hold their
        // passwords: opening the window needs credentials:reveal too.
        setRefusal(`Not allowed: ${err.detail}.`);
      } else if (err instanceof ApiError && err.status === 404) {
        // Retired from another session meanwhile: the reload drops it.
        toast.error("This agent was retired meanwhile: there is nothing to re-enroll.");
        setConfirming(false);
        onChanged();
      } else {
        toast.error(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Re-enrollment</h3>
      {stepUp.dialog}
      {reenrollOpen(agent) && (
        <p className="text-xs text-warning wrap-anywhere" title={localDateTime(agent.reenrollUntil)}>
          Open until {clockTime(agent.reenrollUntil)}: the next enrollment from a host named{" "}
          <InertText value={agent.hostname} className="font-mono" /> replaces this agent&apos;s key.
        </p>
      )}
      {confirming ? (
        <div
          role="group"
          aria-label="Confirm allow re-enrollment"
          className="space-y-2 rounded-md border border-warning/30 bg-warning-dim p-3 text-xs"
        >
          <p className="text-foreground wrap-anywhere">
            Allow one enrollment from a host named <InertText value={agent.hostname} className="font-mono" /> within
            one hour. It replaces this agent&apos;s key: the agent keeps its id, sensors and history, and the key it
            has now stops working.
          </p>
          <p className="text-muted">
            Use it when this host was rebuilt or its agent reinstalled, and its enrollment is refused because the
            name is already enrolled.
          </p>
          <p className="text-warning">
            Do not use it for an enrollment request you did not expect: whoever enrolls under this name within the
            hour takes this agent over.
          </p>
          {refusal !== null && (
            <p role="alert" className="text-danger wrap-anywhere">
              <InertText value={refusal} />
            </p>
          )}
          <div className="flex gap-2">
            <Button size="sm" disabled={busy} onClick={() => void allow()}>
              {busy ? "allowing…" : "confirm allow re-enrollment"}
            </Button>
            <Button ref={cancel} variant="outline" size="sm" onClick={close}>
              cancel
            </Button>
          </div>
        </div>
      ) : (
        <Button ref={trigger} variant="outline" size="sm" onClick={() => setConfirming(true)}>
          <RotateCcw className="h-3.5 w-3.5" />
          Allow re-enrollment
        </Button>
      )}
    </div>
  );
}

const AGENT_OS_OPTIONS = [
  { id: "linux-amd64", label: "Linux · amd64", binary: "f0-deception-agent-linux-amd64", kind: "shell", note: "installs as a systemd service" },
  { id: "linux-arm64", label: "Linux · arm64", binary: "f0-deception-agent-linux-arm64", kind: "shell", note: "installs as a systemd service" },
  { id: "darwin-amd64", label: "macOS · Intel", binary: "f0-deception-agent-darwin-amd64", kind: "shell", note: "installs as a launchd agent" },
  { id: "darwin-arm64", label: "macOS · Apple Silicon", binary: "f0-deception-agent-darwin-arm64", kind: "shell", note: "installs as a launchd agent" },
  {
    id: "windows-amd64",
    label: "Windows · amd64",
    binary: "f0-deception-agent-windows-amd64.exe",
    kind: "powershell",
    note: "installs as a Windows service — run the one-liner from an elevated PowerShell",
  },
] as const;

type InstallMethod = "oneliner" | "package";

/** The Add agent dialog's two ways to install: the one-liner, or a package. */
function InstallMethodTabs({ method, onChange }: { method: InstallMethod; onChange: (m: InstallMethod) => void }) {
  const tabs: readonly { id: InstallMethod; label: string }[] = [
    { id: "oneliner", label: "One-liner" },
    { id: "package", label: "Package" },
  ];
  return (
    <div role="tablist" aria-label="Install with" className="flex gap-1 border-b border-border">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          id={`install-tab-${t.id}`}
          aria-selected={method === t.id}
          aria-controls={`install-tabpanel-${t.id}`}
          tabIndex={method === t.id ? 0 : -1}
          onClick={() => onChange(t.id)}
          onKeyDown={(e) => {
            if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
            const next = method === "oneliner" ? "package" : "oneliner";
            onChange(next);
            document.getElementById(`install-tab-${next}`)?.focus();
          }}
          className={cn(
            "-mb-px cursor-pointer border-b-2 px-3 py-1.5 text-sm transition-colors focus-visible:outline-2 focus-visible:outline-accent",
            method === t.id ? "border-accent text-foreground" : "border-transparent text-muted hover:text-foreground",
          )}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}

/** A command or file to copy, as the one-liner is shown. */
function CopyBlock({ value, label }: { value: string; label: string }) {
  return (
    <div className="flex items-start gap-2 rounded-md border border-border bg-background p-3">
      <pre className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-xs text-accent">{value}</pre>
      <CopyButton value={value} label={label} />
    </div>
  );
}

/**
 * The Package tab: the enrol file with this console's address and the
 * token, and the commands that install the package. No package carries a
 * token or an address: it enrols from the file (docs/AGENT-GUIDE.md,
 * "Installing from a package").
 */
function PackageInstall({ osId, server, token }: { osId: string; server: string; token: string }) {
  const commands = packageCommands(osId, server);
  if (commands.kind === "none") {
    return <p className="text-sm text-muted">There is no package for macOS: use the one-liner.</p>;
  }
  const problem = enrollFileProblem(server, token);
  if (problem) return <p className="text-sm text-warning">{problem}</p>;
  return (
    <div className="space-y-2">
      <p className="text-xs text-muted">
        enroll.env{commands.kind === "linux" ? <> · <span className="font-mono">{ENROLL_FILE_PATH}</span></> : null}
      </p>
      <CopyBlock value={enrollFileText(server, token)} label="copy enroll.env" />
      {commands.kind === "linux" ? (
        <>
          <p className="text-xs text-faint">
            Write it as {ENROLL_FILE_PATH}, owned by root, mode 0600, before you install the package: the agent
            refuses one that gives group or others any permission. The package enrolls with it and removes it once the enrollment
            succeeds; after a failure it is kept for a retry and the service stays off.
          </p>
          <p className="text-xs text-muted">Debian, Ubuntu</p>
          <CopyBlock value={commands.deb} label="copy apt install" />
          <p className="text-xs text-muted">RHEL, Rocky, Fedora</p>
          <CopyBlock value={commands.rpm} label="copy dnf install" />
        </>
      ) : (
        <>
          <p className="text-xs text-faint">
            Write it where only administrators can read it: the agent does not check its permissions on Windows. Save
            it as ASCII or UTF-8 without a byte-order mark (<span className="font-mono">Set-Content -Encoding ascii</span>):
            Windows PowerShell's <span className="font-mono">&gt;</span> writes UTF-16, which the agent refuses, and
            msiexec does not show why. The MSI enrolls with it as SYSTEM and never deletes it, so this command, run
            from an elevated PowerShell, deletes it once msiexec succeeds (0, or 3010 or 1641 with a reboot); after a
            failure the install is rolled back and the file kept.
          </p>
          <CopyBlock value={commands.msi} label="copy msiexec" />
        </>
      )}
      <p className="text-xs text-faint">
        Each release publishes the packages beside the binaries; replace &lt;version&gt; with its version. An agent
        installed from a package never updates itself: upgrade it with the package manager.
      </p>
    </div>
  );
}

function AddAgentDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [bootstrap, setBootstrap] = useState<string | null>(null);
  // Whether the bootstrap token's agents wait for approval (F0_ENROLL_APPROVAL); null from an older API.
  const [bootstrapApproval, setBootstrapApproval] = useState<EnrollApproval | null>(null);
  const [managed, setManaged] = useState<EnrollmentTokenRow[]>([]);
  const [fresh, setFresh] = useState<{ id: string; token: string; label: string; approval: EnrollApproval } | null>(null);
  const [label, setLabel] = useState("");
  const [expires, setExpires] = useState("");
  // A new token holds the agents it enrolls for approval unless the operator chooses otherwise.
  const [approval, setApproval] = useState<EnrollApproval>("required");
  const [osId, setOsId] = useState<string>("linux-amd64");
  const [method, setMethod] = useState<InstallMethod>("oneliner");
  const [busy, setBusy] = useState(false);
  // The token whose approval is being switched.
  const [switching, setSwitching] = useState<string | null>(null);

  const reload = () => {
    api
      .getAgentBootstrap()
      .then((b) => {
        setBootstrap(b.enrollmentToken);
        setBootstrapApproval(b.approval ?? null);
      })
      .catch(() => {});
    api.listEnrollmentTokens().then(setManaged).catch(() => setManaged([]));
  };

  async function switchApproval(t: EnrollmentTokenRow, next: EnrollApproval) {
    setSwitching(t.id);
    try {
      await api.setEnrollmentTokenApproval(t.id, next);
      toast.success(
        next === "auto"
          ? `token "${inertString(t.label)}": agents it enrolls are approved automatically`
          : `token "${inertString(t.label)}": agents it enrolls wait for approval`,
      );
      reload();
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setSwitching(null);
    }
  }
  useEffect(() => {
    if (open) {
      setFresh(null);
      // Each opening starts from the safe choice: a session that once chose
      // "Approve automatically" does not keep it for the next token.
      setApproval("required");
      reload();
    }
  }, [open]);

  // The one-liner uses the freshly created token if there is one (older
  // managed tokens are hash-only server-side, so they can't be embedded);
  // otherwise the env bootstrap token.
  const token = fresh?.token ?? bootstrap;
  const tokenNote = fresh
    ? `using new token "${inertString(fresh.label)}" (shown now — store it). ` +
      (fresh.approval === "auto"
        ? "Agents it enrolls are approved automatically."
        : "Agents it enrolls wait for approval on this page.")
    : bootstrap
      ? `using the F0_ENROLLMENT_TOKEN bootstrap value.${bootstrapApproval !== null ? ` ${bootstrapApprovalText(bootstrapApproval)}` : ""}`
      : null;

  const origin = window.location.origin;
  const osOption = AGENT_OS_OPTIONS.find((o) => o.id === osId) ?? AGENT_OS_OPTIONS[0];
  const oneLiner = token
    ? osOption.kind === "powershell"
      ? `iwr -Uri ${origin}/api/v1/agent-releases/${osOption.binary} -Headers @{authorization='Bearer ${token}'} -OutFile ${osOption.binary}; ` +
        `.\\${osOption.binary} --server ${origin} --enroll ${token} --install`
      : `curl -fLO -H 'authorization: Bearer ${token}' ${origin}/api/v1/agent-releases/${osOption.binary} && ` +
        `chmod +x ${osOption.binary} && ` +
        `sudo ./${osOption.binary} --server ${origin} --enroll ${token} --install`
    : null;
  const serverProblem = enrollServerProblem(origin);

  async function create() {
    if (!label.trim()) {
      toast.error("label is required");
      return;
    }
    setBusy(true);
    try {
      // Number("abc") is NaN, which is falsy — the field used to be dropped
      // silently and a NON-EXPIRING token was created instead.
      let hours: number | undefined;
      if (expires.trim()) {
        const n = Number(expires.trim());
        if (!Number.isInteger(n) || n < 1 || n > 8760) {
          toast.error("expiry must be a whole number of hours between 1 and 8760");
          setBusy(false);
          return;
        }
        hours = n;
      }
      const created = await api.createEnrollmentToken(label.trim(), hours, approval);
      setFresh({ ...created, approval: created.approval ?? approval });
      setLabel("");
      setExpires("");
      toast.success(`enrollment token "${inertString(created.label)}" created`);
      reload();
    } catch (err) {
      // The API's own words (its detail), not the status-prefixed message.
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-accent" /> Add an agent
          </DialogTitle>
          <DialogDescription>
            Pick the target platform, then run this on the honeypot host with
            administrator or root privileges. The one-liner downloads the agent,
            enrolls it, and installs it as a service; a package (deb, rpm, MSI)
            enrolls from a file your tooling writes.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <span className="text-xs text-muted">Target OS</span>
              <Select value={osId} onValueChange={setOsId}>
                <SelectTrigger className="h-8 w-56">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {AGENT_OS_OPTIONS.map((o) => (
                    <SelectItem key={o.id} value={o.id}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <span className="text-xs text-faint">{osOption.note}</span>
            </div>
          </div>
          <InstallMethodTabs method={method} onChange={setMethod} />
          {serverProblem && <p className="text-xs text-warning">{serverProblem}</p>}
          {token && method === "package" ? (
            <div role="tabpanel" id="install-tabpanel-package" aria-labelledby="install-tab-package" className="space-y-1.5">
              <PackageInstall osId={osOption.id} server={origin} token={token} />
              <p className="text-xs text-faint">{tokenNote}</p>
            </div>
          ) : oneLiner ? (
            <div role="tabpanel" id="install-tabpanel-oneliner" aria-labelledby="install-tab-oneliner" className="space-y-1.5">
              <div className="flex items-start gap-2 rounded-md border border-border bg-background p-3">
                <code className="min-w-0 flex-1 break-all font-mono text-xs text-accent">
                  {oneLiner}
                </code>
                <CopyButton value={oneLiner} label="copy one-liner" />
              </div>
              <p className="text-xs text-faint">{tokenNote}</p>
            </div>
          ) : (
            <p className="text-sm text-warning">
              No enrollment token available — create one below (or set
              F0_ENROLLMENT_TOKEN on the API).
            </p>
          )}

          <div className="space-y-2 border-t border-border pt-3">
            <p className="text-[11px] font-medium uppercase tracking-wider text-faint">
              new enrollment token (per-install, revocable)
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                placeholder="label (e.g. dmz-host-01 install)"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                className="h-8 min-w-48 flex-1"
              />
              <Input
                placeholder="expires in hours (optional)"
                value={expires}
                onChange={(e) => setExpires(e.target.value)}
                className="h-8 w-44"
              />
              <Select value={approval} onValueChange={(v) => setApproval(v === "auto" ? "auto" : "required")}>
                <SelectTrigger className="h-8 w-52" aria-label="Approval">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="required">Hold for approval</SelectItem>
                  <SelectItem value="auto">Approve automatically</SelectItem>
                </SelectContent>
              </Select>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void create()}>
                <Plus className="h-3.5 w-3.5" />
                {busy ? "creating…" : "create token"}
              </Button>
            </div>
          </div>

          <div className="space-y-1.5 border-t border-border pt-3">
            <p className="text-[11px] font-medium uppercase tracking-wider text-faint">
              managed tokens
            </p>
            {managed.length === 0 && (
              <p className="text-xs text-faint">None yet — per-install tokens you create appear here.</p>
            )}
            {managed.map((t) => (
              <div key={t.id} className="flex items-center gap-3 text-xs">
                <Badge variant="outline">
                  <InertText value={t.label} />
                </Badge>
                <span className="text-muted">
                  {t.uses} use(s)
                  {t.lastUsedAt ? ` · last ${timeAgo(t.lastUsedAt)}` : ""}
                  {t.expiresAt ? ` · expires ${new Date(t.expiresAt).toLocaleDateString()}` : ""}
                </span>
                {t.approval !== undefined && (
                  <label className="ml-auto flex items-center gap-1.5 text-muted" data-testid="enrollment-token-approval">
                    <Switch
                      aria-label={`${inertString(t.label)}: approve automatically`}
                      checked={t.approval === "auto"}
                      disabled={switching === t.id}
                      onCheckedChange={(on) => void switchApproval(t, on ? "auto" : "required")}
                    />
                    {t.approval === "auto" ? "approves automatically" : "holds for approval"}
                  </label>
                )}
                <ConfirmButton
                  label="delete"
                  className={t.approval === undefined ? "ml-auto" : undefined}
                  onConfirm={() =>
                    void api
                      .deleteEnrollmentToken(t.id)
                      .then(() => {
                        toast.success(`token "${inertString(t.label)}" deleted`);
                        reload();
                      })
                      .catch((err: unknown) =>
                        toast.error(err instanceof Error ? err.message : String(err)),
                      )
                  }
                />
              </div>
            ))}
          </div>

          <p className="text-xs text-faint">
            The enrollment token authenticates the host once; the agent receives
            its own key at enrollment. A host that is already enrolled is refused
            until you choose Allow re-enrollment in its drawer. An agent enrolled
            with a token that holds for approval is listed under Waiting for
            approval and is given nothing (sensors, deployments, breadcrumbs)
            until it is approved.
          </p>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function SigningKeysCard() {
  const [keys, setKeys] = useState<ReleaseKeyRow[] | null>(null);
  const [label, setLabel] = useState("");
  const [signKey, setSignKey] = useState("");
  const [version, setVersion] = useState("");
  const [busy, setBusy] = useState(false);
  const sel = useSelection();
  const canWrite = useSession().can("releases:write");

  const reload = () => api.listReleaseKeys().then(setKeys).catch(() => setKeys([]));
  useEffect(() => {
    void reload();
  }, []);

  async function generate() {
    setBusy(true);
    try {
      const k = await api.createReleaseKey(label.trim() || "release");
      setLabel("");
      toast.success(`key ${k.id} generated`, {
        description: "Embed the public key in the agent build via -ldflags (copied to clipboard on click).",
      });
      await navigator.clipboard.writeText(k.publicKey).catch(() => {});
      void reload();
      setSignKey(k.id);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function sign() {
    setBusy(true);
    try {
      const r = await api.signReleases(signKey, version.trim() || undefined);
      toast.success(`signed manifest ${inertString(r.version)} covering ${r.files.length} file(s)`);
      setVersion("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-accent" /> Release signing keys
        </CardTitle>
        <CardDescription>
          Ed25519 keys stored server-side; the public half is embedded in the agent
          binary to verify self-updates.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {canWrite && sel.sel.size > 0 && (
          <SelectionBar
            count={sel.sel.size}
            label="delete keys"
            confirm={sel.confirm}
            setConfirm={sel.setConfirm}
            busy={busy}
            onClear={sel.clear}
            onDelete={() => {
              setBusy(true);
              void deleteMany([...sel.sel], (id) => api.deleteReleaseKey(id)).then((r) => {
                setBusy(false);
                if (r.failed > 0) toast.error(`${r.failed} key(s) failed to delete`);
                else toast.success(`${r.ok} key(s) deleted`);
                sel.clear();
                void reload();
              });
            }}
          />
        )}
        {canWrite && (
          <label className="flex items-center gap-2 text-[11px] text-faint">
            <input
              type="checkbox"
              className="h-3 w-3 accent-accent"
              checked={(keys ?? []).length > 0 && (keys ?? []).every((k) => sel.sel.has(k.id))}
              onChange={() => sel.toggleAll((keys ?? []).map((k) => k.id))}
            />
            select all
          </label>
        )}
        {(keys ?? []).map((k) => (
          <div key={k.id} className="flex items-center gap-3 text-xs">
            {canWrite && (
              <input
                type="checkbox"
                className="h-3 w-3 accent-accent"
                checked={sel.sel.has(k.id)}
                onChange={() => sel.toggle(k.id)}
              />
            )}
            <Badge variant="outline">
              <InertText value={k.label} />
            </Badge>
            <span className="font-mono text-faint">{k.id}</span>
            <span className="min-w-0 flex-1 truncate font-mono text-muted">{k.publicKey}</span>
            <CopyButton value={k.publicKey} label="copy embeddable public key" />
            <span className="shrink-0 text-faint">{new Date(k.createdAt).toLocaleDateString()}</span>
            <Can permission="releases:write">
              <ConfirmButton
                label="delete"
                title="delete key (deployed agents keep their embedded public key)"
                onConfirm={() =>
                  void api
                    .deleteReleaseKey(k.id)
                    .then(() => {
                      toast.success(`key "${inertString(k.label)}" deleted`);
                      void reload();
                    })
                    .catch((err: unknown) =>
                      toast.error(err instanceof Error ? err.message : String(err)),
                    )
                }
              />
            </Can>
          </div>
        ))}
        {(keys ?? []).length === 0 && (
          <p className="text-xs text-faint">
            {canWrite ? "No signing keys yet — generate one below." : "No signing keys yet."}
          </p>
        )}
        <Can permission="releases:write">
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <Input
              placeholder="key label (e.g. prod-2026)"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              className="h-8 w-52"
            />
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void generate()}>
              generate key
            </Button>
          </div>
          {(keys ?? []).length > 0 && (
            <div className="flex flex-wrap items-center gap-2 border-t border-border pt-3">
              <Select value={signKey} onValueChange={setSignKey}>
                <SelectTrigger className="h-8 w-52">
                  <SelectValue placeholder="sign with key…" />
                </SelectTrigger>
                <SelectContent>
                  {(keys ?? []).map((k) => (
                    <SelectItem key={k.id} value={k.id}>
                      <InertText value={k.label} /> ({k.id})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Input
                placeholder="version (default: dev-<date>)"
                value={version}
                onChange={(e) => setVersion(e.target.value)}
                className="h-8 w-52"
              />
              <Button size="sm" disabled={busy || !signKey} onClick={() => void sign()}>
                sign release dir
              </Button>
            </div>
          )}
        </Can>
      </CardContent>
    </Card>
  );
}

function ReleasesCard() {
  const [files, setFiles] = useState<{ filename: string; size: number; url: string }[]>([]);
  const [manifest, setManifest] = useState<string | null>(null);
  const [version, setVersion] = useState("v1.0.0");
  const [busy, setBusy] = useState(false);
  const sel = useSelection();
  const canWrite = useSession().can("releases:write");

  const [caps, setCaps] = useState<Capabilities | null>(null);

  const reload = () =>
    api
      .listReleases()
      .then((r) => {
        setFiles(r.files);
        setManifest(r.manifest);
      })
      .catch(() => {});
  useEffect(() => {
    void reload();
    // Host-dependent actions: an older API omits this, so treat it as
    // available rather than disabling a button that would have worked.
    api.getStatus().then((st) => setCaps(st.capabilities ?? null)).catch(() => {});
  }, []);

  const canBuild = caps?.buildReleases ?? true;
  const buildBlockedReason = caps?.reasons?.["buildReleases"];

  async function build() {
    if (!version.trim()) {
      toast.error("version is required");
      return;
    }
    setBusy(true);
    try {
      const r = await api.buildReleases(version.trim());
      toast.success(`built ${r.files.length} binaries at ${r.version} — manifest cleared, re-sign to publish`);
      void reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function deleteSelected() {
    setBusy(true);
    const r = await deleteMany([...sel.sel], (f) => api.deleteRelease(f));
    setBusy(false);
    if (r.failed > 0) toast.error(`${r.failed} file(s) failed to delete`);
    else toast.success(`${r.ok} file(s) deleted`);
    sel.clear();
    void reload();
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Release binaries</CardTitle>
        <CardDescription>
          Cross-compiled for 5 platforms, served from{" "}
          <code className="font-mono text-muted">F0_AGENT_RELEASE_DIR</code>
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-1.5">
        <Can permission="releases:write">
          <div className="flex flex-wrap items-center gap-2 pb-2">
            <Input
              placeholder="v1.0.0"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
              className="h-8 w-36 font-mono"
            />
            <Button
              size="sm"
              variant="outline"
              disabled={busy || !canBuild}
              title={canBuild ? undefined : buildBlockedReason}
              onClick={() => void build()}
            >
              <Hammer className="h-3.5 w-3.5" />
              {busy ? "building…" : "build binaries"}
            </Button>
            {busy && (
              <span className="text-xs text-faint">cross-compiling 5 platforms, ~1 min</span>
            )}
            {!canBuild && buildBlockedReason && (
              <span className="text-xs text-faint">unavailable — {buildBlockedReason}</span>
            )}
          </div>
        </Can>
        {canWrite && sel.sel.size > 0 && (
          <SelectionBar
            count={sel.sel.size}
            label="delete files"
            confirm={sel.confirm}
            setConfirm={sel.setConfirm}
            onDelete={() => void deleteSelected()}
            onClear={sel.clear}
            busy={busy}
            twoStep={false}
          />
        )}
        {files.length === 0 ? (
          <p className="text-xs text-faint">No release binaries found.</p>
        ) : (
          <>
            {canWrite && (
              <label className="flex items-center gap-2 text-[11px] text-faint">
                <input
                  type="checkbox"
                  className="h-3 w-3 accent-accent"
                  checked={files.every((f) => sel.sel.has(f.filename))}
                  onChange={() => sel.toggleAll(files.map((f) => f.filename))}
                />
                select all
              </label>
            )}
            {files.map((f) => (
              <div key={f.filename} className="flex items-center justify-between text-sm">
                <span className="flex items-center gap-2 font-mono text-xs">
                  {canWrite && (
                    <input
                      type="checkbox"
                      className="h-3 w-3 accent-accent"
                      checked={sel.sel.has(f.filename)}
                      onChange={() => sel.toggle(f.filename)}
                    />
                  )}
                  {f.filename}
                </span>
                <span className="flex items-center gap-2 text-xs text-muted">
                  {(f.size / 1e6).toFixed(1)} MB
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() =>
                      void downloadFile(f.url.replace(/^\/api\/v1/, ""), f.filename)
                        .then(() => toast.success(`downloaded ${f.filename}`))
                        .catch((err: unknown) =>
                          toast.error(err instanceof Error ? err.message : String(err)),
                        )
                    }
                  >
                    download
                  </Button>
                  <Can permission="releases:write">
                    <ConfirmButton
                      label="delete"
                      title={`delete ${f.filename}`}
                      onConfirm={() =>
                        void api
                          .deleteRelease(f.filename)
                          .then(() => {
                            toast.success(`deleted ${f.filename}`);
                            void reload();
                          })
                          .catch((err: unknown) =>
                            toast.error(err instanceof Error ? err.message : String(err)),
                          )
                      }
                    />
                  </Can>
                </span>
              </div>
            ))}
          </>
        )}
        {manifest && <p className="pt-1 text-xs text-accent">✓ signed release manifest present</p>}
      </CardContent>
    </Card>
  );
}

function CodeSigningCard() {
  const [certs, setCerts] = useState<CodeSignCertRow[] | null>(null);
  const [label, setLabel] = useState("");
  const [cn, setCn] = useState("f0_hpot Local Code Signing");
  const [genPass, setGenPass] = useState("");
  const [upLabel, setUpLabel] = useState("");
  const [upPass, setUpPass] = useState("");
  const [busy, setBusy] = useState(false);
  const sel = useSelection();
  const canWrite = useSession().can("releases:write");

  const [caps, setCaps] = useState<Capabilities | null>(null);
  // Two different tools: signing a binary needs osslsigncode, while
  // generating or importing a certificate only needs openssl. Gating both
  // on osslsigncode left "generate" enabled on a host without openssl,
  // where it failed with "spawn openssl ENOENT".
  const canSign = caps?.codeSigning ?? true;
  const signBlockedReason = caps?.reasons?.["codeSigning"];
  const canManageCerts = caps?.releaseSigning ?? true;
  const certBlockedReason = caps?.reasons?.["releaseSigning"];

  const reload = () => api.listCodeSignCerts().then(setCerts).catch(() => setCerts([]));
  useEffect(() => {
    api.getStatus().then((st) => setCaps(st.capabilities ?? null)).catch(() => {});
    void reload();
  }, []);

  async function run(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    try {
      await fn();
      toast.success(done);
      void reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  function upload(file: File) {
    if (!upLabel.trim() || !upPass) {
      toast.error("set a label and the .p12 passphrase before choosing the file");
      return;
    }
    void run(async () => {
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const r = new FileReader();
        r.onload = () => resolve(String(r.result));
        r.onerror = () => reject(new Error("read failed"));
        r.readAsDataURL(file);
      });
      const b64 = dataUrl.split(",")[1] ?? "";
      await api.uploadCodeSignCert(upLabel.trim(), b64, upPass);
      setUpLabel("");
      setUpPass("");
    }, `certificate "${inertString(upLabel.trim())}" stored`);
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-accent" /> Code signing (Authenticode)
        </CardTitle>
        <CardDescription>
          Sign the Windows agent binary with an org-trusted certificate so
          SmartScreen/ASR accept it. Distinct from the Ed25519 update-manifest
          keys above: those keep <em>updates</em> honest — this gets the binary{" "}
          <em>running</em> on org endpoints where the cert is deployed.
          {!canSign && signBlockedReason && (
            <span className="mt-1.5 block text-danger">
              Signing is unavailable here — {signBlockedReason}.
            </span>
          )}
          {!canManageCerts && certBlockedReason && (
            <span className="mt-1.5 block text-danger">
              Certificate generation and import are unavailable here — {certBlockedReason}.
            </span>
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {canWrite && sel.sel.size > 0 && (
          <SelectionBar
            count={sel.sel.size}
            label="delete certs"
            confirm={sel.confirm}
            setConfirm={sel.setConfirm}
            busy={busy}
            onClear={sel.clear}
            onDelete={() => {
              setBusy(true);
              void deleteMany([...sel.sel], (id) => api.deleteCodeSignCert(id)).then((r) => {
                setBusy(false);
                if (r.failed > 0) toast.error(`${r.failed} cert(s) failed to delete`);
                else toast.success(`${r.ok} cert(s) deleted`);
                sel.clear();
                void reload();
              });
            }}
          />
        )}
        {canWrite && (
          <label className="flex items-center gap-2 text-[11px] text-faint">
            <input
              type="checkbox"
              className="h-3 w-3 accent-accent"
              checked={(certs ?? []).length > 0 && (certs ?? []).every((c) => sel.sel.has(c.id))}
              onChange={() => sel.toggleAll((certs ?? []).map((c) => c.id))}
            />
            select all
          </label>
        )}
        {(certs ?? []).map((c) => (
          <div key={c.id} className="flex items-center gap-3 text-xs">
            {canWrite && (
              <input
                type="checkbox"
                className="h-3 w-3 accent-accent"
                checked={sel.sel.has(c.id)}
                onChange={() => sel.toggle(c.id)}
              />
            )}
            <Badge variant="outline">
              <InertText value={c.label} />
            </Badge>
            <span className="min-w-0 flex-1 truncate text-muted" title={inertString(c.subject)}>
              <InertText value={c.subject} />
            </span>
            <span className="shrink-0 text-faint">
              expires {new Date(c.notAfter).toLocaleDateString()}
            </span>
            <Can permission="releases:write">
              <Button
                size="sm"
                variant="outline"
                disabled={busy || !canSign}
                title={canSign ? undefined : signBlockedReason}
                onClick={() => {
                  setBusy(true);
                  void api
                    .codeSignRelease(c.id)
                    .then((r) =>
                      toast.success(
                        `signed ${r.signed.length} binary(ies) with ${inertString(c.label)}` +
                          (r.skipped.length ? ` — skipped: ${r.skipped.join(", ")}` : ""),
                      ),
                    )
                    .catch((err: unknown) =>
                      toast.error(err instanceof Error ? err.message : String(err)),
                    )
                    .finally(() => setBusy(false));
                }}
              >
                sign binaries
              </Button>
              <ConfirmButton
                label="delete"
                busy={busy}
                onConfirm={() => void run(() => api.deleteCodeSignCert(c.id), `cert "${inertString(c.label)}" deleted`)}
              />
            </Can>
          </div>
        ))}
        {(certs ?? []).length === 0 && (
          <p className="text-xs text-faint">
            {canWrite
              ? "No certificates yet — generate an org-local one below or upload an existing .p12."
              : "No certificates yet."}
          </p>
        )}
        <Can permission="releases:write">
          <div className="space-y-2 border-t border-border pt-3">
            <p className="text-[11px] font-medium uppercase tracking-wider text-faint">
              generate self-signed (org-local)
            </p>
            <div className="flex flex-wrap gap-2">
              <Input placeholder="label" value={label} onChange={(e) => setLabel(e.target.value)} className="h-8 w-36" />
              <Input placeholder="common name (CN)" value={cn} onChange={(e) => setCn(e.target.value)} className="h-8 min-w-52 flex-1" />
              <Input type="password" placeholder="passphrase" value={genPass} onChange={(e) => setGenPass(e.target.value)} className="h-8 w-36" />
              <Button
                size="sm"
                variant="outline"
                disabled={busy || !canManageCerts || !label.trim() || !cn.trim() || genPass.length < 4}
                title={canManageCerts ? undefined : certBlockedReason}
                onClick={() =>
                  void run(async () => {
                    await api.generateCodeSignCert(label.trim(), cn.trim(), genPass);
                    setLabel("");
                    setGenPass("");
                  }, `certificate "${inertString(label.trim())}" generated`)
                }
              >
                generate
              </Button>
            </div>
          </div>
          <div className="space-y-2 border-t border-border pt-3">
            <p className="text-[11px] font-medium uppercase tracking-wider text-faint">
              or upload .p12 / .pfx
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Input placeholder="label" value={upLabel} onChange={(e) => setUpLabel(e.target.value)} className="h-8 w-36" />
              <Input type="password" placeholder="passphrase" value={upPass} onChange={(e) => setUpPass(e.target.value)} className="h-8 w-36" />
              {/* `cn` here is the Common Name state, not the class helper. */}
              <label
                className={
                  canManageCerts
                    ? "inline-flex cursor-pointer items-center gap-2"
                    : "inline-flex cursor-not-allowed items-center gap-2 opacity-50"
                }
                title={canManageCerts ? undefined : certBlockedReason}
              >
                <input
                  type="file"
                  accept=".p12,.pfx,application/x-pkcs12"
                  className="hidden"
                  disabled={busy || !canManageCerts}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) upload(f);
                    e.target.value = "";
                  }}
                />
                <span className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-raised px-3 text-xs text-foreground hover:bg-overlay">
                  <Upload className="h-3.5 w-3.5" />
                  choose .p12
                </span>
              </label>
            </div>
          </div>
        </Can>
      </CardContent>
    </Card>
  );
}

/**
 * One deployment: its file, its directory and what the agent reported. A
 * failure shows the writer's reason in words (when its text names one) and
 * the agent's own text; a success found already in place says so. Both
 * texts are the agent's: shown inert, cut short with the rest on demand.
 */
function DeploymentLine({ d }: { d: DeploymentRow }) {
  const reason = d.status === "failed" && d.error ? writeRefusalIn(d.error) : null;
  const present = d.status === "done" && typeof d.note === "string" && d.note.startsWith("already_present");
  return (
    <div className="space-y-0.5 text-xs" data-testid="deployment-row">
      <div className="flex items-center gap-2.5">
        <Badge variant="outline" className="font-mono">
          {d.kind}
        </Badge>
        <span className="min-w-0 flex-1 truncate font-mono">
          <InertText value={d.filename} />
        </span>
        <span className="max-w-40 truncate text-muted" title={inertString(d.targetDir)}>
          <InertText value={d.targetDir} />
        </span>
        {d.status === "done" ? (
          <Badge variant="accent">{present ? "already present" : "done"}</Badge>
        ) : d.status === "failed" ? (
          <Badge variant="high">failed</Badge>
        ) : (
          <Badge variant="medium">pending</Badge>
        )}
      </div>
      {d.status === "failed" && d.error && (
        <div className="space-y-0.5 pl-1 text-danger/80">
          {reason !== null && <div>{hostWriteRefusalWords(reason)}</div>}
          <ClampedText value={d.error} className="block" />
        </div>
      )}
      {d.status === "done" && d.note && (
        <div className="space-y-0.5 pl-1 text-faint">
          {present && (
            <div>
              The file was already there with exactly these bytes: nothing was written, and the agent never
              overwrites or removes it.
            </div>
          )}
          <ClampedText value={d.note} className="block" />
        </div>
      )}
    </div>
  );
}

/**
 * A deploy refusal that concerns the directory, in words for its field;
 * null for any other (the token's), which a toast reports.
 */
function deployRefusal(err: unknown): string | null {
  if (!(err instanceof ApiError)) return null;
  if (err.code === "path_refused") {
    const words = err.reason !== null && err.reason in HOST_PATH_REFUSAL_WORDS ? HOST_PATH_REFUSAL_WORDS[err.reason as HostPathRefusal] : null;
    // "path refused (<reason>): <the rule's detail>": the reason is said in words.
    return words !== null ? `${words} (${err.detail.replace(/^path refused \([a-z_]+\): /, "")})` : err.detail;
  }
  if (err.code === "platform_unknown") return PLATFORM_UNKNOWN;
  if (err.code === "agent_too_old") return NO_HOST_WRITE_RECORD;
  if (err.code === "cloud_token_not_deployable") return cloudRefusalWords(err.code);
  if (err.code === "directory_token_not_deployable") return err.detail;
  if (err.code === "breadcrumb_path") {
    // The API names the breadcrumb and its file.
    return `A breadcrumb's file is at the path this deployment would write, and the agent never overwrites it: deploy to another directory, or retire that breadcrumb first (${err.detail}).`;
  }
  if (err.status === 400 && /too big|too_big|<=\s*\d+ characters/i.test(err.detail)) {
    return `The directory is longer than the ${DEPLOY_TARGET_DIR_MAX} characters a deployment takes.`;
  }
  return null;
}

/** What the deploy picker reads: every active token (it leaves out the types that are never deployed). */
const ACTIVE_TOKENS: TokenListQueryInput = { status: "active" };
const everyToken = () => true;

/**
 * Queue a token's file for the agent to write into a directory of its host.
 * No directory is filled in: the operator chooses one (the example in the
 * field is the agent's platform's), checked here with the API's own rule
 * (deployDirIssue) before it is sent.
 */
function DeployTokenSection({ agent }: { agent: AgentRow }) {
  const agentId = agent.id;
  // Every active token, page by page: the oldest is offered too.
  const active = useTokenPicker(ACTIVE_TOKENS, everyToken);
  const listed = Array.isArray(active) ? active : [];
  // A cloud decoy is never deployed (its key would be stored in clear): it is not offered.
  // Nor an ad_account: it is made in the directory by its script.
  const tokens = listed.filter((t) => cloudProviderOf(t.type) === null && !isDirectoryTokenType(t.type));
  // Active cloud decoys and ad_accounts, which are not offered: said once below the form when there are any.
  const cloudLeftOut = listed.some((t) => cloudProviderOf(t.type) !== null);
  const directoryLeftOut = listed.some((t) => isDirectoryTokenType(t.type));
  const firstOffered = tokens[0]?.id;
  const [deployments, setDeployments] = useState<DeploymentRow[]>([]);
  const [tokenId, setTokenId] = useState("");
  const [targetDir, setTargetDir] = useState("");
  const [busy, setBusy] = useState(false);
  // The API's refusal of the directory, shown at the field.
  const [refused, setRefused] = useState<string | null>(null);
  // The API's limit, counted as it counts (UTF-16 code units).
  const dirIssue =
    targetDir.trim().length > DEPLOY_TARGET_DIR_MAX
      ? `The directory is longer than the ${DEPLOY_TARGET_DIR_MAX} characters a deployment takes.`
      : deployDirIssue(agent.platform, targetDir.trim());

  const reload = () => api.listAgentDeployments(agentId).then(setDeployments).catch(() => {});

  // Deployments complete on the agent's next heartbeat, but the list only
  // refreshed on a manual click — so rows sat at "pending" indefinitely
  // even after the work was done. Poll while any row is still pending.
  const hasPending = deployments.some((d) => d.status === "pending");
  useEffect(() => {
    if (!hasPending) return;
    const t = setInterval(() => void reload(), 10_000);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasPending, agentId]);

  useEffect(() => {
    if (firstOffered !== undefined) setTokenId((cur) => cur || firstOffered);
  }, [firstOffered]);

  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agentId]);

  async function deploy() {
    if (!tokenId || targetDir.trim() === "") return;
    setBusy(true);
    setRefused(null);
    try {
      const r = await api.deployToAgent(agentId, tokenId, targetDir.trim());
      toast.success(`deployment ${r.id} queued — agent picks it up on the next heartbeat`);
      void reload();
    } catch (err) {
      const words = deployRefusal(err);
      if (words !== null) {
        setRefused(words);
      } else {
        toast.error(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <h3 className="text-xs font-medium uppercase tracking-wider text-faint">
          Deploy token to host
        </h3>
        <Button variant="ghost" size="icon" className="h-7 w-7" title="refresh deployments" onClick={() => void reload()}>
          <RefreshCw className="h-3.5 w-3.5" />
        </Button>
      </div>
      <div className="flex flex-wrap gap-2">
        <Select value={tokenId} onValueChange={setTokenId}>
          <SelectTrigger className="h-8 min-w-44 flex-1">
            <SelectValue placeholder={active === null ? "loading tokens…" : "token…"} />
          </SelectTrigger>
          <SelectContent>
            {tokens.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {t.type} · <InertText value={t.memo ?? t.id} />
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          value={targetDir}
          onChange={(e) => {
            setTargetDir(e.target.value);
            setRefused(null);
          }}
          aria-label="Target directory"
          maxLength={DEPLOY_TARGET_DIR_MAX}
          aria-invalid={dirIssue !== null || refused !== null ? true : undefined}
          aria-describedby={`deploy-dir-hint-${agentId}${dirIssue !== null || refused !== null ? ` deploy-dir-issue-${agentId}` : ""}`}
          placeholder={exampleDirectory(hostPlatformOf(agent.platform))}
          spellCheck={false}
          className="h-8 w-56 font-mono text-xs"
        />
        <Button
          size="sm"
          disabled={busy || !tokenId || targetDir.trim() === "" || dirIssue !== null}
          onClick={() => void deploy()}
        >
          <DownloadCloud className="h-3.5 w-3.5" />
          {busy ? "queuing…" : "deploy"}
        </Button>
      </div>
      <p id={`deploy-dir-hint-${agentId}`} className="text-xs text-faint">
        The directory the file is written into, on the host. {CREATE_ONLY_HINT}
      </p>
      {active === "unreadable" && (
        <p role="alert" className="text-xs text-danger">
          The token list could not be read, so no token is offered: close the drawer and open it again to try again.
        </p>
      )}
      {directoryLeftOut && <p className="text-xs text-faint">{AD_NOT_DEPLOYED}</p>}
      {cloudLeftOut && <p className="text-xs text-faint">{CLOUD_REFUSAL_WORDS.cloud_token_not_deployable}</p>}
      {(dirIssue !== null || refused !== null) && (
        <p id={`deploy-dir-issue-${agentId}`} role={refused !== null ? "alert" : undefined} className="text-xs text-danger wrap-anywhere">
          {refused !== null ? (
            <>
              Not deployed: <InertText value={refused} />
            </>
          ) : (
            dirIssue
          )}
        </p>
      )}
      {deployments.length === 0 ? (
        <p className="text-xs text-faint">
          No deployments yet — artifacts land on the next heartbeat.
        </p>
      ) : (
        <div className="space-y-1.5">
          {deployments.map((d) => (
            <DeploymentLine key={d.id} d={d} />
          ))}
        </div>
      )}
    </div>
  );
}

/** What a host writer that is not ok means, by its state. */
const HOST_WRITES_WARNINGS: Readonly<Record<"full" | "unreadable" | "unavailable", string>> = {
  full: `This agent's record of the files it wrote is full (${HOST_WRITE_MAX_ENTRIES} files): it writes no new file (deployment, breadcrumb) until breadcrumbs are retired or files it wrote are deleted on the host.`,
  unreadable:
    "This agent cannot read its record of the files it wrote: it writes and removes nothing until that is resolved on the host.",
  unavailable: "This agent has no usable state directory: it writes no file on its host.",
};

/**
 * One line at the top of the drawer while the agent's host writer is not ok,
 * or while it has reported no host-write record at all.
 */
function HostWritesWarning({ agent }: { agent: AgentRow }) {
  const hw = agent.hostWrites;
  if (hw == null) {
    return (
      <div
        role="status"
        data-testid="host-writes-warning"
        data-state="none"
        className="rounded-md border border-warning/30 bg-warning-dim p-2.5 text-xs text-warning"
      >
        <p>
          {NO_HOST_WRITE_RECORD} See the Agent Guide, &ldquo;Files the agent writes&rdquo;.
        </p>
      </div>
    );
  }
  if (hw.state === "ok") {
    // A note the agent sent while its writer is ok (entries it set aside):
    // information, not a warning.
    if (!hw.error) return null;
    return (
      <div
        role="status"
        data-testid="host-writes-note"
        className="rounded-md border border-border bg-background p-2.5 text-xs text-muted"
      >
        <p>
          The agent notes: <ClampedText value={hw.error} />
        </p>
      </div>
    );
  }
  return (
    <div
      role="status"
      data-testid="host-writes-warning"
      className="space-y-0.5 rounded-md border border-warning/30 bg-warning-dim p-2.5 text-xs text-warning"
    >
      <p>
        {HOST_WRITES_WARNINGS[hw.state]} See the Agent Guide, &ldquo;Files the agent writes&rdquo;.
      </p>
      {hw.error && (
        <p className="text-foreground/80">
          The agent says: <ClampedText value={hw.error} />
        </p>
      )}
    </div>
  );
}

function AgentDrawer({
  agent,
  agents,
  groups,
  groupNames,
  onClose,
  onChanged,
}: {
  agent: AgentRow | null;
  /** Every agent, for the breadcrumb form's targets. */
  agents: AgentRow[];
  /** Every group, for the Group control; null while they load or when they could not be read. */
  groups: readonly AgentGroup[] | null;
  /** Each group's name, by id. */
  groupNames: ReadonlyMap<string, string>;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [memo, setMemo] = useState("");
  const [editingSensors, setEditingSensors] = useState(false);
  // The version the last sensor save answered: the editor opens again once the page has read it (editorCurrent).
  const [savedVersion, setSavedVersion] = useState<number | null>(null);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const { can } = useSession();
  // The breadcrumbs retiring this agent would leave on its host: counted when the confirmation opens.
  const [orphans, setOrphans] = useState<LiveCounts | undefined>(undefined);
  const agentId = agent?.id ?? null;
  useEffect(() => {
    setOrphans(undefined);
    if (!confirming || agentId === null) return;
    let live = true;
    void liveBreadcrumbCounts([agentId]).then((found) => live && setOrphans(found));
    return () => {
      live = false;
    };
  }, [confirming, agentId]);

  // Another agent opened: its own memo, no editor open. Keyed on the id, not
  // the row: the fleet is polled, and a new row every 15 s closed the sensor
  // editor, losing an edit that a refused save (sensors_changed) keeps.
  useEffect(() => {
    setEditingSensors(false);
    setSavedVersion(null);
    setConfirming(false);
  }, [agentId]);
  const storedMemo = agent?.memo ?? "";
  useEffect(() => {
    setMemo(storedMemo);
  }, [agentId, storedMemo]);

  /** Run `fn`; toast the string it answers, or else `done`. */
  async function act(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    try {
      const said = await fn();
      toast.success(typeof said === "string" ? said : done);
      onChanged();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={agent !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent
        onEscapeKeyDown={(e) => {
          // An Escape pressed in a dialog opened from the drawer (a breadcrumb's
          // reveal) closes that dialog only. Radix hands the key to the drawer
          // too while the drawer still counts as the newest layer (it learns
          // otherwise a render late), which closed both; that dialog closes
          // itself on the key (breadcrumbs-section.tsx).
          const from = e.target instanceof Element ? e.target.closest('[role="dialog"]') : null;
          if (from !== null && !from.hasAttribute("data-agent-drawer")) e.preventDefault();
        }}
        data-agent-drawer=""
      >
        {agent && (
          <>
            <SheetHeader>
              <SheetTitle className="flex min-w-0 items-center gap-3">
                <span className="min-w-0 wrap-anywhere">
                  <InertText value={agent.hostname} />
                </span>
                <OnlineDot agent={agent} />
              </SheetTitle>
              <SheetDescription className="font-mono text-xs">
                {agent.id} · <InertText value={agent.platform} /> · v<InertText value={agent.version} /> · last seen{" "}
                {agent.lastSeenAt ? timeAgo(agent.lastSeenAt) : "never"}
              </SheetDescription>
            </SheetHeader>
            <SheetBody className="space-y-5">
              {approvalLabel(agent) !== null && (
                <div
                  role="status"
                  data-testid="agent-drawer-pending"
                  className="rounded-md border border-warning/30 bg-warning-dim p-2.5 text-xs text-warning"
                >
                  <p>
                    <Badge variant="medium" className="mr-1.5">
                      pending
                    </Badge>
                    This agent is {approvalLabel(agent)}: it is given no sensors, deployments or breadcrumb files until
                    it is approved under Waiting for approval, above the fleet.
                  </p>
                </div>
              )}
              {agent.groupId != null && (
                <p className="text-xs text-muted" data-testid="agent-drawer-group">
                  Runs the sensors of group{" "}
                  <Link to={groupHref(agent.groupId)} className="text-accent underline-offset-4 hover:underline">
                    <InertText value={groupLabel(groupNames, agent.groupId)} />
                  </Link>{" "}
                  beside its own.
                </p>
              )}
              <HostWritesWarning agent={agent} />
              <div className="space-y-1.5">
                <Label>Memo</Label>
                <div className="flex gap-2">
                  <Input
                    placeholder="e.g. dmz honeypot, rack 3"
                    value={memo}
                    onChange={(e) => setMemo(e.target.value)}
                    readOnly={!can("agents:write")}
                    className="h-8"
                  />
                  <Can permission="agents:write">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy || memo === (agent.memo ?? "")}
                      onClick={() => void act(() => api.patchAgent(agent.id, memo.trim() || null), "memo saved")}
                    >
                      save
                    </Button>
                  </Can>
                </div>
              </div>

              <Separator />

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Sensors</h3>
                  <Can permission="agents:write">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setEditingSensors(!editingSensors)}
                      disabled={!editingSensors && !editorCurrent(agent.sensorsVersion, savedVersion)}
                      title={
                        !editingSensors && !editorCurrent(agent.sensorsVersion, savedVersion)
                          ? "Reading the saved sensors…"
                          : undefined
                      }
                    >
                      {editingSensors ? "close editor" : "edit sensors"}
                    </Button>
                  </Can>
                </div>
                {agent.sensors.map((s) => (
                  <div key={s.id} className="space-y-1">
                    <div className="flex items-center gap-2.5 text-sm">
                      <Badge variant={s.enabled ? "accent" : "default"} className="font-mono">
                        {s.kind}
                      </Badge>
                      <span className="truncate text-xs text-faint">
                        <InertText value={sensorSummary(s.config)} />
                      </span>
                      {s.groupId != null && (
                        <span className="shrink-0 text-[11px] text-muted">
                          from group <InertText value={groupLabel(groupNames, s.groupId)} />
                        </span>
                      )}
                      <span className="ml-auto shrink-0 font-mono text-xs text-faint">
                        → {String(s.config["token_id"] ?? "no token")}
                      </span>
                    </div>
                    <div className="pl-1">
                      <SensorStateLine sensor={s} lastSeenAt={agent.lastSeenAt} full />
                    </div>
                  </div>
                ))}
                {agent.sensors.length === 0 && (
                  <p className="text-xs text-faint">No sensors configured.</p>
                )}
                {editingSensors && can("agents:write") && (
                  <SensorEditor
                    agentId={agent.id}
                    platform={agent.platform}
                    initial={agent.sensors}
                    sensorsVersion={agent.sensorsVersion}
                    groupNames={groupNames}
                    onDone={(saved) => {
                      setEditingSensors(false);
                      setSavedVersion(saved);
                      onChanged();
                    }}
                  />
                )}
              </div>

              <Can permission="agents:write">
                <Separator />

                <AgentGroupControl agent={agent} groups={groups} onChanged={onChanged} />

                <Separator />

                <DeployTokenSection key={agent.id} agent={agent} />
              </Can>

              <Separator />

              {/* Every role reads the list; planting, retiring and revealing are gated inside. */}
              <BreadcrumbsSection key={agent.id} agent={agent} agents={agents} />

              <Can permission="agents:write">
                <Separator />

                <ReenrollSection agent={agent} onChanged={onChanged} />

                <Separator />

                <div className="space-y-2">
                  <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Danger zone</h3>
                  {confirming ? (
                    <div className="space-y-3 rounded-md border border-danger/30 bg-danger-dim p-3">
                      <p className="text-xs text-foreground wrap-anywhere">
                        Retire <strong><InertText value={agent.hostname} /></strong>? Its key stops working
                        immediately and past incidents are kept.
                      </p>
                      <p className="text-xs text-warning" data-testid="retire-agent-breadcrumbs">
                        {orphanWarning(orphans)}
                      </p>
                      {/* Retiring is server-side only. Saying so plainly beats
                          letting an operator assume the host was cleaned up. */}
                      <p className="text-xs text-muted">
                        This does not uninstall anything. On its next heartbeat the agent
                        learns it was retired and shuts its sensors down, but the service
                        stays installed. To remove it, run on the host:
                      </p>
                      <code className="block rounded bg-overlay px-2 py-1 font-mono text-[11px] text-foreground">
                        {agent.platform.startsWith("windows")
                          ? "f0-deception-agent-windows-amd64.exe --uninstall"
                          : "sudo f0-deception-agent --uninstall"}
                      </code>
                      <div className="flex gap-2">
                        <Button
                          variant="destructive"
                          size="sm"
                          disabled={busy}
                          onClick={() =>
                            void act(async () => {
                              const { breadcrumbsOrphaned: n } = await api.deleteAgent(agent.id);
                              onClose();
                              return retiredWords(n);
                            }, "agent retired")
                          }
                        >
                          {busy ? "retiring…" : "retire agent"}
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => setConfirming(false)}>
                          cancel
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-danger hover:text-danger"
                      onClick={() => setConfirming(true)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      retire agent…
                    </Button>
                  )}
                </div>
              </Can>
            </SheetBody>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

/** A group's name by its id: the id itself when the groups could not be read. */
function groupLabel(groupNames: ReadonlyMap<string, string>, groupId: string): string {
  return groupNames.get(groupId) ?? groupId;
}

/** An agent's "pending" mark and its group, under its host name in the fleet table. */
function AgentTags({ agent, groupNames }: { agent: AgentRow; groupNames: ReadonlyMap<string, string> }) {
  const waiting = approvalLabel(agent);
  if (waiting === null && agent.groupId == null) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 pt-0.5 text-[11px] font-normal">
      {waiting !== null && (
        <Badge variant="medium" title={waiting} data-testid="agent-pending">
          pending
        </Badge>
      )}
      {agent.groupId != null && (
        <Link
          to={groupHref(agent.groupId)}
          onClick={(e) => e.stopPropagation()}
          className="text-accent underline-offset-4 hover:underline"
        >
          group <InertText value={groupLabel(groupNames, agent.groupId)} />
        </Link>
      )}
    </div>
  );
}

/** What rejecting a waiting agent does, said beside the control. */
const REJECT_WORDS = "Reject deletes this agent; the host keeps its files";

/**
 * "Waiting for approval": the agents enrolled (or re-enrolled) under a
 * token that holds them. Each is given nothing (sensors, deployments,
 * breadcrumb files) until someone who may write agents approves it, after
 * confirming their key (step-up); Reject retires it. Every value here but
 * the token's label was chosen by the agent, and is shown inert.
 */
function PendingApprovalSection({ pending, onChanged }: { pending: AgentRow[]; onChanged: () => void }) {
  const canWrite = useSession().can("agents:write");
  const stepUp = useStepUp("approve");
  const [tokens, setTokens] = useState<EnrollmentTokenRow[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  // A refusal per agent, in the API's words, shown on its row.
  const [refusals, setRefusals] = useState<ReadonlyMap<string, string>>(new Map());
  const waiting = pending.length > 0;
  // The agent whose Reject confirmation is open, and the breadcrumbs it
  // would leave on its host: counted when the confirmation opens, as Retire does.
  const [rejecting, setRejecting] = useState<string | null>(null);
  const [rejectOrphans, setRejectOrphans] = useState<LiveCounts | undefined>(undefined);
  useEffect(() => {
    setRejectOrphans(undefined);
    if (rejecting === null) return;
    let live = true;
    void liveBreadcrumbCounts([rejecting]).then((found) => live && setRejectOrphans(found));
    return () => {
      live = false;
    };
  }, [rejecting]);

  useEffect(() => {
    if (!waiting) return;
    let live = true;
    api
      .listEnrollmentTokens()
      .then((t) => live && setTokens(t))
      .catch(() => live && setTokens([]));
    return () => {
      live = false;
    };
  }, [waiting]);

  function refuse(id: string, words: string | null) {
    setRefusals((cur) => {
      const next = new Map(cur);
      if (words === null) next.delete(id);
      else next.set(id, words);
      return next;
    });
  }

  async function approve(a: AgentRow) {
    setBusy(a.id);
    refuse(a.id, null);
    try {
      await withStepUp(() => api.approveAgent(a.id), stepUp.ask);
      toast.success(`${inertString(a.hostname)} approved: its next heartbeat gives it its sensors`);
      onChanged();
    } catch (err) {
      if (err instanceof StepUpRequiredError) {
        refuse(a.id, "Not approved: your access key was not confirmed.");
      } else if (err instanceof ApiError && err.status === 404) {
        toast.error("This agent was removed meanwhile.");
        onChanged();
      } else {
        // breadcrumbs_delivered, agent_not_pending, a role without agents:write: the API's words.
        refuse(a.id, `Not approved: ${errorText(err)}`);
        if (err instanceof ApiError && err.code === "agent_not_pending") onChanged();
      }
    } finally {
      setBusy(null);
    }
  }

  async function reject(a: AgentRow) {
    setBusy(a.id);
    refuse(a.id, null);
    setRejecting(null);
    try {
      const { breadcrumbsOrphaned: n } = await api.rejectAgent(a.id);
      toast.success(
        n !== null && n > 0
          ? `agent rejected; ${n} breadcrumb file${n === 1 ? "" : "s"} left on its host: see Breadcrumbs`
          : "agent rejected",
      );
      onChanged();
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        toast.error("This agent was removed meanwhile.");
        onChanged();
      } else {
        refuse(a.id, `Not rejected: ${errorText(err)}`);
        if (err instanceof ApiError && err.code === "agent_not_pending") onChanged();
      }
    } finally {
      setBusy(null);
    }
  }

  if (!waiting) return null;
  return (
    <Card className="border-warning/40" data-testid="pending-approval">
      <CardHeader>
        <CardTitle>Waiting for approval</CardTitle>
        <CardDescription>
          Enrolled with a token that holds its agents for approval: each is given no sensors, deployments or
          breadcrumb files until it is approved. Approve only a host you expected to enroll. {REJECT_WORDS}.
        </CardDescription>
      </CardHeader>
      {stepUp.dialog}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Hostname</TableHead>
            <TableHead>Platform</TableHead>
            <TableHead>Last address</TableHead>
            <TableHead>Enrolled with</TableHead>
            <TableHead>Since</TableHead>
            {canWrite && <TableHead className="w-48" />}
          </TableRow>
        </TableHeader>
        <TableBody>
          {pending.map((a) => (
            <TableRow key={a.id} data-testid="pending-agent">
              <TableCell className="max-w-64 font-medium">
                <ClampedText value={a.hostname} />
                <div className="font-mono text-[11px] font-normal text-faint">{a.id}</div>
                {refusals.has(a.id) && (
                  <p role="alert" className="text-xs font-normal text-danger wrap-anywhere">
                    <InertText value={refusals.get(a.id) ?? ""} />
                  </p>
                )}
                {canWrite && rejecting === a.id && (
                  <div
                    className="mt-2 space-y-2 rounded-md border border-danger/30 bg-danger-dim p-2 font-normal"
                    data-testid="reject-agent-confirm"
                  >
                    <p className="text-xs text-foreground">{REJECT_WORDS}.</p>
                    <p className="text-xs text-warning" data-testid="reject-agent-breadcrumbs">
                      {rejectOrphanWarning(rejectOrphans)}
                    </p>
                    <div className="flex gap-2">
                      <Button variant="destructive" size="sm" disabled={busy !== null} onClick={() => void reject(a)}>
                        {busy === a.id ? "rejecting…" : "confirm reject"}
                      </Button>
                      <Button variant="outline" size="sm" onClick={() => setRejecting(null)}>
                        cancel
                      </Button>
                    </div>
                  </div>
                )}
              </TableCell>
              <TableCell className="max-w-40 text-muted">
                <ClampedText value={a.platform} />
              </TableCell>
              <TableCell className="max-w-40 font-mono text-xs text-muted">
                {a.lastSourceIp ? <ClampedText value={a.lastSourceIp} /> : "—"}
              </TableCell>
              <TableCell className="max-w-48 text-muted">
                <ClampedText value={enrolledWithLabel(a.enrolledVia, tokens)} />
              </TableCell>
              <TableCell className="text-muted">
                {a.pendingSince ? <span title={localDateTime(a.pendingSince)}>{timeAgo(a.pendingSince)}</span> : "—"}
              </TableCell>
              {canWrite && (
                <TableCell>
                  <span className="flex items-center gap-1">
                    <Button size="sm" disabled={busy !== null} onClick={() => void approve(a)}>
                      {busy === a.id ? "…" : "Approve"}
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-danger hover:text-danger"
                      title={REJECT_WORDS}
                      disabled={busy !== null || rejecting === a.id}
                      onClick={() => setRejecting(a.id)}
                    >
                      Reject
                    </Button>
                  </span>
                </TableCell>
              )}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Card>
  );
}

export function AgentsPage() {
  const { data: agents, error, loading, reload } = usePoll<AgentRow[]>(() => api.listAgents());
  const [addOpen, setAddOpen] = useState(false);
  // Track the id, not the row object: the drawer must re-render from the
  // polled list after a mutation, or it keeps showing pre-save sensors and
  // leaves the memo save button enabled as though nothing landed.
  // A link from an incident (?agent=<id>) opens that agent's drawer.
  const [searchParams, setSearchParams] = useSearchParams();
  const [selectedId, setSelectedId] = useState<string | null>(() => searchParams.get("agent"));
  const sel = useSelection();
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkOrphans, setBulkOrphans] = useState<LiveCounts | undefined>(undefined);
  useEffect(() => {
    setBulkOrphans(undefined);
    if (!sel.confirm) return;
    let live = true;
    void liveBreadcrumbCounts([...sel.sel]).then((found) => live && setBulkOrphans(found));
    return () => {
      live = false;
    };
  }, [sel.confirm, sel.sel]);
  const canWrite = useSession().can("agents:write");
  // The groups (their names for the agents that run a group's sensors, the
  // Groups tab, the drawer's Group control); an agent's group is named by its
  // id when they cannot be read.
  const groups = usePoll(() => api.listAgentGroups(), 60_000);
  const groupNames: ReadonlyMap<string, string> = new Map((groups.data ?? []).map((g) => [g.id, g.name] as const));
  // ?tab=fleet|groups; a group's page is ?tab=groups&group=<id> (groupHref).
  const tab: AgentsTab = searchParams.get("tab") === "groups" ? "groups" : "fleet";
  const groupParam = tab === "groups" ? searchParams.get("group") : null;
  // A link to another tab or group (a group's name in the drawer) leaves the drawer: close it.
  const shownAt = useRef(`${tab}:${groupParam ?? ""}`);
  useEffect(() => {
    const at = `${tab}:${groupParam ?? ""}`;
    if (at === shownAt.current) return;
    shownAt.current = at;
    setSelectedId(null);
  }, [tab, groupParam]);

  function showTab(next: AgentsTab, group: string | null = null) {
    setSearchParams((prev) => {
      prev.set("tab", next);
      prev.delete("agent");
      if (group !== null) prev.set("group", group);
      else prev.delete("group");
      return prev;
    });
  }
  const list = agents ?? [];
  const pending = list.filter((a) => a.approval === "pending");
  const selected = list.find((a) => a.id === selectedId) ?? null;

  async function retireSelected() {
    setBulkBusy(true);
    let orphaned = 0;
    const r = await deleteMany([...sel.sel], async (id) => {
      orphaned += (await api.deleteAgent(id)).breadcrumbsOrphaned ?? 0;
    });
    setBulkBusy(false);
    const left =
      orphaned > 0
        ? `; ${orphaned} breadcrumb file${orphaned === 1 ? "" : "s"} left on their hosts: see Breadcrumbs`
        : "";
    if (r.failed > 0) toast.error(`${r.failed} agent(s) failed to retire${left}`);
    else toast.success(`${r.ok} agent(s) retired — sensors stop on next heartbeat; uninstall on the host${left}`);
    sel.clear();
    void reload();
  }

  return (
    <section className="space-y-4">
      <PageHeader title="Agents" description="Honeypot fleet, sensors, and releases">
        <Can permission="agents:write">
          <Button onClick={() => setAddOpen(true)}>
            <Plus className="h-4 w-4" />
            Add agent
          </Button>
        </Can>
      </PageHeader>
      {error && <p className="text-sm text-danger">{error}</p>}

      <AgentsTabs tab={tab} onChange={(t) => showTab(t)} />

      {tab === "groups" && (
        <div role="tabpanel" id="agents-tabpanel-groups" aria-labelledby="agents-tab-groups">
          <GroupsTab
            groups={groups}
            selectedId={groupParam}
            onSelect={(id) => showTab("groups", id)}
            onOpenAgent={setSelectedId}
            onAgentsChanged={() => void reload()}
          />
        </div>
      )}

      {tab === "fleet" && (
        <div role="tabpanel" id="agents-tabpanel-fleet" aria-labelledby="agents-tab-fleet" className="space-y-4">
          <PendingApprovalSection pending={pending} onChanged={() => void reload()} />

          {canWrite && sel.sel.size > 0 && (
            <SelectionBar
              count={sel.sel.size}
              label="retire permanently"
              confirm={sel.confirm}
              setConfirm={sel.setConfirm}
              onDelete={() => void retireSelected()}
              onClear={sel.clear}
              busy={bulkBusy}
              warning={orphanWarning(bulkOrphans)}
            />
          )}

          <Card>
            <Table>
              <TableHeader>
                <TableRow>
                  {canWrite && (
                    <TableHead className="w-8">
                      <input
                        type="checkbox"
                        className="h-3.5 w-3.5 accent-accent"
                        checked={list.length > 0 && list.every((a) => sel.sel.has(a.id))}
                        onChange={() => sel.toggleAll(list.map((a) => a.id))}
                      />
                    </TableHead>
                  )}
                  <TableHead>Hostname</TableHead>
                  <TableHead>Memo</TableHead>
                  <TableHead>Platform</TableHead>
                  <TableHead>Sensors</TableHead>
                  <TableHead>Last seen</TableHead>
                  <TableHead>Status</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {list.map((a) => (
                  <TableRow key={a.id} className="cursor-pointer" onClick={() => setSelectedId(a.id)}>
                    {canWrite && (
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          className="h-3.5 w-3.5 accent-accent"
                          checked={sel.sel.has(a.id)}
                          onChange={() => sel.toggle(a.id)}
                        />
                      </TableCell>
                    )}
                    <TableCell className="max-w-64 font-medium wrap-anywhere">
                      <InertText value={a.hostname} />
                      <AgentTags agent={a} groupNames={groupNames} />
                      {reenrollOpen(a) && (
                        <div className="text-[11px] font-normal text-warning" title={localDateTime(a.reenrollUntil)}>
                          re-enrollment open until {clockTime(a.reenrollUntil)}
                        </div>
                      )}
                    </TableCell>
                    <TableCell className="max-w-40 truncate text-muted">
                      <InertText value={a.memo ?? "—"} />
                    </TableCell>
                    <TableCell className="text-muted">
                      <InertText value={a.platform} /> · v<InertText value={a.version} />
                    </TableCell>
                    <TableCell className="max-w-96">
                      <span className="flex flex-col gap-1">
                        {a.sensors.length === 0 && <span className="text-faint">—</span>}
                        {a.sensors.map((s) => (
                          <span key={s.id} className="flex min-w-0 items-center gap-2">
                            <Badge variant={s.enabled ? "outline" : "default"} className="shrink-0 font-mono text-[10px]">
                              {s.kind}
                            </Badge>
                            <SensorStateLine sensor={s} lastSeenAt={a.lastSeenAt} />
                          </span>
                        ))}
                      </span>
                    </TableCell>
                    <TableCell className="text-muted">
                      {a.lastSeenAt ? timeAgo(a.lastSeenAt) : "never"}
                    </TableCell>
                    <TableCell>
                      <OnlineDot agent={a} />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
            {list.length === 0 && (
              <p className="p-5 text-sm text-faint">
                {loading && !agents
                  ? "Loading agents…"
                  : canWrite
                    ? "No agents enrolled — use Add agent to get an install one-liner."
                    : "No agents enrolled."}
              </p>
            )}
          </Card>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <ReleasesCard />
            <SigningKeysCard />
            <div className="lg:col-span-2">
              <CodeSigningCard />
            </div>
          </div>
        </div>
      )}

      <AddAgentDialog open={addOpen} onOpenChange={setAddOpen} />
      <AgentDrawer
        agent={selected}
        agents={list}
        groups={groups.data}
        groupNames={groupNames}
        onClose={() => {
          setSelectedId(null);
          if (searchParams.has("agent")) {
            setSearchParams(
              (prev) => {
                prev.delete("agent");
                return prev;
              },
              { replace: true },
            );
          }
        }}
        onChanged={() => {
          void reload();
          void groups.reload();
        }}
      />
    </section>
  );
}

type AgentsTab = "fleet" | "groups";

/** The page's two tabs: the fleet, and the groups. */
function AgentsTabs({ tab, onChange }: { tab: AgentsTab; onChange: (t: AgentsTab) => void }) {
  const tabs: readonly { id: AgentsTab; label: string }[] = [
    { id: "fleet", label: "Fleet" },
    { id: "groups", label: "Groups" },
  ];
  return (
    <div role="tablist" aria-label="Agents" className="flex gap-1 border-b border-border">
      {tabs.map((t) => (
        <button
          key={t.id}
          type="button"
          role="tab"
          id={`agents-tab-${t.id}`}
          aria-selected={tab === t.id}
          aria-controls={`agents-tabpanel-${t.id}`}
          tabIndex={tab === t.id ? 0 : -1}
          onClick={() => onChange(t.id)}
          onKeyDown={(e) => {
            if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
            const next = tab === "fleet" ? "groups" : "fleet";
            onChange(next);
            document.getElementById(`agents-tab-${next}`)?.focus();
          }}
          className={cn(
            "-mb-px cursor-pointer border-b-2 px-3 py-1.5 text-sm transition-colors focus-visible:outline-2 focus-visible:outline-accent",
            tab === t.id ? "border-accent text-foreground" : "border-transparent text-muted hover:text-foreground",
          )}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}
