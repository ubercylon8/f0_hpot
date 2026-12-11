import { useEffect, useId, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  DECOY_FILE_LIMITS,
  FILE_SERVING_SENSOR_KINDS,
  decoyFilesSchema,
  mergeSensorConfig,
  sensorKindSchema,
  smbShareNameSchema,
  type DecoyFile,
  type SensorKind,
  type UndeliveredReason,
  undeliveredReasonSchema,
} from "@f0/deception-shared";
import { DownloadCloud, Hammer, KeyRound, Plus, RefreshCw, RotateCcw, ShieldCheck, Terminal, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, downloadFile, type AgentRow, type Capabilities, type CodeSignCertRow, type DeploymentRow, type EnrollmentTokenRow, type ReleaseKeyRow, type SensorRow, type TokenRow } from "../api.js";
import { usePoll } from "@/lib/use-poll";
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
import { Textarea } from "@/components/ui/textarea";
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
import { Switch } from "@/components/ui/switch";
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
}: {
  count: number;
  label: string;
  confirm: boolean;
  setConfirm: (v: boolean) => void;
  onDelete: () => void;
  onClear: () => void;
  busy: boolean;
  twoStep?: boolean;
}) {
  return (
    <div className="flex items-center gap-2 rounded-md border border-border bg-raised px-3 py-2 text-xs">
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
  const trigger = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);

  useEffect(() => setConfirming(false), [agent.id]);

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
  }

  async function allow() {
    setBusy(true);
    try {
      await api.allowReenroll(agent.id);
      toast.success("re-enrollment allowed for one hour");
      close();
      onChanged();
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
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

function AddAgentDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  const [bootstrap, setBootstrap] = useState<string | null>(null);
  const [managed, setManaged] = useState<EnrollmentTokenRow[]>([]);
  const [fresh, setFresh] = useState<{ id: string; token: string; label: string } | null>(null);
  const [label, setLabel] = useState("");
  const [expires, setExpires] = useState("");
  const [osId, setOsId] = useState<string>("linux-amd64");
  const [busy, setBusy] = useState(false);

  const reload = () => {
    api.getAgentBootstrap().then((b) => setBootstrap(b.enrollmentToken)).catch(() => {});
    api.listEnrollmentTokens().then(setManaged).catch(() => setManaged([]));
  };
  useEffect(() => {
    if (open) {
      setFresh(null);
      reload();
    }
  }, [open]);

  // The one-liner uses the freshly created token if there is one (older
  // managed tokens are hash-only server-side, so they can't be embedded);
  // otherwise the env bootstrap token.
  const token = fresh?.token ?? bootstrap;
  const tokenNote = fresh
    ? `using new token "${inertString(fresh.label)}" (shown now — store it)`
    : bootstrap
      ? "using the F0_ENROLLMENT_TOKEN bootstrap value"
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
      const created = await api.createEnrollmentToken(label.trim(), hours);
      setFresh(created);
      setLabel("");
      setExpires("");
      toast.success(`enrollment token "${inertString(created.label)}" created`);
      reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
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
            administrator or root privileges — it downloads the agent, enrolls it,
            and installs it as a service.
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
          {oneLiner ? (
            <div className="space-y-1.5">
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
                <ConfirmButton
                  label="delete"
                  className="ml-auto"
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
            until you choose Allow re-enrollment in its drawer.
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

// token_id is deliberately absent here: every sensor needs one, and the API
// provisions it when a row arrives without one. It lives behind the per-row
// "token:" disclosure for the case where several sensors should share a token.
// The kinds are the shared list (what the API accepts and the agent runs);
// a kind added there and not here fails the build.
type SensorField = "port" | "path" | "label" | "share";
const SENSOR_FIELDS: Record<SensorKind, readonly SensorField[]> = {
  ssh: ["port"],
  http_login: ["port"],
  smb: ["port", "share"],
  rdp: ["port"],
  planted_credential: ["path", "label"],
  file_watch: ["path", "label"],
};

/**
 * Sensor kinds that serve decoy files (the SMB share, the SSH shell's home
 * directory): the only ones the API takes `files` and `share` on.
 */
const FILE_KINDS: ReadonlySet<string> = new Set(FILE_SERVING_SENSOR_KINDS);

// Server personas the agent ships (agent/internal/sensors/persona.go is the
// authority). An id the agent does not know falls back to its default and is
// logged, so a stale entry here costs a missing menu option, never a dead
// sensor. Deliberately not shared via packages/shared: a list that degrades
// when it drifts beats one that lies.
const SENSOR_PERSONAS = [
  "windows-server-2019",
  "windows-server-2022",
  "windows-11",
  "samba-ubuntu-2204",
] as const;

/** Sensor kinds whose advertised server identity is configurable. */
const IDENTITY_KINDS = new Set(["smb", "rdp"]);

function fieldsFor(kind: string): readonly SensorField[] {
  const known = sensorKindSchema.safeParse(kind);
  return known.success ? SENSOR_FIELDS[known.data] : ["port"];
}

/** Render a sensor's config for the read-only list. */
function sensorSummary(config: Record<string, unknown>): string {
  const bits: string[] = [];
  if (config["port"] !== undefined && config["port"] !== null) bits.push(`port ${String(config["port"])}`);
  if (config["path"]) bits.push(String(config["path"]));
  if (config["label"]) bits.push(`“${String(config["label"])}”`);
  if (typeof config["share"] === "string" && config["share"]) bits.push(`share ${config["share"]}`);
  const files = config["files"];
  if (Array.isArray(files) && files.length > 0) bits.push(`${files.length} file${files.length === 1 ? "" : "s"}`);
  return bits.join(" · ");
}

interface SensorRowState {
  kind: string;
  enabled: boolean;
  port: string;
  path: string;
  label: string;
  token_id: string;
  persona: string;
  domain: string;
  hostname: string;
  /**
   * The config as loaded ({} for a new row, and once its kind changes):
   * saved back with the form's fields set on it, so keys the form does not
   * show (a banner, content, keys set through the API) are kept.
   */
  stored: Record<string, unknown>;
  share: string;
  files: DecoyFile[];
  /** UI-only: whether this row's token override is expanded. */
  advanced: boolean;
}

/**
 * The decoy files of a loaded config, as the editor holds them. The API
 * checked them on save; an entry that is not an object is left out, and
 * one the schema refuses is shown with its issue rather than dropped.
 */
function loadedFiles(value: unknown): DecoyFile[] {
  if (!Array.isArray(value)) return [];
  return value
    .filter((e): e is Record<string, unknown> => typeof e === "object" && e !== null && !Array.isArray(e))
    .map((e) => ({ ...e, name: typeof e["name"] === "string" ? e["name"] : "" }) as DecoyFile);
}

const isTokenFile = (f: DecoyFile): f is Extract<DecoyFile, { token_id: string }> => "token_id" in f;

/** Bytes of UTF-8, as the shared schema counts inline text. */
const utf8Bytes = (s: string) => new TextEncoder().encode(s).length;

/** A byte limit as the operator reads it: "256 KiB", "4 MiB". */
const kib = (n: number) => (n >= 1_048_576 ? `${n / 1_048_576} MiB` : `${n / 1024} KiB`);

/** What each reason the API gives for a file it did not send to the agent means. */
const UNDELIVERED_REASONS: Readonly<Record<UndeliveredReason, string>> = {
  token_missing: "its token no longer exists",
  token_inactive: "its token is no longer active",
  no_file: "its token has no file to serve",
  too_large: `its token's file is over ${kib(DECOY_FILE_LIMITS.maxArtifactBytes)}`,
  over_budget: `this agent's token files are over ${kib(DECOY_FILE_LIMITS.maxAgentArtifactBytes)} together`,
  invalid: "the stored entry is not a valid file",
};

/**
 * The files of a sensor the API does not send to the agent (`undelivered`
 * in GET /agents), by folded name, each with why. A reason the console
 * does not know (an API newer than it) is shown as the API gave it.
 */
function undeliveredFiles(sensor: { undelivered?: readonly { name: string; reason: string }[] }): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  for (const { name, reason } of sensor.undelivered ?? []) {
    const known = undeliveredReasonSchema.safeParse(reason);
    out.set(asciiFold(name), known.success ? UNDELIVERED_REASONS[known.data] : reason);
  }
  return out;
}

const NONE_UNDELIVERED: ReadonlyMap<string, string> = new Map();

/** ASCII case folded, as the agent and the shared schema compare file names. */
const asciiFold = (s: string) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());

/**
 * A field of a row that an issue can name: `port`, `share`, `token_id`,
 * `path`, `label`, `files` (the list as a whole), or one part of a file,
 * `file.<index>.<name|text|token>`.
 */
type FieldKey = string;

interface RowIssue {
  field: FieldKey;
  message: string;
}

type SchemaIssue = NonNullable<ReturnType<typeof decoyFilesSchema.safeParse>["error"]>["issues"][number];

/**
 * The first issue of a parse. A union of file shapes is described by the
 * shape it came closest to, as the API describes it in a 400.
 */
function firstIssue(issues: readonly SchemaIssue[]): SchemaIssue | undefined {
  const first = issues[0];
  if (first?.code === "invalid_union" && first.errors.length > 0) {
    const closest = first.errors.reduce((a, b) => (b.length < a.length ? b : a));
    const inner = firstIssue(closest);
    if (inner) return { ...inner, path: [...first.path, ...inner.path] } as SchemaIssue;
  }
  return first;
}

/** The first thing wrong with a row's share or files, or null. */
function rowIssue(r: SensorRowState): RowIssue | null {
  if (fieldsFor(r.kind).includes("share") && r.share !== "") {
    const share = smbShareNameSchema.safeParse(r.share);
    if (!share.success) return { field: "share", message: `share name: ${share.error.issues[0]?.message ?? "not valid"}` };
  }
  if (!FILE_KINDS.has(r.kind)) return null;
  const files = decoyFilesSchema.safeParse(r.files);
  if (files.success) return null;
  const issue = firstIssue(files.error.issues);
  if (!issue) return { field: "files", message: "the files are not valid" };
  const [index, key] = issue.path;
  if (typeof index !== "number") return { field: "files", message: issue.message };
  if (key === "token_id") return { field: `file.${index}.token`, message: `file ${index + 1}: choose a token` };
  const part = key === "text" ? "text" : "name";
  return { field: `file.${index}.${part}`, message: `file ${index + 1}, ${part}: ${issue.message}` };
}

/** Where a refused save's message belongs: a row and the field it names, when it names one. */
interface Refusal {
  row: number | null;
  field: FieldKey | null;
  message: string;
}

/**
 * Places the API's 400 on the field it names. The API names a field by
 * its path (`sensors.0.config.files.2.name: …`) or, for a token, by the
 * sensor's kind and the file's name (`sensor "smb" file "x.docx": token …`,
 * `sensor "ssh" names unknown token …`).
 */
function placeRefusal(message: string, rows: readonly SensorRowState[]): Refusal {
  const path = /^sensors\.(\d+)\.(?:config\.)?(\w+)(?:\.(\d+)(?:\.(\w+))?)?/.exec(message);
  if (path) {
    const row = Number(path[1]);
    if (!rows[row]) return { row: null, field: null, message };
    const key = path[2];
    if (key === "files") {
      if (path[3] === undefined) return { row, field: "files", message };
      const part = path[4] === "text" ? "text" : path[4] === "token_id" ? "token" : "name";
      return { row, field: `file.${path[3]}.${part}`, message };
    }
    if (key === "port" || key === "share" || key === "token_id" || key === "path" || key === "label") {
      return { row, field: key, message };
    }
    return { row, field: null, message };
  }
  const named = /^sensor "([a-z_]+)"(?: file "([^"]*)")?/.exec(message);
  if (named) {
    const kind = named[1];
    const file = named[2];
    if (file !== undefined) {
      for (const [row, r] of rows.entries()) {
        if (r.kind !== kind) continue;
        const index = r.files.findIndex((f) => asciiFold(f.name) === asciiFold(file));
        const target = r.files[index];
        if (target) return { row, field: `file.${index}.${isTokenFile(target) ? "token" : "name"}`, message };
      }
      return { row: null, field: null, message };
    }
    const token = /names (?:\w+ )?token (\S+)/.exec(message)?.[1];
    const byToken = rows.findIndex((r) => r.kind === kind && token !== undefined && r.token_id.trim() === token);
    const row = byToken >= 0 ? byToken : rows.findIndex((r) => r.kind === kind);
    if (row >= 0) return { row, field: "token_id", message };
  }
  return { row: null, field: null, message };
}

const selectClass =
  "h-8 rounded-md border border-border bg-raised px-2 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-accent";

/** Tokens a decoy file can be the file of: active ones with a file (not a sensor's reference token). */
function useFileTokens(): TokenRow[] | null {
  const [tokens, setTokens] = useState<TokenRow[] | null>(null);
  useEffect(() => {
    let live = true;
    api
      .listTokens()
      .then((rows) => {
        if (live) setTokens(rows.filter((t) => t.status === "active" && t.type !== "honeypot"));
      })
      .catch(() => {
        if (live) setTokens([]);
      });
    return () => {
      live = false;
    };
  }, []);
  return tokens;
}

/**
 * The decoy files of one sensor: a name, and inline text or a token's
 * file. `fieldId` names each control so an issue can describe it and a
 * refused save can focus it.
 */
function DecoyFilesEditor({
  kind,
  files,
  onChange,
  tokens,
  fieldId,
  describedBy,
  refusal,
  undelivered,
}: {
  kind: string;
  files: DecoyFile[];
  onChange: (files: DecoyFile[]) => void;
  tokens: TokenRow[] | null;
  fieldId: (field: FieldKey) => string;
  /** The ids that describe a field (its issue, a refusal), or undefined. */
  describedBy: (field: FieldKey) => string | undefined;
  /** The refused save's message when it names one of these files, and its element id. */
  refusal: { field: FieldKey; id: string; message: string } | null;
  /** Files of the saved config the API did not send to the agent, by folded name, with the reason. */
  undelivered: ReadonlyMap<string, string>;
}) {
  const full = files.length >= DECOY_FILE_LIMITS.maxFiles;
  const set = (j: number, file: DecoyFile) => onChange(files.map((f, k) => (k === j ? file : f)));
  const kept = (f: DecoyFile) => (f.modified !== undefined ? { modified: f.modified } : {});
  const headingId = fieldId("files-heading");
  return (
    <div role="group" aria-labelledby={headingId} className="space-y-2 rounded-md border border-border p-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
        <span id={headingId} className="font-medium text-muted">
          {kind === "smb" ? "Files on the share" : "Files in the home directory"}
        </span>
        <span className="text-faint" id={fieldId("files")}>
          {files.length} of {DECOY_FILE_LIMITS.maxFiles} files
        </span>
      </div>
      {[...undelivered].filter(([name]) => !files.some((f) => asciiFold(f.name) === name)).map(([name, why]) => (
        <p key={name} className="text-[11px] text-warning wrap-anywhere">
          <InertText value={name} /> is not sent to the agent: {why}
        </p>
      ))}
      {files.map((f, j) => {
        const nameId = fieldId(`file.${j}.name`);
        const token = isTokenFile(f);
        const text = token ? "" : typeof f.text === "string" ? f.text : "";
        const bytes = token ? 0 : utf8Bytes(text);
        const countId = fieldId(`file.${j}.count`);
        const tokenListed = token && tokens?.some((t) => t.id === f.token_id);
        const inThisFile = refusal !== null && refusal.field.startsWith(`file.${j}.`);
        const notSent = undelivered.get(asciiFold(f.name));
        return (
          <div key={j} className="space-y-1 border-t border-border pt-2 first:border-t-0 first:pt-0">
            <div className="flex flex-wrap items-center gap-2">
              <Label htmlFor={nameId} className="sr-only">
                file {j + 1} name
              </Label>
              <Input
                id={nameId}
                placeholder="file name"
                value={f.name}
                maxLength={DECOY_FILE_LIMITS.maxNameLength * 4}
                onChange={(e) => set(j, { ...f, name: e.target.value })}
                aria-invalid={describedBy(`file.${j}.name`) ? true : undefined}
                aria-describedby={describedBy(`file.${j}.name`)}
                className="h-8 min-w-36 flex-1 font-mono text-xs"
              />
              <select
                aria-label={`file ${j + 1} source`}
                value={token ? "token" : "text"}
                onChange={(e) =>
                  set(j, e.target.value === "token" ? { name: f.name, token_id: "", ...kept(f) } : { name: f.name, text: "", ...kept(f) })
                }
                className={`${selectClass} w-24 text-xs`}
              >
                <option value="text">text</option>
                <option value="token">token</option>
              </select>
              <Button
                variant="ghost"
                size="sm"
                className="text-danger hover:text-danger"
                aria-label={`remove file ${j + 1}`}
                onClick={() => onChange(files.filter((_, k) => k !== j))}
              >
                remove file
              </Button>
            </div>
            {token ? (
              <div className="space-y-1">
                <Select value={f.token_id} onValueChange={(v) => set(j, { name: f.name, token_id: v, ...kept(f) })}>
                  <SelectTrigger
                    id={fieldId(`file.${j}.token`)}
                    aria-label={`file ${j + 1} token`}
                    aria-invalid={describedBy(`file.${j}.token`) ? true : undefined}
                    aria-describedby={[fieldId(`file.${j}.bound`), describedBy(`file.${j}.token`)].filter(Boolean).join(" ")}
                    className="h-8 text-xs"
                  >
                    <SelectValue placeholder={tokens === null ? "loading tokens…" : "choose a token…"} />
                  </SelectTrigger>
                  <SelectContent>
                    {f.token_id !== "" && !tokenListed && (
                      <SelectItem value={f.token_id}>
                        <span className="font-mono">{f.token_id}</span> (not in the token list)
                      </SelectItem>
                    )}
                    {(tokens ?? []).map((t) => (
                      <SelectItem key={t.id} value={t.id}>
                        {t.type} · <InertText value={t.memo ?? t.id} />
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p id={fieldId(`file.${j}.bound`)} className="text-[11px] text-faint">
                  {tokens !== null && tokens.length === 0
                    ? "No active token with a file to serve: create one on the Tokens page."
                    : `The token's own file (at most ${kib(DECOY_FILE_LIMITS.maxArtifactBytes)}): its bytes are sent to this agent's sensor, and opening it triggers the token.`}
                </p>
              </div>
            ) : (
              <div className="space-y-1">
                <Textarea
                  id={fieldId(`file.${j}.text`)}
                  aria-label={`file ${j + 1} text`}
                  value={text}
                  rows={3}
                  onChange={(e) => set(j, { name: f.name, text: e.target.value, ...kept(f) })}
                  aria-invalid={describedBy(`file.${j}.text`) ? true : undefined}
                  aria-describedby={[countId, describedBy(`file.${j}.text`)].filter(Boolean).join(" ")}
                  className="font-mono text-xs"
                />
                <p
                  id={countId}
                  className={cn("text-[11px]", bytes > DECOY_FILE_LIMITS.maxInlineBytes ? "text-danger" : "text-faint")}
                >
                  {bytes} of {DECOY_FILE_LIMITS.maxInlineBytes} bytes (UTF-8)
                </p>
              </div>
            )}
            {notSent !== undefined && (
              <p className="text-[11px] text-warning wrap-anywhere">
                not sent to the agent: <InertText value={notSent} />
              </p>
            )}
            {inThisFile && (
              <p id={refusal.id} role="alert" className="text-xs text-danger wrap-anywhere">
                Not saved: <InertText value={refusal.message} />
              </p>
            )}
          </div>
        );
      })}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={full}
          aria-describedby={fieldId("files")}
          onClick={() => onChange([...files, { name: "", text: "" }])}
        >
          + add file
        </Button>
        <span className="text-[11px] text-faint">
          token files: at most {kib(DECOY_FILE_LIMITS.maxArtifactBytes)} each, {kib(DECOY_FILE_LIMITS.maxAgentArtifactBytes)} for all
          of this agent&apos;s sensors
        </span>
        {full && <span className="text-[11px] text-faint">at most {DECOY_FILE_LIMITS.maxFiles} files: remove one to add another</span>}
      </div>
    </div>
  );
}

function SensorEditor({
  agentId,
  initial,
  onDone,
}: {
  agentId: string;
  initial: {
    kind: string;
    enabled: boolean;
    config: Record<string, unknown>;
    undelivered?: readonly { name: string; reason: string }[];
  }[];
  onDone: () => void;
}) {
  // What the API last left out of each loaded sensor's files, by the row's
  // loaded config: a row added here, or whose kind changed, has none.
  const [undelivered] = useState(() => new Map<object, ReadonlyMap<string, string>>(initial.map((s) => [s.config, undeliveredFiles(s)])));
  const [rows, setRows] = useState<SensorRowState[]>(
    initial.map((s) => ({
      kind: s.kind,
      enabled: s.enabled,
      port: String(s.config["port"] ?? ""),
      path: String(s.config["path"] ?? ""),
      label: String(s.config["label"] ?? ""),
      token_id: String(s.config["token_id"] ?? ""),
      persona: String(s.config["persona"] ?? ""),
      domain: String(s.config["domain"] ?? ""),
      hostname: String(s.config["hostname"] ?? ""),
      stored: s.config,
      share: typeof s.config["share"] === "string" ? s.config["share"] : "",
      files: loadedFiles(s.config["files"]),
      advanced: false,
    })),
  );
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const tokens = useFileTokens();
  const base = useId();
  const focusNext = useRef<string | null>(null);

  const fieldId = (i: number, field: FieldKey) => `${base}-s${i}-${field.replace(/\./g, "-")}`;
  const issueId = (i: number) => fieldId(i, "issue");
  const refusalId = `${base}-refusal`;
  const issues = rows.map(rowIssue);
  const blocked = issues.some((x) => x !== null);

  /** The ids that describe a row's field: its issue, a refusal naming it. */
  const describedBy = (i: number, field: FieldKey): string | undefined => {
    const ids: string[] = [];
    if (issues[i]?.field === field) ids.push(issueId(i));
    if (refusal?.row === i && refusal.field === field) ids.push(refusalId);
    return ids.length > 0 ? ids.join(" ") : undefined;
  };

  // A refused save moves focus to the field it names, once that field is shown.
  useEffect(() => {
    const id = focusNext.current;
    focusNext.current = null;
    if (id) document.getElementById(id)?.focus();
  }, [refusal]);

  function change(next: SensorRowState[]) {
    setRows(next);
    setRefusal(null);
  }

  function update(i: number, patch: Partial<SensorRowState>) {
    change(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  }

  /** A new kind starts from an empty config: one kind's keys do not follow the row to another. */
  function changeKind(i: number, kind: string) {
    const r = rows[i];
    if (!r) return;
    update(i, {
      kind,
      stored: {},
      share: fieldsFor(kind).includes("share") ? r.share : "",
      files: FILE_KINDS.has(kind) ? r.files : [],
    });
  }

  async function save() {
    setBusy(true);
    try {
      await api.setAgentSensors(
        agentId,
        rows.map((r) => ({
          kind: r.kind,
          enabled: r.enabled,
          config: mergeSensorConfig(r.stored, {
            port: r.port ? Number(r.port) : undefined,
            path: r.path || undefined,
            label: r.label || undefined,
            token_id: r.token_id || undefined,
            persona: r.persona || undefined,
            domain: r.domain || undefined,
            hostname: r.hostname || undefined,
            // The API takes a share and files on the kinds that serve
            // files only; another kind drops them.
            share: FILE_KINDS.has(r.kind) ? r.share : undefined,
            files: FILE_KINDS.has(r.kind) && r.files.length > 0 ? r.files : undefined,
          }),
        })),
      );
      toast.success("Sensor config deployed — agent picks it up on next heartbeat");
      onDone();
    } catch (err) {
      if (err instanceof ApiError && err.status === 400) {
        // The API's sentence, without the "400: " the client puts before it.
        const placed = placeRefusal(err.message.replace(/^400: /, ""), rows);
        if (placed.row !== null && placed.field === "token_id") {
          setRows(rows.map((r, j) => (j === placed.row ? { ...r, advanced: true } : r)));
        }
        // The field it names, or the message itself when no control holds that field.
        focusNext.current =
          placed.row !== null && placed.field !== null && placed.field !== "files" ? fieldId(placed.row, placed.field) : refusalId;
        setRefusal(placed);
      } else {
        toast.error(err instanceof Error ? err.message : String(err));
      }
    } finally {
      setBusy(false);
    }
  }

  const refusalNote = (
    <p id={refusalId} role="alert" tabIndex={-1} className="text-xs text-danger wrap-anywhere">
      Not saved: <InertText value={refusal?.message ?? ""} />
    </p>
  );

  return (
    <div className="space-y-2 rounded-md border border-border bg-background p-3">
      {rows.map((r, i) => {
        const fields = fieldsFor(r.kind);
        const issue = issues[i];
        const refusedHere = refusal !== null && refusal.row === i;
        const refusedInFiles = refusedHere && refusal.field !== null && refusal.field.startsWith("file.");
        return (
          <div key={i} className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label={`sensor ${i + 1} kind`}
                value={r.kind}
                onChange={(e) => changeKind(i, e.target.value)}
                className={`${selectClass} w-40`}
              >
                {sensorKindSchema.options.map((k) => (
                  <option key={k}>{k}</option>
                ))}
              </select>
              {fields.includes("port") && (
                <Input
                  id={fieldId(i, "port")}
                  aria-label="port"
                  placeholder="port"
                  value={r.port}
                  onChange={(e) => update(i, { port: e.target.value })}
                  aria-describedby={describedBy(i, "port")}
                  className="h-8 w-20"
                />
              )}
              {fields.includes("share") && (
                <Input
                  id={fieldId(i, "share")}
                  aria-label="share name"
                  placeholder="share name"
                  value={r.share}
                  maxLength={64}
                  onChange={(e) => update(i, { share: e.target.value })}
                  aria-invalid={issue?.field === "share" || (refusedHere && refusal.field === "share") ? true : undefined}
                  aria-describedby={describedBy(i, "share")}
                  className="h-8 w-32 font-mono text-xs"
                />
              )}
              {fields.includes("path") && (
                <Input
                  id={fieldId(i, "path")}
                  aria-label="path"
                  placeholder="/absolute/path"
                  value={r.path}
                  onChange={(e) => update(i, { path: e.target.value })}
                  aria-describedby={describedBy(i, "path")}
                  className="h-8 min-w-36 flex-1"
                />
              )}
              {fields.includes("label") && (
                <Input
                  id={fieldId(i, "label")}
                  aria-label="label"
                  placeholder="label"
                  value={r.label}
                  onChange={(e) => update(i, { label: e.target.value })}
                  aria-describedby={describedBy(i, "label")}
                  className="h-8 w-28"
                />
              )}
              <div className="flex items-center gap-1.5">
                <Switch
                  aria-label={`sensor ${i + 1} enabled`}
                  checked={r.enabled}
                  onCheckedChange={(v) => update(i, { enabled: v })}
                />
              </div>
              <Button
                variant="ghost"
                size="sm"
                className="font-mono text-xs text-faint"
                aria-expanded={r.advanced}
                onClick={() => update(i, { advanced: !r.advanced })}
              >
                {r.advanced ? "▾" : "▸"} token: {r.token_id || "auto"}
              </Button>
              <Button variant="ghost" size="sm" className="text-danger hover:text-danger" onClick={() => change(rows.filter((_, j) => j !== i))}>
                remove
              </Button>
            </div>
            {r.advanced && (
              <div className="flex flex-wrap items-center gap-2 pl-2 text-xs text-faint">
                <span>reports to</span>
                <Input
                  id={fieldId(i, "token_id")}
                  aria-label="reports to token"
                  placeholder="auto"
                  value={r.token_id}
                  onChange={(e) => update(i, { token_id: e.target.value })}
                  aria-invalid={refusedHere && refusal.field === "token_id" ? true : undefined}
                  aria-describedby={describedBy(i, "token_id")}
                  className="h-7 w-40 font-mono text-xs"
                />
                <span>
                  {r.token_id
                    ? "existing token — several sensors may share one"
                    : "a honeypot token is created for this sensor on save"}
                </span>
              </div>
            )}
            {r.advanced && IDENTITY_KINDS.has(r.kind) && (
              <div className="flex flex-wrap items-center gap-2 pl-2 text-xs text-faint">
                <span>advertises as</span>
                <select
                  aria-label="persona"
                  value={r.persona}
                  onChange={(e) => update(i, { persona: e.target.value })}
                  className={`${selectClass} h-7 w-48 text-xs`}
                >
                  <option value="">windows-server-2019 (default)</option>
                  {SENSOR_PERSONAS.map((p) => (
                    <option key={p} value={p}>{p}</option>
                  ))}
                </select>
                <Input
                  aria-label="domain"
                  placeholder="WORKGROUP"
                  value={r.domain}
                  onChange={(e) => update(i, { domain: e.target.value })}
                  className="h-7 w-32 font-mono text-xs"
                />
                <Input
                  aria-label="host name"
                  placeholder="(agent hostname)"
                  value={r.hostname}
                  onChange={(e) => update(i, { hostname: e.target.value })}
                  className="h-7 w-40 font-mono text-xs"
                />
                <span>set the domain to blend into a real AD estate</span>
              </div>
            )}
            {FILE_KINDS.has(r.kind) && (
              <div className="pl-2">
                <DecoyFilesEditor
                  kind={r.kind}
                  files={r.files}
                  onChange={(files) => update(i, { files })}
                  tokens={tokens}
                  fieldId={(field) => fieldId(i, field)}
                  describedBy={(field) => describedBy(i, field)}
                  undelivered={undelivered.get(r.stored) ?? NONE_UNDELIVERED}
                  refusal={refusedInFiles && refusal.field !== null ? { field: refusal.field, id: refusalId, message: refusal.message } : null}
                />
              </div>
            )}
            {r.kind === "smb" && r.files.length > 0 && r.share === "" && (
              <p className="pl-2 text-xs text-warning">no share name: the files are not served and logons are refused</p>
            )}
            {issue && (
              <p id={issueId(i)} className="pl-2 text-xs text-danger">
                {issue.message}
              </p>
            )}
            {refusedHere && !refusedInFiles && refusalNote}
          </div>
        );
      })}
      {refusal !== null && refusal.row === null && refusalNote}
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            change([
              ...rows,
              {
                kind: "http_login",
                enabled: true,
                port: "",
                path: "",
                label: "",
                token_id: "",
                persona: "",
                domain: "",
                hostname: "",
                stored: {},
                share: "",
                files: [],
                advanced: false,
              },
            ])
          }
        >
          + add sensor
        </Button>
        {rows.length === 0 ? (
          // Saving an empty set replaces the agent's whole sensor config,
          // silently disabling every honeypot on that host. Make it a
          // deliberate act rather than a stray click.
          <ConfirmButton
            label="remove all sensors"
            confirmLabel="confirm — disables every sensor on this agent"
            busy={busy}
            onConfirm={() => void save()}
          />
        ) : (
          <Button size="sm" disabled={busy || blocked} aria-describedby={blocked ? `${base}-blocked` : undefined} onClick={() => void save()}>
            {busy ? "deploying…" : "save & deploy"}
          </Button>
        )}
        {blocked && (
          <span id={`${base}-blocked`} className="text-xs text-faint">
            a sensor above has an issue to fix before saving
          </span>
        )}
      </div>
    </div>
  );
}

function DeployTokenSection({ agentId }: { agentId: string }) {
  const [tokens, setTokens] = useState<TokenRow[]>([]);
  const [deployments, setDeployments] = useState<DeploymentRow[]>([]);
  const [tokenId, setTokenId] = useState("");
  const [targetDir, setTargetDir] = useState("/tmp/f0-tokens");
  const [busy, setBusy] = useState(false);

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
    api
      .listTokens()
      .then((rows) => {
        const active = rows.filter((t) => t.status === "active");
        setTokens(active);
        if (active.length > 0) setTokenId((cur) => cur || active[0]!.id);
      })
      .catch(() => {});
    void reload();
  }, [agentId]);

  async function deploy() {
    if (!tokenId) return;
    setBusy(true);
    try {
      const r = await api.deployToAgent(agentId, tokenId, targetDir.trim() || "/tmp/f0-tokens");
      toast.success(`deployment ${r.id} queued — agent picks it up on the next heartbeat`);
      void reload();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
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
            <SelectValue placeholder="token…" />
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
          onChange={(e) => setTargetDir(e.target.value)}
          placeholder="/tmp/f0-tokens"
          className="h-8 w-44 font-mono text-xs"
        />
        <Button size="sm" disabled={busy || !tokenId} onClick={() => void deploy()}>
          <DownloadCloud className="h-3.5 w-3.5" />
          {busy ? "queuing…" : "deploy"}
        </Button>
      </div>
      {deployments.length === 0 ? (
        <p className="text-xs text-faint">
          No deployments yet — artifacts land on the next heartbeat.
        </p>
      ) : (
        <div className="space-y-1.5">
          {deployments.map((d) => (
            <div key={d.id} className="flex items-center gap-2.5 text-xs">
              <Badge variant="outline" className="font-mono">
                {d.kind}
              </Badge>
              <span className="min-w-0 flex-1 truncate font-mono">
                <InertText value={d.filename} />
              </span>
              <span className="max-w-40 truncate text-muted">
                <InertText value={d.targetDir} />
              </span>
              {d.status === "done" ? (
                <Badge variant="accent">done</Badge>
              ) : d.status === "failed" ? (
                <Badge variant="high" title={inertString(d.error ?? "")}>
                  failed
                </Badge>
              ) : (
                <Badge variant="medium">pending</Badge>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function AgentDrawer({
  agent,
  onClose,
  onChanged,
}: {
  agent: AgentRow | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [memo, setMemo] = useState("");
  const [editingSensors, setEditingSensors] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const { can } = useSession();

  useEffect(() => {
    setMemo(agent?.memo ?? "");
    setEditingSensors(false);
    setConfirming(false);
  }, [agent]);

  async function act(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    try {
      await fn();
      toast.success(done);
      onChanged();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={agent !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent>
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
                    initial={agent.sensors}
                    onDone={() => {
                      setEditingSensors(false);
                      onChanged();
                    }}
                  />
                )}
              </div>

              <Can permission="agents:write">
                <Separator />

                <DeployTokenSection agentId={agent.id} />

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
                              await api.deleteAgent(agent.id);
                              onClose();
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
  const canWrite = useSession().can("agents:write");
  const list = agents ?? [];
  const selected = list.find((a) => a.id === selectedId) ?? null;

  async function retireSelected() {
    setBulkBusy(true);
    const r = await deleteMany([...sel.sel], (id) => api.deleteAgent(id));
    setBulkBusy(false);
    if (r.failed > 0) toast.error(`${r.failed} agent(s) failed to retire`);
    else toast.success(`${r.ok} agent(s) retired — sensors stop on next heartbeat; uninstall on the host`);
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

      {canWrite && sel.sel.size > 0 && (
        <SelectionBar
          count={sel.sel.size}
          label="retire permanently"
          confirm={sel.confirm}
          setConfirm={sel.setConfirm}
          onDelete={() => void retireSelected()}
          onClear={sel.clear}
          busy={bulkBusy}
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

      <AddAgentDialog open={addOpen} onOpenChange={setAddOpen} />
      <AgentDrawer
        agent={selected}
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
        onChanged={() => void reload()}
      />
    </section>
  );
}
