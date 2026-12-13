import { useCallback, useEffect, useRef, useState } from "react";
import { Plus, Send } from "lucide-react";
import { toast } from "sonner";
import {
  CHANNEL_SECRET_REQUIRED,
  MAX_CONFIG_URL_CHARS,
  tokenTypeSchema,
  type AlertChannelFilter,
} from "@f0/deception-shared";
import { api, ApiError, type AlertChannel, type ChannelDelivery } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { CHANNEL_FILTER_TAGS_MAX, parseTagInput } from "@/lib/organisation";
import { Can } from "@/lib/session";
import { InertText, inertString } from "@/lib/inert-text";
import { SEVERITY_THRESHOLDS, thresholdLine, type SeverityThreshold } from "@/lib/severity";
import { clockTime, formatDuration, timeAgo } from "@/lib/time";
import { PageHeader } from "@/components/layout/PageHeader";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ConfirmButton";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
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
import { Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

interface FieldSpec {
  key: string;
  label: string;
  required?: boolean;
  secret?: boolean;
  number?: boolean;
  placeholder?: string;
  hint?: string;
}

const KIND_FIELDS: Record<string, FieldSpec[]> = {
  webhook: [
    { key: "url", label: "URL", required: true, placeholder: "https://hooks.slack.com/…" },
    { key: "secret", label: "Signing secret (optional)", secret: true },
  ],
  email: [
    { key: "smtp_host", label: "SMTP host", required: true },
    { key: "smtp_port", label: "SMTP port", number: true, placeholder: "587" },
    { key: "smtp_user", label: "SMTP user (optional)" },
    { key: "smtp_pass", label: "SMTP password (optional)", secret: true },
    { key: "from", label: "From address", required: true, placeholder: "f0_hpot@example.com" },
    { key: "to", label: "To address", required: true, placeholder: "soc@example.com" },
    { key: "subject_prefix", label: "Subject prefix (optional)", placeholder: "[f0_hpot]" },
  ],
  syslog: [
    { key: "host", label: "SIEM host", required: true },
    { key: "port", label: "Port", number: true, placeholder: "514" },
    { key: "app_name", label: "App name (optional)", placeholder: "f0_hpot" },
  ],
  elasticsearch: [
    { key: "url", label: "URL", required: true, placeholder: "https://es.example.com:9200" },
    { key: "index", label: "Index (optional)", placeholder: "f0-incidents" },
    { key: "username", label: "Username (optional)" },
    { key: "password", label: "Password (optional)", secret: true },
  ],
  loki: [
    { key: "url", label: "Base URL", required: true, placeholder: "http://loki:3100", hint: "base URL only — /loki/api/v1/push is appended" },
    { key: "tenant_id", label: "Tenant ID (optional)" },
  ],
};

const KIND_LABELS: Record<string, string> = {
  webhook: "Webhook",
  email: "Email (SMTP)",
  syslog: "Syslog (UDP)",
  elasticsearch: "Elasticsearch",
  loki: "Grafana Loki",
};

/** Kinds whose backends want every incident (indexing, log shipping). */
const EVERY_INCIDENT_KINDS = new Set(["elasticsearch", "loki", "syslog"]);

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err));

/** Config fields that hold a URL, which the API takes up to MAX_CONFIG_URL_CHARS long. */
const URL_FIELDS = new Set(["url"]);

/** Why a URL field's value cannot be sent, or null. */
function urlTooLong(key: string, value: string): string | null {
  const n = value.trim().length;
  return URL_FIELDS.has(key) && n > MAX_CONFIG_URL_CHARS
    ? `A URL is at most ${MAX_CONFIG_URL_CHARS} characters (this one has ${n}).`
    : null;
}

/**
 * How a webhook signs its requests. A config stored before the field
 * existed has none, and is legacy (as the API reads it).
 */
function webhookSigning(c: AlertChannel): "hmac" | "legacy" {
  return c.config["signing"] === "hmac" ? "hmac" : "legacy";
}

function receivesLine(c: AlertChannel): string {
  const sev = thresholdLine(c.filter?.minSeverity);
  const n = c.filter?.tokenTypes?.length ?? 0;
  const types = n > 0 ? `${n} token type${n === 1 ? "" : "s"}` : "all token types";
  const tags = c.filter?.tags ?? [];
  const tagged = tags.length > 0 ? ` · tokens tagged ${tags.join(", ")}` : "";
  return `receives: ${sev} · ${types}${tagged} · ${c.throttle ? "throttled" : "every incident"}`;
}

function endpointSummary(c: AlertChannel): string {
  const g = (k: string) => (typeof c.config[k] === "string" ? String(c.config[k]) : "");
  switch (c.kind) {
    case "webhook":
    case "elasticsearch":
    case "loki":
      // A sealed URL that did not open reads null: say so, never guess.
      return c.config["url"] === null ? "URL not shown: it cannot be read" : g("url");
    case "syslog":
      return `${g("host")}:${typeof c.config["port"] === "number" ? c.config["port"] : 514}`;
    case "email":
      return `${g("from")} → ${g("to")} via ${g("smtp_host")}`;
    default:
      return "";
  }
}

function ChannelDialog({
  open,
  onOpenChange,
  onSaved,
  channel,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onSaved: () => void;
  /** Present when editing an existing channel; absent when adding one. */
  channel?: AlertChannel | null;
}) {
  const editing = !!channel;
  const [kind, setKind] = useState("webhook");
  const [values, setValues] = useState<Record<string, string>>({});
  const [label, setLabel] = useState("");
  const [minSeverity, setMinSeverity] = useState<"any" | SeverityThreshold>("any");
  const [tokenTypes, setTokenTypes] = useState<string[]>([]);
  // Token tags as typed (any of them routes an incident here).
  const [tagText, setTagText] = useState("");
  const tagParse = parseTagInput(tagText, CHANNEL_FILTER_TAGS_MAX);
  const [system, setSystem] = useState(true);
  const [everyIncident, setEveryIncident] = useState(false);
  const [busy, setBusy] = useState(false);
  // The API's own words when it refuses the save (a 400).
  const [refused, setRefused] = useState<string | null>(null);
  // The API's reason when an edit needs the stored secret typed again (the
  // channel would send somewhere else, or would send the secret itself).
  const [secretNeeded, setSecretNeeded] = useState<string | null>(null);

  const fields = KIND_FIELDS[kind] ?? [];

  // Values are keyed by field name and several kinds share "url"; without
  // this, switching kind (or reopening the dialog) carried the previous
  // entry over into a channel it doesn't belong to. When editing, seed from
  // the channel — except secrets, which arrive masked and are left blank.
  useEffect(() => {
    if (!open) return;
    if (channel) {
      setKind(channel.kind);
      const seeded: Record<string, string> = {};
      for (const f of KIND_FIELDS[channel.kind] ?? []) {
        const v = (channel.config as Record<string, unknown>)[f.key];
        if (f.secret) continue;
        if (v !== undefined && v !== null) seeded[f.key] = String(v);
      }
      setValues(seeded);
      setLabel(channel.label);
      const ms = channel.filter?.minSeverity;
      setMinSeverity(ms === undefined || ms === "low" ? "any" : ms);
      setTokenTypes(channel.filter?.tokenTypes ?? []);
      setTagText((channel.filter?.tags ?? []).join(", "));
      setSystem(channel.filter?.system ?? true);
      setEveryIncident(!channel.throttle);
    } else {
      setValues({});
      setEveryIncident(EVERY_INCIDENT_KINDS.has(kind));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind, open, channel?.id]);

  // Label and routing start fresh each time the add dialog opens.
  useEffect(() => {
    if (open) {
      setRefused(null);
      setSecretNeeded(null);
    }
    if (open && !channel) {
      setLabel("");
      setMinSeverity("any");
      setTokenTypes([]);
      setTagText("");
      setSystem(true);
    }
  }, [open, channel]);

  async function create() {
    const trimmedLabel = label.trim();
    if (!trimmedLabel) {
      toast.error("Label is required");
      return;
    }
    const config: Record<string, unknown> = {};
    for (const f of fields) {
      const v = (values[f.key] ?? "").trim();
      // A blank secret while editing means "keep the stored one", which the
      // client can never display — so it is not a missing required value.
      if (f.required && !v && !(editing && f.secret)) {
        toast.error(`${f.label} is required`);
        return;
      }
      if (!v) continue;
      const tooLong = urlTooLong(f.key, v);
      if (tooLong) {
        toast.error(tooLong);
        return;
      }
      config[f.key] = f.number ? Number(v) : v;
    }
    // A new webhook signs with HMAC; the console offers no other choice.
    if (!channel && kind === "webhook") config["signing"] = "hmac";
    if (tagParse.error !== null) {
      toast.error(`Token tags: ${tagParse.error}`);
      return;
    }
    // tokenIds is API-only; carry it through an edit untouched.
    const f: AlertChannelFilter = {};
    if (minSeverity !== "any") f.minSeverity = minSeverity;
    if (tokenTypes.length > 0) f.tokenTypes = tokenTypes as AlertChannelFilter["tokenTypes"];
    if (tagParse.tags.length > 0) f.tags = tagParse.tags;
    if (!system) f.system = false;
    if (channel?.filter?.tokenIds) f.tokenIds = channel.filter.tokenIds;
    const filter = Object.keys(f).length > 0 ? f : null;
    setBusy(true);
    setRefused(null);
    setSecretNeeded(null);
    try {
      if (channel) {
        await api.updateChannel(channel.id, {
          label: trimmedLabel,
          config,
          filter,
          throttle: !everyIncident,
        });
        toast.success(`${KIND_LABELS[kind]} channel updated`);
      } else {
        await api.createChannel(kind, trimmedLabel, config, filter, !everyIncident);
        toast.success(`${KIND_LABELS[kind]} channel added`);
      }
      setValues({});
      onSaved();
      onOpenChange(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 400 && err.code === CHANNEL_SECRET_REQUIRED) {
        // Shown at the secret field, where the answer goes.
        setSecretNeeded(err.message.replace(/^400: /, ""));
      } else if (err instanceof ApiError && err.status === 400) setRefused(err.message);
      else toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{editing ? "Edit alert channel" : "Add alert channel"}</DialogTitle>
          <DialogDescription>
            {editing
              ? "Changes take effect on the next incident. Leave a secret blank to keep the stored value."
              : "New incidents go to every enabled channel whose filter accepts them. A throttled channel gets one alert per source, then digests; an every-incident channel gets each one."}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label>Kind</Label>
            {/* Kind defines the config shape; changing it would be a
                different channel, so it is fixed once created. */}
            <Select value={kind} onValueChange={setKind} disabled={editing}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {Object.entries(KIND_LABELS).map(([id, label]) => (
                  <SelectItem key={id} value={id}>
                    {label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="channel-label">Label</Label>
            <Input
              id="channel-label"
              placeholder="soc-pager"
              maxLength={80}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          {fields.map((f) => {
            const tooLong = urlTooLong(f.key, values[f.key] ?? "");
            return (
              <div key={f.key} className="space-y-1.5">
                <Label>{f.label}</Label>
                <Input
                  type={f.secret ? "password" : f.number ? "number" : "text"}
                  placeholder={editing && f.secret ? "unchanged" : f.placeholder}
                  value={values[f.key] ?? ""}
                  aria-invalid={tooLong ? true : undefined}
                  onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}
                />
                {f.hint && <p className="text-xs text-faint">{f.hint}</p>}
                {tooLong && <p className="text-xs text-danger">{tooLong}</p>}
                {f.secret && secretNeeded && !(values[f.key] ?? "").trim() && (
                  <p role="alert" data-testid="channel-secret-required" className="text-xs text-danger">
                    Not saved: <InertText value={secretNeeded} />.
                  </p>
                )}
              </div>
            );
          })}
          {kind === "webhook" && !editing && (
            <p className="text-xs text-faint">
              With a secret, each request is signed with HMAC-SHA256 in the{" "}
              <code className="font-mono">x-f0-signature-256</code> header:{" "}
              <code className="font-mono">t=&lt;unix seconds&gt;,v1=&lt;hex HMAC of t + &quot;.&quot; + body&gt;</code>.
              The receiver checks it with the same secret.
            </p>
          )}
          <div className="space-y-1.5">
            <Label>Minimum severity</Label>
            <Select value={minSeverity} onValueChange={(v) => setMinSeverity(v as typeof minSeverity)}>
              <SelectTrigger>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="any">any</SelectItem>
                {SEVERITY_THRESHOLDS.map((s) => (
                  <SelectItem key={s} value={s}>
                    {s}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label>Token types</Label>
            <div className="grid max-h-32 grid-cols-2 gap-x-3 gap-y-1 overflow-y-auto rounded-md border border-border p-2">
              {tokenTypeSchema.options.map((t) => (
                <label key={t} className="flex items-center gap-2 text-xs text-muted">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-accent"
                    checked={tokenTypes.includes(t)}
                    onChange={(e) =>
                      setTokenTypes(
                        e.target.checked ? [...tokenTypes, t] : tokenTypes.filter((x) => x !== t),
                      )
                    }
                  />
                  {t}
                </label>
              ))}
            </div>
            <p className="text-xs text-faint">none selected = all token types</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="channel-tags">Token tags (any of)</Label>
            <Input
              id="channel-tags"
              placeholder="prod, finance"
              value={tagText}
              spellCheck={false}
              autoComplete="off"
              aria-invalid={tagParse.error !== null ? true : undefined}
              aria-describedby="channel-tags-hint"
              onChange={(e) => setTagText(e.target.value)}
            />
            {tagParse.error !== null ? (
              <p id="channel-tags-hint" className="text-xs text-danger">
                {tagParse.error}
              </p>
            ) : (
              <p id="channel-tags-hint" className="text-xs text-faint">
                none = every token; with tags, only incidents on a token carrying one of them (at most{" "}
                {CHANNEL_FILTER_TAGS_MAX}). System alerts are not routed by tag.
              </p>
            )}
          </div>
          <div className="flex items-center justify-between gap-3">
            <Label htmlFor="channel-system">Pipeline health alerts</Label>
            <Switch id="channel-system" checked={system} onCheckedChange={setSystem} />
          </div>
          <div className="flex items-center justify-between gap-3">
            <Label htmlFor="channel-every">Send every incident (no throttling)</Label>
            <Switch id="channel-every" checked={everyIncident} onCheckedChange={setEveryIncident} />
          </div>
          {refused && (
            <p role="alert" className="text-xs text-danger">
              The API refused the channel: <InertText value={refused} />
            </p>
          )}
        </div>
        <DialogFooter>
          <Button onClick={() => void create()} disabled={busy || tagParse.error !== null}>
            {busy ? "saving…" : editing ? "Save changes" : "Add channel"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function DeliveriesSheet({
  channel,
  onClose,
  onChanged,
}: {
  channel: AlertChannel | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const id = channel?.id;
  const { data, error, reload } = usePoll<ChannelDelivery[]>(
    useCallback(() => (id ? api.listDeliveries(id) : Promise.resolve([])), [id]),
    5_000,
  );
  useEffect(() => {
    void reload();
  }, [id, reload]);
  const rows = id ? (data ?? []) : [];

  async function retry(deliveryId: string) {
    try {
      await api.retryDelivery(deliveryId);
      toast.success("delivery queued for retry");
      await reload();
      onChanged();
    } catch (err) {
      toast.error(errText(err));
    }
  }

  return (
    <Sheet open={channel !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="sm:max-w-3xl">
        <SheetHeader>
          <SheetTitle>Deliveries</SheetTitle>
          <SheetDescription className="wrap-anywhere">
            {channel ? (
              <>
                {channel.kind} · <InertText value={channel.label} />
              </>
            ) : (
              ""
            )}{" "}
            — most recent first
          </SheetDescription>
        </SheetHeader>
        <SheetBody>
          {error && <p className="text-sm text-danger">{error}</p>}
          {rows.length === 0 && !error && <p className="text-sm text-faint">No deliveries yet.</p>}
          {rows.length > 0 && (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>time</TableHead>
                  <TableHead>kind</TableHead>
                  <TableHead>status</TableHead>
                  <TableHead>attempts</TableHead>
                  <TableHead>last error</TableHead>
                  <TableHead />
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((d) => (
                  <TableRow key={d.id}>
                    <TableCell className="whitespace-nowrap text-xs">
                      {new Date(d.createdAt).toLocaleString()}
                    </TableCell>
                    <TableCell className="text-xs">{d.kind}</TableCell>
                    <TableCell>
                      <Badge variant={d.status === "dead" ? "high" : d.status === "sent" ? "accent" : "default"}>
                        {d.status}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">{d.attempts}</TableCell>
                    <TableCell className="max-w-56 text-xs text-muted wrap-anywhere">
                      {d.lastError ? <InertText value={d.lastError} /> : ""}
                    </TableCell>
                    <TableCell>
                      {(d.status === "pending" || d.status === "dead") && (
                        <Can permission="channels:write">
                          <Button variant="outline" size="sm" onClick={() => void retry(d.id)}>
                            retry
                          </Button>
                        </Can>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </SheetBody>
      </SheetContent>
    </Sheet>
  );
}

function ChannelCard({
  channel,
  onChanged,
  onEdit,
  onDeliveries,
}: {
  channel: AlertChannel;
  onChanged: () => void;
  onEdit: () => void;
  onDeliveries: () => void;
}) {
  const [busy, setBusy] = useState<"test" | "toggle" | "retry" | "signing" | null>(null);
  const [confirmSigning, setConfirmSigning] = useState(false);
  const signingTrigger = useRef<HTMLButtonElement>(null);
  const signingCancel = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);
  const h = channel.health;

  // Opening puts focus on cancel, the choice that changes nothing; cancel
  // gives it back to the trigger. After a switch the trigger is gone: the
  // channel is HMAC from then on.
  useEffect(() => {
    if (confirmSigning) signingCancel.current?.focus();
    else if (returnFocus.current) {
      returnFocus.current = false;
      signingTrigger.current?.focus();
    }
  }, [confirmSigning]);

  function cancelSigning() {
    returnFocus.current = true;
    setConfirmSigning(false);
  }
  const unreadable = channel.storedSecretError !== undefined;
  const signing = channel.kind === "webhook" ? webhookSigning(channel) : null;

  /** Legacy to HMAC; the console offers no way back. */
  async function switchToHmac() {
    setBusy("signing");
    try {
      await api.updateChannel(channel.id, { config: { signing: "hmac" } });
      toast.success("webhook now signs with HMAC");
      setConfirmSigning(false);
      onChanged();
    } catch (err) {
      toast.error(errText(err));
    } finally {
      setBusy(null);
    }
  }

  async function test() {
    setBusy("test");
    try {
      await api.testChannel(channel.id);
      // syslog is UDP fire-and-forget: the sender resolves on a timer
      // whether or not anything is listening, so promising delivery here
      // would be a lie.
      if (channel.kind === "syslog") {
        toast.success("test datagram sent — UDP delivery is unverified");
      } else {
        toast.success(`test alert delivered via ${channel.kind}`);
      }
    } catch (err) {
      toast.error(errText(err));
    } finally {
      setBusy(null);
    }
  }

  async function toggle(enabled: boolean) {
    setBusy("toggle");
    try {
      await api.updateChannel(channel.id, { enabled });
      toast.success(enabled ? "channel enabled" : "channel disabled (failure counter reset)");
      onChanged();
    } catch (err) {
      toast.error(errText(err));
    } finally {
      setBusy(null);
    }
  }

  /** Retry the oldest pending delivery; the worker takes the rest in order. */
  async function retryNow() {
    setBusy("retry");
    try {
      const rows = await api.listDeliveries(channel.id);
      const oldest = rows.filter((d) => d.status === "pending").at(-1);
      if (!oldest) {
        toast.error("nothing pending to retry");
        return;
      }
      await api.retryDelivery(oldest.id);
      toast.success("retry queued");
      onChanged();
    } catch (err) {
      toast.error(errText(err));
    } finally {
      setBusy(null);
    }
  }

  const nextRetry = h.nextAttemptAt
    ? `, next retry in ${formatDuration(new Date(h.nextAttemptAt).getTime() - Date.now())}`
    : "";

  return (
    <Card>
      <CardContent className="space-y-2 p-4">
        <div className="flex items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-2.5">
            <Badge variant="accent">{KIND_LABELS[channel.kind] ?? channel.kind}</Badge>
            <span className="min-w-0 truncate text-sm font-medium" title={inertString(channel.label)}>
              {channel.kind} · <InertText value={channel.label} />
            </span>
            <span className="shrink-0 font-mono text-xs text-faint">{channel.id}</span>
            {!channel.enabled && <Badge variant="default">disabled</Badge>}
            {channel.legacyBreakerDisabled && (
              <Badge variant="high">disabled by the old circuit breaker</Badge>
            )}
            {unreadable && <Badge variant="high">stored secret unreadable</Badge>}
          </div>
          <Can permission="channels:write">
            <Switch
              checked={channel.enabled}
              disabled={busy !== null}
              onCheckedChange={(v) => void toggle(v)}
              title={channel.enabled ? "disable channel" : "enable channel"}
            />
          </Can>
        </div>
        <div className="min-w-0">
          <p className="truncate font-mono text-xs text-muted">
            <InertText value={endpointSummary(channel)} />
          </p>
          <p className="mt-0.5 text-xs text-muted wrap-anywhere">
            <InertText value={receivesLine(channel)} />
          </p>
          {signing && (
            <p className="mt-0.5 text-xs text-muted">
              <span className={signing === "hmac" ? "text-accent" : "text-warning"}>
                {signing === "hmac" ? "HMAC signature" : "Legacy secret header"}
              </span>
              {signing === "hmac" ? " · x-f0-signature-256" : " · the secret itself in x-f0-signature"}
              {channel.config["secret"] === undefined && " · no secret set: requests are not signed"}
            </p>
          )}
          {unreadable && (
            <p className="mt-0.5 text-xs text-danger">
              A stored secret of this channel cannot be read, so it cannot send. Check that the API runs with the
              master key (F0_MASTER_KEY) its secrets were sealed with; if it does, the stored value is damaged:
              delete the channel and add it again. Editing is off, so the stored values are not overwritten.
            </p>
          )}
          {h.state === "failing" && h.failingSince && (
            <>
              <p className="mt-0.5 text-xs text-danger">
                ● failing since {clockTime(h.failingSince)} — {h.queued} queued{nextRetry}
              </p>
              {h.lastError && (
                <p className="text-xs text-danger/80 wrap-anywhere">
                  {h.lastErrorClass && (
                    <Badge variant="high" className="mr-1.5" title="the kind of failure, as the API classed it">
                      {h.lastErrorClass}
                    </Badge>
                  )}
                  last error: <InertText value={h.lastError} />
                </p>
              )}
            </>
          )}
          <p className="mt-0.5 text-[11px] text-faint">
            {h.lastSuccessAt ? `last delivered ${clockTime(h.lastSuccessAt)}` : "never delivered"}
            {" · "}added {timeAgo(channel.createdAt)}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Can permission="channels:write">
            <Button variant="outline" size="sm" disabled={busy !== null} onClick={() => void test()}>
              <Send className="h-3.5 w-3.5" />
              {busy === "test" ? "sending…" : "test"}
            </Button>
            <Button
              variant="ghost"
              size="sm"
              disabled={busy !== null || unreadable}
              title={unreadable ? "editing is off while a stored secret cannot be read" : undefined}
              onClick={onEdit}
            >
              edit
            </Button>
            {signing === "legacy" && !confirmSigning && (
              <Button
                ref={signingTrigger}
                variant="outline"
                size="sm"
                disabled={busy !== null}
                onClick={() => setConfirmSigning(true)}
              >
                Switch to HMAC
              </Button>
            )}
          </Can>
          <Button variant="ghost" size="sm" onClick={onDeliveries}>
            deliveries
          </Button>
          <Can permission="channels:write">
            {h.queued > 0 && (
              <Button variant="outline" size="sm" disabled={busy !== null} onClick={() => void retryNow()}>
                {busy === "retry" ? "retrying…" : "retry now"}
              </Button>
            )}
            <ConfirmButton
              label="delete"
              disabled={busy !== null}
              onConfirm={() =>
                void api
                  .deleteChannel(channel.id)
                  .then(onChanged)
                  .then(() => toast.success("channel deleted"))
                  .catch((err: unknown) => toast.error(errText(err)))
              }
            />
          </Can>
        </div>
        {confirmSigning && (
          <div
            role="group"
            aria-label="Confirm switch to HMAC"
            className="space-y-2 rounded-md border border-warning/30 bg-warning-dim p-3 text-xs"
          >
            <p className="text-foreground">
              From the next delivery, requests carry an HMAC-SHA256 signature in{" "}
              <code className="font-mono">x-f0-signature-256</code> (
              <code className="font-mono">t=&lt;unix seconds&gt;,v1=&lt;hex HMAC of t + &quot;.&quot; + body&gt;</code>)
              instead of the secret itself in <code className="font-mono">x-f0-signature</code>.
            </p>
            <p className="text-warning">
              The receiver must already verify <code className="font-mono">x-f0-signature-256</code>, or it will refuse
              every alert. The switch cannot be undone from the console.
            </p>
            <div className="flex gap-2">
              <Button size="sm" disabled={busy !== null} onClick={() => void switchToHmac()}>
                {busy === "signing" ? "switching…" : "confirm switch to HMAC"}
              </Button>
              <Button ref={signingCancel} variant="outline" size="sm" onClick={cancelSigning}>
                cancel
              </Button>
            </div>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

export function ChannelsPage() {
  const { data: channels, error, loading, reload } = usePoll<AlertChannel[]>(() => api.listChannels());
  const [addOpen, setAddOpen] = useState(false);
  const [editing, setEditing] = useState<AlertChannel | null>(null);
  const [viewing, setViewing] = useState<AlertChannel | null>(null);
  const list = channels ?? [];

  return (
    <section className="space-y-4">
      <PageHeader title="Alert Channels" description="Where incident alerts are delivered">
        <Can permission="channels:write">
          <Button onClick={() => setAddOpen(true)}>
            <Plus className="h-4 w-4" />
            Add channel
          </Button>
        </Can>
      </PageHeader>
      {error && <p className="text-sm text-danger">{error}</p>}
      <div className="space-y-2">
        {list.map((c) => (
          <ChannelCard
            key={c.id}
            channel={c}
            onChanged={() => void reload()}
            onEdit={() => setEditing(c)}
            onDeliveries={() => setViewing(c)}
          />
        ))}
        {list.length === 0 && (
          <Card>
            <CardHeader>
              <CardTitle>{loading && !channels ? "Loading channels…" : "No channels yet"}</CardTitle>
              <CardDescription>
                Alerts only appear in the console until you add a delivery channel.
              </CardDescription>
            </CardHeader>
          </Card>
        )}
      </div>
      <ChannelDialog open={addOpen} onOpenChange={setAddOpen} onSaved={() => void reload()} />
      <ChannelDialog
        open={editing !== null}
        onOpenChange={(o) => !o && setEditing(null)}
        onSaved={() => void reload()}
        channel={editing}
      />
      <DeliveriesSheet
        channel={viewing}
        onClose={() => setViewing(null)}
        onChanged={() => void reload()}
      />
    </section>
  );
}
