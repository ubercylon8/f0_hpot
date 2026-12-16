import { useEffect, useState, type ReactNode } from "react";
import { KeyRound, Plus, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import {
  accessKeyCreateInputSchema,
  ROLE_PERMISSIONS,
  roleSchema,
  type Role,
  type UserRow,
} from "@f0/deception-shared";
import { useAuthConfig } from "@/lib/auth-config";
import { listUsers, disableUser, enableUser, endUserSessions } from "../api.js";
import { api, StepUpRequiredError, type AuthKeyRow, type ServerStatus } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { useServerStatus } from "@/lib/server-status";
import { Can, useSession } from "@/lib/session";
import { withStepUp } from "@/lib/step-up";
import { localDateTime, timeAgo } from "@/lib/time";
import { cn } from "@/lib/utils";
import { PageHeader } from "@/components/layout/PageHeader";
import { useReveal } from "@/components/NewKeyReveal";
import { useStepUp } from "@/components/StepUpDialog";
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
import { InertText, inertString } from "@/lib/inert-text";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const DAY_MS = 86_400_000;
/** The least privileged role: a new key gets more only when someone picks it. */
const DEFAULT_ROLE: Role = "viewer";
/** The button that opens the create dialog: focus returns to it when the new key is dismissed. */
const CREATE_KEY_BUTTON_ID = "create-access-key";
const focusCreateButton = () => document.getElementById(CREATE_KEY_BUTTON_ID);

// ------------------------------------------------------------ create dialog

/** The expiry field: empty is no expiry, else whole days from 1 to 3650. */
function parseDays(text: string): { ok: true; days: number | undefined } | { ok: false } {
  const t = text.trim();
  if (t === "") return { ok: true, days: undefined };
  if (!/^\d+$/.test(t)) return { ok: false };
  const days = Number(t);
  return days >= 1 && days <= 3650 ? { ok: true, days } : { ok: false };
}

function CreateKeyDialog({ onCreated }: { onCreated: () => void }) {
  const { me } = useSession();
  const reveal = useReveal();
  // In open mode the first key ends open mode; only an admin key can then
  // create others, so it has to be one.
  const firstKey = me?.kind === "anonymous";
  const [open, setOpen] = useState(false);
  const [label, setLabel] = useState("");
  const [role, setRole] = useState<Role>(DEFAULT_ROLE);
  const [daysText, setDaysText] = useState("");
  const [busy, setBusy] = useState(false);
  /** The API's refusal, shown in the dialog (the form stays as it was). */
  const [refusal, setRefusal] = useState<string | null>(null);
  // A new key is a bearer that is never asked, so a session that last
  // confirmed its own key over 5 minutes ago is asked for it first (the API
  // refuses the mint with step_up_required).
  const stepUp = useStepUp("create_key");

  const days = parseDays(daysText);
  const effectiveRole: Role = firstKey ? "admin" : role;
  const parsed = accessKeyCreateInputSchema.safeParse({
    label: label.trim(),
    role: effectiveRole,
    ...(days.ok && days.days !== undefined ? { expires_in_days: days.days } : {}),
  });
  const valid = days.ok && parsed.success;

  function reset() {
    setLabel("");
    setRole(DEFAULT_ROLE);
    setDaysText("");
    setRefusal(null);
  }

  async function submit() {
    if (!parsed.success || !days.ok) return;
    setBusy(true);
    setRefusal(null);
    try {
      const input = parsed.data;
      const created = await withStepUp(() => api.createAuthKey(input), stepUp.ask);
      setOpen(false);
      reset();
      // The key is on screen before anything else can happen.
      reveal(created, { signIn: firstKey, returnFocus: focusCreateButton });
      // A first key closes open mode: until its sign-in is done every
      // request answers 401, so the list reloads with the new session.
      if (!firstKey) onCreated();
    } catch (err) {
      if (err instanceof StepUpRequiredError) {
        setRefusal("No key was created: your access key was not confirmed.");
        return;
      }
      // request() prefixes the status: "400: <the API's message>".
      setRefusal((err instanceof Error ? err.message : String(err)).replace(/^\d{3}: /, ""));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Button id={CREATE_KEY_BUTTON_ID} size="sm" variant="outline" onClick={() => setOpen(true)}>
        <Plus className="h-3.5 w-3.5" />
        create key
      </Button>
      <Dialog
        open={open}
        onOpenChange={(o) => {
          setOpen(o);
          if (!o) reset();
        }}
      >
        <DialogContent
          className="max-w-md"
          onCloseAutoFocus={(e) => {
            const button = focusCreateButton();
            if (button) {
              e.preventDefault();
              button.focus();
            }
          }}
        >
          <DialogHeader>
            <DialogTitle>New access key</DialogTitle>
            <DialogDescription>
              The key is shown once, when it is created. Only its hash is stored.
            </DialogDescription>
          </DialogHeader>
          <form
            className="space-y-4"
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
          >
            <div className="space-y-1.5">
              <Label htmlFor="key-label">Label</Label>
              <Input
                id="key-label"
                autoFocus
                maxLength={128}
                placeholder="who or what uses it (laptop, ci-runner)"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="key-role">Role</Label>
              <Select value={effectiveRole} onValueChange={(v) => setRole(roleSchema.parse(v))} disabled={firstKey}>
                <SelectTrigger id="key-role" aria-label="Role">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {roleSchema.options.map((r) => (
                    <SelectItem key={r} value={r}>
                      {r}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-[11px] text-faint">
                {firstKey
                  ? "The first key is an admin key: creating it ends open mode, and only an admin key can create others."
                  : `Can: ${ROLE_PERMISSIONS[effectiveRole].join(", ")}`}
              </p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="key-expiry">Expires in (days)</Label>
              <div className="flex items-center gap-3">
                <Input
                  id="key-expiry"
                  // Text, not number: a number field reports "" for text it cannot
                  // parse, which would read as "no expiry".
                  type="text"
                  inputMode="numeric"
                  maxLength={4}
                  placeholder="never"
                  value={daysText}
                  onChange={(e) => setDaysText(e.target.value)}
                  className="w-28"
                  aria-invalid={!days.ok}
                  aria-describedby="key-expiry-hint"
                />
                <span
                  id="key-expiry-hint"
                  aria-live="polite"
                  className={cn("text-xs", days.ok ? "text-muted" : "text-danger")}
                  data-testid="expiry-preview"
                >
                  {!days.ok
                    ? "whole days from 1 to 3650"
                    : days.days === undefined
                      ? "no expiry"
                      : `expires ${localDateTime(new Date(Date.now() + days.days * DAY_MS).toISOString())}`}
                </span>
              </div>
            </div>
            {refusal && (
              <p className="text-xs text-danger" role="alert" data-testid="create-key-refusal">
                {refusal}
              </p>
            )}
            <DialogFooter>
              <Button type="button" variant="ghost" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" disabled={busy || !valid}>
                {busy ? "creating…" : "Create"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
      {/* Beside the create dialog, not in it: React carries a portal's events up its own
          tree, and the step-up form's submit must not reach this form's. */}
      {stepUp.dialog}
    </>
  );
}

// ------------------------------------------------------------ cards

function StatusRow({ label, ok, okText, badText }: { label: string; ok: boolean; okText: string; badText: string }) {
  return (
    <div className="flex items-center justify-between text-sm">
      <span className="text-muted">{label}</span>
      <Badge variant={ok ? "accent" : "medium"}>{ok ? okText : badText}</Badge>
    </div>
  );
}

function ServerStatusCard({ status }: { status: ServerStatus }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Server status</CardTitle>
        <CardDescription>Runtime configuration of this f0_hpot API</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2.5">
        <StatusRow
          label="GeoIP enrichment (F0_GEOIP_DB)"
          ok={status.geoipEnabled}
          okText="enabled"
          badText="disabled"
        />
        <StatusRow
          label="Agent enrollment (F0_ENROLLMENT_TOKEN)"
          ok={status.enrollmentConfigured}
          okText="configured"
          badText="not set"
        />
        <div className="flex items-center justify-between text-sm">
          <span className="text-muted">Alert throttle</span>
          <span className="font-mono text-xs">
            {status.alertThrottlePerMinute}/min per token+IP
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

/** "<n> days", or "kept indefinitely" for 0 (the API keeps those rows). */
function retentionText(days: number): string {
  if (days === 0) return "kept indefinitely";
  return `${days} day${days === 1 ? "" : "s"}`;
}

function SecurityRow({ label, testId, children }: { label: ReactNode; testId?: string; children: ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-4 text-sm" data-testid={testId}>
      <span className="text-muted">{label}</span>
      <div className="text-right">{children}</div>
    </div>
  );
}

function EnvAdminUse({ lastUsedAt }: { lastUsedAt: string | null }) {
  if (lastUsedAt === null) return <span className="text-xs text-muted">Never used</span>;
  const recent = Date.now() - new Date(lastUsedAt).getTime() < 30 * DAY_MS;
  if (!recent) {
    return (
      <span className="text-xs text-muted" title={lastUsedAt}>
        Not used in the last 30 days
      </span>
    );
  }
  return (
    <div className="space-y-1">
      <Badge variant="medium" title={lastUsedAt}>
        Last used {localDateTime(lastUsedAt)}
      </Badge>
      <p className="max-w-64 text-[11px] text-faint">
        Replace it with named access keys: their actions are recorded under a name and a role.
      </p>
    </div>
  );
}

/** Admins only: the API sends these fields to a principal that may manage keys. */
function SecurityCard({ status }: { status: ServerStatus }) {
  const plaintext = status.secretsAtRest === "plaintext";
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-accent" /> Security
        </CardTitle>
        <CardDescription>How this API protects what it stores, and who can reach it</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <SecurityRow label="Encryption at rest" testId="secrets-at-rest">
          <Badge variant={plaintext ? "medium" : "accent"}>{plaintext ? "Plaintext" : "Encrypted"}</Badge>
        </SecurityRow>
        {plaintext && (
          <div className="rounded-md border border-warning/30 bg-warning-dim p-3 text-xs text-muted">
            <p className="text-warning">Stored secrets are kept unencrypted in the database file.</p>
            <ol className="mt-1.5 list-decimal space-y-1 pl-4">
              <li>
                Generate a key: <code className="font-mono text-foreground">openssl rand -base64 32</code>
              </li>
              <li>
                Set it as <code className="font-mono text-foreground">F0_MASTER_KEY</code> in the API's
                environment and restart the API.
              </li>
            </ol>
          </div>
        )}
        {status.secretsScrubPending && (
          <p className="text-xs text-warning" data-testid="secrets-scrub-pending">
            Old plaintext copies are still being removed from the database file. If that cannot finish now, it
            finishes at a later start.
          </p>
        )}
        <SecurityRow label="Open mode (no authentication)" testId="open-mode">
          <Badge variant={status.authOpenMode ? "high" : "accent"}>{status.authOpenMode ? "on" : "off"}</Badge>
        </SecurityRow>
        <SecurityRow label="Environment admin token (F0_ADMIN_TOKEN)" testId="env-admin">
          <EnvAdminUse lastUsedAt={status.envAdminLastUsedAt ?? null} />
        </SecurityRow>
        <div className="space-y-1.5 border-t border-border pt-3">
          <p className="text-xs font-medium text-muted">Retention</p>
          <SecurityRow label="Captured credentials" testId="retention-credentials">
            <span className="text-xs">{retentionText(status.retention.credentialDays)}</span>
          </SecurityRow>
          <SecurityRow label="Incidents" testId="retention-incidents">
            <span className="text-xs">{retentionText(status.retention.incidentDays)}</span>
          </SecurityRow>
          <SecurityRow label="Audit log" testId="retention-audit">
            <span className="text-xs">{retentionText(status.retention.auditDays)}</span>
          </SecurityRow>
        </div>
      </CardContent>
    </Card>
  );
}

function KeyExpiry({ expiresAt }: { expiresAt: string | null }) {
  if (expiresAt === null) return <span className="text-faint">never</span>;
  const expired = new Date(expiresAt).getTime() <= Date.now();
  return (
    <span className="inline-flex items-center gap-1.5" title={expiresAt}>
      {expired && <Badge variant="high">expired</Badge>}
      <span className={cn(expired && "text-danger line-through")}>
        {new Date(expiresAt).toLocaleDateString()}
      </span>
    </span>
  );
}

export function AccessKeysCard() {
  const { data: keys, error, reload } = usePoll<AuthKeyRow[]>(() => api.listAuthKeys());

  return (
    <Card className="lg:col-span-2">
      <CardHeader className="flex-row items-start justify-between gap-4">
        <div className="space-y-1.5">
          <CardTitle className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-accent" /> Access keys
          </CardTitle>
          <CardDescription>
            Keys for the console and the MCP server (F0_API_TOKEN). Each has a role; a key past its expiry
            no longer signs in.
          </CardDescription>
        </div>
        <Can permission="keys:manage">
          <CreateKeyDialog onCreated={() => void reload()} />
        </Can>
      </CardHeader>
      <CardContent>
        {error && <p className="text-sm text-danger">{error}</p>}
        {keys && keys.length === 0 && (
          <p className="text-xs text-faint">
            No access keys. With F0_OPEN_MODE=1 set and neither F0_ADMIN_TOKEN nor F0_INTERNAL_SECRET, the API
            runs in open mode while none exist.
          </p>
        )}
        {keys && keys.length > 0 && (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Label</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Created by</TableHead>
                <TableHead>Created</TableHead>
                <TableHead>Bearer uses</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="w-28" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {keys.map((k) => {
                const expired = k.expiresAt !== null && new Date(k.expiresAt).getTime() <= Date.now();
                return (
                  <TableRow
                    key={k.id}
                    data-expired={expired || undefined}
                    className={cn("text-xs", expired && "bg-danger-dim/40 text-muted")}
                  >
                    <TableCell>
                      <span className="block max-w-56 truncate text-foreground" title={inertString(`${k.label} (${k.id})`)}>
                        <InertText value={k.label} />
                      </span>
                    </TableCell>
                    <TableCell>
                      <Badge variant={k.role === "admin" ? "medium" : "outline"}>{k.role}</Badge>
                    </TableCell>
                    <TableCell>
                      <span className="block max-w-40 truncate" title={k.createdBy ? inertString(k.createdBy) : undefined}>
                        <InertText value={k.createdBy ?? "—"} />
                      </span>
                    </TableCell>
                    <TableCell title={k.createdAt}>{timeAgo(k.createdAt)}</TableCell>
                    <TableCell>{k.bearerUses?.toLocaleString() ?? "—"}</TableCell>
                    <TableCell title={k.lastUsedAt ?? undefined} data-testid="key-last-used">
                      {k.lastUsedAt ? timeAgo(k.lastUsedAt) : "never"}
                    </TableCell>
                    <TableCell data-testid="key-expires">
                      <KeyExpiry expiresAt={k.expiresAt} />
                    </TableCell>
                    <TableCell className="text-right">
                      <Can permission="keys:manage">
                        <ConfirmButton
                          label="revoke"
                          title="Revoking the key this browser is using signs you out."
                          onConfirm={() =>
                            void api
                              .deleteAuthKey(k.id)
                              .then(() => void reload())
                              .then(() => toast.success(`key "${inertString(k.label)}" revoked`))
                              .catch((err: unknown) =>
                                toast.error(err instanceof Error ? err.message : String(err)),
                              )
                          }
                        />
                      </Can>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function PeopleCard() {
  const { me } = useSession();
  const [users, setUsers] = useState<UserRow[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [revision, setRevision] = useState(0);

  // Listing people is audited. Read on entry and after changes, without polling.
  useEffect(() => {
    let current = true;
    void listUsers().then(
      (rows) => { if (current) setUsers(rows); },
      () => { if (current) setFailed(true); },
    );
    return () => { current = false; };
  }, [revision]);

  function refresh() {
    setUsers(null);
    setFailed(false);
    setRevision((n) => n + 1);
  }

  async function change(action: () => Promise<void | number>) {
    setBusy(true);
    try {
      const ended = await action();
      if (typeof ended === "number") toast.success(`Ended ${ended} session${ended === 1 ? "" : "s"}.`);
      refresh();
    } catch {
      toast.error("Could not complete the action. Try again.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="lg:col-span-2" data-testid="people-card">
      <CardHeader><CardTitle>People</CardTitle></CardHeader>
      <CardContent>
        {failed ? (
          <p role="alert" className="text-danger">
            Could not load people. <Button variant="ghost" onClick={refresh}>Retry</Button>
          </p>
        ) : !users ? (
          <p>Loading…</p>
        ) : users.length === 0 ? (
          <p>No one has signed in through the identity provider yet.</p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Email</TableHead>
                <TableHead>Role</TableHead>
                <TableHead>Last sign-in</TableHead>
                <TableHead>State</TableHead>
                <TableHead>Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {users.map((user) => {
                const own = me?.kind === "user" && me.id === user.id;
                return (
                  <TableRow key={user.id}>
                    <TableCell className="max-w-56 whitespace-normal break-all">
                      <InertText value={user.name ?? "—"} /> {own && <Badge>you</Badge>}
                    </TableCell>
                    <TableCell className="max-w-56 whitespace-normal break-all">
                      <InertText value={user.email ?? "—"} />
                    </TableCell>
                    <TableCell>{user.role}</TableCell>
                    <TableCell>{user.lastSignInAt ? localDateTime(user.lastSignInAt) : "—"}</TableCell>
                    <TableCell>{user.disabledAt ? `disabled since ${localDateTime(user.disabledAt)}` : "active"}</TableCell>
                    <TableCell>
                      {!own && (
                        <ConfirmButton
                          label={user.disabledAt ? "Enable" : "Disable"}
                          busy={busy}
                          onConfirm={() => void change(() => user.disabledAt ? enableUser(user.id) : disableUser(user.id))}
                        />
                      )}
                      <ConfirmButton
                        label="End sessions"
                        busy={busy}
                        onConfirm={() => void change(() => endUserSessions(user.id))}
                      />
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

export function SettingsPage() {
  const { config } = useAuthConfig();
  // The shell's status (one GET /status for the console, every 30 s).
  const { status, error } = useServerStatus();
  const { me } = useSession();

  return (
    <section className="space-y-4">
      <PageHeader title="Settings" description="Access control and server configuration" />
      {error && <p className="text-sm text-danger">{error}</p>}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {status && <ServerStatusCard status={status} />}
        {status?.secretsAtRest !== undefined && (
          <Can permission="keys:manage">
            <SecurityCard status={status} />
          </Can>
        )}
        {/* A new principal (the first key signing in) reads the list afresh. */}
        <AccessKeysCard key={me?.id ?? "none"} />
        {config?.oidc.enabled && (
          <Can permission="keys:manage">
            <PeopleCard key={me?.id} />
          </Can>
        )}
      </div>
    </section>
  );
}
