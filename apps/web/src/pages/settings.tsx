import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import { Copy, KeyRound, Plus, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import {
  accessKeyCreateInputSchema,
  ROLE_PERMISSIONS,
  roleSchema,
  type Role,
} from "@f0/deception-shared";
import { api, login, type AuthKeyRow, type CreatedAuthKey, type ServerStatus } from "../api.js";
import { usePoll } from "@/lib/use-poll";
import { Can, useSession } from "@/lib/session";
import { timeAgo } from "@/lib/time";
import { cn } from "@/lib/utils";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const DAY_MS = 86_400_000;
/** The least privileged role: a new key gets more only when someone picks it. */
const DEFAULT_ROLE: Role = "viewer";

/** Local date and time, for a moment the operator acts on. */
function localDateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

// ------------------------------------------------------------ show-once key

/** How signing the console in with a first key went; null when no sign-in was needed. */
type SignIn = null | { state: "pending" } | { state: "done" } | { state: "failed"; message: string };
type Revealed = { created: CreatedAuthKey; signIn: SignIn };
type Reveal = (created: CreatedAuthKey, opts: { signIn: boolean }) => void;

const RevealContext = createContext<Reveal | null>(null);
const KEY_FIELD_ID = "new-access-key";

/**
 * Shows a newly created access key until the operator dismisses it. It sits
 * above the app's session gate: creating the first key ends open mode, and
 * the console may be signed out (any request then answers 401) before the
 * sign-in with that key completes. The key must stay on screen through
 * that. It lives in this component's state only (never storage, the URL or
 * the title) and is dropped when the dialog closes.
 *
 * `onSignedIn` re-reads who is signed in once a first key has opened a
 * session.
 */
export function NewKeyRevealProvider({
  onSignedIn,
  children,
}: {
  onSignedIn: () => void;
  children: ReactNode;
}) {
  const [shown, setShown] = useState<Revealed | null>(null);
  const [copy, setCopy] = useState<"idle" | "copied" | "selected">("idle");

  const reveal = useCallback<Reveal>(
    (created, { signIn }) => {
      setCopy("idle");
      setShown({ created, signIn: signIn ? { state: "pending" } : null });
      if (!signIn) return;
      // Only for the dialog still showing this key.
      const update = (s: SignIn) =>
        setShown((cur) => (cur && cur.created.id === created.id ? { ...cur, signIn: s } : cur));
      login(created.key).then(
        () => {
          update({ state: "done" });
          onSignedIn();
        },
        (err: unknown) => update({ state: "failed", message: err instanceof Error ? err.message : String(err) }),
      );
    },
    [onSignedIn],
  );

  function close() {
    setShown(null);
    setCopy("idle");
  }

  async function copyKey(key: string) {
    try {
      await navigator.clipboard.writeText(key);
      setCopy("copied");
    } catch {
      // No clipboard (insecure origin, permission refused): select the key
      // so the operator can copy it by hand.
      const field = document.getElementById(KEY_FIELD_ID);
      if (field instanceof HTMLInputElement) {
        field.focus();
        field.select();
      }
      setCopy("selected");
    }
  }

  const k = shown?.created;
  const signIn = shown?.signIn ?? null;
  return (
    <RevealContext.Provider value={reveal}>
      {children}
      <Dialog open={shown !== null} onOpenChange={(open) => !open && close()}>
        {k && (
          <DialogContent
            className="max-w-xl"
            // Dismissed on purpose only: a stray click or Esc must not lose the key.
            onPointerDownOutside={(e) => e.preventDefault()}
            onInteractOutside={(e) => e.preventDefault()}
            onEscapeKeyDown={(e) => e.preventDefault()}
          >
            <DialogHeader>
              <DialogTitle>Copy your new access key</DialogTitle>
              <DialogDescription>
                Key <strong className="text-foreground">{k.label}</strong> ({k.role},{" "}
                {k.expiresAt ? `expires ${localDateTime(k.expiresAt)}` : "no expiry"}). It will never be
                shown again: copy it now and keep it somewhere safe.
              </DialogDescription>
            </DialogHeader>
            <div className="flex items-center gap-2">
              <Input
                id={KEY_FIELD_ID}
                readOnly
                aria-label="new access key"
                value={k.key}
                spellCheck={false}
                autoComplete="off"
                className="font-mono text-xs text-accent"
                onFocus={(e) => e.currentTarget.select()}
              />
              <Button variant="outline" size="sm" aria-label="copy new access key" onClick={() => void copyKey(k.key)}>
                <Copy className="h-3.5 w-3.5" />
                {copy === "copied" ? "copied" : "copy"}
              </Button>
            </div>
            {copy === "selected" && (
              <p className="text-xs text-warning">
                The clipboard is not available here. The key is selected: copy it with Ctrl+C (⌘C on a Mac).
              </p>
            )}
            {signIn?.state === "pending" && (
              <p className="text-xs text-muted">Signing in with the new key…</p>
            )}
            {signIn?.state === "done" && (
              <p className="text-xs text-muted">Open mode is over. This console is now signed in with the new key.</p>
            )}
            {signIn?.state === "failed" && (
              <p className="text-xs text-danger" role="alert">
                Signing in with the new key failed: {signIn.message} Open mode is over, so copy the key now and
                sign in with it once this dialog is closed.
              </p>
            )}
            <DialogFooter>
              <Button onClick={close}>Done</Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>
    </RevealContext.Provider>
  );
}

function useReveal(): Reveal {
  const reveal = useContext(RevealContext);
  if (!reveal) throw new Error("useReveal outside NewKeyRevealProvider");
  return reveal;
}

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
  }

  async function submit() {
    if (!parsed.success || !days.ok) return;
    setBusy(true);
    try {
      const created = await api.createAuthKey(parsed.data);
      setOpen(false);
      reset();
      // The key is on screen before anything else can happen.
      reveal(created, { signIn: firstKey });
      // A first key closes open mode: until its sign-in is done every
      // request answers 401, so the list reloads with the new session.
      if (!firstKey) onCreated();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Button size="sm" variant="outline" onClick={() => setOpen(true)}>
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
        <DialogContent className="max-w-md">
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
                />
                <span className={cn("text-xs", days.ok ? "text-muted" : "text-danger")} data-testid="expiry-preview">
                  {!days.ok
                    ? "whole days from 1 to 3650"
                    : days.days === undefined
                      ? "no expiry"
                      : `expires ${localDateTime(new Date(Date.now() + days.days * DAY_MS).toISOString())}`}
                </span>
              </div>
            </div>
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

function AccessKeysCard() {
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
                <TableHead>Last used</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead className="w-28" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {keys.map((k) => {
                const expired = k.expiresAt !== null && new Date(k.expiresAt).getTime() <= Date.now();
                return (
                  <TableRow key={k.id} className={cn("text-xs", expired && "bg-danger-dim/40 text-muted")}>
                    <TableCell>
                      <span className="block max-w-56 truncate text-foreground" title={`${k.label} (${k.id})`}>
                        {k.label}
                      </span>
                    </TableCell>
                    <TableCell>
                      <Badge variant={k.role === "admin" ? "medium" : "outline"}>{k.role}</Badge>
                    </TableCell>
                    <TableCell>
                      <span className="block max-w-40 truncate" title={k.createdBy ?? undefined}>
                        {k.createdBy ?? "—"}
                      </span>
                    </TableCell>
                    <TableCell title={k.createdAt}>{timeAgo(k.createdAt)}</TableCell>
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
                              .then(() => toast.success(`key "${k.label}" revoked`))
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

export function SettingsPage() {
  const { data: status, error } = usePoll<ServerStatus>(() => api.getStatus());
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
      </div>
    </section>
  );
}
