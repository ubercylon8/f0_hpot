// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { Link, useSearchParams } from "react-router-dom";
import { lazy, Suspense, useEffect, useId, useState } from "react";
import { Plus } from "lucide-react";
import { toast } from "sonner";
import {
  KNOWN_NETWORK_LABEL_MAX,
  KNOWN_NETWORK_NOTE_MAX,
  parseCidr,
  SUPPRESSION_REASON_MAX,
  tokenTypeSchema,
  type KnownNetwork,
  type Suppression,
  type SuppressionChange,
  type SuppressionState,
} from "@f0/deception-shared";
import { api, errorText } from "../api.js";
import { Can } from "@/lib/session";
import { usePoll } from "@/lib/use-poll";
import { InertText } from "@/lib/inert-text";
import { parseTagInput } from "@/lib/organisation";
import { localDateTime } from "@/lib/time";
import {
  fromLocalInput,
  localInputValue,
  NOBODY_TOLD,
  suppressionChangeNotice,
  suppressionFormError,
  suppressionFormStart,
  suppressionScopeLine,
  suppressionStateLabel,
} from "@/lib/triage";
import { PageHeader } from "@/components/layout/PageHeader";
import { ClampedText } from "@/components/ClampedText";
import { ConfirmButton } from "@/components/ConfirmButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";

/*
 * Sources: the networks an operator names (their labels show beside the
 * incidents from inside them, never changing a severity) and suppressions
 * (alerts held back for a network and a window, never the incident).
 * Labels, notes, reasons and actor names are text someone typed: shown
 * inert. Every refusal is shown in the API's own words.
 */

const DAY = 86_400_000;

/** The words under the suppression form, said before anyone makes one. */
const SUPPRESSION_SENTENCE =
  "A suppression stops alerts, not detection: matching incidents are still recorded and shown with its reason. Critical incidents are never suppressed. Every change is announced to every channel that receives system alerts.";

// ---- Known networks ---------------------------------------------------------

function NetworkDialog({
  open,
  network,
  onOpenChange,
  onSaved,
}: {
  open: boolean;
  /** Present when editing. */
  network: KnownNetwork | null;
  onOpenChange: (o: boolean) => void;
  onSaved: () => void;
}) {
  const base = useId();
  const [cidr, setCidr] = useState("");
  const [label, setLabel] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  useEffect(() => {
    if (!open) return;
    setCidr(network?.cidr ?? "");
    setLabel(network?.label ?? "");
    setNote(network?.note ?? "");
    setRefused(null);
  }, [open, network]);

  const parsed = cidr.trim() === "" ? null : parseCidr(cidr);
  const cidrIssue = parsed !== null && !parsed.ok ? parsed.message : null;
  const blocked = parsed === null || cidrIssue !== null || label.trim() === "";

  async function save() {
    setBusy(true);
    setRefused(null);
    try {
      if (network) {
        const patch: { cidr?: string; label?: string; note?: string | null } = {};
        if (cidr.trim() !== network.cidr) patch.cidr = cidr.trim();
        if (label.trim() !== network.label) patch.label = label.trim();
        if (note.trim() !== (network.note ?? "")) patch.note = note.trim() === "" ? null : note.trim();
        if (Object.keys(patch).length > 0) await api.updateKnownNetwork(network.id, patch);
        toast.success("network saved");
      } else {
        await api.createKnownNetwork({ cidr: cidr.trim(), label: label.trim(), note: note.trim() === "" ? null : note.trim() });
        toast.success("network added");
      }
      onSaved();
      onOpenChange(false);
    } catch (err) {
      setRefused(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{network ? "Edit known network" : "Add known network"}</DialogTitle>
          <DialogDescription>
            Its label shows beside every incident from inside it. A label never changes a severity or an alert.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-cidr`}>Network</Label>
            <Input
              id={`${base}-cidr`}
              placeholder="10.20.0.0/16"
              value={cidr}
              spellCheck={false}
              autoComplete="off"
              aria-invalid={cidrIssue !== null ? true : undefined}
              onChange={(e) => setCidr(e.target.value)}
              className="font-mono text-xs"
            />
            {cidrIssue !== null && (
              <p className="text-xs text-danger" data-testid="network-cidr-issue">
                {cidrIssue}
              </p>
            )}
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-label`}>Label</Label>
            <Input
              id={`${base}-label`}
              placeholder="vulnerability scanners"
              maxLength={KNOWN_NETWORK_LABEL_MAX}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-note`}>Note (optional)</Label>
            <Textarea
              id={`${base}-note`}
              rows={2}
              maxLength={KNOWN_NETWORK_NOTE_MAX}
              value={note}
              onChange={(e) => setNote(e.target.value)}
              className="text-xs"
            />
          </div>
          {refused !== null && (
            <p role="alert" className="text-xs text-danger wrap-anywhere">
              Not saved: <InertText value={refused} />
            </p>
          )}
        </div>
        <DialogFooter>
          <Button onClick={() => void save()} disabled={busy || blocked}>
            {busy ? "saving…" : network ? "Save changes" : "Add network"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function KnownNetworksCard() {
  const { data, error, loading, reload } = usePoll<KnownNetwork[]>(() => api.listKnownNetworks(), 30_000);
  const [editing, setEditing] = useState<KnownNetwork | null>(null);
  const [open, setOpen] = useState(false);
  const rows = data ?? [];

  async function remove(n: KnownNetwork) {
    try {
      await api.deleteKnownNetwork(n.id);
      toast.success("network deleted");
      void reload();
    } catch (err) {
      toast.error(errorText(err));
    }
  }

  return (
    <Card data-testid="known-networks">
      <CardHeader className="flex-row items-start justify-between gap-3">
        <div className="space-y-1">
          <CardTitle>Known networks</CardTitle>
          <CardDescription>
            Name the networks you know (scanners, offices, VPN ranges): an incident from inside one shows its label. The most
            specific network wins.
          </CardDescription>
        </div>
        <Can permission="channels:write">
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setOpen(true);
            }}
          >
            <Plus className="h-4 w-4" />
            Add network
          </Button>
        </Can>
      </CardHeader>
      {error && <p className="px-4 pb-3 text-sm text-danger wrap-anywhere"><InertText value={error} /></p>}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Network</TableHead>
            <TableHead>Label</TableHead>
            <TableHead>Note</TableHead>
            <TableHead className="w-40" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((n) => (
            <TableRow key={n.id} data-testid="known-network">
              <TableCell className="font-mono text-xs">
                <InertText value={n.cidr} />
              </TableCell>
              <TableCell className="max-w-56 truncate">
                <InertText value={n.label} />
              </TableCell>
              <TableCell className="max-w-96 text-xs text-muted">
                {n.note !== null ? <ClampedText value={n.note} /> : "—"}
              </TableCell>
              <TableCell>
                <Can permission="channels:write">
                  <div className="flex justify-end gap-1">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => {
                        setEditing(n);
                        setOpen(true);
                      }}
                    >
                      edit
                    </Button>
                    <ConfirmButton label="delete" onConfirm={() => void remove(n)} />
                  </div>
                </Can>
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {rows.length === 0 && (
        <p className="p-4 text-sm text-faint">{loading && data === null ? "Loading networks…" : "No known networks yet."}</p>
      )}
      <NetworkDialog open={open} network={editing} onOpenChange={setOpen} onSaved={() => void reload()} />
    </Card>
  );
}

// ---- Suppressions -----------------------------------------------------------

const STATE_VARIANT: Readonly<Record<SuppressionState, "medium" | "low" | "outline">> = {
  active: "medium",
  scheduled: "low",
  expired: "outline",
  ended: "outline",
};

/** A suppression that can still change (edited or ended). */
const isLive = (s: Suppression) => s.state === "scheduled" || s.state === "active";

function SuppressionDialog({
  open,
  suppression,
  onOpenChange,
  onSaved,
}: {
  open: boolean;
  /** Present when editing. */
  suppression: Suppression | null;
  onOpenChange: (o: boolean) => void;
  onSaved: (change: SuppressionChange) => void;
}) {
  const base = useId();
  const [cidr, setCidr] = useState("");
  const [tags, setTags] = useState("");
  const [types, setTypes] = useState<string[]>([]);
  // Local date-time fields; an empty start on a new one is "now".
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const initialStart = suppression ? localInputValue(Date.parse(suppression.startsAt)) : "";
  const initialEnd = suppression ? localInputValue(Date.parse(suppression.endsAt)) : "";
  useEffect(() => {
    if (!open) return;
    setCidr(suppression?.cidr ?? "");
    setTags((suppression?.tokenTags ?? []).join(", "));
    setTypes(suppression?.tokenTypes ?? []);
    setStart(initialStart);
    setEnd(initialEnd);
    setReason(suppression?.reason ?? "");
    setRefused(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, suppression]);

  // The start of one that has begun cannot change.
  const startFixed = suppression !== null && suppression.state !== "scheduled";
  // A field left as it was keeps the stored time to the millisecond; on an
  // edit a cleared start is the stored one, as the API keeps it.
  const startsAt = suppressionFormStart(start, suppression);
  const endsAt = suppression && end === initialEnd ? suppression.endsAt : fromLocalInput(end);
  const now = Date.now();
  const problem = suppressionFormError({ cidr, tags, startsAt, endsAt, reason }, now);

  function pickEnd(days: number) {
    // The field keeps whole minutes, cut down: never past the start's limit.
    const from = startsAt !== null ? Date.parse(startsAt) : Date.now();
    setEnd(localInputValue(from + days * DAY));
  }

  async function save() {
    setBusy(true);
    setRefused(null);
    const tokenTags = parseTagInput(tags).tags;
    const tokenTypes = [...types].sort();
    try {
      let change: SuppressionChange;
      if (suppression) {
        const patch: Parameters<typeof api.updateSuppression>[1] = {};
        if (cidr.trim() !== suppression.cidr) patch.cidr = cidr.trim();
        if (tokenTags.join(",") !== suppression.tokenTags.join(",")) patch.tokenTags = tokenTags;
        if (tokenTypes.join(",") !== [...suppression.tokenTypes].sort().join(",")) patch.tokenTypes = tokenTypes;
        if (!startFixed && startsAt !== null && startsAt !== suppression.startsAt) patch.startsAt = startsAt;
        if (endsAt !== null && endsAt !== suppression.endsAt) patch.endsAt = endsAt;
        if (reason.trim() !== suppression.reason) patch.reason = reason.trim();
        if (Object.keys(patch).length === 0) {
          onOpenChange(false);
          return;
        }
        change = await api.updateSuppression(suppression.id, patch);
      } else {
        change = await api.createSuppression({
          cidr: cidr.trim(),
          tokenTags,
          tokenTypes,
          ...(startsAt !== null ? { startsAt } : {}),
          endsAt: endsAt ?? "",
          reason: reason.trim(),
        });
      }
      onSaved(change);
      onOpenChange(false);
    } catch (err) {
      setRefused(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{suppression ? "Edit suppression" : "New suppression"}</DialogTitle>
          <DialogDescription>{SUPPRESSION_SENTENCE}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-cidr`}>Network</Label>
            <Input
              id={`${base}-cidr`}
              placeholder="198.51.100.0/24"
              value={cidr}
              spellCheck={false}
              autoComplete="off"
              onChange={(e) => setCidr(e.target.value)}
              className="font-mono text-xs"
            />
            <p className="text-xs text-faint">at most a /16 (IPv4) or a /48 (IPv6)</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-tags`}>Only tokens tagged (any of, optional)</Label>
            <Input
              id={`${base}-tags`}
              placeholder="lab, staging"
              value={tags}
              spellCheck={false}
              autoComplete="off"
              onChange={(e) => setTags(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <div className="space-y-1.5">
            <Label>Only token types (optional)</Label>
            <div className="grid max-h-32 grid-cols-2 gap-x-3 gap-y-1 overflow-y-auto rounded-md border border-border p-2">
              {tokenTypeSchema.options.map((t) => (
                <label key={t} className="flex items-center gap-2 text-xs text-muted">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-accent"
                    checked={types.includes(t)}
                    onChange={(e) => setTypes(e.target.checked ? [...types, t] : types.filter((x) => x !== t))}
                  />
                  {t}
                </label>
              ))}
            </div>
            <p className="text-xs text-faint">none selected and no tags = every token</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-start`}>Start</Label>
            <div className="flex items-center gap-2">
              <Input
                id={`${base}-start`}
                type="datetime-local"
                value={start}
                disabled={startFixed}
                onChange={(e) => setStart(e.target.value)}
                className="w-56"
              />
              {!suppression && start !== "" && (
                <Button variant="ghost" size="sm" onClick={() => setStart("")}>
                  now
                </Button>
              )}
            </div>
            <p className="text-xs text-faint">
              {startFixed
                ? "it has begun: its start cannot change"
                : suppression
                  ? "empty: it keeps its start; at most 30 days from now"
                  : start === ""
                    ? "empty: it starts now; at most 30 days ahead"
                    : "at most 30 days from now"}
            </p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-end`}>End</Label>
            <Input
              id={`${base}-end`}
              type="datetime-local"
              value={end}
              onChange={(e) => setEnd(e.target.value)}
              className="w-56"
            />
            <div className="flex flex-wrap gap-1.5">
              {[1, 7, 30, 90].map((d) => (
                <Button key={d} variant="outline" size="sm" onClick={() => pickEnd(d)}>
                  {d} day{d === 1 ? "" : "s"}
                </Button>
              ))}
            </div>
            <p className="text-xs text-faint">at most 90 days after its start</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-reason`}>Reason</Label>
            <Textarea
              id={`${base}-reason`}
              rows={2}
              maxLength={SUPPRESSION_REASON_MAX}
              placeholder="weekly authenticated scan"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="text-xs"
            />
          </div>
          {refused !== null && (
            <p role="alert" className="text-xs text-danger wrap-anywhere" data-testid="suppression-refused">
              Not saved: <InertText value={refused} />
            </p>
          )}
        </div>
        <DialogFooter className="items-center">
          {problem !== null && (
            <p className="text-xs text-faint" data-testid="suppression-problem">
              {problem}
            </p>
          )}
          <Button onClick={() => void save()} disabled={busy || problem !== null}>
            {busy ? "saving…" : suppression ? "Save changes" : "Create suppression"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function SuppressionsCard() {
  const { data, error, loading, reload } = usePoll<Suppression[]>(() => api.listSuppressions(), 30_000);
  const [editing, setEditing] = useState<Suppression | null>(null);
  const [open, setOpen] = useState(false);
  // Said after the last change when no channel was told of it.
  const [nobodyTold, setNobodyTold] = useState(false);
  const rows = data ?? [];

  function changed(change: SuppressionChange, done: string) {
    const notice = suppressionChangeNotice(change, done);
    setNobodyTold(notice.nobodyTold);
    if (notice.tone === "success") toast.success(notice.text);
    else toast.warning(notice.text);
    void reload();
  }

  async function end(s: Suppression) {
    try {
      changed(await api.endSuppression(s.id), "suppression ended");
    } catch (err) {
      toast.error(errorText(err));
    }
  }

  return (
    <Card data-testid="suppressions">
      <CardHeader className="flex-row items-start justify-between gap-3">
        <div className="space-y-1">
          <CardTitle>Suppressions</CardTitle>
          <CardDescription>{SUPPRESSION_SENTENCE}</CardDescription>
        </div>
        <Can permission="channels:write">
          <Button
            size="sm"
            onClick={() => {
              setEditing(null);
              setOpen(true);
            }}
          >
            <Plus className="h-4 w-4" />
            New suppression
          </Button>
        </Can>
      </CardHeader>
      {nobodyTold && (
        <p role="status" className="px-4 pb-3 text-sm text-warning" data-testid="nobody-told">
          {NOBODY_TOLD}
        </p>
      )}
      {error && <p className="px-4 pb-3 text-sm text-danger wrap-anywhere"><InertText value={error} /></p>}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>State</TableHead>
            <TableHead>Network</TableHead>
            <TableHead>Scope</TableHead>
            <TableHead>Window</TableHead>
            <TableHead>Reason</TableHead>
            <TableHead>Created by</TableHead>
            <TableHead>Ended by</TableHead>
            <TableHead className="w-36" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((s) => (
            <TableRow key={s.id} data-testid="suppression">
              <TableCell>
                <Badge variant={STATE_VARIANT[s.state]} data-testid="suppression-state">
                  {suppressionStateLabel(s.state)}
                </Badge>
              </TableCell>
              <TableCell className="font-mono text-xs">
                <InertText value={s.cidr} />
              </TableCell>
              <TableCell className="max-w-56 text-xs text-muted wrap-anywhere">
                <InertText value={suppressionScopeLine(s)} />
              </TableCell>
              <TableCell className="text-xs text-muted">
                {localDateTime(s.startsAt)} → {localDateTime(s.endsAt)}
              </TableCell>
              <TableCell className="max-w-72 text-xs">
                <ClampedText value={s.reason} />
              </TableCell>
              <TableCell className="max-w-40 text-xs text-muted">
                <div className="truncate">
                  <InertText value={s.createdBy} />
                </div>
                <div className="text-faint">{localDateTime(s.createdAt)}</div>
              </TableCell>
              <TableCell className="max-w-40 text-xs text-muted">
                {s.endedBy !== null ? (
                  <>
                    <div className="truncate">
                      <InertText value={s.endedBy} />
                    </div>
                    {s.endedAt !== null && <div className="text-faint">{localDateTime(s.endedAt)}</div>}
                  </>
                ) : (
                  "—"
                )}
              </TableCell>
              <TableCell>
                {isLive(s) && (
                  <Can permission="channels:write">
                    <div className="flex justify-end gap-1">
                      <Button
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setEditing(s);
                          setOpen(true);
                        }}
                      >
                        edit
                      </Button>
                      <ConfirmButton label="end" confirmLabel="end now" onConfirm={() => void end(s)} />
                    </div>
                  </Can>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {rows.length === 0 && (
        <p className="p-4 text-sm text-faint">{loading && data === null ? "Loading suppressions…" : "No suppressions."}</p>
      )}
      <SuppressionDialog
        open={open}
        suppression={editing}
        onOpenChange={setOpen}
        onSaved={(change) => changed(change, editing ? "suppression changed" : "suppression created")}
      />
    </Card>
  );
}

const IncidentOrigins = lazy(() => import("./incident-origins.js"));

export function SourcesPage() {
  const [params] = useSearchParams();
  const map = params.get("view") === "map";
  return (
    <section className="space-y-4">
      <PageHeader title="Sources" description="Known networks and suppressions">
        <Link to={map ? "/sources" : "/sources?view=map"} className="inline-flex min-h-11 items-center text-sm font-medium text-accent hover:underline">
          {map ? "Hide world map" : "Show world map"}
        </Link>
      </PageHeader>
      {map && <Suspense fallback={<p>Loading map…</p>}><IncidentOrigins /></Suspense>}
      <KnownNetworksCard />
      <SuppressionsCard />
    </section>
  );
}
