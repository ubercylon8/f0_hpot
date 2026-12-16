// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useState } from "react";
import { CircleCheck, CircleDot, Search, UserRound } from "lucide-react";
import { toast } from "sonner";
import {
  ASSIGNEE_MAX, INCIDENT_GROUP_NOTES_MAX, investigationStatusSchema, resolutionReasonSchema,
  type IncidentGroup, type IncidentWorkflow, type IncidentWorkflowUpdate,
} from "@f0/deception-shared";
import { api, ApiError, errorText } from "../../api.js";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { InertText } from "@/lib/inert-text";

const statuses = { new: "New", investigating: "Investigating", resolved: "Resolved" };
const reasons = {
  confirmed: "Confirmed incident", benign: "Expected activity", false_positive: "False positive",
  test: "Authorized test", duplicate: "Duplicate", other: "Other",
};
const control = "h-11 w-full min-w-0 rounded-md border border-border bg-raised px-2 text-sm text-foreground focus-visible:outline-2 focus-visible:outline-accent sm:h-9";
const options = investigationStatusSchema.options.map((s) => <option key={s} value={s}>{statuses[s]}</option>);

export function WorkflowSummary({ workflow: w }: { workflow: IncidentWorkflow }) {
  const Icon = { new: CircleDot, investigating: Search, resolved: CircleCheck }[w.status];
  return (
    <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
      <span className="inline-flex items-center gap-1.5 font-medium text-foreground">
        <Icon className="size-3.5 text-accent" aria-hidden />{statuses[w.status]}
      </span>
      {w.resolution && <span>{reasons[w.resolution]}</span>}
      <span className="inline-flex min-w-0 items-center gap-1.5 wrap-anywhere">
        <UserRound className="size-3.5 shrink-0" aria-hidden />
        <InertText value={w.assignee ?? "Unassigned"} />
      </span>
    </div>
  );
}

export function WorkflowFilters({ onApply }: {
  onApply: (filters: Record<string, string | undefined>) => void;
}) {
  const [status, setStatus] = useState("");
  const [owner, setOwner] = useState("");
  const [unassigned, setUnassigned] = useState(false);
  function apply(s: string, name: string, empty: boolean) {
    onApply({ status: s || undefined, assignee: empty ? undefined : name.trim() || undefined, unassigned: empty ? "true" : undefined });
  }
  return (
    <form className="flex flex-wrap items-center gap-2" aria-label="Investigation filters"
      onSubmit={(e) => { e.preventDefault(); apply(status, owner, unassigned); }}>
      <select aria-label="Filter investigation status" className={control + " sm:w-48"} value={status}
        onChange={(e) => { setStatus(e.target.value); apply(e.target.value, owner, unassigned); }}>
        <option value="">All investigation states</option>{options}
      </select>
      <Input className="h-11 sm:h-9 sm:w-48" aria-label="Filter by exact assignee" placeholder="Exact analyst or team"
        value={owner} maxLength={ASSIGNEE_MAX} disabled={unassigned} onChange={(e) => setOwner(e.target.value)} />
      <label className="flex min-h-11 items-center gap-2 text-sm text-muted">
        <input type="checkbox" checked={unassigned} onChange={(e) => {
          setUnassigned(e.target.checked); apply(status, owner, e.target.checked);
        }} />Unassigned
      </label>
      <Button type="submit" variant="outline">Apply</Button>
      <Button type="button" variant="ghost" onClick={() => {
        setOwner(""); setStatus(""); setUnassigned(false); onApply({});
      }}>Reset</Button>
    </form>
  );
}

export function WorkflowEditor({ group, workflow, onChanged }: {
  group: IncidentGroup; workflow: IncidentWorkflow; onChanged: () => void;
}) {
  // Freeze the reviewed snapshot only once editing starts. Polling must never
  // advance the version under a draft or discard unsaved analyst notes.
  const [draft, setDraft] = useState<IncidentWorkflowUpdate | null>(null);
  const [busy, setBusy] = useState(false);
  const [conflict, setConflict] = useState(false);
  const current = draft ?? { ...workflow, notes: group.notes, lastIncidentId: group.latest?.id ?? "", count: group.count };
  const resolving = current.status === "resolved";
  const stale = conflict || current.version !== workflow.version ||
    (resolving && (current.count !== group.count || current.lastIncidentId !== group.latest?.id));

  async function save() {
    if (!draft || stale || busy) return;
    setBusy(true);
    try {
      await api.updateIncidentWorkflow(group.id, {
        ...draft, assignee: draft.assignee?.trim() || null, notes: draft.notes?.trim() ? draft.notes : null,
      });
      setDraft(null);
      toast.success("Investigation saved");
      onChanged();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setConflict(true);
        onChanged();
      } else toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="border-y border-border py-4" onSubmit={(e) => { e.preventDefault(); void save(); }}>
      <fieldset disabled={busy} className="min-w-0 space-y-3 text-sm text-muted">
        <legend className="mb-2 font-semibold text-foreground">Investigation</legend>
        <div className="grid min-w-0 gap-3 sm:grid-cols-2">
          <label className="grid min-w-0 gap-1">Assigned to
            <Input className="h-11 sm:h-9" placeholder="Analyst or team" value={current.assignee ?? ""}
              maxLength={ASSIGNEE_MAX} onChange={(e) => setDraft({ ...current, assignee: e.target.value })} />
          </label>
          <label className="grid min-w-0 gap-1">Investigation status
            <select className={control} value={current.status} onChange={(e) => {
              const status = investigationStatusSchema.parse(e.target.value);
              setDraft({ ...current, status, resolution: status === "resolved" ? current.resolution : null });
            }}>{options}</select>
          </label>
        </div>
        {resolving && (
          <label className="grid min-w-0 gap-1">Resolution reason
            <select className={control} required value={current.resolution ?? ""}
              onChange={(e) => setDraft({ ...current, resolution: resolutionReasonSchema.parse(e.target.value) })}>
              <option value="" disabled>Select a reason</option>
              {resolutionReasonSchema.options.map((r) => <option key={r} value={r}>{reasons[r]}</option>)}
            </select>
            <span className="text-xs">A new hit in this group will reopen the investigation.</span>
          </label>
        )}
        <label className="grid min-w-0 gap-1">Analyst notes
          <Textarea value={current.notes ?? ""} rows={3} maxLength={INCIDENT_GROUP_NOTES_MAX}
            placeholder="Findings and next steps" onChange={(e) => setDraft({ ...current, notes: e.target.value })} />
        </label>
        {stale && <p role="alert" className="text-warning">Activity or investigation details changed. Copy any notes you want to keep before discarding this draft.</p>}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={!draft || stale || (resolving && !current.resolution)}>
            {busy ? "Saving…" : "Save investigation"}
          </Button>
          {draft && <Button type="button" variant="ghost" onClick={() => {
            setDraft(null); setConflict(false); onChanged();
          }}>Discard draft</Button>}
        </div>
      </fieldset>
    </form>
  );
}
