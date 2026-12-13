// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * The Agents page's Groups tab (`/agents?tab=groups`, one group with
 * `&group=<id>`): the groups, a group's sensor profile (the sensor editor in
 * group mode, saved from the group's version), its members, and the
 * agent drawer's Group control. A change any member would break a rule by
 * is refused whole (409 member_refused) and listed per member; every other
 * refusal is shown in the API's own words. Host names and group names are
 * values others chose: shown inert, long ones cut.
 */
import { useEffect, useId, useState } from "react";
import { Plus } from "lucide-react";
import { toast } from "sonner";
import { AGENT_GROUP_DESCRIPTION_MAX, AGENT_GROUP_MEMBERS_PER_CALL, AGENT_GROUP_NAME_MAX } from "@f0/deception-shared";
import {
  api,
  ApiError,
  errorText,
  MemberRefusedError,
  type AgentGroup,
  type AgentGroupDetail,
  type AgentSummary,
} from "../../api.js";
import { usePoll } from "@/lib/use-poll";
import { Can, useSession } from "@/lib/session";
import { InertText, inertString } from "@/lib/inert-text";
import {
  editorCurrent,
  refusedAgentIds,
  refusedAgentsText,
  GROUP_CARRIES_SENSORS_ONLY,
  GROUP_REMOVE_WORDS,
  groupSensorsSummary,
  personaWarningText,
} from "@/lib/fleet";
import { ClampedText } from "@/components/ClampedText";
import { ConfirmButton } from "@/components/ConfirmButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { MemberRefusalNote, SensorEditor } from "./sensor-editor.js";
import { selectClass, sensorSummary } from "./sensor-form.js";

/** The groups as the page polls them: null until first read; `error` when the last read failed. */
export interface GroupsState {
  data: AgentGroup[] | null;
  error: string | null;
  loading: boolean;
  reload: () => Promise<void>;
}

/** The Groups tab: the list, or one group when the address names it. */
export function GroupsTab({
  groups,
  selectedId,
  onSelect,
  onOpenAgent,
  onAgentsChanged,
}: {
  groups: GroupsState;
  /** The group the address names (`group=<id>`), or null for the list. */
  selectedId: string | null;
  onSelect: (id: string | null) => void;
  /** Open an agent's drawer (a member's host name). */
  onOpenAgent: (id: string) => void;
  /** The fleet changed (a member added or removed): read the agents again. */
  onAgentsChanged: () => void;
}) {
  const [creating, setCreating] = useState(false);
  if (selectedId !== null) {
    return (
      <GroupView
        key={selectedId}
        id={selectedId}
        onBack={() => onSelect(null)}
        onGroupsChanged={() => void groups.reload()}
        onOpenAgent={onOpenAgent}
        onAgentsChanged={onAgentsChanged}
      />
    );
  }
  const list = groups.data ?? [];
  return (
    <Card data-testid="agent-groups">
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="space-y-1.5">
          <CardTitle>Groups</CardTitle>
          <CardDescription>
            A group's sensor profile runs on every member, beside the member's own sensors. An agent is in one group
            at most.
          </CardDescription>
        </div>
        <Can permission="agents:write">
          <Button size="sm" onClick={() => setCreating(true)}>
            <Plus className="h-4 w-4" />
            New group
          </Button>
        </Can>
      </CardHeader>
      {groups.error !== null && (
        <p role="alert" className="px-5 pb-3 text-sm text-danger wrap-anywhere">
          The groups could not be read: <InertText value={groups.error} />
        </p>
      )}
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Description</TableHead>
            <TableHead>Sensors</TableHead>
            <TableHead>Members</TableHead>
            <TableHead>Version</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {list.map((g) => (
            <TableRow key={g.id} className="cursor-pointer" data-testid="agent-group-row" onClick={() => onSelect(g.id)}>
              <TableCell className="max-w-56 font-medium">
                <button
                  type="button"
                  className="block max-w-full truncate rounded-sm text-left text-accent underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-accent"
                  title={inertString(g.name)}
                  onClick={(e) => {
                    e.stopPropagation();
                    onSelect(g.id);
                  }}
                >
                  <InertText value={g.name} />
                </button>
              </TableCell>
              <TableCell className="max-w-72 text-muted">
                {g.description ? <ClampedText value={g.description} /> : "—"}
              </TableCell>
              <TableCell className="max-w-72 font-mono text-xs text-muted">{groupSensorsSummary(g.sensors)}</TableCell>
              <TableCell className="text-muted">{g.memberCount}</TableCell>
              <TableCell className="font-mono text-xs text-muted">{g.version}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      {list.length === 0 && groups.error === null && (
        <p className="p-5 text-sm text-faint">{groups.loading && groups.data === null ? "Loading groups…" : "No groups yet."}</p>
      )}
      <NewGroupDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(g) => {
          void groups.reload();
          onSelect(g.id);
        }}
      />
    </Card>
  );
}

/** A new group: its name and description. Its sensors are added on its page. */
function NewGroupDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onCreated: (g: AgentGroup) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);
  const base = useId();

  useEffect(() => {
    if (!open) return;
    setName("");
    setDescription("");
    setRefusal(null);
  }, [open]);

  async function create() {
    setBusy(true);
    setRefusal(null);
    try {
      const g = await api.createAgentGroup({ name, description, sensors: [] });
      toast.success("Group created: add its sensors and members");
      onOpenChange(false);
      onCreated(g);
    } catch (err) {
      // group_name_taken, too_many_groups, a name the API refuses: its words.
      setRefusal(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>New group</DialogTitle>
          <DialogDescription>{GROUP_CARRIES_SENSORS_ONLY}</DialogDescription>
        </DialogHeader>
        <div className="space-y-3">
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-name`}>Name</Label>
            <Input
              id={`${base}-name`}
              value={name}
              maxLength={AGENT_GROUP_NAME_MAX}
              placeholder="e.g. web tier"
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor={`${base}-description`}>Description</Label>
            <Textarea
              id={`${base}-description`}
              value={description}
              maxLength={AGENT_GROUP_DESCRIPTION_MAX}
              rows={2}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
          {refusal !== null && (
            <p role="alert" className="text-xs text-danger wrap-anywhere">
              Not created: <InertText value={refusal} />
            </p>
          )}
        </div>
        <DialogFooter>
          <Button disabled={busy || name.trim() === ""} onClick={() => void create()}>
            {busy ? "creating…" : "Create group"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/** One group: its profile, its members, and its deletion. */
function GroupView({
  id,
  onBack,
  onGroupsChanged,
  onOpenAgent,
  onAgentsChanged,
}: {
  id: string;
  onBack: () => void;
  onGroupsChanged: () => void;
  onOpenAgent: (id: string) => void;
  onAgentsChanged: () => void;
}) {
  const canWrite = useSession().can("agents:write");
  const [gone, setGone] = useState(false);
  const detail = usePoll<AgentGroupDetail | null>(async () => {
    try {
      return await api.getAgentGroup(id);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setGone(true);
        return null;
      }
      throw err;
    }
  });
  const [editing, setEditing] = useState(false);
  // The version the last profile save answered: the editor opens again once the page has read it (editorCurrent).
  const [savedVersion, setSavedVersion] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  // A refusal per member, in the API's words, on its row.
  const [rowRefusals, setRowRefusals] = useState<ReadonlyMap<string, string>>(new Map());
  const [deleteRefusal, setDeleteRefusal] = useState<string | null>(null);

  const changed = () => {
    void detail.reload();
    onGroupsChanged();
  };

  if (gone) {
    return (
      <Card>
        <CardContent className="space-y-3 pt-5">
          <p className="text-sm text-muted">This group does not exist (it was deleted, or the link is wrong).</p>
          <Button variant="outline" size="sm" onClick={onBack}>
            ← all groups
          </Button>
        </CardContent>
      </Card>
    );
  }
  const d = detail.data;
  if (d === null) {
    return (
      <Card>
        <CardContent className="space-y-3 pt-5">
          {detail.error !== null ? (
            <p role="alert" className="text-sm text-danger wrap-anywhere">
              The group could not be read: <InertText value={detail.error} />
            </p>
          ) : (
            <p className="text-sm text-faint">Loading the group…</p>
          )}
          <Button variant="outline" size="sm" onClick={onBack}>
            ← all groups
          </Button>
        </CardContent>
      </Card>
    );
  }
  const { group, members, personaWarnings } = d;
  const warnings = new Map(personaWarnings.map((w) => [w.agentId, w.conflict] as const));

  async function remove(agentId: string, hostname: string) {
    setBusy(agentId);
    setRowRefusals((cur) => new Map([...cur].filter(([k]) => k !== agentId)));
    try {
      await api.removeGroupMember(group.id, agentId);
      toast.success(`${inertString(hostname)} removed from the group: its group sensors stop on its next heartbeat`);
      changed();
      onAgentsChanged();
    } catch (err) {
      setRowRefusals((cur) => new Map(cur).set(agentId, `Not removed: ${errorText(err)}`));
      if (err instanceof ApiError && err.status === 404) changed();
    } finally {
      setBusy(null);
    }
  }

  async function deleteGroup() {
    setBusy("delete");
    setDeleteRefusal(null);
    try {
      await api.deleteAgentGroup(group.id);
      toast.success("Group deleted");
      onGroupsChanged();
      onBack();
    } catch (err) {
      // group_not_empty (a member joined meanwhile): its words.
      setDeleteRefusal(errorText(err));
      void detail.reload();
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4" data-testid="agent-group">
      <div>
        <Button variant="ghost" size="sm" onClick={onBack}>
          ← all groups
        </Button>
      </div>
      {detail.error !== null && (
        <p role="alert" className="text-sm text-danger wrap-anywhere">
          The group could not be read again: <InertText value={detail.error} />
        </p>
      )}

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <CardTitle className="wrap-anywhere">
              <InertText value={group.name} />
            </CardTitle>
            <CardDescription className="space-y-1">
              {group.description && (
                <span className="block">
                  <ClampedText value={group.description} />
                </span>
              )}
              <span className="block font-mono text-xs">
                {group.id} · version {group.version} · {group.memberCount} member{group.memberCount === 1 ? "" : "s"}
              </span>
            </CardDescription>
          </div>
          <Can permission="agents:write">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setEditing(!editing)}
              disabled={!editing && !editorCurrent(group.version, savedVersion)}
              title={!editing && !editorCurrent(group.version, savedVersion) ? "Reading the saved group…" : undefined}
            >
              {editing ? "close editor" : "edit group"}
            </Button>
          </Can>
        </CardHeader>
        <CardContent className="space-y-3">
          <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Sensor profile</h3>
          {group.sensors.map((s) => (
            <div key={s.id} className="flex min-w-0 items-center gap-2.5 text-sm">
              <Badge variant={s.enabled ? "accent" : "default"} className="shrink-0 font-mono">
                {s.kind}
              </Badge>
              <span className="min-w-0 truncate text-xs text-faint">
                <InertText value={sensorSummary(s.config)} />
              </span>
              {!s.enabled && <span className="shrink-0 text-xs text-faint">disabled</span>}
              <span className="ml-auto shrink-0 font-mono text-xs text-faint">
                → {typeof s.config["token_id"] === "string" ? s.config["token_id"] : "no token"}
              </span>
            </div>
          ))}
          {group.sensors.length === 0 && <p className="text-xs text-faint">No sensors in this profile.</p>}
          <p className="text-xs text-muted" data-testid="group-carries-sensors-only">
            {GROUP_CARRIES_SENSORS_ONLY}
          </p>
          {editing && canWrite && (
            <GroupEditor
              group={group}
              onDone={(saved) => {
                setEditing(false);
                setSavedVersion(saved);
                changed();
                onAgentsChanged();
              }}
            />
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
          <div className="space-y-1.5">
            <CardTitle>Members</CardTitle>
            <CardDescription>
              Each runs the profile beside its own sensors. {canWrite && `Remove: ${GROUP_REMOVE_WORDS}.`}
            </CardDescription>
          </div>
          <Can permission="agents:write">
            <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
              <Plus className="h-4 w-4" />
              Add agents
            </Button>
          </Can>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Hostname</TableHead>
              <TableHead>Platform</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Approval</TableHead>
              {canWrite && <TableHead className="w-40" />}
            </TableRow>
          </TableHeader>
          <TableBody>
            {members.map((m) => {
              const conflict = warnings.get(m.id);
              return (
                <TableRow key={m.id} data-testid="group-member">
                  <TableCell className="max-w-72 font-medium">
                    <button
                      type="button"
                      className="max-w-full rounded-sm text-left underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-accent"
                      onClick={() => onOpenAgent(m.id)}
                    >
                      <ClampedText value={m.hostname} />
                    </button>
                    <div className="font-mono text-[11px] font-normal text-faint">{m.id}</div>
                    {conflict !== undefined && (
                      <p role="status" className="text-xs font-normal text-warning wrap-anywhere" data-testid="member-persona-warning">
                        {personaWarningText(conflict)}
                      </p>
                    )}
                    {rowRefusals.has(m.id) && (
                      <p role="alert" className="text-xs font-normal text-danger wrap-anywhere">
                        <InertText value={rowRefusals.get(m.id) ?? ""} />
                      </p>
                    )}
                  </TableCell>
                  <TableCell className="max-w-40 text-muted">
                    <ClampedText value={m.platform} />
                  </TableCell>
                  <TableCell className={m.status === "online" ? "text-accent" : "text-danger"}>{m.status}</TableCell>
                  <TableCell>
                    {m.approval === "pending" ? <Badge variant="medium">pending</Badge> : <span className="text-muted">approved</span>}
                  </TableCell>
                  {canWrite && (
                    <TableCell>
                      <ConfirmButton
                        label="Remove"
                        confirmLabel="confirm remove"
                        title={GROUP_REMOVE_WORDS}
                        busy={busy !== null}
                        onConfirm={() => void remove(m.id, m.hostname)}
                      />
                    </TableCell>
                  )}
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {members.length === 0 && <p className="p-5 text-sm text-faint">No members.</p>}
      </Card>

      <Can permission="agents:write">
        <Card>
          <CardContent className="space-y-2 pt-5">
            <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Danger zone</h3>
            <div className="flex flex-wrap items-center gap-3">
              <ConfirmButton
                label="Delete group"
                confirmLabel="confirm — delete this group and its profile"
                busy={busy !== null}
                disabled={members.length > 0}
                onConfirm={() => void deleteGroup()}
              />
              {members.length > 0 && (
                <span className="text-xs text-muted">
                  Remove its members first: a group with members is not deleted, so no single action stops sensors
                  across the fleet.
                </span>
              )}
            </div>
            {deleteRefusal !== null && (
              <p role="alert" className="text-xs text-danger wrap-anywhere">
                Not deleted: <InertText value={deleteRefusal} />
              </p>
            )}
          </CardContent>
        </Card>
      </Can>

      {canWrite && (
        <AddMembersDialog
          group={group}
          open={adding}
          onOpenChange={setAdding}
          onAdded={() => {
            changed();
            onAgentsChanged();
          }}
        />
      )}
    </div>
  );
}

/** The group's name, description and profile, saved together from the group's version. */
function GroupEditor({ group, onDone }: { group: AgentGroup; onDone: (savedVersion: number | null) => void }) {
  const [name, setName] = useState(group.name);
  const [description, setDescription] = useState(group.description ?? "");
  const base = useId();
  return (
    <SensorEditor
      mode="group"
      groupId={group.id}
      version={group.version}
      initial={group.sensors}
      groupNames={new Map()}
      fields={{ name, description }}
      onLoaded={(g) => {
        setName(g.name);
        setDescription(g.description ?? "");
      }}
      onDone={onDone}
      header={
        <div className="grid gap-2 pb-2 sm:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
          <div className="space-y-1">
            <Label htmlFor={`${base}-name`}>Name</Label>
            <Input
              id={`${base}-name`}
              value={name}
              maxLength={AGENT_GROUP_NAME_MAX}
              onChange={(e) => setName(e.target.value)}
              className="h-8"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${base}-description`}>Description</Label>
            <Input
              id={`${base}-description`}
              value={description}
              maxLength={AGENT_GROUP_DESCRIPTION_MAX}
              onChange={(e) => setDescription(e.target.value)}
              className="h-8"
            />
          </div>
        </div>
      }
    />
  );
}

/** Agents in no group, to add to this one: each is checked against the profile, and one refused adds none. */
function AddMembersDialog({
  group,
  open,
  onOpenChange,
  onAdded,
}: {
  group: AgentGroup;
  open: boolean;
  onOpenChange: (o: boolean) => void;
  onAdded: () => void;
}) {
  const [agents, setAgents] = useState<AgentSummary[] | null | "unreadable">(null);
  const [unreadable, setUnreadable] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [membersRefused, setMembersRefused] = useState<MemberRefusedError | null>(null);
  // Bumped to read the agents again (after a refusal that named agents the list showed wrongly).
  const [reads, setReads] = useState(0);

  // Opened: a fresh start.
  useEffect(() => {
    if (!open) return;
    setAgents(null);
    setUnreadable(null);
    setFilter("");
    setChosen(new Set());
    setRefusal(null);
    setMembersRefused(null);
  }, [open]);

  // The agents in no group: read on open and again when asked. A ticked
  // agent no longer in the list (it joined a group, it was retired) is unticked.
  useEffect(() => {
    if (!open) return;
    let live = true;
    api
      .listAgentSummaries()
      .then((rows) => {
        if (!live) return;
        const free = rows.filter((a) => a.groupId === null);
        setUnreadable(null);
        setAgents(free);
        setChosen((cur) => new Set([...cur].filter((id) => free.some((a) => a.id === id))));
      })
      .catch((err: unknown) => {
        if (!live) return;
        setUnreadable(errorText(err));
        setAgents("unreadable");
      });
    return () => {
      live = false;
    };
  }, [open, reads]);

  const free = Array.isArray(agents) ? agents : [];
  const needle = filter.trim().toLowerCase();
  const shown = needle === "" ? free : free.filter((a) => a.hostname.toLowerCase().includes(needle) || a.id.includes(needle));
  const full = chosen.size >= AGENT_GROUP_MEMBERS_PER_CALL;

  function toggle(agentId: string, on: boolean) {
    setChosen((cur) => {
      const next = new Set(cur);
      if (on) next.add(agentId);
      else next.delete(agentId);
      return next;
    });
  }

  async function add() {
    setBusy(true);
    setRefusal(null);
    setMembersRefused(null);
    try {
      const { added } = await api.addGroupMembers(group.id, [...chosen]);
      toast.success(
        `${added.length} agent${added.length === 1 ? "" : "s"} added: the group's sensors run there from the next heartbeat`,
      );
      onOpenChange(false);
      onAdded();
    } catch (err) {
      // Nothing was added; the choice stays, but for the agents the refusal names.
      if (err instanceof MemberRefusedError) setMembersRefused(err);
      else if (err instanceof ApiError && (err.code === "agent_in_group" || err.code === "agent_not_found")) {
        // An agent that joined another group or was retired since the list was read: named, unticked, and the list read again.
        const ids = refusedAgentIds(err.body);
        setRefusal(ids.length > 0 ? `${err.detail}: ${refusedAgentsText(ids, new Map(free.map((a) => [a.id, a.hostname])))}` : err.detail);
        setChosen((cur) => new Set([...cur].filter((id) => !ids.includes(id))));
        setReads((n) => n + 1);
      } else setRefusal(errorText(err)); // profile_token_invalid and the rest: the API's words.
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="wrap-anywhere">
            Add agents to <InertText value={group.name} />
          </DialogTitle>
          <DialogDescription>
            Agents in no group. Each runs the group's sensors beside its own; if any would break a rule (a port its
            own sensors use, its platform, the sensor cap), none is added.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-2">
          <Input
            aria-label="filter agents by host name"
            placeholder="filter by host name"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="h-8"
          />
          <div className="max-h-80 space-y-1 overflow-y-auto rounded-md border border-border p-2 text-sm" data-testid="add-members-list">
            {agents === null && <p className="text-xs text-faint">loading agents…</p>}
            {agents === "unreadable" && (
              <p role="alert" className="text-xs text-danger wrap-anywhere">
                The agents could not be read: <InertText value={unreadable ?? ""} />
              </p>
            )}
            {Array.isArray(agents) && free.length === 0 && (
              <p className="text-xs text-faint">Every agent is in a group already (or none is enrolled).</p>
            )}
            {shown.map((a) => (
              <label key={a.id} className="flex min-w-0 items-center gap-2">
                <input
                  type="checkbox"
                  className="h-3.5 w-3.5 shrink-0 accent-accent"
                  checked={chosen.has(a.id)}
                  disabled={!chosen.has(a.id) && full}
                  onChange={(e) => toggle(a.id, e.target.checked)}
                />
                <span className="min-w-0 truncate font-medium" title={inertString(a.hostname)}>
                  <InertText value={a.hostname} />
                </span>
                <span className="min-w-0 shrink truncate text-xs text-faint">
                  <InertText value={a.platform} /> · {a.status}
                </span>
                {a.approval === "pending" && (
                  <Badge variant="medium" className="shrink-0">
                    pending
                  </Badge>
                )}
              </label>
            ))}
          </div>
          {full && <p className="text-xs text-faint">At most {AGENT_GROUP_MEMBERS_PER_CALL} agents are added at once.</p>}
          {refusal !== null && (
            <p role="alert" className="text-xs text-danger wrap-anywhere">
              Not added: <InertText value={refusal} />
            </p>
          )}
          {membersRefused !== null && <MemberRefusalNote refusal={membersRefused} verb="Not added" />}
        </div>
        <DialogFooter>
          <Button disabled={busy || chosen.size === 0} onClick={() => void add()}>
            {busy ? "adding…" : `Add ${chosen.size} agent${chosen.size === 1 ? "" : "s"}`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * The agent drawer's Group control (agents:write): add the agent to a group,
 * or take it out of its group. The same refusals as the Groups tab, in the
 * API's words; a member refusal lists the agent's reason.
 */
export function AgentGroupControl({
  agent,
  groups,
  onChanged,
}: {
  agent: { id: string; hostname: string; groupId?: string | null };
  /** Every group; null while they load or when they could not be read. */
  groups: readonly AgentGroup[] | null;
  onChanged: () => void;
}) {
  const [target, setTarget] = useState("");
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<string | null>(null);
  const [membersRefused, setMembersRefused] = useState<MemberRefusedError | null>(null);
  const base = useId();
  const groupId = agent.groupId ?? null;

  useEffect(() => {
    setTarget("");
    setRefusal(null);
    setMembersRefused(null);
  }, [agent.id, groupId]);

  async function run(fn: () => Promise<unknown>, done: string, verb: string) {
    setBusy(true);
    setRefusal(null);
    setMembersRefused(null);
    try {
      await fn();
      toast.success(done);
      onChanged();
    } catch (err) {
      if (err instanceof MemberRefusedError) setMembersRefused(err);
      else setRefusal(`${verb}: ${errorText(err)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2" data-testid="agent-group-control">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Group</h3>
      {groupId !== null ? (
        <div className="flex flex-wrap items-center gap-2">
          <ConfirmButton
            label="remove from group"
            confirmLabel="confirm remove"
            title={GROUP_REMOVE_WORDS}
            busy={busy}
            onConfirm={() =>
              void run(
                () => api.removeGroupMember(groupId, agent.id),
                "Removed from the group: its group sensors stop on its next heartbeat",
                "Not removed",
              )
            }
          />
          <span className="text-xs text-muted">{GROUP_REMOVE_WORDS}.</span>
        </div>
      ) : groups === null ? (
        <p className="text-xs text-faint">The groups are not read yet (or could not be read).</p>
      ) : groups.length === 0 ? (
        <p className="text-xs text-faint">No groups yet: create one on the Groups tab.</p>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <select
            id={`${base}-group`}
            aria-label="group to add this agent to"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className={`${selectClass} max-w-64`}
          >
            <option value="">choose a group…</option>
            {groups.map((g) => (
              <option key={g.id} value={g.id}>
                {inertString(g.name)}
              </option>
            ))}
          </select>
          <Button
            size="sm"
            variant="outline"
            disabled={busy || target === ""}
            onClick={() =>
              void run(
                () => api.addGroupMembers(target, [agent.id]),
                "Added to the group: its sensors run here from the next heartbeat",
                "Not added",
              )
            }
          >
            {busy ? "adding…" : "add to group"}
          </Button>
        </div>
      )}
      {refusal !== null && (
        <p role="alert" className="text-xs text-danger wrap-anywhere">
          <InertText value={refusal} />
        </p>
      )}
      {membersRefused !== null && <MemberRefusalNote refusal={membersRefused} verb="Not added" />}
    </div>
  );
}
