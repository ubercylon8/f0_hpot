/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { and, asc, count, eq, inArray, ne, sql } from "drizzle-orm";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  agentGroupInputSchema,
  agentGroupMembersSchema,
  agentGroupSaveSchema,
  MAX_AGENT_GROUPS,
  personaConflict,
  type AgentGroup,
  type AgentGroupDetail,
  type AgentGroupList,
  type GroupSensorInput,
  type MemberRefusal,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import type { AlertPipeline } from "../alerts/pipeline.js";
import { hostLabel } from "../alerts/render.js";
import { agentStatus } from "../agent-status.js";
import { actorLabel } from "../audit.js";
import type { Db } from "../db/index.js";
import { agentGroups, agentGroupSensors, agents, agentSensors } from "../db/schema.js";
import {
  materialise,
  prepareProfile,
  ProfileError,
  profileRows,
  releaseMember,
  sameProfile,
  storedProfileTokenError,
  writeProfile,
  type GroupSensorRow,
} from "../groups/profile.js";
import { groupReducedMessage, memberRemovedMessage, profileReduction } from "../groups/sensor-changes.js";
import { newId } from "../ids.js";
import type { Sealer } from "../sealing.js";
import { SENSOR_ORDER } from "../sensor-save.js";
import { describeIssues } from "./agents.js";

// Agent groups: a sensor profile defined once and materialised into each
// member's agent_sensors rows (groups/profile.ts). Every write is
// agents:write and audited; a change any member would break a rule by is
// refused whole (409 member_refused), and nothing changes on any member. A
// save or a member removal that stops a running group sensor on any member
// is announced (`group_sensors_reduced`, groups/sensor-changes.ts).

/** The most refused members a 409 member_refused names; its message counts them all. */
const MAX_REFUSALS_LISTED = 20;
/** The most ids of a kind an audit detail lists; it also counts them all. */
const AUDIT_LISTED_IDS = 64;

/** A refusal a group route answers with: status, code, words, and any fields beside them. */
class GroupRefusal extends Error {
  constructor(
    readonly status: 400 | 404 | 409,
    readonly code: string,
    message: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(message);
  }
}

const memberRefused = (refusals: readonly MemberRefusal[]) =>
  new GroupRefusal(409, "member_refused", `${refusals.length} member(s) would break a rule; nothing was changed`, {
    members: refusals.slice(0, MAX_REFUSALS_LISTED),
  });

const groupChanged = (from: number, current: number) =>
  new GroupRefusal(
    409,
    "sensors_changed",
    `This group was changed since you loaded it (version ${from}, now ${current}): load it again, then make your change.`,
    { version: current },
  );

/** The refusal `err` is, answered and audited; any other error is thrown on. */
function answerRefusal(request: FastifyRequest, reply: FastifyReply, err: unknown) {
  const refusal =
    err instanceof ProfileError ? new GroupRefusal(err.status, err.code, err.message) : err instanceof GroupRefusal ? err : null;
  if (refusal === null) throw err;
  const members = refusal.extra["members"];
  request.audit.detail = {
    ...request.audit.detail,
    error: refusal.code,
    ...(Array.isArray(members) ? { members: members.length } : {}),
  };
  return reply.code(refusal.status).send({ error: refusal.code, message: refusal.message, ...refusal.extra });
}

const configObject = (c: unknown): Record<string, unknown> =>
  typeof c === "object" && c !== null && !Array.isArray(c) ? (c as Record<string, unknown>) : {};

/** Whether another group than `exceptId` has `name`, ignoring ASCII case (as agent_groups_name_idx). */
function nameTaken(db: DbOrTx, name: string, exceptId: string | null): boolean {
  const same = sql`lower(${agentGroups.name}) = lower(${name})`;
  return (
    db
      .select({ id: agentGroups.id })
      .from(agentGroups)
      .where(exceptId === null ? same : and(same, ne(agentGroups.id, exceptId)))
      .get() !== undefined
  );
}

const nameTakenRefusal = (name: string) =>
  new GroupRefusal(409, "group_name_taken", `a group is already named ${hostLabel(name)} (names are compared ignoring case): choose another name`);

/** The members of the group, by hostname. */
function membersOf(db: DbOrTx, groupId: string) {
  return db
    .select({
      id: agents.id,
      hostname: agents.hostname,
      platform: agents.platform,
      lastSeenAt: agents.lastSeenAt,
      sensorsVersion: agents.sensorsVersion,
      approval: agents.approval,
    })
    .from(agents)
    .where(eq(agents.groupId, groupId))
    .orderBy(asc(agents.hostname), asc(agents.id))
    .all();
}

/** Groups as the API answers them, with their profiles and member counts, in the order of `rows`. */
function toGroups(db: DbOrTx, rows: readonly (typeof agentGroups.$inferSelect)[]): AgentGroup[] {
  if (rows.length === 0) return [];
  const ids = rows.map((g) => g.id);
  const sensors = new Map<string, GroupSensorRow[]>();
  for (const s of db
    .select()
    .from(agentGroupSensors)
    .where(inArray(agentGroupSensors.groupId, ids))
    .orderBy(asc(agentGroupSensors.position))
    .all()) {
    const row: GroupSensorRow = {
      id: s.id,
      position: s.position,
      kind: s.kind as GroupSensorRow["kind"],
      enabled: s.enabled,
      config: configObject(s.config),
    };
    const list = sensors.get(s.groupId);
    if (list) list.push(row);
    else sensors.set(s.groupId, [row]);
  }
  const members = new Map(
    db
      .select({ groupId: agents.groupId, n: count() })
      .from(agents)
      .where(inArray(agents.groupId, ids))
      .groupBy(agents.groupId)
      .all()
      .map((r) => [r.groupId, r.n]),
  );
  return rows.map((g) => ({
    id: g.id,
    name: g.name,
    description: g.description,
    version: g.version,
    sensors: (sensors.get(g.id) ?? []).map((s) => ({ id: s.id, kind: s.kind, enabled: s.enabled, config: s.config })),
    memberCount: members.get(g.id) ?? 0,
    createdAt: g.createdAt,
    updatedAt: g.updatedAt,
  }));
}

function groupById(db: DbOrTx, id: string): AgentGroup | null {
  const row = db.select().from(agentGroups).where(eq(agentGroups.id, id)).get();
  return row === undefined ? null : (toGroups(db, [row])[0] ?? null);
}

/**
 * A profile save's audit detail: counts (the sensors, those enabled), kinds,
 * and the ids of the tokens it names (each sensor's own and its files'),
 * never a file's content.
 */
function profileDetail(rows: readonly { kind: string; enabled: boolean; config: Record<string, unknown> }[]): Record<string, unknown> {
  const ids = new Set<string>();
  for (const r of rows) {
    const own = r.config["token_id"];
    if (typeof own === "string") ids.add(own);
    const files = r.config["files"];
    if (!Array.isArray(files)) continue;
    for (const f of files as unknown[]) {
      const named = typeof f === "object" && f !== null ? (f as Record<string, unknown>)["token_id"] : undefined;
      if (typeof named === "string") ids.add(named);
    }
  }
  const all = [...ids];
  return {
    sensors: rows.length,
    enabled: rows.filter((r) => r.enabled).length,
    kinds: rows.map((r) => r.kind),
    token_ids: all.slice(0, AUDIT_LISTED_IDS),
    ...(all.length > AUDIT_LISTED_IDS ? { token_ids_omitted: all.length - AUDIT_LISTED_IDS } : {}),
  };
}

/** A body's sensors as its audit detail counts them before they are checked. */
const sentDetail = (sensors: readonly GroupSensorInput[]) => ({ sensors: sensors.length, kinds: sensors.map((s) => s.kind) });

export function registerAgentGroupRoutes(
  app: FastifyInstance,
  db: Db,
  pipeline: AlertPipeline,
  sealer: Sealer,
  now: () => number,
): void {
  app.get("/api/v1/agent-groups", { config: { permission: "read" } }, async (): Promise<AgentGroupList> => {
    const rows = db.select().from(agentGroups).orderBy(sql`lower(${agentGroups.name})`, asc(agentGroups.id)).all();
    return { groups: toGroups(db, rows) };
  });

  app.get("/api/v1/agent-groups/:id", { config: { permission: "read" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const group = groupById(db, id);
    if (group === null) return reply.notFound("agent group not found");
    const members = membersOf(db, id);
    // Each member's rows as its heartbeat delivers them: its own and the profile's.
    const rows = new Map<string, { kind: string; enabled: boolean; config: Record<string, unknown> }[]>();
    for (const s of db
      .select({ agentId: agentSensors.agentId, kind: agentSensors.kind, enabled: agentSensors.enabled, config: agentSensors.config })
      .from(agentSensors)
      .where(inArray(agentSensors.agentId, db.select({ id: agents.id }).from(agents).where(eq(agents.groupId, id))))
      .orderBy(...SENSOR_ORDER)
      .all()) {
      const row = { kind: s.kind, enabled: s.enabled, config: configObject(s.config) };
      const list = rows.get(s.agentId);
      if (list) list.push(row);
      else rows.set(s.agentId, [row]);
    }
    const answer: AgentGroupDetail = {
      group,
      members: members.map((m) => ({
        id: m.id,
        hostname: m.hostname,
        platform: m.platform,
        status: agentStatus(m.lastSeenAt),
        approval: m.approval,
        sensorsVersion: m.sensorsVersion,
      })),
      personaWarnings: members.flatMap((m) => {
        const conflict = personaConflict(rows.get(m.id) ?? []);
        return conflict === null ? [] : [{ agentId: m.id, hostname: m.hostname, conflict }];
      }),
    };
    return answer;
  });

  app.post("/api/v1/agent-groups", { config: { permission: "agents:write", audit: "agent_group.create" } }, async (request, reply) => {
    const parsed = agentGroupInputSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest(describeIssues(parsed.error.issues));
    const input = parsed.data;
    request.audit.detail = sentDetail(input.sensors);
    const at = new Date(now());
    let created: { id: string; rows: GroupSensorRow[] };
    try {
      created = db.transaction((tx) => {
        const groups = tx.select({ n: count() }).from(agentGroups).get()?.n ?? 0;
        if (groups >= MAX_AGENT_GROUPS) {
          throw new GroupRefusal(409, "too_many_groups", `at most ${MAX_AGENT_GROUPS} agent groups; delete one first`);
        }
        if (nameTaken(tx, input.name, null)) throw nameTakenRefusal(input.name);
        const id = newId("agg");
        tx.insert(agentGroups)
          .values({
            id,
            name: input.name,
            description: input.description ?? null,
            version: 1,
            createdAt: at.toISOString(),
            updatedAt: at.toISOString(),
          })
          .run();
        const rows = prepareProfile(tx, sealer, { id, name: input.name }, input.sensors, at);
        writeProfile(tx, id, rows);
        return { id, rows };
      });
    } catch (err) {
      return answerRefusal(request, reply, err);
    }
    request.audit.target = { type: "agent_group", id: created.id };
    request.audit.detail = profileDetail(created.rows);
    return reply.code(201).send({ group: groupById(db, created.id) });
  });

  app.put("/api/v1/agent-groups/:id", { config: { permission: "agents:write", audit: "agent_group.update" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    const stored = db.select().from(agentGroups).where(eq(agentGroups.id, id)).get();
    if (stored === undefined) return reply.notFound("agent group not found");
    const parsed = agentGroupSaveSchema.safeParse(request.body);
    if (!parsed.success) return reply.badRequest(describeIssues(parsed.error.issues));
    const save = parsed.data;
    if (save.sensors !== undefined) request.audit.detail = sentDetail(save.sensors);
    const from = save.version;
    const at = new Date(now());
    const actor = actorLabel(request.principal ?? null);
    let saved: {
      version: number;
      rows: GroupSensorRow[] | null;
      changedMembers: string[];
      reduced: { removed: number; disabled: number } | null;
      announced: boolean;
    };
    try {
      // A save from an older version would overwrite a change its editor never saw.
      if (stored.version !== from) throw groupChanged(from, stored.version);
      saved = db.transaction((tx) => {
        const name = save.name ?? stored.name;
        const description = save.description === undefined ? stored.description : save.description;
        if (name !== stored.name && nameTaken(tx, name, id)) throw nameTakenRefusal(name);
        // First, so that of two saves from one version only one is written.
        const bumped = tx
          .update(agentGroups)
          .set({ version: sql`${agentGroups.version} + 1`, name, description, updatedAt: at.toISOString() })
          .where(and(eq(agentGroups.id, id), eq(agentGroups.version, from)))
          .returning({ version: agentGroups.version })
          .get();
        if (bumped === undefined) {
          const current = tx.select({ v: agentGroups.version }).from(agentGroups).where(eq(agentGroups.id, id)).get();
          throw groupChanged(from, current?.v ?? from);
        }
        let rows: GroupSensorRow[] | null = null;
        let changedMembers: string[] = [];
        let profileChanged = false;
        let reduced: { removed: number; disabled: number } | null = null;
        let announced = false;
        if (save.sensors !== undefined) {
          const before = profileRows(tx, id);
          rows = prepareProfile(tx, sealer, { id, name }, save.sensors, at);
          // Every member is checked before any is written; one refused, none is.
          const result = materialise(tx, sealer, id, rows, membersOf(tx, id).map((m) => m.id), at);
          if (result.refusals.length > 0) throw memberRefused(result.refusals);
          profileChanged = !sameProfile(before, rows);
          writeProfile(tx, id, rows);
          changedMembers = result.changed;
          const reduction = profileReduction(before, rows);
          reduced = { removed: reduction.removed, disabled: reduction.disabled };
          // A running sensor stopped on at least one member: announced, past the hourly limit.
          if (changedMembers.length > 0 && reduction.stoppedRemoved.length + reduction.stoppedDisabled.length > 0) {
            announced = pipeline.announce(tx, {
              code: "group_sensors_reduced",
              subject: id,
              severity: "high",
              message: groupReducedMessage({ id, name }, actor, reduction, changedMembers.length),
            });
          }
        }
        // A save that changes nothing leaves the version where it was, so an
        // editor open elsewhere is not told the group changed.
        if (!profileChanged && name === stored.name && description === stored.description) {
          tx.update(agentGroups).set({ version: from, updatedAt: stored.updatedAt }).where(eq(agentGroups.id, id)).run();
          return { version: from, rows, changedMembers, reduced, announced };
        }
        return { version: bumped.version, rows, changedMembers, reduced, announced };
      });
    } catch (err) {
      return answerRefusal(request, reply, err);
    }
    if (saved.announced) pipeline.afterCommit();
    request.audit.detail = {
      version: { from, to: saved.version },
      ...(saved.rows === null ? {} : profileDetail(saved.rows)),
      ...(saved.reduced ?? {}),
      changedMembers: saved.changedMembers.length,
      ...(saved.changedMembers.length > 0 ? { members: saved.changedMembers.slice(0, AUDIT_LISTED_IDS) } : {}),
    };
    return reply.send({ group: groupById(db, id), changedMembers: saved.changedMembers });
  });

  app.delete("/api/v1/agent-groups/:id", { config: { permission: "agents:write", audit: "agent_group.delete" } }, async (request, reply) => {
    const { id } = request.params as { id: string };
    try {
      const deleted = db.transaction((tx) => {
        const group = tx.select({ name: agentGroups.name }).from(agentGroups).where(eq(agentGroups.id, id)).get();
        if (group === undefined) return null;
        // No single action stops sensors across the fleet (decision 5).
        const members = tx.select({ n: count() }).from(agents).where(eq(agents.groupId, id)).get()?.n ?? 0;
        if (members > 0) {
          throw new GroupRefusal(
            409,
            "group_not_empty",
            `this group has ${members} member(s): remove them first (their group sensors stop; their own sensors stay)`,
            { members },
          );
        }
        const sensors = profileRows(tx, id).length;
        // Its profile goes with it (cascade).
        tx.delete(agentGroups).where(eq(agentGroups.id, id)).run();
        return { sensors };
      });
      if (deleted === null) return reply.notFound("agent group not found");
      request.audit.detail = { sensors: deleted.sensors };
    } catch (err) {
      return answerRefusal(request, reply, err);
    }
    return reply.send({ ok: true });
  });

  app.post(
    "/api/v1/agent-groups/:id/members",
    { config: { permission: "agents:write", audit: "agent_group.members_add" } },
    async (request, reply) => {
      const { id } = request.params as { id: string };
      const group = db.select({ name: agentGroups.name }).from(agentGroups).where(eq(agentGroups.id, id)).get();
      if (group === undefined) return reply.notFound("agent group not found");
      const parsed = agentGroupMembersSchema.safeParse(request.body);
      if (!parsed.success) return reply.badRequest(describeIssues(parsed.error.issues));
      const ids = [...new Set(parsed.data.agentIds)];
      const at = new Date(now());
      let result: { added: string[]; changed: string[] };
      try {
        result = db.transaction((tx) => {
          const found = new Map(
            tx
              .select({ id: agents.id, groupId: agents.groupId })
              .from(agents)
              .where(inArray(agents.id, ids))
              .all()
              .map((a) => [a.id, a.groupId]),
          );
          const missing = ids.filter((a) => !found.has(a));
          if (missing.length > 0) {
            throw new GroupRefusal(404, "agent_not_found", `${missing.length} agent(s) not found`, { agents: missing });
          }
          // An agent joins another group only after leaving its own (decision 5).
          const elsewhere = ids.filter((a) => {
            const groupId = found.get(a);
            return groupId !== null && groupId !== undefined && groupId !== id;
          });
          if (elsewhere.length > 0) {
            throw new GroupRefusal(
              409,
              "agent_in_group",
              `${elsewhere.length} agent(s) are in another group: an agent is in one group at most; remove it from its group first`,
              { agents: elsewhere },
            );
          }
          // Already a member: skipped.
          const added = ids.filter((a) => found.get(a) === null);
          const profile = profileRows(tx, id);
          // A token revoked or deleted since the profile was saved is not given to a new member.
          if (added.length > 0) {
            const stale = storedProfileTokenError(tx, group.name, profile);
            if (stale !== null) throw stale;
          }
          const { changed, refusals } = materialise(tx, sealer, id, profile, added, at);
          if (refusals.length > 0) throw memberRefused(refusals);
          if (added.length > 0) tx.update(agents).set({ groupId: id }).where(inArray(agents.id, added)).run();
          return { added, changed };
        });
      } catch (err) {
        return answerRefusal(request, reply, err);
      }
      request.audit.detail = {
        added: result.added.length,
        agents: result.added.slice(0, AUDIT_LISTED_IDS),
        changedMembers: result.changed.length,
      };
      return reply.send({ ok: true, added: result.added });
    },
  );

  app.delete(
    "/api/v1/agent-groups/:id/members/:agentId",
    { config: { permission: "agents:write", audit: "agent_group.member_remove" } },
    async (request, reply) => {
      const { id, agentId } = request.params as { id: string; agentId: string };
      const actor = actorLabel(request.principal ?? null);
      const released = db.transaction((tx) => {
        const member = tx
          .select({ hostname: agents.hostname, group: agentGroups.name })
          .from(agents)
          .innerJoin(agentGroups, eq(agentGroups.id, agents.groupId))
          .where(and(eq(agents.id, agentId), eq(agents.groupId, id)))
          .get();
        if (member === undefined) return null;
        const { removed, stopped } = releaseMember(tx, agentId);
        // The group's running sensors stop on this host: announced, past the hourly limit.
        const announced =
          stopped.length > 0 &&
          pipeline.announce(tx, {
            code: "group_sensors_reduced",
            subject: id,
            severity: "high",
            message: memberRemovedMessage({ id, name: member.group }, { id: agentId, hostname: member.hostname }, actor, stopped),
          });
        return { removed, announced };
      });
      if (released === null) return reply.notFound("agent is not a member of this group");
      if (released.announced) pipeline.afterCommit();
      request.audit.detail = {
        agent: agentId,
        sensorsRemoved: released.removed > 0,
        removed: released.removed,
        removedMembers: [agentId],
      };
      return reply.send({ ok: true });
    },
  );
}
