/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { asc, isNotNull } from "drizzle-orm";
import {
  canonicalAddress,
  mostSpecificNetwork,
  parseAddress,
  parseCidr,
  SOURCE_LABEL_MAX_AGENTS,
  type Cidr,
  type SourceLabels,
} from "@f0/deception-shared";
import type { DbOrTx } from "../alerts/outbox.js";
import { agents, knownNetworks } from "../db/schema.js";

/*
 * Source labels: what the console knows about an incident's source address,
 * found when incidents are read (never stored on them, never a reason for a
 * severity or an alert): the most specific known network the address is
 * inside, and the agents whose last heartbeat came from it.
 */

interface IndexedNetwork {
  id: string;
  label: string;
  cidr: Cidr;
}

interface LabelledAgent {
  id: string;
  hostname: string;
}

/** What one request reads to label its incidents' sources. */
export interface SourceIndex {
  /** The known networks, parsed once: the longest prefix first, then by cidr text. */
  readonly networks: readonly IndexedNetwork[];
  /** Agents by the canonical address of their last heartbeat, each list by hostname. */
  readonly agentsByAddress: ReadonlyMap<string, readonly LabelledAgent[]>;
  /** The network found for each canonical address asked about so far. */
  readonly found: Map<string, IndexedNetwork | null>;
}

interface IndexLog {
  warn(message: string): void;
}

/** Damaged rows already named in the log (`<id>\n<stored cidr>`): each is said once per process. */
const reportedDamaged = new Set<string>();
const MAX_REPORTED_DAMAGED = 10_000;

/**
 * Read the known networks and the agents' last addresses: two reads. A
 * stored cidr that does not parse (only a hand edit can make one) is
 * skipped, and said once in `log` when one is given.
 */
export function loadSourceIndex(db: DbOrTx, log?: IndexLog): SourceIndex {
  const networks: IndexedNetwork[] = [];
  for (const row of db
    .select({ id: knownNetworks.id, cidr: knownNetworks.cidr, label: knownNetworks.label })
    .from(knownNetworks)
    .all()) {
    const parsed = parseCidr(row.cidr);
    if (parsed.ok) {
      networks.push({ id: row.id, label: row.label, cidr: parsed.cidr });
      continue;
    }
    const key = `${row.id}\n${row.cidr}`;
    if (log && !reportedDamaged.has(key)) {
      if (reportedDamaged.size >= MAX_REPORTED_DAMAGED) reportedDamaged.clear();
      reportedDamaged.add(key);
      log.warn(`known network ${row.id} is skipped in source labels: its stored cidr is not a network (${parsed.reason}); edit or delete it`);
    }
  }
  networks.sort(
    (a, b) =>
      b.cidr.prefix - a.cidr.prefix || (a.cidr.text < b.cidr.text ? -1 : a.cidr.text > b.cidr.text ? 1 : 0),
  );

  const agentsByAddress = new Map<string, LabelledAgent[]>();
  for (const row of db
    .select({ id: agents.id, hostname: agents.hostname, lastSourceIp: agents.lastSourceIp })
    .from(agents)
    .where(isNotNull(agents.lastSourceIp))
    .orderBy(asc(agents.hostname), asc(agents.id))
    .all()) {
    const address = canonicalAddress(row.lastSourceIp ?? "");
    if (address === null) continue;
    const list = agentsByAddress.get(address);
    if (list) list.push({ id: row.id, hostname: row.hostname });
    else agentsByAddress.set(address, [{ id: row.id, hostname: row.hostname }]);
  }
  return { networks, agentsByAddress, found: new Map() };
}

/**
 * The labels of one source: null when there is no source or it is not an
 * address; else the most specific known network containing it (or null),
 * the first SOURCE_LABEL_MAX_AGENTS agents whose last heartbeat came from
 * exactly this address, by hostname, and how many more there are.
 */
export function sourceLabelsFor(index: SourceIndex, sourceIp: string | null): SourceLabels | null {
  if (sourceIp === null) return null;
  const address = parseAddress(sourceIp);
  const canonical = canonicalAddress(sourceIp);
  if (address === null || canonical === null) return null;
  let network = index.found.get(canonical);
  if (network === undefined) {
    network = mostSpecificNetwork(index.networks, (n) => n.cidr, address);
    index.found.set(canonical, network);
  }
  const named = index.agentsByAddress.get(canonical) ?? [];
  return {
    network: network === null ? null : { id: network.id, cidr: network.cidr.text, label: network.label },
    agents: named.slice(0, SOURCE_LABEL_MAX_AGENTS).map((a) => ({ id: a.id, hostname: a.hostname })),
    agentsMore: Math.max(0, named.length - SOURCE_LABEL_MAX_AGENTS),
  };
}
