import { watchLabel, capturedEntrySchema, developerEventLabel } from "@f0/deception-shared";
import type { CapturedEntry, Incident, IncidentPage } from "../api.js";
import { cloudIncidentWords } from "./cloud.js";
import { winlogIncidentWords } from "./directory.js";

/** The most incidents GET /incidents answers in one page. */
export const INCIDENT_PAGE_MAX = 500;

/** The incident list's filters as the page holds them ("all" and "" for none). */
export interface IncidentListFilters {
  severity: string;
  type: string;
  acked: string;
  sourceIp: string;
  q: string;
}

/**
 * The query of one page of the incident list: the filters as the API names
 * them (none left out), `limit`, and the cursor once there is one.
 */
export function incidentPageQuery(filters: IncidentListFilters, limit: number, cursor: string | null): Record<string, string> {
  const query: Record<string, string> = { paged: "true", limit: String(limit) };
  if (filters.severity !== "all" && filters.severity !== "") query.severity = filters.severity;
  if (filters.type !== "all" && filters.type !== "") query.type = filters.type;
  if (filters.acked !== "all" && filters.acked !== "") query.acknowledged = filters.acked;
  if (filters.sourceIp !== "") query.source_ip = filters.sourceIp;
  if (filters.q !== "") query.q = filters.q;
  if (cursor !== null) query.cursor = cursor;
  return query;
}

/**
 * The most requests a refresh makes. Without a search one is enough (a
 * page holds up to INCIDENT_PAGE_MAX rows); a search's page reads at most
 * 50,000 incidents (the API's SEARCH_SCAN_ROWS) and may need the next.
 */
export const REFRESH_STEPS_MAX = 5;

/**
 * The incidents shown: the rows, the cursor "load more" goes on from (null
 * at the list's end), how many requests read them (`steps`), and whether
 * the last one was a search that read its budget before it filled its page
 * (`searchStopped`: older incidents are not searched yet).
 */
export interface IncidentList extends IncidentPage {
  steps: number;
  searchStopped: boolean;
}

/** Whether a page asked for `limit` rows is a search that stopped at its budget: fewer rows, and a cursor. */
function stopped(page: IncidentPage, limit: number): boolean {
  return page.nextCursor !== null && page.incidents.length < limit;
}

/**
 * The list under `filters` read from its start: the first page (`shown`
 * null), or the 15 s refresh and the reload after an acknowledge, which
 * read again the span shown: as many rows as are shown (at least
 * `pageSize`), at most INCIDENT_PAGE_MAX, in one request, so every row
 * shown is read again (a row acknowledged elsewhere is shown so within one
 * refresh). A list of more than INCIDENT_PAGE_MAX is cut back to that many,
 * its cursor going on from there ("load more" reaches the rest again). A
 * search may need more requests to cover what is shown: it follows the
 * cursor for as many requests as read the list, at most REFRESH_STEPS_MAX.
 * A search list read in more requests than that is not replaced: the
 * refreshed rows are merged into it (mergeRefreshed), so what it found
 * further down, and its cursor, stay.
 */
export async function refreshIncidentList(
  fetchPage: (query: Record<string, string>) => Promise<IncidentPage>,
  filters: IncidentListFilters,
  shown: Pick<IncidentList, "incidents" | "steps" | "nextCursor" | "searchStopped"> | null,
  pageSize: number,
): Promise<IncidentList> {
  const want = Math.min(INCIDENT_PAGE_MAX, Math.max(pageSize, shown?.incidents.length ?? 0));
  const maxSteps = shown === null ? 1 : Math.min(REFRESH_STEPS_MAX, Math.max(1, shown.steps));
  const incidents: Incident[] = [];
  let cursor: string | null = null;
  let steps = 0;
  for (;;) {
    const limit = Math.max(1, want - incidents.length);
    const page = await fetchPage(incidentPageQuery(filters, limit, cursor));
    steps += 1;
    incidents.push(...page.incidents);
    cursor = page.nextCursor;
    if (cursor === null || incidents.length >= want) {
      return { incidents, nextCursor: cursor, steps, searchStopped: stopped(page, limit) };
    }
    if (steps >= maxSteps) {
      const read = { incidents, nextCursor: cursor, steps, searchStopped: stopped(page, limit) };
      return shown !== null && shown.steps > maxSteps ? mergeRefreshed(shown, read) : read;
    }
  }
}

/**
 * A search list deeper than its refresh could follow, once refreshed: the
 * refresh read it from the top down past its last row, so a shown row as
 * new as that one and not read again no longer matches and goes; every row
 * read takes the place of the shown one (its state now) or is added in
 * order (a new match on top); the older rows the list found, its cursor,
 * its steps and whether its search stopped are kept.
 */
function mergeRefreshed(shown: Pick<IncidentList, "incidents" | "steps" | "nextCursor" | "searchStopped">, read: IncidentList): IncidentList {
  const last = read.incidents.at(-1);
  const byId = new Map(read.incidents.map((i) => [i.id, i]));
  // Nothing read (no match in the span refreshed): every shown row stays.
  const kept = shown.incidents.filter((i) => !byId.has(i.id) && (last === undefined || after(i, last)));
  const incidents = [...read.incidents, ...kept].sort((a, b) => (after(a, b) ? 1 : after(b, a) ? -1 : 0));
  return { incidents, nextCursor: shown.nextCursor, steps: shown.steps, searchStopped: shown.searchStopped };
}

/** Whether `a` is listed after `b`: newest first, on (seenAt, id) as the API orders them. */
function after(a: Pick<Incident, "seenAt" | "id">, b: Pick<Incident, "seenAt" | "id">): boolean {
  return a.seenAt < b.seenAt || (a.seenAt === b.seenAt && a.id < b.id);
}

/**
 * The list once `page` ("load more", `limit` rows read from the cursor
 * `sentFrom`) has arrived. It goes on from the list only while the list
 * still has that cursor: a refresh that read the list again, or another
 * load more already answered, has moved it on, and the page is dropped
 * (appending it could leave a hole between the two). Otherwise its rows
 * after the list's last are added and its cursor goes on from them; a
 * search's page with no match still moves the cursor on.
 */
export function appendIncidentPage(list: IncidentList, page: IncidentPage, sentFrom: string, limit: number): IncidentList {
  if (list.nextCursor !== sentFrom) return list;
  const last = list.incidents.at(-1);
  const added = page.incidents.filter((r) => last === undefined || after(r, last));
  if (added.length === 0 && page.incidents.length > 0) return list;
  return {
    incidents: [...list.incidents, ...added],
    nextCursor: page.nextCursor,
    steps: list.steps + 1,
    searchStopped: stopped(page, limit),
  };
}

/**
 * What the incident's event says was captured (`event.captured`), entry by
 * entry; an entry that is not well formed is left out. The values are
 * never in a read: POST /incidents/:id/reveal returns them.
 */
export function capturedEntries(i: Incident): CapturedEntry[] {
  const list = i.event.captured;
  if (!Array.isArray(list)) return [];
  const out: CapturedEntry[] = [];
  for (const item of list) {
    const entry = capturedEntrySchema.safeParse(item);
    if (entry.success) out.push(entry.data);
  }
  return out;
}

/**
 * What a lost entry says: the agent held the value in memory only and lost
 * it before sending it (a restart), or could not hold it (its held values
 * were full).
 */
export const CAPTURED_LOST_WORDS = "not received (the agent restarted or could not hold it)";

/**
 * "password captured (12 characters)": the entry's name and length, never
 * its value; "password: not received (…)" for an entry the agent lost.
 */
export function capturedLine(e: CapturedEntry): string {
  if (e.lost === true) return `${e.name}: ${CAPTURED_LOST_WORDS}`;
  return `${e.name} captured (${e.length} character${e.length === 1 ? "" : "s"})`;
}

/**
 * What the console can do with an entry: `lost`, no value exists anywhere
 * (the agent never sent it; no value slot, never revealed); `expired`, the
 * retention sweep deleted its value (marked, or the API said so since the
 * list was read: `expiredNow`); `revealable`, a reveal returns its value.
 */
export function capturedEntryState(e: CapturedEntry, expiredNow: ReadonlySet<string> = new Set()): "lost" | "expired" | "revealable" {
  if (e.lost === true) return "lost";
  if (e.expired === true || expiredNow.has(e.name)) return "expired";
  return "revealable";
}

/** The entries a reveal can return a value for: Reveal is offered only when there is one. */
export function revealableEntries(entries: readonly CapturedEntry[], expiredNow: ReadonlySet<string> = new Set()): CapturedEntry[] {
  return entries.filter((e) => capturedEntryState(e, expiredNow) === "revealable");
}

export interface IncidentSummary {
  label: string;
  detail: string;
  sourceIp: string;
}

/** How a command the SSH shell reports came to run (`via`), as the label says it. */
const SHELL_VIA: Readonly<Record<string, string>> = {
  bash: "via bash -c",
  sh: "via sh -c",
  dash: "via dash -c",
  substitution: "in a command substitution",
  group: "in a group or subshell",
};

/** Why the SSH shell stopped reporting a session (`reason` of session_truncated). */
const SESSION_TRUNCATED: Readonly<Record<string, string>> = {
  reports: "64 reports reached, the connection was dropped",
  work: "its work budget was spent, the connection was dropped",
  output: "256 KiB of output reached, the rest is not reported",
  // The name before the agent counted every report, not only commands.
  commands: "64 reports reached, the connection was dropped",
};

/**
 * The notes a shell report carries: its command cut short, a line left
 * open, the network targets it named (as expanded), the file it read (a
 * report from an agent before file_read events), and a password masked in
 * its text (the value is held in the vault).
 */
function shellNotes(d: Record<string, unknown>, password: CapturedEntry | undefined): string[] {
  const notes: string[] = [];
  if (d["truncated"] === true) notes.push("command cut short");
  if (d["unterminated"] === true) notes.push("the line was left open (a quote or here-document not closed)");
  const targets = d["targets"];
  if (Array.isArray(targets)) {
    const shown = targets.filter((t): t is string => typeof t === "string");
    if (shown.length > 0) notes.push(`targets: ${shown.join(", ")}`);
  }
  if (typeof d["file"] === "string") notes.push(`read "${d["file"]}"`);
  if (d["masked"] === true) {
    notes.push(
      password?.lost === true
        ? `part of it is masked; ${capturedLine(password)}`
        : `part of it is masked: the value is held in the vault${password ? ` (${capturedLine(password)})` : ""}`,
    );
  }
  const left = d["passwords_left_out"];
  if (typeof left === "number" && left > 0) notes.push(`${left} more masked password${left === 1 ? " was" : "s were"} not kept: over what one report carries`);
  return notes;
}

/** Human one-liner for an incident, shared by the incidents and tokens pages. */
export function incidentSummary(i: Incident): IncidentSummary {
  const d = (i.event.detail ?? {}) as Record<string, unknown>;
  const str = (k: string) => (typeof d[k] === "string" ? (d[k] as string) : undefined);
  const num = (k: string) => (typeof d[k] === "number" && Number.isFinite(d[k]) ? (d[k] as number) : undefined);
  const plural = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;
  /** The account an SMB event names: DOMAIN\user, or user. */
  const account = () => {
    const user = str("username");
    if (!user) return "";
    const domain = str("domain");
    return `by ${domain ? `${domain}\\` : ""}${user}`;
  };
  const sourceIp = i.sourceIp ?? i.event.sourceIp ?? str("source_ip") ?? "unknown";
  const captured = capturedEntries(i);
  const capturedAs = (name: string) => captured.find((e) => e.name === name);

  if (i.event.kind === "audit" && i.tokenType === "audit_watch") {
    return { label: watchLabel(d["source"]), detail: "Imported audit record", sourceIp };
  }
  if (i.event.kind === "http") {
    const label = developerEventLabel(i.tokenType, d["event"]);
    if (label) return { label, detail: i.event.http?.host ?? "", sourceIp };
  }

  // A cloud decoy's event (key_used or probe): its own words (lib/cloud.ts),
  // decided by the token's type and the outcome together, never the detail alone.
  const cloud = cloudIncidentWords(i);
  if (cloud !== null) return { label: cloud.label, detail: cloud.facts.join(" · "), sourceIp: cloud.sourceIp };

  if (i.event.kind === "agent" && str("sensor") === "winlog") {
    // A domain controller's event about a watched account: its own words (lib/directory.ts).
    const words = winlogIncidentWords(d);
    if (words !== null) return { label: words.label, detail: words.detail, sourceIp };
  }

  if (i.event.kind === "agent") {
    const sensor = str("sensor") ?? "agent";
    const event = str("event");
    let label: string;
    let extra = "";
    // Decided by the event's own name first: a command event can carry a
    // captured password (masked in its text) and is still a command.
    if (event === "command" || event === "command_execution" || (event === undefined && d["command"] !== undefined)) {
      const cmd = d["command"];
      const via = str("via");
      label =
        `${sensor}: command run by "${str("user") ?? "?"}"` +
        (via ? ` (${SHELL_VIA[via] ?? `via ${via}`})` : "") +
        `: ${Array.isArray(cmd) ? cmd.join(" ") : String(cmd ?? "")}`;
      extra = shellNotes(d, capturedAs("password")).join(" · ");
    } else if (event === "sudo_password") {
      const pw = capturedAs("password");
      label = `${sensor}: sudo credential attempt user="${str("user") ?? "?"}"` + (pw ? ` · ${capturedLine(pw)}` : "");
      const cmd = str("command");
      extra = [cmd ? `command: ${cmd}` : "", ...shellNotes(d, undefined)].filter(Boolean).join(" · ");
    } else if (event === "file_read") {
      // The share's name for the SMB sensor; the SSH shell has none. A
      // token's file names its token.
      const share = str("share");
      const token = str("artifact_of");
      label = `${sensor}: file read "${str("file") ?? "?"}"` + (share ? ` on ${share}` : "") + (token ? `, token ${token}` : "");
      const user = str("user");
      extra = account() || (user ? `by "${user}"` : "");
    } else if (event === "share_listed") {
      const files = d["files"];
      const n = Array.isArray(files) ? files.length : undefined;
      label = `${sensor}: share ${str("share") ?? "?"} listed` + (n === undefined ? "" : ` (${plural(n, "file")})`);
      extra = account();
    } else if (event === "write_refused") {
      const file = str("file");
      label = `${sensor}: ${str("operation") ?? "write"} refused` + (file ? ` on "${file}"` : "") + ` in share ${str("share") ?? "?"}`;
      extra = account();
    } else if (event === "tree_connect") {
      label = `${sensor}: share ${str("share") ?? "?"} ${d["granted"] === true ? "connected" : "refused"}`;
      extra = account();
    } else if (event === "credentials_truncated") {
      const n = num("count");
      label = `${sensor}: ${n === undefined ? "further" : n} more credential attempt${n === 1 ? " on this connection was" : "s on this connection were"} not reported`;
    } else if (event === "refusals_truncated") {
      const refusals = num("refusals") ?? 0;
      const trees = num("tree_connects") ?? 0;
      const parts = [refusals > 0 ? plural(refusals, "refused request") : "", trees > 0 ? plural(trees, "share connection") : ""].filter(Boolean);
      const one = refusals + trees === 1;
      label = `${sensor}: ${parts.length > 0 ? parts.join(" and ") : "further requests"} on this connection ${one ? "was" : "were"} not reported`;
    } else if (event === "forward_refused" && str("kind") === "session") {
      label = `${sensor}: a further session channel refused: the connection has as many as the sensor allows`;
      const user = str("user");
      if (user) extra = `user "${user}"`;
    } else if (event === "forward_refused") {
      const target = str("target");
      label = `${sensor}: ${str("kind") ?? "forwarding"} request refused` + (target ? `, target "${target}"` : "");
      const user = str("user");
      if (user) extra = `user "${user}"`;
    } else if (event === "publickey_attempt") {
      label = `${sensor}: public key offered by "${str("user") ?? "?"}"`;
      extra = [str("algorithm"), str("fingerprint")].filter(Boolean).join(" ");
    } else if (event === "session_truncated") {
      const reason = str("reason");
      const why = reason === undefined ? undefined : SESSION_TRUNCATED[reason];
      label =
        `${sensor}: session of "${str("user") ?? "?"}" cut short` +
        (why ? `: ${why}` : reason ? `: ${reason}` : "");
    } else if (event === "connection_request") {
      const cookieUser = str("cookie_user");
      const selected = str("selected");
      label =
        `${sensor}: connection request` +
        (cookieUser ? ` with cookie user "${cookieUser}"` : "") +
        (selected && selected !== "none" ? `, ${selected} selected` : ", no protocol selected");
      const requested = d["requested_protocols"];
      if (Array.isArray(requested)) extra = `requested: ${requested.filter((x) => typeof x === "string").join(", ") || "none"}`;
    } else if (event === "ntlm_credentials" || event === "credssp_credentials" || event === "legacy_credentials") {
      label = `${sensor}: CAPTURED credentials ${str("domain") ?? ""}\\${str("username") ?? "?"}`;
      const hash = capturedAs("hashcat");
      extra = hash ? capturedLine(hash) : "";
    } else if (event === "credential_attempt" || (event === undefined && capturedAs("password") !== undefined)) {
      const pw = capturedAs("password");
      label = `${sensor}: credential attempt user="${str("user") ?? str("username") ?? "?"}"` +
        (pw ? ` · ${capturedLine(pw)}` : "");
      const cv = str("client_version");
      if (cv) extra = `client: ${cv}`;
    } else if (event === "bait_file_touched" || event === "watched_file_accessed") {
      label = `${sensor}: ${str("label") ?? str("path") ?? event} accessed`;
    } else if (event === "bait_file_metadata_changed") {
      label = `${sensor}: ${str("label") ?? str("path") ?? "a bait file"} metadata changed (content unchanged)`;
    } else if (event) {
      label = `${sensor}: ${event}`;
    } else {
      label = sensor;
    }
    return { label, detail: extra, sourceIp };
  }
  if (i.event.kind === "dns" && i.event.dns) {
    return { label: `DNS ${i.event.dns.queryName} (${i.event.dns.queryType})`, detail: "", sourceIp };
  }
  if (i.event.http) {
    const ua = i.event.http.userAgent ? ` · ${i.event.http.userAgent}` : "";
    return {
      label: `${i.event.http.method} ${i.event.http.host}${i.event.http.path}`,
      detail: ua,
      sourceIp,
    };
  }
  return { label: i.event.kind, detail: "", sourceIp };
}

/** Compact geo label for an incident row: "DE · Berlin" / "Germany" / "" */
export function geoLabel(i: Incident): string {
  const g = i.geo;
  if (!g) return "";
  const place = [g.country, g.city].filter(Boolean).join(" · ");
  return place || g.countryName || (g.org ? g.org : "");
}

/** Full geo tooltip: country, city, ASN, org. */
export function geoTitle(i: Incident): string {
  const g = i.geo;
  if (!g) return i.sourceIp ?? "";
  return [
    g.countryName ?? g.country,
    g.city,
    g.asn ? `AS${g.asn}` : undefined,
    g.org,
  ]
    .filter(Boolean)
    .join(" · ");
}

/**
 * What the incident's Alerts block says beside the alerts it lists: that
 * the throttle held some back (counted in a digest), that a suppression
 * held its alert back (with the suppression's reason), or that there is no
 * alert on record. Two different holds, kept apart in words.
 */
export function alertStatusLines(i: Pick<Incident, "throttled" | "suppression">, alertCount: number): string[] {
  if (i.throttled) return ["held back by the throttle on throttled channels · counted in a digest"];
  if (alertCount > 0) return [];
  if (i.suppression) return [`held back by suppression: ${i.suppression.reason}`];
  return ["no alert on record: no channel took it, or its delivery records were swept"];
}
