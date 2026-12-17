// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useId, useRef, useState, type ComponentProps, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { DEFAULT_PERSONA, mergeSensorConfig, personaConflict, type HostSensor } from "@f0/deception-shared";
import { toast } from "sonner";
import {
  api,
  ApiError,
  errorText,
  MemberRefusedError,
  SensorsChangedError,
  type AgentGroup,
  type SensorSave,
  type TokenListRow,
} from "../../api.js";
import { ListenerGuide } from "../creation.js";
import { InertText } from "@/lib/inert-text";
import { NO_HOST_WRITE_RECORD } from "@/lib/host-writes";
import {
  clashIssues,
  editorKinds,
  memberRefusalLines,
  personaWarningText,
  portFieldIssue,
  portToSend,
  sensorsChangedText,
} from "@/lib/fleet";
import { ConfirmButton } from "@/components/ConfirmButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { WINLOG_NO_ACCOUNTS } from "@/lib/directory";
import { useKnownTokens, wholeRead, type TokenPick } from "@/lib/token-picker";
import { TokenSearch } from "@/components/TokenSearch";
import { DecoyFilesEditor } from "./decoy-files-editor.js";
import {
  FILE_KINDS,
  HOSTNAME_KINDS,
  IDENTITY_KINDS,
  NONE_UNDELIVERED,
  SENSOR_PERSONAS,
  fieldsFor,
  kindOffer,
  loadedFiles,
  loadedTokens,
  placeRefusal,
  placedSaveRefusal,
  rowIssue,
  selectClass,
  sensorSummary,
  isTokenFile,
  undeliveredFiles,
  useAdTokens,
  useFileTokens,
  winlogCanAdd,
  winlogCapNote,
  winlogRefusal,
  winlogSelectAll,
  winlogAccountRows,
  rowKey,
  searchesOfRows,
  type FieldKey,
  type Refusal,
  type SensorRowState,
  type UndeliveredNote,
} from "./sensor-form.js";

/** A sensor as the agent's list gives it: its own (`groupId` null or absent) or its group's. */
export interface EditorSensor {
  id?: string;
  groupId?: string | null;
  kind: string;
  enabled: boolean;
  config: Record<string, unknown>;
  undelivered?: readonly { name: string; reason: string }[];
}

/** A loaded own sensor as the form holds it. */
function rowOf(s: EditorSensor): SensorRowState {
  return {
    ...(s.id !== undefined ? { id: s.id } : {}),
    kind: s.kind,
    enabled: s.enabled,
    port: String(s.config["port"] ?? ""),
    path: String(s.config["path"] ?? ""),
    label: String(s.config["label"] ?? ""),
    token_id: String(s.config["token_id"] ?? ""),
    persona: String(s.config["persona"] ?? ""),
    domain: String(s.config["domain"] ?? ""),
    hostname: String(s.config["hostname"] ?? ""),
    banner: typeof s.config["banner"] === "string" ? s.config["banner"] : "",
    stored: s.config,
    tokens: loadedTokens(s.config["tokens"]),
    share: typeof s.config["share"] === "string" ? s.config["share"] : "",
    files: loadedFiles(s.config["files"]),
    advanced: false,
  };
}

const isGroupSensor = (s: EditorSensor) => s.groupId != null;

/** What the editor starts from: the own sensors as rows, the group's as they are, and the version they were read at. */
interface Loaded {
  rows: SensorRowState[];
  group: EditorSensor[];
  version: number | undefined;
  // What the API last left out of each loaded sensor's files, by the row's
  // loaded config: a row added here, or whose kind changed, has none.
  undelivered: ReadonlyMap<object, ReadonlyMap<string, UndeliveredNote>>;
}

function loadedFrom(sensors: readonly EditorSensor[], version: number | undefined): Loaded {
  const own = sensors.filter((s) => !isGroupSensor(s));
  return {
    rows: own.map(rowOf),
    group: sensors.filter(isGroupSensor),
    version,
    undelivered: new Map(own.map((s) => [s.config, undeliveredFiles(s)])),
  };
}

/** A row as the host checks see it: the port and persona as typed, so a clash shows before the save. */
function hostSensorOf(r: SensorRowState): HostSensor {
  return { kind: r.kind, enabled: r.enabled, config: { ...r.stored, port: r.port.trim(), persona: r.persona } };
}

/** Where a group's page is: the Groups tab of this page, opened on the group. */
export function groupHref(groupId: string): string {
  return `/agents?tab=groups&group=${encodeURIComponent(groupId)}`;
}

/**
 * A group change refused on its members (409 member_refused): the API's
 * sentence (it counts every refused member), then one line per member it
 * named, each host name cut and shown inert.
 */
export function MemberRefusalNote({
  refusal,
  id,
  verb = "Not saved",
}: {
  refusal: MemberRefusedError;
  id?: string;
  /** What did not happen: "Not saved", "Not added". */
  verb?: string;
}) {
  return (
    <div id={id} role="alert" tabIndex={-1} className="space-y-1 text-xs text-danger" data-testid="member-refused">
      <p className="wrap-anywhere">
        {verb}: <InertText value={refusal.detail} />
      </p>
      <ul className="list-disc space-y-0.5 pl-4">
        {memberRefusalLines(refusal.members).map((line, i) => (
          <li key={i} className="wrap-anywhere">
            <InertText value={line} />
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Whose sensors the editor holds, and what it needs to save them and read them again. */
type EditorTarget =
  | {
      mode?: "agent";
      agentId: string;
      /** The agent's platform (`windows/amd64`): winlog is offered for a Windows agent only. */
      platform: string;
      /** The version `initial` was read at: the save names it. Absent from an older API. */
      sensorsVersion: number | undefined;
    }
  | {
      /** A group's profile: every row is the group's own; the save names the group's version. */
      mode: "group";
      groupId: string;
      /** The group's version `initial` was read at. */
      version: number;
      /** The group's name and description as edited beside the profile (`header`): saved with it. */
      fields: { name: string; description: string };
      /** Shown above the sensors: the name and description fields. */
      header?: ReactNode;
      /** The group as read again by "Load current", for the fields beside the profile. */
      onLoaded: (group: AgentGroup) => void;
    };

export function SensorEditor(
  props: {
    /** In agent mode every sensor of the agent, its own and its group's (shown read-only); in group mode its profile. In delivery order. */
    initial: readonly EditorSensor[];
    /** Each group's name, by id; a group not in it is named by its id. */
    groupNames: ReadonlyMap<string, string>;
    /** The kinds offered for a row (editorKinds of the mode by default); a row that holds another keeps it. */
    kinds?: readonly string[];
    /** After a save: the version it answered (null when the answer has none), which the page waits to read before editing again. */
    onDone: (savedVersion: number | null) => void;
  } & EditorTarget,
) {
  const { initial, groupNames, onDone } = props;
  const groupMode = props.mode === "group";
  const platform = props.mode === "group" ? undefined : props.platform;
  const kinds = props.kinds ?? editorKinds(groupMode ? "group" : "agent");
  const [loaded, setLoaded] = useState<Loaded>(() =>
    loadedFrom(initial, props.mode === "group" ? props.version : props.sensorsVersion),
  );
  const { group, version, undelivered } = loaded;
  const [rows, setRows] = useState<SensorRowState[]>(loaded.rows);
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  // Someone else saved since this edit was loaded (409 sensors_changed): what to say; the edit is stale until reloaded.
  const [changed, setChanged] = useState<string | null>(null);
  // A group save some member would break a rule by: shown under the save button until the next save.
  const [membersRefused, setMembersRefused] = useState<MemberRefusedError | null>(null);
  // The token pickers: a page each under its search, read only while a row
  // needs it. Each files block has its own (FilesBlock); the one winlog
  // sensor an agent runs has this one.
  const [adSearch, setAdSearch] = useState("");
  const adTokens = useAdTokens(adSearch, rows.some((r) => r.kind === "winlog"));
  const knownAd = useKnownTokens(adTokens);
  // Each files block's search, by its row (rowKey): held here, not in the
  // block, because the rows are keyed by position and a block moves to
  // another one when a row before it is removed. A removed row's search
  // goes with it (change, reload).
  const [fileSearches, setFileSearches] = useState<ReadonlyMap<string, string>>(() => new Map());
  const setFileSearch = useCallback(
    (key: string, next: string) => setFileSearches((m) => new Map(m).set(key, next)),
    [],
  );
  // How many files blocks could not read the token list.
  const [filesUnreadable, setFilesUnreadable] = useState(0);
  const countUnreadable = useCallback((by: number) => setFilesUnreadable((n) => n + by), []);
  const base = useId();
  const focusNext = useRef<string | null>(null);

  const fieldId = (i: number, field: FieldKey) => `${base}-s${i}-${field.replace(/\./g, "-")}`;
  const issueId = (i: number) => fieldId(i, "issue");
  const refusalId = `${base}-refusal`;
  const membersRefusedId = `${base}-members-refused`;
  const groupName = (id: string) => groupNames.get(id) ?? id;
  // A port two sensors would bind (the group's too), and a port that is no port: at the own sensor's port field.
  const inherited = group.map(s => ({ kind: s.kind, enabled: s.enabled, config: s.config, group: groupName(s.groupId ?? "") }));
  const own = rows.map(hostSensorOf);
  const clashes = clashIssues(own, inherited);
  const issues = rows.map((r, i) => {
    const portIssue = fieldsFor(r.kind).includes("port") ? portFieldIssue(r.kind, r.port) : null;
    const clash = clashes[i] ?? null;
    return (
      rowIssue(r, platform, rows) ??
      (portIssue !== null ? { field: "port", message: `port: ${portIssue}` } : clash !== null ? { field: "port", message: clash } : null)
    );
  });
  const blocked = issues.some((x) => x !== null);
  // Own and group sensors that would present two operating systems: a warning, never a block.
  const persona = personaConflict([...rows.map(hostSensorOf), ...group]);
  const groupsShown = [...new Set(group.map((s) => s.groupId ?? ""))];
  const tokensUnreadable = filesUnreadable > 0 || adTokens === "unreadable";

  /** The ids that describe a row's field: its issue, a refusal naming it. */
  const describedBy = (i: number, field: FieldKey): string | undefined => {
    const ids: string[] = [];
    if (issues[i]?.field === field) ids.push(issueId(i));
    if (refusal?.row === i && refusal.field === field) ids.push(refusalId);
    return ids.length > 0 ? ids.join(" ") : undefined;
  };
  /** aria-invalid for a row's field: set while an issue or a refusal names it. */
  const invalid = (i: number, field: FieldKey): true | undefined => (describedBy(i, field) ? true : undefined);

  /** Moves focus to a row's field (from the list of what blocks the save). */
  function focusField(i: number, field: FieldKey) {
    document.getElementById(fieldId(i, field))?.focus();
  }

  // A refused save moves focus to the field it names, once that field is shown.
  useEffect(() => {
    const id = focusNext.current;
    focusNext.current = null;
    if (id) document.getElementById(id)?.focus();
  }, [refusal, membersRefused]);

  function change(next: SensorRowState[]) {
    setRows(next);
    setFileSearches((m) => searchesOfRows(m, next));
    setRefusal(null);
  }

  function addSensor(kind: string, port: string, share = "") {
    change([...rows, {
      kind, port, enabled: true, path: "", label: "", token_id: "", persona: "", domain: "",
      hostname: "", banner: "", stored: {}, tokens: [], share, files: [], advanced: false,
    }]);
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
      tokens: kind === "winlog" ? r.tokens : [],
      share: fieldsFor(kind).includes("share") ? r.share : "",
      banner: fieldsFor(kind).includes("banner") ? r.banner : "",
      files: FILE_KINDS.has(kind) ? r.files : [],
    });
  }

  /** The sensors and their version as the API holds them now; null when the agent or group is gone. */
  async function readCurrent(): Promise<{ sensors: readonly EditorSensor[]; version: number | undefined } | null> {
    if (props.mode === "group") {
      try {
        const fresh = await api.getAgentGroup(props.groupId);
        props.onLoaded(fresh.group);
        return { sensors: fresh.group.sensors, version: fresh.group.version };
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) return null;
        throw err;
      }
    }
    const { agentId } = props;
    const fresh = (await api.listAgents()).find((a) => a.id === agentId);
    return fresh === undefined ? null : { sensors: fresh.sensors, version: fresh.sensorsVersion };
  }

  /** Save the rows: the agent's own sensors, or the group's profile with its name and description. Answers what to say and the version saved. */
  async function send(sensors: SensorSave[]): Promise<{ said: string; version: number | null }> {
    if (props.mode === "group") {
      const { group: savedGroup, changedMembers } = await api.saveAgentGroup(props.groupId, {
        name: props.fields.name,
        description: props.fields.description,
        sensors,
        // The version this edit was loaded at: the group's own, or the one "Load current" read.
        version: version ?? props.version,
      });
      const n = changedMembers.length;
      const said =
        n === 0
          ? "Group saved: no member's sensors changed"
          : `Group saved: ${n} member${n === 1 ? "" : "s"} pick${n === 1 ? "s" : ""} up the change on the next heartbeat`;
      return { said, version: savedGroup.version };
    }
    const { sensorsVersion } = await api.setAgentSensors(props.agentId, sensors, version);
    return { said: "Sensor config deployed — agent picks it up on next heartbeat", version: sensorsVersion };
  }

  /** Replace the form with the sensors as the API holds them now (after someone else's save). */
  async function loadCurrent() {
    setBusy(true);
    try {
      const fresh = await readCurrent();
      if (fresh === null) {
        const gone = groupMode
          ? "This group was deleted meanwhile: there is nothing to edit."
          : "This agent was retired meanwhile: there is nothing to edit.";
        setRefusal({ row: null, field: null, message: gone });
        return;
      }
      const next = loadedFrom(fresh.sensors, fresh.version);
      setLoaded(next);
      setRows(next.rows);
      setFileSearches((m) => searchesOfRows(m, next.rows));
      setChanged(null);
      setMembersRefused(null);
      setRefusal(null);
    } catch (err) {
      toast.error(`The current sensors could not be read: ${errorText(err)}`);
    } finally {
      setBusy(false);
    }
  }

  async function save() {
    setBusy(true);
    setMembersRefused(null);
    try {
      const { said, version: savedVersion } = await send(
        rows.map((r) => ({
          // A kept sensor names its id, so the API keeps it, and the agent keeps it running when it is unchanged.
          ...(r.id !== undefined ? { id: r.id } : {}),
          kind: r.kind,
          enabled: r.enabled,
          config: mergeSensorConfig(r.stored, {
            port: portToSend(r.port),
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
            // The accounts a winlog sensor watches: the API resolves them (and
            // rebuilds `accounts`, which is never sent back).
            tokens: r.kind === "winlog" && r.tokens.length > 0 ? r.tokens : undefined,
            ...(r.kind === "winlog" ? { accounts: undefined } : {}),
            // Only where the form shows it: another kind's banner is kept as stored.
            ...(fieldsFor(r.kind).includes("banner") ? { banner: r.banner } : {}),
          }),
        })),
      );
      toast.success(said);
      onDone(savedVersion);
    } catch (err) {
      // 409 breadcrumb_path: a sensor would use a live breadcrumb's file; the
      // API names the sensor's path field, as a 400 names its field.
      if (err instanceof SensorsChangedError) {
        // Nothing of this save was written; the edit stays until the operator loads the current sensors.
        // An earlier refusal is of an older save: only the stale-edit box speaks now.
        setRefusal(null);
        // A group's is said in the API's words (they name both versions).
        setChanged(groupMode ? err.detail : sensorsChangedText(err.current));
      } else if (err instanceof MemberRefusedError) {
        // Nothing changed on any member; the edit stays, the refused members are listed under the save.
        focusNext.current = membersRefusedId;
        setMembersRefused(err);
      } else if (err instanceof ApiError && err.status === 409 && err.code === "agent_too_old") {
        // "sensors.<i>: …": a planted_credential sensor added or changed on
        // an agent that has reported no host-write record. Said at its path.
        const i = /^sensors\.(\d+):/.exec(err.detail)?.[1];
        const row = i !== undefined && rows[Number(i)] !== undefined ? Number(i) : null;
        const message = `${NO_HOST_WRITE_RECORD} A planted_credential sensor is not added or changed until it does.`;
        focusNext.current = row !== null ? fieldId(row, "path") : refusalId;
        setRefusal({ row, field: row !== null ? "path" : null, message });
      } else if (err instanceof ApiError && winlogRefusal(err.code, err.detail, rows) !== null) {
        // winlog_windows_only, winlog_token_invalid, winlog_one_per_agent: the API's words, at the sensor.
        const placed = winlogRefusal(err.code, err.detail, rows)!;
        focusNext.current = placed.row !== null && placed.field !== null ? fieldId(placed.row, placed.field) : refusalId;
        setRefusal(placed);
      } else if (placedSaveRefusal(err)) {
        // 400, 409 breadcrumb_path, 409 cloud_token_in_use: each names its sensor (and file).
        // The API's sentence, without the "<status>: " the client puts before it.
        const placed = placeRefusal(err.detail, rows);
        const disclosed = ["token_id", "persona", "domain", "hostname"];
        if (placed.row !== null && placed.field !== null && disclosed.includes(placed.field)) {
          setRows(rows.map((r, j) => (j === placed.row ? { ...r, advanced: true } : r)));
        }
        // The field it names, or the message itself when no control holds that field.
        focusNext.current =
          placed.row !== null && placed.field !== null && placed.field !== "files" ? fieldId(placed.row, placed.field) : refusalId;
        setRefusal(placed);
      } else if (err instanceof ApiError) {
        // Any other refusal (sensor_group_owned, a 409 of another code, a 5xx): the API's words, with the form.
        focusNext.current = refusalId;
        setRefusal({ row: null, field: null, message: err.detail });
      } else {
        toast.error(errorText(err));
      }
    } finally {
      setBusy(false);
    }
  }

  const refusalNote = (
    <p id={refusalId} role="alert" tabIndex={-1} className="text-xs text-danger wrap-anywhere">
      Not saved: <InertText value={refusal?.message ?? ""} />
      {refusal?.hiddenKey !== undefined && (
        <>
          {" "}
          The key <InertText value={refusal.hiddenKey} className="font-mono" /> is not editable here: change or
          remove it through the API.
        </>
      )}
    </p>
  );

  return (
    <div className="space-y-2 rounded-md border border-border bg-background p-3">
      {props.mode === "group" && props.header}
      {rows.map((r, i) => {
        const fields = fieldsFor(r.kind);
        const issue = issues[i];
        const refusedHere = refusal !== null && refusal.row === i;
        const refusedInFiles = refusedHere && refusal.field !== null && refusal.field.startsWith("file.");
        return (
          <div key={i} className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <select
                id={fieldId(i, "kind")}
                aria-label={`sensor ${i + 1} kind`}
                aria-invalid={invalid(i, "kind")}
                aria-describedby={describedBy(i, "kind")}
                value={r.kind}
                onChange={(e) => changeKind(i, e.target.value)}
                className={`${selectClass} w-40`}
              >
                {(kinds.includes(r.kind) ? kinds : [...kinds, r.kind]).map((k) => {
                  const offer = kindOffer(k, platform ?? "");
                  // A kind the agent cannot run is listed, disabled, with why (a row that already holds it stays selectable).
                  return (
                    <option key={k} value={k} disabled={!offer.offered && k !== r.kind} title={offer.reason ?? undefined}>
                      {offer.offered ? k : `${k} (Windows agents only)`}
                    </option>
                  );
                })}
              </select>
              {fields.includes("tokens") && (
                <WinlogAccounts
                  id={fieldId(i, "tokens")}
                  label={`sensor ${i + 1} accounts`}
                  available={adTokens}
                  known={knownAd}
                  search={adSearch}
                  onSearch={setAdSearch}
                  chosen={r.tokens}
                  onChange={(next) => update(i, { tokens: next })}
                  invalid={invalid(i, "tokens")}
                  describedBy={describedBy(i, "tokens")}
                />
              )}
              {fields.includes("port") && (
                <Input
                  id={fieldId(i, "port")}
                  aria-label={`sensor ${i + 1} port`}
                  placeholder="port"
                  value={r.port}
                  onChange={(e) => update(i, { port: e.target.value })}
                  aria-invalid={invalid(i, "port")}
                  aria-describedby={describedBy(i, "port")}
                  className="h-8 w-20"
                />
              )}
              {fields.includes("share") && (
                <Input
                  id={fieldId(i, "share")}
                  aria-label={`sensor ${i + 1} share name`}
                  placeholder="share name"
                  value={r.share}
                  maxLength={64}
                  onChange={(e) => update(i, { share: e.target.value })}
                  aria-invalid={invalid(i, "share")}
                  aria-describedby={describedBy(i, "share")}
                  className="h-8 w-32 font-mono text-xs"
                />
              )}
              {fields.includes("banner") && (
                <Input
                  id={fieldId(i, "banner")}
                  aria-label={`sensor ${i + 1} banner`}
                  placeholder="banner (default when empty)"
                  value={r.banner}
                  maxLength={400}
                  onChange={(e) => update(i, { banner: e.target.value })}
                  aria-invalid={invalid(i, "banner")}
                  aria-describedby={describedBy(i, "banner")}
                  className="h-8 min-w-48 flex-1 font-mono text-xs"
                />
              )}
              {fields.includes("path") && (
                <Input
                  id={fieldId(i, "path")}
                  aria-label={`sensor ${i + 1} path`}
                  placeholder="/absolute/path"
                  value={r.path}
                  onChange={(e) => update(i, { path: e.target.value })}
                  aria-invalid={invalid(i, "path")}
                  aria-describedby={describedBy(i, "path")}
                  className="h-8 min-w-36 flex-1"
                />
              )}
              {fields.includes("label") && (
                <Input
                  id={fieldId(i, "label")}
                  aria-label={`sensor ${i + 1} label`}
                  placeholder="label"
                  value={r.label}
                  onChange={(e) => update(i, { label: e.target.value })}
                  aria-invalid={invalid(i, "label")}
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
            {r.kind === "winlog" && !kindOffer(r.kind, platform ?? "").offered && (
              <p className="pl-2 text-xs text-warning">{kindOffer(r.kind, platform ?? "").reason}</p>
            )}
            {r.advanced && (
              <div className="flex flex-wrap items-center gap-2 pl-2 text-xs text-faint">
                <span>reports to</span>
                <Input
                  id={fieldId(i, "token_id")}
                  aria-label={`sensor ${i + 1} reports to token`}
                  placeholder="auto"
                  value={r.token_id}
                  onChange={(e) => update(i, { token_id: e.target.value })}
                  aria-invalid={invalid(i, "token_id")}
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
            {r.advanced && HOSTNAME_KINDS.has(r.kind) && (
              <div className="flex flex-wrap items-center gap-2 pl-2 text-xs text-faint">
                <span>advertises as</span>
                {IDENTITY_KINDS.has(r.kind) && (
                  <>
                    <select
                      id={fieldId(i, "persona")}
                      aria-label={`sensor ${i + 1} persona`}
                      aria-invalid={invalid(i, "persona")}
                      aria-describedby={describedBy(i, "persona")}
                      value={r.persona}
                      onChange={(e) => update(i, { persona: e.target.value })}
                      className={`${selectClass} h-7 w-48 text-xs`}
                    >
                      <option value="">{DEFAULT_PERSONA} (default)</option>
                      {SENSOR_PERSONAS.map((p) => (
                        <option key={p} value={p}>{p}</option>
                      ))}
                    </select>
                    <Input
                      id={fieldId(i, "domain")}
                      aria-label={`sensor ${i + 1} domain`}
                      aria-invalid={invalid(i, "domain")}
                      aria-describedby={describedBy(i, "domain")}
                      placeholder="WORKGROUP"
                      value={r.domain}
                      onChange={(e) => update(i, { domain: e.target.value })}
                      className="h-7 w-32 font-mono text-xs"
                    />
                  </>
                )}
                <Input
                  id={fieldId(i, "hostname")}
                  aria-label={`sensor ${i + 1} host name`}
                  aria-invalid={invalid(i, "hostname")}
                  aria-describedby={describedBy(i, "hostname")}
                  placeholder="(agent hostname)"
                  value={r.hostname}
                  onChange={(e) => update(i, { hostname: e.target.value })}
                  className="h-7 w-40 font-mono text-xs"
                />
                <span>
                  {IDENTITY_KINDS.has(r.kind)
                    ? "set the domain to blend into a real AD estate"
                    : "the host name the shell shows in its prompt"}
                </span>
              </div>
            )}
            {FILE_KINDS.has(r.kind) && (
              <div className="pl-2">
                <FilesBlock
                  key={rowKey(r)}
                  search={fileSearches.get(rowKey(r)) ?? ""}
                  onSearch={(next) => setFileSearch(rowKey(r), next)}
                  searchLabel={`sensor ${i + 1} files: search tokens`}
                  onUnreadable={countUnreadable}
                  kind={r.kind}
                  files={r.files}
                  onChange={(files) => update(i, { files })}
                  fieldId={(field) => fieldId(i, field)}
                  describedBy={(field) => describedBy(i, field)}
                  undelivered={undelivered.get(r.stored) ?? NONE_UNDELIVERED}
                  refusal={refusedInFiles && refusal.field !== null ? { field: refusal.field, id: refusalId, message: refusal.message } : null}
                />
              </div>
            )}
            {r.kind === "smb" && r.share && (
              <p className="pl-2 text-xs text-muted">
                Read-only network share. A tree connection records the requested share and whether access was granted.
                File reads are separate events. Check that the SMB port is free before saving.
              </p>
            )}
            {r.kind === "smb" && r.files.length > 0 && r.share === "" && (
              <p className="pl-2 text-xs text-warning">no share name: the files are not served and logons are refused</p>
            )}
            {issue && (
              <p id={issueId(i)} className="pl-2 text-xs text-danger">
                <InertText value={issue.message} />
              </p>
            )}
            {refusedHere && !refusedInFiles && refusalNote}
          </div>
        );
      })}
      {refusal !== null && refusal.row === null && refusalNote}
      {groupsShown.map((gid) => (
        // A group's sensors run here too: shown as they are, changed only in the group.
        <div key={gid} className="space-y-1 rounded-md border border-border/60 p-2" data-testid="group-sensors">
          <p className="text-xs text-muted">
            From group{" "}
            <Link to={groupHref(gid)} className="text-accent underline-offset-4 hover:underline">
              <InertText value={groupName(gid)} />
            </Link>
            : read-only here, change them in the group.
          </p>
          {group
            .filter((s) => s.groupId === gid)
            .map((s, j) => (
              <div key={s.id ?? j} className="flex min-w-0 items-center gap-2 text-xs">
                <Badge variant={s.enabled ? "outline" : "default"} className="shrink-0 font-mono text-[10px]">
                  {s.kind}
                </Badge>
                <span className="min-w-0 truncate text-faint">
                  <InertText value={sensorSummary(s.config)} />
                </span>
                {!s.enabled && <span className="shrink-0 text-faint">disabled</span>}
              </div>
            ))}
        </div>
      ))}
      {persona !== null && (
        <p role="status" className="text-xs text-warning wrap-anywhere" data-testid="persona-warning">
          {personaWarningText(persona)}
        </p>
      )}
      {tokensUnreadable && (
        <p role="alert" className="text-xs text-danger">
          The token list could not be read, so no token is offered for a decoy file or a winlog account: close the
          editor and open it again to try again.
        </p>
      )}
      {changed !== null && (
        <div role="alert" className="space-y-2 rounded-md border border-warning/30 bg-warning-dim p-2.5 text-xs" data-testid="sensors-changed">
          <p className="text-warning wrap-anywhere">
            <InertText value={changed} />
          </p>
          <ConfirmButton
            label="Load current sensors"
            confirmLabel="confirm — replaces your edit here"
            busy={busy}
            className="text-foreground hover:text-foreground"
            onConfirm={() => void loadCurrent()}
          />
        </div>
      )}
      <ListenerGuide kinds={kinds} own={own} inherited={inherited} add={addSensor} />
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button variant="outline" size="sm" onClick={() => addSensor("http_login", "")}>
          + add sensor
        </Button>
        {kinds.includes("smb") && (
          <Button variant="outline" size="sm" onClick={() => addSensor("smb", "445", "Inventory")}>
            + network share
          </Button>
        )}
        {rows.length === 0 ? (
          // Saving an empty set replaces the agent's whole sensor config,
          // silently disabling every honeypot on that host. Make it a
          // deliberate act rather than a stray click.
          <ConfirmButton
            label={groupMode ? "save with no sensors" : group.length > 0 ? "remove all own sensors" : "remove all sensors"}
            confirmLabel={
              groupMode
                ? "confirm — stops this group's sensors on every member (their own stay)"
                : group.length > 0
                  ? "confirm — disables this agent's own sensors (its group's stay)"
                  : "confirm — disables every sensor on this agent"
            }
            busy={busy}
            disabled={changed !== null}
            onConfirm={() => void save()}
          />
        ) : (
          <Button
            size="sm"
            disabled={busy || blocked || changed !== null}
            aria-describedby={blocked ? `${base}-blocked` : undefined}
            onClick={() => void save()}
          >
            {busy ? "deploying…" : groupMode ? "save group" : "save & deploy"}
          </Button>
        )}
      </div>
      {membersRefused !== null && <MemberRefusalNote refusal={membersRefused} id={membersRefusedId} />}
      {blocked && (
        // Where the save is blocked, said in the page's flow and reachable
        // by Tab: each issue is a button that moves focus to its field.
        <div id={`${base}-blocked`} className="space-y-1 text-xs">
          <p className="text-muted">Save is blocked until these are fixed:</p>
          <ul className="space-y-0.5">
            {issues.map((x, i) =>
              x === null ? null : (
                <li key={i}>
                  <button
                    type="button"
                    className="rounded-sm text-left text-danger underline decoration-dotted underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent"
                    onClick={() => focusField(i, x.field)}
                  >
                    sensor {i + 1} ({rows[i]?.kind}): <InertText value={x.message} />
                  </button>
                </li>
              ),
            )}
          </ul>
        </div>
      )}
    </div>
  );
}

/**
 * A files block with a token picker of its own: the page read under its
 * row's search (read only while one of its files is a token's). Keyed by
 * its row (rowKey), so a block moved to another position reads its own
 * search afresh rather than showing another row's. Counts itself in
 * `onUnreadable` while the token list could not be read.
 */
function FilesBlock({
  search,
  onSearch,
  searchLabel,
  onUnreadable,
  ...props
}: Omit<ComponentProps<typeof DecoyFilesEditor>, "picker"> & {
  search: string;
  onSearch: (next: string) => void;
  searchLabel: string;
  onUnreadable: (by: number) => void;
}) {
  const pick = useFileTokens(search, props.files.some(isTokenFile));
  const known = useKnownTokens(pick);
  const unreadable = pick === "unreadable";
  useEffect(() => {
    if (!unreadable) return;
    onUnreadable(1);
    return () => onUnreadable(-1);
  }, [unreadable, onUnreadable]);
  return <DecoyFilesEditor {...props} picker={{ pick, known, search, onSearch, label: searchLabel }} />;
}

/**
 * The accounts a winlog sensor watches: a check list of the active
 * ad_account tokens (a page of them under the search typed), with "select
 * all" (the chosen ones and those shown). A chosen token stays shown
 * (checked) so it can be taken off; one the read says is no longer active
 * (a read that holds them all) says so.
 */
function WinlogAccounts({
  id,
  label,
  available,
  known,
  search,
  onSearch,
  chosen,
  onChange,
  invalid,
  describedBy,
}: {
  id: string;
  label: string;
  available: TokenPick | null | "unreadable";
  /** Every ad_account token read while the editor is open, by id. */
  known: ReadonlyMap<string, TokenListRow>;
  search: string;
  onSearch: (next: string) => void;
  chosen: string[];
  onChange: (next: string[]) => void;
  invalid: true | undefined;
  describedBy: string | undefined;
}) {
  const read = available !== null && available !== "unreadable" ? available.rows : null;
  // A chosen token the read leaves out is known not to be active only when the read holds them all.
  const { rows, allIds } = winlogAccountRows(read, chosen, known, wholeRead(available));
  const toggle = (tokenId: string, on: boolean) => onChange(on ? [...chosen, tokenId] : chosen.filter((x) => x !== tokenId));
  const allChosen = winlogSelectAll(chosen, allIds).length === 0 && allIds.length > 0;
  const capNote = winlogCapNote(chosen.length, allIds.length);
  return (
    <fieldset
      id={id}
      tabIndex={-1}
      aria-label={label}
      aria-invalid={invalid}
      aria-describedby={describedBy}
      className="min-w-48 flex-1 space-y-1 rounded-md border border-border px-2 py-1 text-xs"
    >
      {available === null && <p className="text-faint">loading accounts…</p>}
      {available === "unreadable" && (
        <p className="text-danger">The ad_account tokens could not be read: close the editor and open it again to try again.</p>
      )}
      <TokenSearch
        value={search}
        onChange={onSearch}
        pick={available}
        label={`${label}: search`}
        placeholder="search by account name, memo, id, owner or placement…"
      />
      {read !== null && rows.length === 0 && (
        <p className="text-faint">{available !== null && available !== "unreadable" && available.search !== "" ? "No active ad_account token matches the search." : WINLOG_NO_ACCOUNTS}</p>
      )}
      {rows.length > 0 && (
        <div className="flex items-center gap-2">
          <Button
            variant="ghost"
            size="sm"
            className="h-6 px-1 text-xs"
            onClick={() => onChange(winlogSelectAll(chosen, allIds))}
          >
            {allChosen ? "select none" : "select all"}
          </Button>
          <span className="text-faint">{chosen.length} chosen</span>
        </div>
      )}
      {capNote !== null && <p className="text-faint">{capNote}</p>}
      {rows.map((r) => (
        <label key={r.id} className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={chosen.includes(r.id)}
            disabled={!chosen.includes(r.id) && !winlogCanAdd(chosen)}
            onChange={(e) => toggle(r.id, e.target.checked)}
          />
          <InertText value={r.name} className="font-mono" />
          <span className="text-faint">
            {r.kind !== "" && <InertText value={r.kind} />} <span className="font-mono">{r.id}</span>
            {!r.active && read !== null && " (not an active ad_account token: the API refuses it)"}
          </span>
        </label>
      ))}
    </fieldset>
  );
}
