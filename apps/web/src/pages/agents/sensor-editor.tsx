// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useId, useRef, useState } from "react";
import { mergeSensorConfig, sensorKindSchema } from "@f0/deception-shared";
import { toast } from "sonner";
import { api, ApiError, type TokenRow } from "../../api.js";
import { InertText } from "@/lib/inert-text";
import { NO_HOST_WRITE_RECORD } from "@/lib/host-writes";
import { ConfirmButton } from "@/components/ConfirmButton";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { WINLOG_NO_ACCOUNTS } from "@/lib/directory";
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
  undeliveredFiles,
  useAdTokens,
  useFileTokens,
  winlogCanAdd,
  winlogCapNote,
  winlogRefusal,
  winlogSelectAll,
  type FieldKey,
  type Refusal,
  type SensorRowState,
  type UndeliveredNote,
} from "./sensor-form.js";

export function SensorEditor({
  agentId,
  platform,
  initial,
  onDone,
}: {
  agentId: string;
  /** The agent's platform (`windows/amd64`): winlog is offered for a Windows agent only. */
  platform: string;
  initial: {
    kind: string;
    enabled: boolean;
    config: Record<string, unknown>;
    undelivered?: readonly { name: string; reason: string }[];
  }[];
  onDone: () => void;
}) {
  // What the API last left out of each loaded sensor's files, by the row's
  // loaded config: a row added here, or whose kind changed, has none.
  const [undelivered] = useState(() => new Map<object, ReadonlyMap<string, UndeliveredNote>>(initial.map((s) => [s.config, undeliveredFiles(s)])));
  const [rows, setRows] = useState<SensorRowState[]>(
    initial.map((s) => ({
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
    })),
  );
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const tokens = useFileTokens();
  const adTokens = useAdTokens();
  const base = useId();
  const focusNext = useRef<string | null>(null);

  const fieldId = (i: number, field: FieldKey) => `${base}-s${i}-${field.replace(/\./g, "-")}`;
  const issueId = (i: number) => fieldId(i, "issue");
  const refusalId = `${base}-refusal`;
  const issues = rows.map((r) => rowIssue(r, platform, rows));
  const blocked = issues.some((x) => x !== null);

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
  }, [refusal]);

  function change(next: SensorRowState[]) {
    setRows(next);
    setRefusal(null);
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

  async function save() {
    setBusy(true);
    try {
      await api.setAgentSensors(
        agentId,
        rows.map((r) => ({
          kind: r.kind,
          enabled: r.enabled,
          config: mergeSensorConfig(r.stored, {
            port: r.port ? Number(r.port) : undefined,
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
      toast.success("Sensor config deployed — agent picks it up on next heartbeat");
      onDone();
    } catch (err) {
      // 409 breadcrumb_path: a sensor would use a live breadcrumb's file; the
      // API names the sensor's path field, as a 400 names its field.
      if (err instanceof ApiError && err.status === 409 && err.code === "agent_too_old") {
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
      } else {
        toast.error(err instanceof Error ? err.message : String(err));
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
                {sensorKindSchema.options.map((k) => {
                  const offer = kindOffer(k, platform);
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
            {r.kind === "winlog" && !kindOffer(r.kind, platform).offered && (
              <p className="pl-2 text-xs text-warning">{kindOffer(r.kind, platform).reason}</p>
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
                      <option value="">windows-server-2019 (default)</option>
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
                <DecoyFilesEditor
                  kind={r.kind}
                  files={r.files}
                  onChange={(files) => update(i, { files })}
                  tokens={tokens}
                  fieldId={(field) => fieldId(i, field)}
                  describedBy={(field) => describedBy(i, field)}
                  undelivered={undelivered.get(r.stored) ?? NONE_UNDELIVERED}
                  refusal={refusedInFiles && refusal.field !== null ? { field: refusal.field, id: refusalId, message: refusal.message } : null}
                />
              </div>
            )}
            {r.kind === "smb" && r.files.length > 0 && r.share === "" && (
              <p className="pl-2 text-xs text-warning">no share name: the files are not served and logons are refused</p>
            )}
            {issue && (
              <p id={issueId(i)} className="pl-2 text-xs text-danger">
                {issue.message}
              </p>
            )}
            {refusedHere && !refusedInFiles && refusalNote}
          </div>
        );
      })}
      {refusal !== null && refusal.row === null && refusalNote}
      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button
          variant="outline"
          size="sm"
          onClick={() =>
            change([
              ...rows,
              {
                kind: "http_login",
                enabled: true,
                port: "",
                path: "",
                label: "",
                token_id: "",
                persona: "",
                domain: "",
                hostname: "",
                banner: "",
                stored: {},
                tokens: [],
                share: "",
                files: [],
                advanced: false,
              },
            ])
          }
        >
          + add sensor
        </Button>
        {rows.length === 0 ? (
          // Saving an empty set replaces the agent's whole sensor config,
          // silently disabling every honeypot on that host. Make it a
          // deliberate act rather than a stray click.
          <ConfirmButton
            label="remove all sensors"
            confirmLabel="confirm — disables every sensor on this agent"
            busy={busy}
            onConfirm={() => void save()}
          />
        ) : (
          <Button size="sm" disabled={busy || blocked} aria-describedby={blocked ? `${base}-blocked` : undefined} onClick={() => void save()}>
            {busy ? "deploying…" : "save & deploy"}
          </Button>
        )}
      </div>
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
                    sensor {i + 1} ({rows[i]?.kind}): {x.message}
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
 * The accounts a winlog sensor watches: a check list of the active
 * ad_account tokens, with "select all". A listed token that is no longer an
 * active one stays shown (checked) so it can be taken off.
 */
function WinlogAccounts({
  id,
  label,
  available,
  chosen,
  onChange,
  invalid,
  describedBy,
}: {
  id: string;
  label: string;
  available: TokenRow[] | null;
  chosen: string[];
  onChange: (next: string[]) => void;
  invalid: true | undefined;
  describedBy: string | undefined;
}) {
  const rows = (available ?? []).map((t) => ({
    id: t.id,
    name: typeof t.config["sam_account_name"] === "string" ? t.config["sam_account_name"] : t.id,
    kind: typeof t.config["kind"] === "string" ? t.config["kind"] : "",
    active: true,
  }));
  for (const c of chosen) if (!rows.some((r) => r.id === c)) rows.push({ id: c, name: c, kind: "", active: false });
  const allIds = rows.filter((r) => r.active).map((r) => r.id);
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
      {available !== null && rows.length === 0 && <p className="text-faint">{WINLOG_NO_ACCOUNTS}</p>}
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
            {!r.active && " (not an active ad_account token: the API refuses it)"}
          </span>
        </label>
      ))}
    </fieldset>
  );
}
