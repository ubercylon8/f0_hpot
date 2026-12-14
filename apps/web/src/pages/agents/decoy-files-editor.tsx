// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { DECOY_FILE_LIMITS, type DecoyFile } from "@f0/deception-shared";
import type { TokenListRow } from "../../api.js";
import { wholeRead, type TokenPick } from "@/lib/token-picker";
import { TokenSearch } from "@/components/TokenSearch";
import { InertText, inertString } from "@/lib/inert-text";
import { cloudProviderOf } from "@/lib/cloud";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import {
  UNDELIVERED_REASONS,
  asciiFold,
  isTokenFile,
  kib,
  selectClass,
  utf8Bytes,
  type FieldKey,
  type UndeliveredNote,
} from "./sensor-form.js";

/**
 * The decoy files of one sensor: a name, and inline text or a token's
 * file. `fieldId` names each control so an issue can describe it and a
 * refused save can focus it.
 */
export function DecoyFilesEditor({
  kind,
  files,
  onChange,
  picker,
  fieldId,
  describedBy,
  refusal,
  undelivered,
}: {
  kind: string;
  files: DecoyFile[];
  onChange: (files: DecoyFile[]) => void;
  /**
   * The token picker: a page of the tokens with a file under `search`
   * (`pick`), and every one read while the editor is open (`known`), so a
   * token chosen under another search is still known.
   */
  picker: {
    pick: TokenPick | null | "unreadable";
    known: ReadonlyMap<string, TokenListRow>;
    search: string;
    onSearch: (next: string) => void;
    /** The search box's accessible name, naming its block. */
    label: string;
  };
  fieldId: (field: FieldKey) => string;
  /** The ids that describe a field (its issue, a refusal), or undefined. */
  describedBy: (field: FieldKey) => string | undefined;
  /** The refused save's message when it names one of these files, and its element id. */
  refusal: { field: FieldKey; id: string; message: string } | null;
  /** Files of the saved config the API does not send to the agent, by folded name, with the reason. */
  undelivered: ReadonlyMap<string, UndeliveredNote>;
}) {
  const full = files.length >= DECOY_FILE_LIMITS.maxFiles;
  const tokens = picker.pick !== null && picker.pick !== "unreadable" ? picker.pick.rows : null;
  // A token the read leaves out is known not to be offered only when the read holds them all.
  const whole = wholeRead(picker.pick);
  const set = (j: number, file: DecoyFile) => onChange(files.map((f, k) => (k === j ? file : f)));
  const kept = (f: DecoyFile) => (f.modified !== undefined ? { modified: f.modified } : {});
  const headingId = fieldId("files-heading");
  return (
    <div role="group" aria-labelledby={headingId} className="space-y-2 rounded-md border border-border p-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
        <span id={headingId} className="font-medium text-muted">
          {kind === "smb" ? "Files on the share" : "Files in the home directory"}
        </span>
        <span className="text-faint" id={fieldId("files")}>
          {files.length} of {DECOY_FILE_LIMITS.maxFiles} files
        </span>
      </div>
      {files.some(isTokenFile) && (
        <TokenSearch
          value={picker.search}
          onChange={picker.onSearch}
          pick={picker.pick}
          label={picker.label}
          placeholder="search by memo, id, owner or placement…"
        />
      )}
      {[...undelivered].filter(([folded]) => !files.some((f) => asciiFold(f.name) === folded)).map(([folded, note]) => (
        <p key={folded} className="text-[11px] text-warning wrap-anywhere">
          <InertText value={note.name} className="font-mono" /> is not sent to the agent: <InertText value={note.why} />
        </p>
      ))}
      {files.map((f, j) => {
        const nameId = fieldId(`file.${j}.name`);
        const token = isTokenFile(f);
        const text = token ? "" : typeof f.text === "string" ? f.text : "";
        const bytes = token ? 0 : utf8Bytes(text);
        const countId = fieldId(`file.${j}.count`);
        const listed = token ? picker.known.get(f.token_id) : undefined;
        const tokenListed = listed !== undefined;
        // A cloud decoy not armed yet is saved, and left out (not_armed) until it is armed.
        const unarmedCloud = listed !== undefined && cloudProviderOf(listed.type) !== null && listed.cloud?.state !== "armed";
        const inThisFile = refusal !== null && refusal.field.startsWith(`file.${j}.`);
        const notSent = undelivered.get(asciiFold(f.name));
        return (
          <div key={j} className="space-y-1 border-t border-border pt-2 first:border-t-0 first:pt-0">
            <div className="flex flex-wrap items-center gap-2">
              <Label htmlFor={nameId} className="sr-only">
                file {j + 1} name
              </Label>
              <Input
                id={nameId}
                placeholder="file name"
                value={f.name}
                maxLength={DECOY_FILE_LIMITS.maxNameLength * 4}
                onChange={(e) => set(j, { ...f, name: e.target.value })}
                aria-invalid={describedBy(`file.${j}.name`) ? true : undefined}
                aria-describedby={describedBy(`file.${j}.name`)}
                className="h-8 min-w-36 flex-1 font-mono text-xs"
              />
              <select
                aria-label={`file ${j + 1} source`}
                value={token ? "token" : "text"}
                onChange={(e) =>
                  set(j, e.target.value === "token" ? { name: f.name, token_id: "", ...kept(f) } : { name: f.name, text: "", ...kept(f) })
                }
                className={`${selectClass} w-24 text-xs`}
              >
                <option value="text">text</option>
                <option value="token">token</option>
              </select>
              <Button
                variant="ghost"
                size="sm"
                className="text-danger hover:text-danger"
                aria-label={f.name ? `remove file ${inertString(f.name)}` : `remove file ${j + 1}`}
                onClick={() => onChange(files.filter((_, k) => k !== j))}
              >
                remove file
              </Button>
            </div>
            {token ? (
              <div className="space-y-1">
                <Select value={f.token_id} onValueChange={(v) => set(j, { name: f.name, token_id: v, ...kept(f) })}>
                  <SelectTrigger
                    id={fieldId(`file.${j}.token`)}
                    aria-label={`file ${j + 1} token`}
                    aria-invalid={describedBy(`file.${j}.token`) ? true : undefined}
                    aria-describedby={[fieldId(`file.${j}.bound`), describedBy(`file.${j}.token`)].filter(Boolean).join(" ")}
                    className="h-8 text-xs"
                  >
                    <SelectValue placeholder={tokens === null ? "loading tokens…" : "choose a token…"} />
                  </SelectTrigger>
                  <SelectContent>
                    {f.token_id !== "" && !(tokens ?? []).some((t) => t.id === f.token_id) && (
                      <SelectItem value={f.token_id}>
                        {tokenListed && !whole ? (
                          <>
                            {listed.type} · <InertText value={listed.memo ?? listed.id} />
                          </>
                        ) : (
                          <>
                            <InertText value={f.token_id} className="font-mono" />
                            {whole ? " (not in the token list)" : ""}
                          </>
                        )}
                      </SelectItem>
                    )}
                    {(tokens ?? []).map((t) => (
                      <SelectItem key={t.id} value={t.id}>
                        {t.type} · <InertText value={t.memo ?? t.id} />
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <p id={fieldId(`file.${j}.bound`)} className="text-[11px] text-faint">
                  {tokens !== null && tokens.length === 0 && !whole && picker.pick !== null && picker.pick !== "unreadable" && picker.pick.search !== ""
                    ? "No active token with a file matches the search."
                    : whole && tokens !== null && tokens.length === 0
                    ? "No active token of a type with a file (a document, an image, cloud credentials…): create one on the Tokens page."
                    : `The token's own file (at most ${kib(DECOY_FILE_LIMITS.maxArtifactBytes)}): its bytes are sent to this agent's sensor, and opening it triggers the token. A token that has no file yet is refused on save; a cloud decoy that is not armed is saved, and left out until it is armed.`}
                </p>
                {/* Said until the saved state says the same (a note of an earlier token may still show below). */}
                {unarmedCloud && notSent?.why !== UNDELIVERED_REASONS.not_armed && (
                  <p className="text-[11px] text-warning wrap-anywhere">
                    This cloud decoy is not armed: the file is saved, but not sent to the agent until the token is armed on the Tokens page.
                  </p>
                )}
              </div>
            ) : (
              <div className="space-y-1">
                <Textarea
                  id={fieldId(`file.${j}.text`)}
                  aria-label={`file ${j + 1} text`}
                  value={text}
                  rows={3}
                  onChange={(e) => set(j, { name: f.name, text: e.target.value, ...kept(f) })}
                  aria-invalid={describedBy(`file.${j}.text`) ? true : undefined}
                  aria-describedby={[countId, describedBy(`file.${j}.text`)].filter(Boolean).join(" ")}
                  className="font-mono text-xs"
                />
                <p
                  id={countId}
                  className={cn("text-[11px]", bytes > DECOY_FILE_LIMITS.maxInlineBytes ? "text-danger" : "text-faint")}
                >
                  {bytes} of {DECOY_FILE_LIMITS.maxInlineBytes} bytes (UTF-8)
                </p>
              </div>
            )}
            {notSent !== undefined && (
              <p className="text-[11px] text-warning wrap-anywhere">
                not sent to the agent: <InertText value={notSent.why} />
              </p>
            )}
            {inThisFile && (
              <p id={refusal.id} role="alert" className="text-xs text-danger wrap-anywhere">
                Not saved: <InertText value={refusal.message} />
              </p>
            )}
          </div>
        );
      })}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={full}
          aria-describedby={fieldId("files")}
          onClick={() => onChange([...files, { name: "", text: "" }])}
        >
          + add file
        </Button>
        <span className="text-[11px] text-faint">
          token files: at most {kib(DECOY_FILE_LIMITS.maxArtifactBytes)} each, {kib(DECOY_FILE_LIMITS.maxAgentArtifactBytes)} for all
          of this agent&apos;s sensors
        </span>
        {full && <span className="text-[11px] text-faint">at most {DECOY_FILE_LIMITS.maxFiles} files: remove one to add another</span>}
      </div>
    </div>
  );
}
