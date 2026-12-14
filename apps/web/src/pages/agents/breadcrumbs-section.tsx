// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useEffect, useId, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { Eye, RefreshCw, Shuffle } from "lucide-react";
import { toast } from "sonner";
import {
  ABANDONABLE_BREADCRUMB_STATES,
  BREADCRUMB_FILE_NAMES,
  BREADCRUMB_TARGET_KINDS,
  BREADCRUMB_USERNAME_PATTERN,
  FINAL_BREADCRUMB_STATES,
  MAX_AGENT_SENSORS,
  RETIRABLE_BREADCRUMB_STATES,
  BREADCRUMB_CLOUD_PROVIDER,
  CLOUD_PROFILE_NOT_DEFAULT,
  breadcrumbKindSchema,
  breadcrumbTargetHostSchema,
  breadcrumbUsernameSchema,
  cloudProfileSchema,
  hostPlatformOf,
  isCloudBreadcrumbKind,
  suggestBreadcrumbPath,
  type BreadcrumbKind,
  type BreadcrumbPlant,
  type BreadcrumbState,
  type SensorBreadcrumbKind,
  type CloudProvider,
  type BreadcrumbTokenStatus,
  type HostPathRefusal,
} from "@f0/deception-shared";
import { api, ApiError, ForbiddenError, StepUpRequiredError, type AgentRow, type Breadcrumb, type TokenListQueryInput, type TokenListRow } from "../../api.js";
import { keepPinned, pickSearch, useTokenPicker, type Pin } from "@/lib/token-picker";
import { usePolling } from "@/lib/use-poll";
import { useSession } from "@/lib/session";
import { withStepUp } from "@/lib/step-up";
import { InertText, inertString } from "@/lib/inert-text";
import { localDateTime, timeAgo } from "@/lib/time";
import {
  CLOUD_TOKEN_STATUS_WORDS,
  CLOUD_USE_SEEN,
  PROVIDER_WORDS,
  cloudRefusalWords,
  cloudTokenOptions,
  type CloudTokenOption,
} from "@/lib/cloud";
import {
  CREATE_ONLY_HINT,
  HOST_PATH_REFUSAL_WORDS,
  hostWriteRefusalWords,
  NO_HOST_WRITE_RECORD,
  PLATFORM_UNKNOWN,
  breadcrumbRefusedByApi,
  hostPathIssue,
  writeRefusalIn,
} from "@/lib/host-writes";
import { ClampedText } from "@/components/ClampedText";
import { TokenSearch } from "@/components/TokenSearch";
import { ConfirmButton } from "@/components/ConfirmButton";
import { CLIPBOARD_STILL_HOLDS, RevealedValue } from "@/components/RevealedValue";
import { useStepUp } from "@/components/StepUpDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { selectClass } from "./sensor-form.js";

/** Each kind as the form names it, and what an operator should know when choosing it. */
const KINDS: Readonly<Record<BreadcrumbKind, { label: string; note: string }>> = {
  ssh_config: {
    label: "SSH client config",
    note: "An OpenSSH client configuration naming an ssh honeypot, with the user name and the password in a comment.",
  },
  rdp_file: {
    label: "RDP connection file",
    note:
      "An .rdp file naming an rdp honeypot and a user name. It carries no password, so an incident is tied to this breadcrumb by its user name only (likely, not certain).",
  },
  credentials_note: {
    label: "Credentials note",
    note: "A text note naming a honeypot (ssh, rdp, smb or a login page) with a user name and a password.",
  },
  script: {
    label: "Script",
    note: "A shell or PowerShell script that connects to an ssh, rdp or smb honeypot with a user name and a password.",
  },
  aws_profile: {
    label: "AWS credentials file",
    note:
      `An AWS credentials file carrying an armed AWS key decoy's access key under a profile. It names no honeypot. ${CLOUD_USE_SEEN.aws}`,
  },
  azure_profile: {
    label: "Azure service principal file",
    note:
      `A service principal file (JSON, or .env lines, as its name says) carrying an armed Azure decoy's client secret. It names no honeypot. ${CLOUD_USE_SEEN.azure}`,
  },
};

/** Each state in words, and what it means for the file on the host. */
export const STATES: Readonly<Record<BreadcrumbState, { label: string; tone: string; note: string }>> = {
  pending: { label: "pending", tone: "text-warning", note: "The agent plants it on its next heartbeat." },
  planted: {
    label: "planted",
    tone: "text-accent",
    note: "The file is on the host (written by the agent, or already there with exactly its bytes) and the agent watches it.",
  },
  refused: { label: "refused", tone: "text-danger", note: "The agent could not plant or keep the file:" },
  retiring: {
    label: "removal requested",
    tone: "text-warning",
    note: "The agent removes the file on its next heartbeat; it is not confirmed gone yet.",
  },
  retired: { label: "retired", tone: "text-faint", note: "The agent confirmed the file removed (or nothing was there)." },
  retire_refused: { label: "removal refused", tone: "text-danger", note: "The agent left the file in place:" },
  orphaned: {
    label: "orphaned",
    tone: "text-warning",
    note:
      "The agent that planted it was removed: the console cannot remove its file, which stays on the host until it is removed there by hand.",
  },
  abandoned: {
    label: "abandoned",
    tone: "text-faint",
    note:
      "Its removal was given up: the file was left on the host, or may still be there if its agent never confirmed the removal. Remove it there by hand if it should go; its path and user name are free again.",
  },
};

/**
 * What an abandoned breadcrumb left behind, by the state it was abandoned
 * from. A refused removal keeps the agent's error (stateError); a removal
 * never confirmed (retiring) has none, as `retiring` clears it.
 */
const ABANDONED_FROM = {
  retire_refused:
    "Its refused removal was given up: the file was left on the host (remove it there by hand if it should go), and its path and user name are free again.",
  retiring:
    "Its removal was given up before the agent confirmed it: the file may still be on the host, since its agent never confirmed the removal (remove it there by hand if it is), and its path and user name are free again.",
} as const satisfies Record<(typeof ABANDONABLE_BREADCRUMB_STATES)[number], string>;

/** A delivery the API itself refused (a paused or revoked cloud token, the path rules): nothing reached the agent. */
const REFUSED_BY_API_NOTE = "Not sent to the agent; the API held it back:";

function stateNote(crumb: Breadcrumb): string {
  if (crumb.state === "refused" && crumb.stateError !== null && breadcrumbRefusedByApi(crumb.stateError)) return REFUSED_BY_API_NOTE;
  if (crumb.state !== "abandoned") return STATES[crumb.state].note;
  return crumb.stateError !== null ? ABANDONED_FROM.retire_refused : ABANDONED_FROM.retiring;
}

/**
 * A breadcrumb whose reference token is not active is broken as a tripwire:
 * the agent's reports of reads of its file are refused. Why, and what to do,
 * by the token's status.
 */
const TOKEN_STATUS: Readonly<Record<Exclude<BreadcrumbTokenStatus, "active">, string>> = {
  paused: "its token is paused: resume the token on the Tokens page, or retire this breadcrumb.",
  revoked: "its token is revoked: retire this breadcrumb and plant another.",
  missing: "its token was deleted: retire this breadcrumb and plant another.",
};

/** The form's fields; `form` for a refusal no one field holds. */
type Field = "kind" | "target" | "path" | "username" | "targetHost" | "form";

interface Refusal {
  field: Field;
  message: string;
}

/** Where each field the API names (in `invalid_request` and `render_refused`) sits in the form. */
const API_FIELDS: Readonly<Record<string, Field>> = {
  kind: "kind",
  path: "path",
  target: "target",
  "target.agentId": "target",
  "target.tokenId": "target",
  targetKind: "target",
  targetPort: "target",
  targetShare: "target",
  domain: "target",
  username: "username",
  targetHost: "targetHost",
  // A cloud breadcrumb's: its cloud token sits where the target does, its profile where the user name does.
  cloudTokenId: "target",
  profile: "username",
};

const REENROLL_OPEN =
  "This agent's re-enrollment window is open: whoever enrolls in it would receive the breadcrumb's file. Plant once the agent has re-enrolled or the window has closed.";

const USERNAME_RULE =
  "A user name is 3 to 32 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit and not ending in a dot; leave it empty to have one drawn.";
const TARGET_HOST_RULE = "Give a host name, an IPv4 address, or an IPv6 address in brackets; leave it empty for the target agent's host name.";
const PROFILE_RULE =
  "A profile name is 3 to 32 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit and not ending in a dot; leave it empty to have one drawn.";
/** The shared rule's reason (cloudProfileSchema), as a sentence. */
const PROFILE_NOT_DEFAULT = `${CLOUD_PROFILE_NOT_DEFAULT.charAt(0).toUpperCase()}${CLOUD_PROFILE_NOT_DEFAULT.slice(1)}.`;

/** Why a profile name is refused, by the shared rule (cloudProfileSchema): never default, else a user name's shape. */
function profileIssue(profile: string): string | null {
  const parsed = cloudProfileSchema.safeParse(profile);
  if (!parsed.success) return parsed.error.issues[0]?.message === CLOUD_PROFILE_NOT_DEFAULT ? PROFILE_NOT_DEFAULT : PROFILE_RULE;
  return BREADCRUMB_USERNAME_PATTERN.test(profile) ? null : PROFILE_RULE;
}
/** The help under the path of an AWS credentials file: its first suggestion is the file the tools read. */
const AWS_PATH_HINT =
  "The first name offered, credentials, is the file the AWS CLI and SDKs read: the plant is refused, and nothing overwritten, where that file already exists.";

/** The field a `<field>: <message>` sentence of the API names, and the message after it. */
function namedField(sentence: string): { field: Field; rest: string } {
  const colon = sentence.indexOf(": ");
  const name = colon > 0 ? sentence.slice(0, colon) : "";
  const field = API_FIELDS[name];
  return field ? { field, rest: sentence.slice(colon + 2) } : { field: "form", rest: sentence };
}

/**
 * A plant refusal by its code, placed at the field it concerns, in words an
 * operator can act on. A code not in the table shows as itself, with the
 * API's message, as text.
 */
const PLANT_REFUSALS: Readonly<Record<string, (e: ApiError, sent: BreadcrumbPlant) => Refusal>> = {
  invalid_request: (e, sent) => {
    const first = namedField(e.detail.split("; ")[0] ?? "");
    const words: Partial<Record<Field, string>> = {
      username: !isCloudBreadcrumbKind(sent.kind)
        ? USERNAME_RULE
        : e.detail.includes(CLOUD_PROFILE_NOT_DEFAULT)
          ? PROFILE_NOT_DEFAULT
          : PROFILE_RULE,
      targetHost: TARGET_HOST_RULE,
      path: "The path is too long or empty.",
    };
    return { field: first.field, message: words[first.field] ?? `The request was refused: ${e.detail}` };
  },
  path_refused: (e) => {
    // "path refused (<reason>): <the rule's detail>"; the detail never repeats the path.
    const detail = e.detail.replace(/^path refused \([a-z_]+\): /, "");
    return {
      field: "path",
      message:
        e.reason !== null && e.reason in HOST_PATH_REFUSAL_WORDS
          ? `${HOST_PATH_REFUSAL_WORDS[e.reason as HostPathRefusal]} (${detail})`
          : `The path is refused: ${e.detail}`,
    };
  },
  path_in_use: () => ({
    field: "path",
    message: "A breadcrumb, a sensor or a deployment of this agent already uses this path: choose another name.",
  }),
  reenroll_open: () => ({ field: "form", message: REENROLL_OPEN }),
  platform_unknown: () => ({ field: "form", message: PLATFORM_UNKNOWN }),
  agent_too_old: () => ({ field: "form", message: NO_HOST_WRITE_RECORD }),
  host_writes_unavailable: (e) => {
    // The API's sentence names the state the agent reported; say it once.
    const state = /reports "([a-z_]{1,20})"/.exec(e.detail)?.[1];
    return {
      field: "form",
      message: `This agent's host writer ${state !== undefined ? `reports "${state}"` : "is not ok"}: it plants nothing until that is resolved.`,
    };
  },
  target_invalid: (e) => ({ field: "target", message: `This target cannot take the breadcrumb: ${e.detail}.` }),
  username_in_use: () => ({
    field: "username",
    message: "This user name is already planted for this target: choose another, or leave it empty to have one drawn.",
  }),
  render_refused: (e, sent) => {
    const named = namedField(e.detail);
    // No target host was given: the one refused is the target agent's own
    // host name, as it reported it.
    if (named.field === "targetHost" && !("targetHost" in sent && sent.targetHost !== undefined)) {
      return {
        field: "targetHost",
        message: "The target agent's host name cannot be written into the file: enter a target host.",
      };
    }
    return { field: named.field, message: `The file cannot be written with this value: ${named.rest}.` };
  },
  sensor_cap: () => ({
    field: "form",
    message: `This agent already runs the ${MAX_AGENT_SENSORS} sensors and breadcrumbs it can: retire a breadcrumb or remove a sensor first.`,
  }),
  password_collision: () => ({ field: "form", message: "No unused password was drawn this time: plant again." }),
  // A cloud breadcrumb's cloud token: the console's words (lib/cloud.ts), with the API's reason where it adds one.
  cloud_token_invalid: (e) => ({ field: "target", message: cloudRefusalWords("cloud_token_invalid", e.detail) }),
  cloud_not_armed: () => ({ field: "target", message: cloudRefusalWords("cloud_not_armed") }),
  // Which holds the key (a breadcrumb, or a sensor's decoy file) is in the API's sentence.
  cloud_token_in_use: (e) => ({ field: "target", message: cloudRefusalWords("cloud_token_in_use", e.detail) }),
};

function plantRefusal(err: unknown, sent: BreadcrumbPlant): Refusal {
  if (err instanceof ForbiddenError) return { field: "form", message: "Your role does not allow planting breadcrumbs." };
  if (err instanceof ApiError) {
    const known = err.code !== null ? PLANT_REFUSALS[err.code] : undefined;
    if (known) return known(err, sent);
    if (err.status === 404) return { field: "form", message: "This agent no longer exists." };
    return { field: "form", message: err.code !== null ? `${err.code}: ${err.detail}` : err.message };
  }
  return { field: "form", message: err instanceof Error ? err.message : String(err) };
}

/** What a failed Reveal means, in words (as the incident reveal says it). */
function revealFailure(err: unknown): string {
  if (err instanceof StepUpRequiredError) return "Nothing was revealed: your access key was not confirmed.";
  if (err instanceof ForbiddenError) return "Your role does not allow revealing breadcrumb passwords.";
  if (err instanceof ApiError) {
    // A cloud breadcrumb whose file was never written, ended: it no longer
    // holds its cloud token. The API's own message says so (CLOUD_REVEAL_RELEASED,
    // routes/breadcrumbs.ts); the dialog shows it as sent, as text.
    if (err.status === 404 && err.detail.startsWith("this breadcrumb's file was never written")) {
      return `Nothing to reveal: ${err.detail}`;
    }
    // One whose cloud token was deleted: its key went with it (the API's CLOUD_REVEAL_GONE).
    if (err.status === 404 && err.detail.startsWith("the cloud token was deleted")) return "Nothing to reveal: this breadcrumb's cloud token was deleted, and its stored key with it.";
    if (err.status === 404) return "This breadcrumb no longer exists.";
    if (err.status === 500 && err.code === "secret_unreadable") {
      return "The server cannot read the stored password: check that the API runs with the master key (F0_MASTER_KEY) it was sealed with.";
    }
    if (err.status === 500 && err.code === "audit_unavailable") {
      return "Nothing was revealed: the reveal could not be recorded in the audit log. Check the API's log and its database, then try again.";
    }
    if (err.status === 429) {
      // 30: REVEALS_PER_MINUTE of apps/api/src/vault.ts, which the shared package does not export.
      return "Too many reveals: at most 30 a minute, incident and breadcrumb reveals together. Wait a minute and try again.";
    }
  }
  return `Reveal failed: ${err instanceof Error ? err.message : String(err)}`;
}

/** A retire refusal in words. */
function retireFailure(err: unknown): string {
  if (err instanceof ForbiddenError) return "Your role does not allow retiring breadcrumbs.";
  if (err instanceof ApiError) {
    if (err.code === "orphaned") return STATES.orphaned.note;
    if (err.code === "already_retired") return "This breadcrumb is retired already.";
    if (err.code === "abandoned") return STATES.abandoned.note;
    if (err.code === "not_abandonable") {
      return "Only a breadcrumb whose removal was refused, or was requested and never confirmed, can be abandoned.";
    }
    if (err.code === "state_changed") return "This breadcrumb changed meanwhile: the list is read again.";
    if (err.status === 404) return "This breadcrumb no longer exists.";
    return err.code !== null ? `${err.code}: ${err.detail}` : err.message;
  }
  return err instanceof Error ? err.message : String(err);
}

/** A honeypot sensor a breadcrumb can point at: any agent's, the planting agent's own included. */
interface TargetOption {
  value: string;
  agentId: string;
  tokenId: string;
  hostname: string;
  kind: string;
  port: string;
  /** Why it cannot be chosen, or null. */
  unusable: string | null;
}

function targetOptions(agents: readonly AgentRow[], kind: BreadcrumbKind): TargetOption[] {
  const takes: readonly string[] = BREADCRUMB_TARGET_KINDS[kind];
  return agents.flatMap((a) =>
    a.sensors.flatMap((s) => {
      const tokenId = s.config["token_id"];
      if (!takes.includes(s.kind) || typeof tokenId !== "string" || tokenId === "") return [];
      const port = s.config["port"];
      const share = s.config["share"];
      const unusable = !s.enabled
        ? "disabled"
        : kind === "script" && s.kind === "smb" && (typeof share !== "string" || share === "")
          ? "serves no share"
          : null;
      return [
        {
          // Agent ids are agt_<hex> and token ids lower-case letters and digits: no "/" in either.
          value: `${a.id}/${tokenId}`,
          agentId: a.id,
          tokenId,
          hostname: a.hostname,
          kind: s.kind,
          port: typeof port === "number" ? String(port) : "default port",
          unusable,
        },
      ];
    }),
  );
}

const randomChoice = () => Math.floor(Math.random() * 1_000);

/**
 * The agent's breadcrumbs: the list (every role that reads), the form that
 * plants one and Retire (agents:write), and Reveal (credentials:reveal).
 *
 * The password is never part of a list or a plant answer; it is asked for
 * only by Reveal, held in this component's state while its dialog is open,
 * and dropped when the dialog closes (and with the component). It reaches
 * no URL, toast, storage or log.
 */
export function BreadcrumbsSection({ agent, agents }: { agent: AgentRow; agents: AgentRow[] }) {
  const { can } = useSession();
  const canPlant = can("agents:write");
  const canReveal = can("credentials:reveal");
  const platform = hostPlatformOf(agent.platform);

  const [rows, setRows] = useState<Breadcrumb[] | null>(null);
  const [total, setTotal] = useState<number | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const reload = () =>
    api
      .listAgentBreadcrumbs(agent.id)
      .then((r) => {
        setRows(r.rows);
        setTotal(r.total);
        setLoadError(null);
      })
      .catch((err: unknown) => setLoadError(err instanceof Error ? err.message : String(err)));

  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [agent.id]);

  // A plant or a removal is settled by the agent's next heartbeat: read
  // again while one is outstanding, as the deployments list does.
  // Paused while the tab is hidden.
  const waiting = (rows ?? []).some((r) => r.state === "pending" || r.state === "retiring");
  usePolling(() => void reload(), 10_000, waiting);

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between">
        <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Breadcrumbs</h3>
        <Button variant="ghost" size="icon" className="h-7 w-7" title="refresh breadcrumbs" onClick={() => void reload()}>
          <RefreshCw className="h-3.5 w-3.5" />
        </Button>
      </div>
      <p className="text-xs text-faint">
        A breadcrumb is a file this agent plants on its host that names a honeypot and carries a credential made
        for it alone: whoever reads it and uses the credential is caught.
      </p>
      {canPlant && <PlantForm agent={agent} agents={agents} platform={platform} onPlanted={() => void reload()} />}
      {loadError && (
        <p role="alert" className="text-xs text-danger wrap-anywhere">
          Breadcrumbs could not be read: <InertText value={loadError} />
        </p>
      )}
      {rows === null && !loadError ? (
        <p className="text-xs text-faint">Loading breadcrumbs…</p>
      ) : rows !== null && rows.length === 0 ? (
        <p className="text-xs text-faint">
          {canPlant ? "No breadcrumbs yet: plant one above." : "This agent has planted no breadcrumbs."}
        </p>
      ) : rows !== null ? (
        <>
          <CutNotice agentId={agent.id} rows={rows} total={total} />
          <BreadcrumbTable rows={rows} canRetire={canPlant} canReveal={canReveal} onChanged={reload} />
        </>
      ) : null}
    </div>
  );
}

/**
 * When the agent's list is cut (more breadcrumbs than it carries), what it
 * holds: the API puts every breadcrumb not in a final state first, so when
 * the last row shown is final, every live one is shown and only older
 * retired, orphaned or abandoned ones are left out.
 */
function CutNotice({ agentId, rows, total }: { agentId: string; rows: readonly Breadcrumb[]; total: number | null }) {
  if (total === null || total <= rows.length) return null;
  const last = rows[rows.length - 1];
  const allLiveShown = last !== undefined && (FINAL_BREADCRUMB_STATES as readonly BreadcrumbState[]).includes(last.state);
  return (
    <p role="status" data-testid="agent-breadcrumbs-cut" className="text-xs text-faint">
      {allLiveShown
        ? `${rows.length} of this agent's ${total} breadcrumbs are shown: every one not yet retired, then the newest retired, orphaned or abandoned ones. `
        : `${rows.length} of this agent's ${total} breadcrumbs are shown, all of them not yet retired, newest first: older ones not yet retired are left out too. `}
      <Link
        to={`/breadcrumbs?agent=${encodeURIComponent(agentId)}`}
        className="text-accent underline-offset-4 hover:underline"
      >
        See them on the Breadcrumbs page
      </Link>
      .
    </p>
  );
}

/** The cloud tokens the plant form reads: the active ones of the provider of the kind chosen. */
const CLOUD_TOKENS: Record<CloudProvider, TokenListQueryInput> = {
  aws: { type: "aws_keys", status: "active" },
  azure: { type: "azure_config", status: "active" },
};
const everyToken = () => true;

function PlantForm({
  agent,
  agents,
  platform,
  onPlanted,
}: {
  agent: AgentRow;
  agents: AgentRow[];
  platform: ReturnType<typeof hostPlatformOf>;
  onPlanted: () => void;
}) {
  const base = useId();
  const id = (field: Field | "kind-note" | "path-hint" | "blocked") => `${base}-${field}`;
  const [kind, setKind] = useState<BreadcrumbKind>("credentials_note");
  const [target, setTarget] = useState("");
  const [choice, setChoice] = useState(randomChoice);
  const suggest = (k: BreadcrumbKind, c: number) => (platform === null ? "" : suggestBreadcrumbPath(platform, k, c));
  const [path, setPath] = useState(() => suggest("credentials_note", choice));
  const [username, setUsername] = useState("");
  const [targetHost, setTargetHost] = useState("");
  // A cloud breadcrumb's: the cloud token whose key it carries, and its profile name.
  const [cloudToken, setCloudToken] = useState("");
  const [pinnedCloud, setPinnedCloud] = useState<Pin<CloudTokenOption> | null>(null);
  // The cloud tokens a cloud kind offers (its provider's, read only while
  // one is chosen), a page of them under the search typed, each with its
  // decoy's state: null while loading; "unreadable" when the list could not
  // be read. Read again (tokenReads) after a plant or a refusal: a key is
  // planted in one place only.
  const [tokenReads, setTokenReads] = useState(0);
  const [tokenSearch, setTokenSearch] = useState("");
  const kindProvider = BREADCRUMB_CLOUD_PROVIDER[kind];
  const cloudPick = useTokenPicker(CLOUD_TOKENS[kindProvider ?? "aws"], everyToken, {
    reloadKey: tokenReads,
    search: tokenSearch,
    enabled: kindProvider !== undefined,
  });
  const tokens: TokenListRow[] | "unreadable" | null =
    cloudPick === null || cloudPick === "unreadable" ? cloudPick : cloudPick.rows;
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState<Refusal | null>(null);
  const focusNext = useRef<string | null>(null);
  const plantButton = useRef<HTMLButtonElement>(null);

  const readTokens = () => setTokenReads((n) => n + 1);

  // A refused plant moves focus to the field it names.
  useEffect(() => {
    const next = focusNext.current;
    focusNext.current = null;
    if (next) document.getElementById(next)?.focus();
  }, [refusal]);

  const cloudKind = isCloudBreadcrumbKind(kind) ? kind : null;
  const sensorKind: SensorBreadcrumbKind | null = isCloudBreadcrumbKind(kind) ? null : kind;
  const provider = cloudKind !== null ? BREADCRUMB_CLOUD_PROVIDER[cloudKind] : undefined;
  const options = targetOptions(agents, kind);
  const chosen = options.find((o) => o.value === target) ?? null;
  const readOptions = cloudKind !== null && Array.isArray(tokens) ? cloudTokenOptions(tokens, cloudKind) : [];
  // The token chosen stays offered while a search that leaves it out is
  // typed; a read under its own search that leaves it out (planted
  // elsewhere meanwhile) drops it, and the choice with it.
  const cloudOptions = keepPinned(readOptions, pinnedCloud, cloudToken, cloudPick);
  const chosenCloud = cloudOptions.find((o) => o.id === cloudToken) ?? null;
  const cloudChoiceGone = cloudToken !== "" && Array.isArray(tokens) && chosenCloud === null;
  useEffect(() => {
    if (!cloudChoiceGone) return;
    setCloudToken("");
    setPinnedCloud(null);
  }, [cloudChoiceGone]);

  /** A suggested path follows the kind and the name choice; a typed one stays. */
  function resuggest(nextKind: BreadcrumbKind, nextChoice: number) {
    if (path === "" || path === suggest(kind, choice)) setPath(suggest(nextKind, nextChoice));
    setChoice(nextChoice);
  }

  function changeKind(next: BreadcrumbKind) {
    // A cloud kind starts at its first name: for an AWS credentials file,
    // the file the tools read.
    resuggest(next, isCloudBreadcrumbKind(next) ? 0 : choice);
    setKind(next);
    if (chosen !== null && !(BREADCRUMB_TARGET_KINDS[next] as readonly string[]).includes(chosen.kind)) setTarget("");
    if (BREADCRUMB_CLOUD_PROVIDER[next] !== provider) {
      setCloudToken("");
      setTokenSearch("");
    }
    // A user name or target host left from another kind may have no field to fix it in this one.
    if (isCloudBreadcrumbKind(next) !== (cloudKind !== null) || next === "azure_profile") {
      setUsername("");
      setTargetHost("");
    }
    setRefusal(null);
  }

  // What blocks the plant, before anything is sent.
  const reenrolling = agent.reenrollUntil !== null && Date.parse(agent.reenrollUntil) > Date.now();
  const blocked: string | null =
    platform === null
      ? PLATFORM_UNKNOWN
      : reenrolling
        ? REENROLL_OPEN
        : agent.hostWrites == null
        ? `Planting is off. ${NO_HOST_WRITE_RECORD}`
        : agent.hostWrites.state !== "ok"
          ? `Planting is off: this agent's host writer reports "${agent.hostWrites.state}", and it plants nothing until that is resolved.`
          : null;
  const pathIssue = path === "" ? "Enter a path." : hostPathIssue(agent.platform, path);
  const usernameIssue =
    username === "" || cloudKind === "azure_profile"
      ? null
      : cloudKind === "aws_profile"
        ? profileIssue(username)
        : !(breadcrumbUsernameSchema.safeParse(username).success && BREADCRUMB_USERNAME_PATTERN.test(username))
          ? USERNAME_RULE
          : null;
  const targetHostIssue =
    cloudKind !== null || targetHost === ""
      ? null
      : !breadcrumbTargetHostSchema.safeParse(targetHost).success
        ? TARGET_HOST_RULE
        : targetHost.startsWith("[") && (chosen?.kind === "rdp" || chosen?.kind === "smb")
          ? `An ${chosen.kind} target cannot be named by an IPv6 address: give a host name or an IPv4 address.`
          : null;
  const targetIssue =
    cloudKind !== null
      ? chosenCloud === null
        ? `Choose the armed ${provider !== undefined ? PROVIDER_WORDS[provider] : ""} decoy token whose key the file carries.`
        : null
      : chosen === null
        ? "Choose the honeypot the credential leads to."
        : chosen.unusable !== null
          ? `That sensor is ${chosen.unusable}.`
          : null;
  const issues = [targetIssue, pathIssue, usernameIssue, targetHostIssue].filter((x): x is string => x !== null);

  const describedBy = (field: Field, ...more: string[]): string | undefined => {
    const ids = [...more];
    const issue = { target: targetIssue, path: pathIssue, username: usernameIssue, targetHost: targetHostIssue }[
      field as "target" | "path" | "username" | "targetHost"
    ];
    if (issue) ids.push(`${id(field)}-issue`);
    if (refusal?.field === field) ids.push(id("form"));
    return ids.length > 0 ? ids.join(" ") : undefined;
  };
  const invalid = (field: Field) => (refusal?.field === field ? true : undefined);

  const inactive = busy || blocked !== null || issues.length > 0;

  async function plant() {
    if (inactive) return;
    let body: BreadcrumbPlant;
    if (cloudKind !== null) {
      if (chosenCloud === null) return;
      body = {
        kind: cloudKind,
        path,
        cloudTokenId: chosenCloud.id,
        ...(cloudKind === "aws_profile" && username !== "" ? { profile: username } : {}),
      };
    } else {
      if (chosen === null || sensorKind === null) return;
      body = {
        kind: sensorKind,
        path,
        target: { agentId: chosen.agentId, tokenId: chosen.tokenId },
        ...(username !== "" ? { username } : {}),
        ...(targetHost !== "" ? { targetHost } : {}),
      };
    }
    setBusy(true);
    setRefusal(null);
    try {
      await api.plantBreadcrumb(agent.id, body);
      toast.success("Breadcrumb stored: the agent plants it on its next heartbeat");
      const next = cloudKind !== null ? choice + 1 : randomChoice();
      setChoice(next);
      setPath(suggest(kind, next));
      setUsername("");
      setTargetHost("");
      // A cloud token's key is planted in one place only: it is no longer offered.
      if (cloudKind !== null) {
        setCloudToken("");
        readTokens();
      }
      onPlanted();
      // The button stays focusable (aria-disabled, never disabled) so focus
      // does not fall to the page while the plant is sent.
      plantButton.current?.focus();
    } catch (err) {
      const r = plantRefusal(err, body);
      focusNext.current = r.field === "form" ? id("form") : id(r.field);
      setRefusal(r);
      // A refused cloud token may have changed meanwhile (armed, planted elsewhere): read the list again.
      if (cloudKind !== null) readTokens();
    } finally {
      setBusy(false);
    }
  }

  // A target not chosen yet is a prompt, not an error.
  const fieldIssue = (field: "target" | "path" | "username" | "targetHost", issue: string | null) =>
    issue ? (
      <p
        id={`${id(field)}-issue`}
        className={field === "target" && (cloudKind !== null ? cloudToken === "" : target === "") ? "text-faint" : "text-danger wrap-anywhere"}
      >
        {issue}
      </p>
    ) : null;
  const refusalNote = (field: Field) =>
    refusal?.field === field ? (
      <p id={id("form")} role="alert" tabIndex={-1} className="text-xs text-danger wrap-anywhere">
        Not planted: <InertText value={refusal.message} />
      </p>
    ) : null;

  const names = BREADCRUMB_FILE_NAMES[kind].length;
  return (
    <div className="space-y-2 rounded-md border border-border bg-background p-3 text-xs">
      <div className="space-y-1">
        <label htmlFor={id("kind")} className="font-medium text-muted">
          Kind
        </label>
        <select
          id={id("kind")}
          value={kind}
          aria-describedby={describedBy("kind", id("kind-note"))}
          aria-invalid={invalid("kind")}
          onChange={(e) => {
            const parsed = breadcrumbKindSchema.safeParse(e.target.value);
            if (parsed.success) changeKind(parsed.data);
          }}
          className={`${selectClass} w-full`}
        >
          {breadcrumbKindSchema.options.map((k) => (
            <option key={k} value={k}>
              {KINDS[k].label}
            </option>
          ))}
        </select>
        <p id={id("kind-note")} className="text-faint">
          {KINDS[kind].note}
        </p>
        {refusalNote("kind")}
      </div>

      {cloudKind !== null && provider !== undefined ? (
        <div className="space-y-1">
          <label htmlFor={id("target")} className="font-medium text-muted">
            Cloud token
          </label>
          <select
            id={id("target")}
            value={cloudToken}
            aria-describedby={describedBy("target")}
            aria-invalid={invalid("target")}
            onChange={(e) => {
              setCloudToken(e.target.value);
              const option = cloudOptions.find((o) => o.id === e.target.value);
              setPinnedCloud(option !== undefined ? { item: option, search: pickSearch(cloudPick) } : null);
              setRefusal(null);
            }}
            className={`${selectClass} w-full`}
          >
            <option value="">
              {tokens === null
                ? "loading tokens…"
                : tokens === "unreadable"
                  ? "the token list could not be read: reload the page to try again"
                  : cloudOptions.length === 0
                  ? tokenSearch.trim() !== ""
                    ? `no armed ${PROVIDER_WORDS[provider]} decoy token that is free matches the search`
                    : `no armed ${PROVIDER_WORDS[provider]} decoy token is free: arm one, or make a new one, on the Tokens page`
                  : `choose an armed ${PROVIDER_WORDS[provider]} decoy token…`}
            </option>
            {cloudOptions.map((o) => (
              <option key={o.id} value={o.id}>
                {/* Option text is plain text; a memo is the operator's, shown with hidden characters as code points. */}
                {`${o.id} · key ${o.keyId ?? "not stated"}${o.memo !== null && o.memo !== "" ? ` · ${inertString(o.memo)}` : ""}`}
              </option>
            ))}
          </select>
          <TokenSearch
            value={tokenSearch}
            onChange={setTokenSearch}
            pick={cloudPick}
            label={`search ${PROVIDER_WORDS[provider]} decoy tokens`}
            placeholder="search by memo, id, owner or placement (not the key id)…"
          />
          <p className="text-faint">
            Only an active, armed token whose key no breadcrumb carries is offered: a key is planted in one place only.
          </p>
          {fieldIssue("target", targetIssue)}
          {refusalNote("target")}
        </div>
      ) : (
        <div className="space-y-1">
          <label htmlFor={id("target")} className="font-medium text-muted">
            Target honeypot
          </label>
          <select
            id={id("target")}
            value={target}
            aria-describedby={describedBy("target")}
            aria-invalid={invalid("target")}
            onChange={(e) => {
              setTarget(e.target.value);
              setRefusal(null);
            }}
            className={`${selectClass} w-full`}
          >
            <option value="">{options.length === 0 ? "no sensor of any agent can take this kind" : "choose a sensor…"}</option>
            {options.map((o) => (
              <option key={o.value} value={o.value} disabled={o.unusable !== null}>
                {/* Option text is plain text: the agent's host name cannot be markup here. Hidden
                    characters show as code points, and the short agent id tells look-alike names apart. */}
                {`${inertString(o.hostname)} (${o.agentId.slice(0, 12)}) · ${o.kind} :${o.port}${o.unusable !== null ? ` (${o.unusable})` : ""}`}
              </option>
            ))}
          </select>
          {fieldIssue("target", targetIssue)}
          {refusalNote("target")}
        </div>
      )}

      <div className="space-y-1">
        <label htmlFor={id("path")} className="font-medium text-muted">
          Path on this host
        </label>
        <div className="flex gap-2">
          <Input
            id={id("path")}
            value={path}
            spellCheck={false}
            aria-describedby={describedBy("path", id("path-hint"))}
            aria-invalid={pathIssue !== null || invalid("path") ? true : undefined}
            onChange={(e) => {
              setPath(e.target.value);
              setRefusal(null);
            }}
            className="h-8 font-mono text-xs"
          />
          <Button
            variant="outline"
            size="sm"
            disabled={platform === null}
            title={`another file name (${names} to choose from)`}
            onClick={() => {
              resuggest(kind, choice + 1);
              setRefusal(null);
            }}
          >
            <Shuffle className="h-3.5 w-3.5" />
            another name
          </Button>
        </div>
        <p id={id("path-hint")} className="text-faint">
          Replace &lt;user&gt; with a user of this host; the file lands in that user&apos;s home. {CREATE_ONLY_HINT}
          {kind === "aws_profile" && ` ${AWS_PATH_HINT}`}
        </p>
        {fieldIssue("path", pathIssue)}
        {refusalNote("path")}
      </div>

      {cloudKind === null ? (
        <div className="grid gap-2 sm:grid-cols-2">
          <div className="space-y-1">
            <label htmlFor={id("username")} className="font-medium text-muted">
              User name (optional)
            </label>
            <Input
              id={id("username")}
              value={username}
              spellCheck={false}
              autoComplete="off"
              placeholder="drawn when empty"
              aria-describedby={describedBy("username")}
              aria-invalid={usernameIssue !== null || invalid("username") ? true : undefined}
              onChange={(e) => {
                setUsername(e.target.value);
                setRefusal(null);
              }}
              className="h-8 font-mono text-xs"
            />
            {fieldIssue("username", usernameIssue)}
            {refusalNote("username")}
          </div>
          <div className="space-y-1">
            <label htmlFor={id("targetHost")} className="font-medium text-muted">
              Target host (optional)
            </label>
            <Input
              id={id("targetHost")}
              value={targetHost}
              spellCheck={false}
              autoComplete="off"
              placeholder="the target agent's host name"
              aria-describedby={describedBy("targetHost")}
              aria-invalid={targetHostIssue !== null || invalid("targetHost") ? true : undefined}
              onChange={(e) => {
                setTargetHost(e.target.value);
                setRefusal(null);
              }}
              className="h-8 font-mono text-xs"
            />
            {fieldIssue("targetHost", targetHostIssue)}
            {refusalNote("targetHost")}
          </div>
        </div>
      ) : cloudKind === "aws_profile" ? (
        <div className="space-y-1">
          <label htmlFor={id("username")} className="font-medium text-muted">
            Profile name (optional)
          </label>
          <Input
            id={id("username")}
            value={username}
            spellCheck={false}
            autoComplete="off"
            placeholder="drawn when empty"
            aria-describedby={describedBy("username")}
            aria-invalid={usernameIssue !== null || invalid("username") ? true : undefined}
            onChange={(e) => {
              setUsername(e.target.value);
              setRefusal(null);
            }}
            className="h-8 font-mono text-xs"
          />
          {fieldIssue("username", usernameIssue)}
          {refusalNote("username")}
        </div>
      ) : (
        refusalNote("username")
      )}

      <div className="flex flex-wrap items-center gap-2 pt-1">
        <Button
          ref={plantButton}
          size="sm"
          aria-disabled={inactive ? true : undefined}
          className={inactive ? "cursor-not-allowed opacity-50" : undefined}
          aria-describedby={blocked !== null ? id("blocked") : undefined}
          onClick={() => void plant()}
        >
          {busy ? "planting…" : "plant breadcrumb"}
        </Button>
        <span className="text-faint">
          {cloudKind !== null
            ? "The API writes the armed key into the file; Reveal shows its secret later."
            : "The API generates the password; Reveal shows it later."}
        </span>
      </div>
      {blocked !== null && (
        <p id={id("blocked")} className="text-warning wrap-anywhere">
          {blocked}
        </p>
      )}
      {refusalNote("form")}
    </div>
  );
}

/**
 * Breadcrumbs as a table: an agent's (in its drawer) or the fleet's
 * (`fleet`: the Breadcrumbs page, with the planting agent in each row and
 * actions only where that agent still exists). Retire and Abandon give
 * focus back to the row (its next action, else its state) once the list
 * is read again; Reveal gives it back to its button when the dialog closes.
 */
export function BreadcrumbTable({
  rows,
  canRetire,
  canReveal,
  onChanged,
  fleet,
  focusId,
}: {
  rows: Breadcrumb[];
  canRetire: boolean;
  canReveal: boolean;
  /** Read the list again; resolves once it is read. */
  onChanged: () => Promise<unknown>;
  /** The fleet list: the agents that still exist, by id (actions are theirs only). */
  fleet?: ReadonlyMap<string, { id: string }>;
  /** The row a link pointed at: marked, and scrolled to. */
  focusId?: string | null;
}) {
  const [busy, setBusy] = useState<string | null>(null);
  // The note each abandon answered, by breadcrumb, while this list is shown.
  const [notes, setNotes] = useState<ReadonlyMap<string, string>>(new Map());
  // The open reveal: the row, and its password once the API answered.
  // Dropped (password and all) when the dialog closes.
  const [reveal, setReveal] = useState<{ crumb: Breadcrumb; password: string | null; failure: string | null } | null>(
    null,
  );
  const asked = useRef(0);
  // A session that last confirmed its key over 5 minutes ago is asked for it,
  // in a dialog over the reveal's own.
  const stepUp = useStepUp("reveal");
  // Whether the open reveal's password went to the clipboard: said on close.
  const copied = useRef(false);
  // The Reveal button that opened the dialog: focus goes back to it on close
  // (the dialog has no Radix trigger to give it back to).
  const opener = useRef<HTMLElement | null>(null);
  // The row whose Retire or Abandon just settled: focus goes back to it.
  // The control itself when it is still there (a refusal), else the row's
  // state, which now says what happened.
  const [refocus, setRefocus] = useState<{ id: string; control: string; tick: number } | null>(null);

  useEffect(() => {
    if (refocus === null) return;
    const actions = document.getElementById(`breadcrumb-actions-${refocus.id}`);
    const control = [...(actions?.querySelectorAll<HTMLButtonElement>("button") ?? [])].find(
      (b) => b.textContent?.trim() === refocus.control,
    );
    (control ?? document.getElementById(`breadcrumb-state-${refocus.id}`))?.focus();
  }, [refocus]);

  useEffect(() => {
    if (!focusId) return;
    document.getElementById(`breadcrumb-${focusId}`)?.scrollIntoView({ block: "center" });
  }, [focusId, rows.length]);

  async function settle(crumb: Breadcrumb, control: string) {
    setBusy(null);
    await onChanged().catch(() => {});
    setRefocus((cur) => ({ id: crumb.id, control, tick: (cur?.tick ?? 0) + 1 }));
  }

  async function abandon(crumb: Breadcrumb) {
    setBusy(crumb.id);
    try {
      const { note } = await api.abandonBreadcrumb(crumb.id);
      // The note is shown in the row, inert, never in a toast.
      setNotes((cur) => new Map(cur).set(crumb.id, note));
      toast.success(
        crumb.state === "retiring"
          ? "Abandoned: the file may still be on the host, since its agent never confirmed the removal; an answer it sends later is ignored"
          : "Abandoned: the file was left on the host, and the agent is no longer asked to remove it",
      );
    } catch (err) {
      toast.error(retireFailure(err));
    } finally {
      await settle(crumb, "Abandon…");
    }
  }

  async function retire(crumb: Breadcrumb) {
    setBusy(crumb.id);
    try {
      await api.retireBreadcrumb(crumb.id);
      toast.success("Removal requested: the agent removes the file on its next heartbeat");
    } catch (err) {
      toast.error(retireFailure(err));
    } finally {
      await settle(crumb, "Retire");
    }
  }

  // Asked for on the click itself (not in an effect, which a development
  // build runs twice): each reveal is one audited request.
  async function revealPassword(crumb: Breadcrumb, from: HTMLElement) {
    opener.current = from;
    copied.current = false;
    const ticket = ++asked.current;
    setReveal({ crumb, password: null, failure: null });
    try {
      const { password } = await withStepUp(() => api.revealBreadcrumb(crumb.id), stepUp.ask);
      // A dialog closed (or another opened) meanwhile does not get it.
      if (asked.current === ticket) setReveal({ crumb, password, failure: null });
    } catch (err) {
      if (asked.current === ticket) setReveal({ crumb, password: null, failure: revealFailure(err) });
    }
  }

  function closeReveal() {
    asked.current++;
    setReveal(null);
    if (copied.current) {
      copied.current = false;
      toast.warning(CLIPBOARD_STILL_HOLDS);
    }
  }

  return (
    <>
      <Table className="text-xs">
        <caption className="sr-only">{fleet ? "Breadcrumbs of every agent" : "Breadcrumbs this agent planted"}</caption>
        <TableHeader>
          <TableRow>
            <TableHead className="px-2">Breadcrumb</TableHead>
            {fleet && <TableHead className="px-2">Planted by</TableHead>}
            <TableHead className="px-2">State</TableHead>
            <TableHead className="px-2">
              <span className="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((r) => {
            // On the fleet list, a row whose agent is gone (orphaned) has no action.
            const agentHere = fleet === undefined || fleet.has(r.agentId);
            return (
              <BreadcrumbRow
                key={r.id}
                crumb={r}
                canRetire={canRetire && agentHere}
                canReveal={canReveal}
                busy={busy === r.id}
                onRetire={() => void retire(r)}
                onAbandon={() => void abandon(r)}
                abandonNote={notes.get(r.id) ?? null}
                onReveal={(from) => void revealPassword(r, from)}
                planter={fleet === undefined ? undefined : { agent: fleet.get(r.agentId) ?? null }}
                marked={focusId === r.id}
              />
            );
          })}
        </TableBody>
      </Table>
      <Dialog open={reveal !== null} onOpenChange={(open) => !open && closeReveal()}>
        <DialogContent
          className="max-w-lg"
          // Escape closes this dialog here too: while the drawer's own Escape
          // listener is still attached (Radix moves it to the newest layer a
          // render late), the drawer refuses that key for this dialog
          // (agents.tsx), and with it Radix's own close of this one.
          onKeyDown={(e) => {
            if (e.key === "Escape") closeReveal();
          }}
          onCloseAutoFocus={(e) => {
            e.preventDefault();
            opener.current?.focus();
            opener.current = null;
          }}
        >
          {reveal && (
            <>
              <DialogHeader>
                <DialogTitle>{reveal.crumb.cloud !== null ? "Breadcrumb key secret" : "Breadcrumb password"}</DialogTitle>
                <DialogDescription className="wrap-anywhere text-xs">
                  {reveal.crumb.cloud !== null ? (
                    <>
                      {KINDS[reveal.crumb.kind].label} at <InertText value={reveal.crumb.path} className="font-mono" />: the
                      secret of key <InertText value={reveal.crumb.cloud.keyId ?? "not stated"} className="font-mono" />, the one
                      credential the file carries. Closing this dialog forgets it; each reveal is recorded in the audit log, with
                      who revealed it and when.
                    </>
                  ) : (
                    <>
                      {KINDS[reveal.crumb.kind].label} for user <InertText value={reveal.crumb.username} className="font-mono" />{" "}
                      at <InertText value={reveal.crumb.path} className="font-mono" />. Closing this dialog forgets the
                      password; each reveal is recorded in the audit log, with who revealed it and when.
                    </>
                  )}
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-2 text-xs">
                {/* Announces progress and failure only: the password is never inside a live region,
                    so a screen reader does not read it out when it arrives. */}
                <div aria-live="polite" data-testid="reveal-status">
                  {reveal.failure !== null ? (
                    <p role="alert" className="text-danger">
                      {reveal.failure}
                    </p>
                  ) : reveal.password === null ? (
                    <p className="text-faint">revealing…</p>
                  ) : (
                    <p className="sr-only">{reveal.crumb.cloud !== null ? "The key secret is shown." : "The password is shown."}</p>
                  )}
                </div>
                {reveal.password !== null && (
                  <RevealedValue value={reveal.password} onCopied={() => (copied.current = true)} />
                )}
                {reveal.crumb.kind === "rdp_file" && (
                  <p className="text-faint">
                    The .rdp file holds no password, only the user name: this password is the breadcrumb&apos;s, and a
                    login that uses the planted user name is what ties an incident to this file.
                  </p>
                )}
              </div>
              <div className="flex justify-end">
                <Button variant="outline" size="sm" onClick={closeReveal}>
                  close and forget
                </Button>
              </div>
            </>
          )}
        </DialogContent>
      </Dialog>
      {/* Beside the reveal's dialog, not in it: an Escape here must not reach its handler. */}
      {stepUp.dialog}
    </>
  );
}

function BreadcrumbRow({
  crumb,
  canRetire,
  canReveal,
  busy,
  onRetire,
  onAbandon,
  abandonNote,
  onReveal,
  planter,
  marked,
}: {
  crumb: Breadcrumb;
  canRetire: boolean;
  canReveal: boolean;
  busy: boolean;
  onRetire: () => void;
  onAbandon: () => void;
  abandonNote: string | null;
  onReveal: (from: HTMLElement) => void;
  /** The fleet list: the planting agent while it exists, else null. */
  planter?: { agent: { id: string } | null };
  marked: boolean;
}) {
  const state = STATES[crumb.state];
  const reason = crumb.stateError !== null ? writeRefusalIn(crumb.stateError) : null;
  const retirable = (RETIRABLE_BREADCRUMB_STATES as readonly BreadcrumbState[]).includes(crumb.state);
  const abandonable = (ABANDONABLE_BREADCRUMB_STATES as readonly BreadcrumbState[]).includes(crumb.state);
  const final = (FINAL_BREADCRUMB_STATES as readonly BreadcrumbState[]).includes(crumb.state);
  const t = crumb.target;
  const c = crumb.cloud;
  const target = c !== null ? (
    // A cloud breadcrumb leads to no honeypot: its cloud token, the key it carries and that token's status.
    <div className="space-y-0.5" data-testid="breadcrumb-cloud" data-status={c.status}>
      <div className="wrap-anywhere">
        {PROVIDER_WORDS[c.provider]} decoy token <span className="font-mono">{c.tokenId}</span>
      </div>
      <div className="text-faint wrap-anywhere">
        key{" "}
        {c.keyId !== null ? <InertText value={c.keyId} className="font-mono text-muted" /> : c.armed ? "not stated" : "none: not armed"}
      </div>
      <div>
        status{" "}
        <Badge variant={c.status === "active" ? "accent" : c.status === "paused" ? "medium" : "high"}>{c.status}</Badge>
        {c.status !== "active" && <span className="text-faint"> {CLOUD_TOKEN_STATUS_WORDS[c.status]}</span>}
      </div>
    </div>
  ) : t === null ? (
    <span className="text-faint">no honeypot</span>
  ) : (
    <>
      <div className="wrap-anywhere">
        {t.hostname !== null ? (
          <ClampedText value={t.hostname} />
        ) : (
          <span className="text-faint">an agent no longer enrolled</span>
        )}{" "}
        · {t.kind} :{t.port}
      </div>
      {t.host !== t.hostname && (
        <div className="text-faint wrap-anywhere">
          as <ClampedText value={t.host} className="font-mono" />
        </div>
      )}
      {!t.present && (
        <div>
          <Badge variant="medium">absent</Badge>{" "}
          <span className="text-faint">no sensor carries this target now: the credential leads nowhere</span>
        </div>
      )}
    </>
  );
  return (
    <TableRow
      id={`breadcrumb-${crumb.id}`}
      data-testid="breadcrumb-row"
      data-marked={marked ? "true" : undefined}
      className={`align-top hover:bg-transparent ${marked ? "bg-accent/10 outline outline-1 outline-accent" : ""}`}
    >
      <TableCell className="max-w-48 space-y-0.5 px-2 align-top">
        <Badge variant="outline" className="font-mono text-[10px]">
          {crumb.kind}
        </Badge>
        <div className="font-mono">
          <ClampedText value={crumb.path} />
        </div>
        <div className="text-faint">
          {crumb.cloud !== null ? "profile" : "user"} <InertText value={crumb.username} className="font-mono text-muted" />
        </div>
        {/* The target sits under the breadcrumb, not in a column of its own, so a row fits a
            narrow screen without scrolling sideways. */}
        <div className="space-y-0.5 pt-0.5" data-testid="breadcrumb-target">
          <div className="text-faint">leads to</div>
          {target}
        </div>
      </TableCell>
      {planter && (
        <TableCell className="max-w-40 space-y-0.5 px-2 align-top" data-testid="breadcrumb-planter">
          <div className="wrap-anywhere">
            {planter.agent !== null ? (
              <Link
                to={`/agents?agent=${encodeURIComponent(crumb.agentId)}`}
                className="text-accent underline-offset-4 hover:underline"
              >
                <ClampedText value={crumb.hostname} />
              </Link>
            ) : (
              <>
                <ClampedText value={crumb.hostname} />
                {crumb.state === "orphaned" && <span className="text-faint"> (agent removed)</span>}
              </>
            )}
          </div>
          <div className="font-mono text-faint wrap-anywhere">
            <InertText value={crumb.agentId} />
          </div>
        </TableCell>
      )}
      <TableCell className="max-w-56 space-y-0.5 px-2 align-top">
        <div id={`breadcrumb-state-${crumb.id}`} tabIndex={-1} className={`font-medium ${state.tone}`}>
          {state.label}
        </div>
        <div className="text-faint">{stateNote(crumb)}</div>
        {crumb.stateError !== null && (crumb.state === "refused" || crumb.state === "retire_refused") && (
          <div className="space-y-0.5 text-danger/80">
            {reason !== null && <div>{hostWriteRefusalWords(reason)}</div>}
            <ClampedText value={crumb.stateError} className="block" />
          </div>
        )}
        {crumb.tokenStatus !== "active" && !final && (
          <div className="text-warning">
            <span className="font-medium">broken:</span> reads of this file are not being recorded, because{" "}
            {TOKEN_STATUS[crumb.tokenStatus]}
          </div>
        )}
        {abandonNote !== null && (
          <div className="text-faint">
            <ClampedText value={abandonNote} className="block" />
          </div>
        )}
        <div className="text-faint">
          {crumb.lastAccessAt !== null ? (
            <span title={`${localDateTime(crumb.lastAccessAt)}: the newest incident on its token (a read, a change or a deletion)`}>
              last touched {timeAgo(crumb.lastAccessAt)}
            </span>
          ) : (
            "never touched"
          )}
        </div>
      </TableCell>
      <TableCell className="px-2 align-top">
        <div id={`breadcrumb-actions-${crumb.id}`} className="flex flex-col items-end gap-1">
          {canReveal && (
            <Button variant="outline" size="sm" className="h-7 px-2" onClick={(e) => onReveal(e.currentTarget)}>
              <Eye className="h-3.5 w-3.5" />
              Reveal
            </Button>
          )}
          {canRetire && retirable && (
            <ConfirmButton
              label="Retire"
              confirmLabel="confirm retire"
              busy={busy}
              title="ask the agent to remove the file on its next heartbeat (only if it is unchanged)"
              onConfirm={onRetire}
            />
          )}
          {canRetire && abandonable && (
            <AbandonControl from={crumb.state === "retiring" ? "retiring" : "retire_refused"} busy={busy} onAbandon={onAbandon} />
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}

/**
 * What the abandon confirmation says, by the state it is abandoned from: a
 * refused removal left the file on the host; a removal never confirmed may
 * have, and is the right thing to give up only when the agent will never
 * answer (a slow one removes the file on its next heartbeat).
 */
const ABANDON_CONFIRM = {
  retire_refused:
    "The file was left on the host, and it still holds a credential that looks like it works. The agent is no longer asked to remove it: remove it on the host by hand.",
  retiring:
    "Do this only when the host is gone or its agent will never answer: an agent that is merely slow removes the file on its next heartbeat, and its answer is ignored once this is abandoned. The file may still be on the host, with a credential that looks like it works: its agent never confirmed the removal. Remove it there by hand if it is.",
} as const satisfies Record<(typeof ABANDONABLE_BREADCRUMB_STATES)[number], string>;

/**
 * Abandon, behind a confirmation that says what it leaves behind (or may):
 * a file on the host with a credential that still looks like it works.
 * Focus moves to cancel, the choice that changes nothing, and back to the
 * trigger on cancel (as Allow re-enrollment does).
 */
function AbandonControl({
  from,
  busy,
  onAbandon,
}: {
  from: keyof typeof ABANDON_CONFIRM;
  busy: boolean;
  onAbandon: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const trigger = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const returnFocus = useRef(false);

  useEffect(() => {
    if (confirming) cancel.current?.focus();
    else if (returnFocus.current) {
      returnFocus.current = false;
      trigger.current?.focus();
    }
  }, [confirming]);

  if (!confirming) {
    return (
      <Button
        ref={trigger}
        variant="ghost"
        size="sm"
        className="h-7 px-2 text-danger hover:text-danger"
        onClick={() => setConfirming(true)}
      >
        Abandon…
      </Button>
    );
  }
  return (
    <div
      role="group"
      aria-label="Confirm abandon"
      className="w-52 space-y-2 rounded-md border border-danger/30 bg-danger-dim p-2 text-left text-xs"
    >
      <p className="text-foreground" data-testid="abandon-confirm-text" data-from={from}>
        {ABANDON_CONFIRM[from]}
      </p>
      <div className="flex gap-2">
        <Button
          variant="destructive"
          size="sm"
          className="h-7 px-2"
          disabled={busy}
          onClick={() => {
            setConfirming(false);
            onAbandon();
          }}
        >
          confirm abandon
        </Button>
        <Button
          ref={cancel}
          variant="outline"
          size="sm"
          className="h-7 px-2"
          onClick={() => {
            returnFocus.current = true;
            setConfirming(false);
          }}
        >
          cancel
        </Button>
      </div>
    </div>
  );
}
