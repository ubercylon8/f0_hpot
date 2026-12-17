import { Packs } from "./packs.js";
import { watchConfigSchema, watchLabel, type WatchConfig } from "@f0/deception-shared";
import { Catalog, Readiness, ValidationHistory, WatchFields, AuditImport, McpActivity } from "./validation.js";
import { inventoryReference, tokenIssue, TokenPreview } from "./creation.js";
import { useCallback, useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { FileDown, Globe, Link2, Plus, Search, Tags, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import {
  api,
  ApiError,
  errorText,
  downloadCloudFile,
  downloadFile,
  StepUpRequiredError,
  UnauthorizedError,
  type AgentRow,
  type Incident,
  type TokenArtifact,
  type TokenDetail,
  type TokenFileRow,
  type TokenMetaFields,
} from "../api.js";
import { Can, useSession } from "@/lib/session";
import { TOKEN_TYPES, tokenFields } from "@/lib/token-types";
import { incidentSummary } from "@/lib/incident";
import {
  ARM_FIELDS,
  CLOUD_MODULE_STEPS,
  PROVIDER_WORDS,
  cloudControls,
  cloudFailureWords,
  cloudHeldLine,
  cloudProviderOf,
  cloudStateLine,
  takeArmBody,
} from "@/lib/cloud";
import { InertText } from "@/lib/inert-text";
import { withStepUp } from "@/lib/step-up";
import { startPolling } from "@/lib/use-poll";
import {
  AD_GUID_NOTE,
  AD_KIND_WORDS,
  AD_KINDS,
  AD_AGENTS_UNREAD,
  AD_NOT_WATCHED,
  AD_RUN_NOTE,
  AD_SCRIPTS,
  AD_WATCH_NOTE,
  EMPTY_AD_FORM,
  adAccountConfigOf,
  adBlockedReason,
  adFormIssues,
  tokenActionFailure,
  watchedBy,
  type AdForm,
} from "@/lib/directory";
import {
  isDirectoryTokenType,
  TOKEN_BULK_TAGS_MAX_IDS,
  TOKEN_LIST_PAGE_MAX,
  TOKEN_OWNER_MAX,
  TOKEN_PLACEMENT_MAX,
  type TokenListRow,
} from "@f0/deception-shared";
import {
  collectPages,
  dayToIso,
  keepShown,
  localDay,
  parseTagInput,
  reviewLabel,
  tokenFiltersFromParams,
  tokenFiltersToQuery,
} from "@/lib/organisation";
import { PageHeader } from "@/components/layout/PageHeader";
import { ClampedText } from "@/components/ClampedText";
import { CopyButton } from "@/components/CopyButton";
import { SeverityBadge } from "@/components/SeverityBadge";
import { useStepUp } from "@/components/StepUpDialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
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
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";

function StatusBadge({ status }: { status: string }) {
  if (status === "active") return <Badge variant="accent">active</Badge>;
  if (status === "paused") return <Badge variant="medium">paused</Badge>;
  return <Badge variant="high">revoked</Badge>;
}

function ArtifactIcon({ kind }: { kind: string }) {
  if (kind === "file_download") return <FileDown className="h-3.5 w-3.5 text-muted" />;
  if (kind === "hostname") return <Globe className="h-3.5 w-3.5 text-muted" />;
  return <Link2 className="h-3.5 w-3.5 text-muted" />;
}

/** A token's tags, each a chip; operator text, shown inert. */
function TagChips({ tags }: { tags: readonly string[] }) {
  if (tags.length === 0) return null;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {tags.map((t) => (
        <Badge key={t} variant="default" className="max-w-40 truncate font-mono" data-testid="token-tag">
          <InertText value={t} />
        </Badge>
      ))}
    </span>
  );
}

/** Words beside the placement field, wherever it is edited. */
const PLACEMENT_HINT = "where and how it was planted: never written into the token's files";

/**
 * The organising fields of a token as a form holds them: tags as typed, the
 * review date as a picked day (`YYYY-MM-DD`, empty for none).
 */
interface MetaForm {
  tags: string;
  owner: string;
  placement: string;
  reviewDay: string;
}

const EMPTY_META_FORM: MetaForm = { tags: "", owner: "", placement: "", reviewDay: "" };

/** Tags, owner, placement and review date fields (create dialog and drawer). */
function MetaFields({ form, onChange, readOnly = false }: { form: MetaForm; onChange: (f: MetaForm) => void; readOnly?: boolean }) {
  const base = useId();
  const tags = parseTagInput(form.tags);
  const set = (patch: Partial<MetaForm>) => onChange({ ...form, ...patch });
  return (
    <div className="space-y-3">
      <div className="space-y-1.5">
        <Label htmlFor={`${base}-tags`}>Tags</Label>
        <Input
          id={`${base}-tags`}
          placeholder="prod, finance"
          value={form.tags}
          readOnly={readOnly}
          spellCheck={false}
          autoComplete="off"
          aria-invalid={tags.error !== null ? true : undefined}
          aria-describedby={`${base}-tags-hint`}
          onChange={(e) => set({ tags: e.target.value })}
          className="font-mono text-xs"
        />
        <p id={`${base}-tags-hint`} className={tags.error !== null ? "text-xs text-danger" : "text-xs text-faint"}>
          {tags.error ?? "separated by commas or spaces; a-z 0-9 . _ -, at most 16"}
        </p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor={`${base}-owner`}>Owner</Label>
        <Input
          id={`${base}-owner`}
          placeholder="who answers for it"
          maxLength={TOKEN_OWNER_MAX}
          value={form.owner}
          readOnly={readOnly}
          onChange={(e) => set({ owner: e.target.value })}
        />
      </div>
      <div className="space-y-1.5">
        <Label htmlFor={`${base}-placement`}>Placement</Label>
        <Textarea
          id={`${base}-placement`}
          rows={2}
          maxLength={TOKEN_PLACEMENT_MAX}
          value={form.placement}
          readOnly={readOnly}
          aria-describedby={`${base}-placement-hint`}
          onChange={(e) => set({ placement: e.target.value })}
          className="text-xs"
        />
        <p id={`${base}-placement-hint`} className="text-xs text-faint">
          {PLACEMENT_HINT}
        </p>
      </div>
      <div className="space-y-1.5">
        <Label htmlFor={`${base}-review`}>Review date</Label>
        <Input
          id={`${base}-review`}
          type="date"
          value={form.reviewDay}
          readOnly={readOnly}
          onChange={(e) => set({ reviewDay: e.target.value })}
          className="w-48"
        />
        <p className="text-xs text-faint">optional: the channels that take system alerts are told when an active token reaches it</p>
      </div>
    </div>
  );
}

/** Why a MetaForm cannot be sent, or null. */
function metaFormError(form: MetaForm): string | null {
  const tags = parseTagInput(form.tags);
  if (tags.error !== null) return `Tags: ${tags.error}`;
  if (form.reviewDay !== "" && dayToIso(form.reviewDay) === null) return "Review date: not a date";
  return null;
}

/** Artifact rows with copy/download affordances (create dialog + drawer). */
function ArtifactsList({
  type,
  artifacts,
  files,
}: {
  type: string;
  artifacts: TokenArtifact[];
  files?: TokenFileRow[];
}) {
  if (artifacts.length === 0)
    return <p className="text-xs text-faint">No artifacts for this token type.</p>;

  function download(a: TokenArtifact) {
    // Resolve a real filename: files prop (drawer) > create-time file spec.
    const idx = Number(a.value.match(/\/files\/(\d+)/)?.[1] ?? -1);
    const filename =
      files?.find((f) => f.idx === idx)?.filename ??
      a.file?.filename ??
      (a.label.includes(".") ? a.label : `download-${idx}`);
    void downloadFile(a.value.replace(/^\/api\/v1/, ""), filename)
      .then(() => toast.success(`downloaded ${filename}`))
      .catch((err: unknown) =>
        toast.error(errorText(err)),
      );
  }

  return (
    <div className="space-y-1.5">
      {type === "web_bug" && artifacts[0]?.kind === "url" && (
        <div className="text-xs text-muted">
          <a className="underline" download="inventory-reference.md"
            href={`data:text/markdown;charset=utf-8,${encodeURIComponent(inventoryReference(artifacts[0].value))}`}>
            Download AI retrieval test document
          </a>
          <p>Only a link request is visible. Indexers and previews may fetch it automatically.</p>
        </div>
      )}
      {artifacts.map((a, i) => (
        <div
          key={i}
          className="flex items-center gap-2 rounded-md border border-border bg-background px-2.5 py-2"
        >
          <ArtifactIcon kind={a.kind} />
          <span className="w-32 shrink-0 text-xs text-muted">{a.label}</span>
          <span className="min-w-0 flex-1 truncate font-mono text-xs">{a.value}</span>
          {a.kind === "file_download" ? (
            <Button
              variant="ghost"
              size="icon"
              className="h-7 w-7"
              title="download"
              onClick={(e) => {
                e.stopPropagation();
                download(a);
              }}
            >
              <FileDown className="h-3.5 w-3.5" />
            </Button>
          ) : (
            <CopyButton value={a.value} />
          )}
        </div>
      ))}
    </div>
  );
}

function CreateTokenDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [type, setType] = useState<string>("web_bug");
  const [watch, setWatch] = useState<WatchConfig>({ source: "s3", scope: "", resource: "" });
  const [low, setLow] = useState(false);
  const [step, setStep] = useState<0 | 1 | 2 | 3>(0);
  const [memo, setMemo] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [decoyPath, setDecoyPath] = useState("");
  const [serverKind, setServerKind] = useState("nginx");
  const [cmdName, setCmdName] = useState("ifconfig");
  const [filename, setFilename] = useState("");
  const [ad, setAd] = useState<AdForm>(EMPTY_AD_FORM);
  const [meta, setMeta] = useState<MetaForm>(EMPTY_META_FORM);
  const [busy, setBusy] = useState(false);
  const blockedId = useId();
  const [created, setCreated] = useState<{
    id: string;
    artifacts: TokenArtifact[];
    files: TokenFileRow[];
  } | null>(null);

  const typeInfo = TOKEN_TYPES.find((t) => t.id === type);

  function reset() {
    setStep(0);
    setLow(false);
    setWatch({ source: "s3", scope: "", resource: "" });
    setCreated(null);
    setMemo("");
    setTargetUrl("");
    setDecoyPath("");
    setFilename("");
    setAd(EMPTY_AD_FORM);
    setMeta(EMPTY_META_FORM);
  }

  const adIssues = isDirectoryTokenType(type) ? adFormIssues(ad) : {};
  const adBlocked = Object.keys(adIssues).length > 0;
  // Said beside the button: an empty required field marks nothing until it holds something.
  const adReason = isDirectoryTokenType(type) ? adBlockedReason(ad) : null;
  const metaError = metaFormError(meta);
  const watchError = type === "audit_watch" && !watchConfigSchema.safeParse(watch).success ? "Enter the scope and resource without query strings or fragments." : null;
  const blockedReason = watchError ?? adReason ?? metaError ?? (step ? tokenIssue(type, targetUrl, filename) : null);
  const fields = tokenFields(type);

  async function create() {
    const config: Record<string, unknown> = {};
    if (type === "audit_watch") Object.assign(config, watch);
    if (type === "mcp_config" && low) config.discovery = "low";
    if (type === "fast_redirect" || type === "cloned_website") config["target_url"] = targetUrl;
    if (type === "sql_injection") {
      config["path"] = decoyPath || "/search.php";
      config["server_kind"] = serverKind;
    }
    if (type === "sensitive_cmd") config["cmd_name"] = cmdName;
    if (isDirectoryTokenType(type)) Object.assign(config, adAccountConfigOf(ad));
    if (tokenFields(type).includes("filename") && filename.trim()) {
      config["filename"] = filename.trim();
    }
    const fields: TokenMetaFields = {};
    const tags = parseTagInput(meta.tags).tags;
    if (tags.length > 0) fields.tags = tags;
    if (meta.owner.trim() !== "") fields.owner = meta.owner.trim();
    if (meta.placement.trim() !== "") fields.placement = meta.placement.trim();
    const reviewAt = dayToIso(meta.reviewDay);
    if (reviewAt !== null) fields.reviewAt = reviewAt;
    setBusy(true);
    try {
      const t = await api.createToken(type, memo || undefined, config, fields);
      setCreated({ id: t.id, artifacts: t.artifacts ?? [], files: t.files ?? [] });
      toast.success(`Token ${t.id} created`);
      onCreated();
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  function handleOpenChange(o: boolean) {
    onOpenChange(o);
    if (!o) reset();
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto">
        {created === null ? (
          <>
            <DialogHeader>
              <DialogTitle>New token</DialogTitle>
              <DialogDescription>
                {step === 0 ? "Create directly or follow the guided setup." :
                  ["", "1 of 3 · Choose a token", "2 of 3 · Configure " + typeInfo?.label, "3 of 3 · Review artifact"][step]}
              </DialogDescription>
            </DialogHeader>
            {step === 0 && <Button variant="outline" onClick={() => setStep(1)}>Guided setup</Button>}
            <div className="space-y-3">
              {step === 1 && <Catalog choose={(id, source) => {
                setType(id);
                if (source) setWatch({ source, resource: "", scope: "" });
                setStep(2);
              }} />}
              {step < 2 && <div className="space-y-1.5">
                <Label>Type</Label>
                <Select value={type} onValueChange={setType}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {["Network", "Documents", "Cloud Decoys", "Agent"].map((group) => (
                      <SelectGroup key={group}>
                        <SelectLabel>{group}</SelectLabel>
                        {TOKEN_TYPES.filter((t) => t.group === group).map((t) => (
                          <SelectItem key={t.id} value={t.id}>
                            {t.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    ))}
                  </SelectContent>
                </Select>
                {typeInfo && <p className="text-xs text-faint">{typeInfo.hint}</p>}
              </div>}
              {(step === 0 || step === 2) && <>
              <Readiness type={type} />
              {type === "audit_watch" && <WatchFields config={watch} change={setWatch} />}
              {type === "mcp_config" && <label className="flex items-start gap-2 text-xs">
                <input type="checkbox" checked={low} onChange={e => setLow(e.target.checked)} />
                Record automatic discovery at low severity. Filter channels by severity to reduce notifications. Tool calls remain high.
              </label>}
              {tokenFields(type).includes("target_url") && (
                <div className="space-y-1.5">
                  <Label>Target URL</Label>
                  <Input
                    placeholder="https://target.example.com/"
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                  />
                </div>
              )}
              {tokenFields(type).includes("decoy_path") && (
                <div className="space-y-1.5">
                  <Label>Decoy path</Label>
                  <Input
                    placeholder="/search.php"
                    value={decoyPath}
                    onChange={(e) => setDecoyPath(e.target.value)}
                  />
                </div>
              )}
              {tokenFields(type).includes("server_kind") && (
                <div className="space-y-1.5">
                  <Label>Server kind</Label>
                  <Select value={serverKind} onValueChange={setServerKind}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="nginx">nginx</SelectItem>
                      <SelectItem value="apache">apache</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              )}
              {tokenFields(type).includes("cmd_name") && (
                <div className="space-y-1.5">
                  <Label>Command</Label>
                  <Select value={cmdName} onValueChange={setCmdName}>
                    <SelectTrigger><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ifconfig">ifconfig</SelectItem>
                      <SelectItem value="ipconfig">ipconfig</SelectItem>
                      <SelectItem value="whoami">whoami</SelectItem>
                      <SelectItem value="cat_etc_shadow">cat /etc/shadow</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              )}
              {tokenFields(type).includes("filename") && (
                <div className="space-y-1.5">
                  <Label>Bait filename (optional)</Label>
                  <Input
                    placeholder="e.g. Q4-board-pack.docx"
                    value={filename}
                    onChange={(e) => setFilename(e.target.value)}
                  />
                  <p className="text-xs text-faint">
                    Name the download something that blends in where you plant it.
                  </p>
                </div>
              )}
              {isDirectoryTokenType(type) && (
                <AdAccountFields form={ad} onChange={setAd} issues={adIssues} />
              )}
              <div className="space-y-1.5">
                <Label>Memo (optional)</Label>
                <Input
                  placeholder="a short note"
                  value={memo}
                  onChange={(e) => setMemo(e.target.value)}
                />
              </div>
              <MetaFields form={meta} onChange={setMeta} />
              </>}
              {step === 3 && typeInfo && <TokenPreview type={typeInfo.id} fields={[
                ["Type", typeInfo.label], ["Filename", fields.includes("filename") ? filename.trim() || "Generated" : ""],
                ["Target", fields.includes("target_url") ? targetUrl : ""],
                ["Endpoint", fields.includes("decoy_path") ? serverKind + " " + (decoyPath || "/search.php") : ""],
                ["Audit source", type === "audit_watch" ? watchLabel(watch.source) : ""],
                ["Resource", type === "audit_watch" ? watch.scope + " · " + watch.resource : ""],
                ["Discovery", type === "mcp_config" ? (low ? "Low" : "Medium") : ""],
                ["Command", fields.includes("cmd_name") ? cmdName : ""],
                ["Account", isDirectoryTokenType(type) ? ad.sam : ""],
                ["Memo", memo], ["Owner", meta.owner], ["Tags", meta.tags], ["Placement", meta.placement], ["Review", meta.reviewDay],
              ]} />}
            </div>
            <DialogFooter className="items-center">
              {step > 0 && <Button variant="outline" disabled={busy} onClick={() => setStep(step === 3 ? 2 : step === 2 ? 1 : 0)}>
                {step === 1 ? "Quick form" : "Back"}
              </Button>}
              {step !== 1 && blockedReason !== null && (
                <p id={blockedId} className="text-xs text-faint">
                  {blockedReason}
                </p>
              )}
              {step === 1 ? <Button onClick={() => setStep(2)}>Configure token</Button>
                : step === 2 ? <Button disabled={!!blockedReason || adBlocked} onClick={() => setStep(3)}>Review artifact</Button>
                : <Button
                onClick={() => void create()}
                disabled={busy || adBlocked || metaError !== null || !!watchError}
                aria-describedby={blockedReason !== null ? blockedId : undefined}
              >
                {busy ? "creating…" : "Create token"}
              </Button>}
            </DialogFooter>
          </>
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>
                Token <span className="font-mono text-accent">{created.id}</span> ready
              </DialogTitle>
              <DialogDescription>
                {type === "audit_watch" ? "Open the token to import matching audit records." : "Deploy these artifacts — the URL/hostname ones copy to your clipboard."}
              </DialogDescription>
            </DialogHeader>
            <ArtifactsList type={type} artifacts={created.artifacts} files={created.files} />
            {type === "ad_account" && (
              <div className="space-y-1 text-xs text-faint">
                <p>{AD_RUN_NOTE}</p>
                <p>{AD_GUID_NOTE}</p>
              </div>
            )}
            <DialogFooter>
              <Button variant="outline" onClick={reset}>
                create another
              </Button>
              <Button onClick={() => handleOpenChange(false)}>done</Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

/**
 * Inline image from the API. A plain <img> is enough: the browser sends the
 * session cookie with it, so the console needs no blob: image source.
 */
function AuthImage({ path, alt }: { path: string; alt: string }) {
  return <img src={`/api/v1${path}`} alt={alt} className="max-h-32 rounded-md border border-border" />;
}

function ImageUploadCard({ token, onUploaded }: { token: TokenDetail; onUploaded: () => void }) {
  const [busy, setBusy] = useState(false);
  const hasImage = (token.files ?? []).some((f) => f.contentType.startsWith("image/"));

  async function pick(file: File) {
    if (file.size > 4 * 1024 * 1024) {
      toast.error("image must be under 4 MiB");
      return;
    }
    setBusy(true);
    try {
      const dataUrl = await new Promise<string>((resolve, reject) => {
        const r = new FileReader();
        r.onload = () => resolve(String(r.result));
        r.onerror = () => reject(new Error("read failed"));
        r.readAsDataURL(file);
      });
      const b64 = dataUrl.split(",")[1] ?? "";
      await api.uploadTokenImage(token.id, {
        data: b64,
        contentType: file.type || "image/png",
        filename: file.name,
      });
      toast.success("image uploaded — gateway serves it at /<id>/image");
      onUploaded();
    } catch (err) {
      toast.error(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Custom image</h3>
      {hasImage && <AuthImage path={`/tokens/${token.id}/files/0`} alt="current bait" />}
      <Can permission="tokens:write">
        <label className="inline-flex cursor-pointer items-center gap-2">
          <input
            type="file"
            accept="image/png,image/jpeg,image/gif,image/webp,image/avif,image/bmp"
            className="hidden"
            disabled={busy}
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) void pick(f);
              e.target.value = "";
            }}
          />
          <span className="inline-flex h-8 items-center gap-2 rounded-md border border-border bg-raised px-3 text-xs text-foreground hover:bg-overlay">
            <Upload className="h-3.5 w-3.5" />
            {busy ? "uploading…" : hasImage ? "replace image" : "upload image"}
          </span>
          <span className="text-xs text-faint">raster only, ≤ 4 MiB</span>
        </label>
      </Can>
    </div>
  );
}

function TokenIncidents({ token, reload }: { token: TokenDetail; reload: () => void }) {
  const tokenId = token.id;
  const [incidents, setIncidents] = useState<Incident[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let active = true;
    setFailed(false);
    api.tokenIncidents(tokenId).then(rows => { if (active) setIncidents(rows); })
      .catch(() => { if (active) setFailed(true); });
    return () => { active = false; };
  }, [tokenId, token]);

  if (failed) return <Button size="sm" variant="outline" onClick={reload}>Retry loading incident history</Button>;
  if (incidents === null) return <p className="text-xs text-faint">loading…</p>;
  return (
    <div className="space-y-1.5">
      {token.type === "audit_watch" && <AuditImport token={token} reload={reload} />}
      <ValidationHistory token={token} hits={incidents} reload={reload} />
      {token.type === "mcp_config" && <McpActivity hits={incidents} />}
      {incidents.length === 0 && <p className="text-xs text-faint">No incidents for this token yet.</p>}
      {incidents.map((i) => {
        const { label, sourceIp } = incidentSummary({ ...i, tokenType: token.type });
        return (
          <div key={i.id} className="flex items-center gap-2.5 text-xs">
            <SeverityBadge severity={i.severity} />
            <span className="min-w-0 flex-1 truncate">
              <InertText value={label} />
            </span>
            <span className="font-mono text-muted">
              <InertText value={sourceIp} />
            </span>
            <span className="shrink-0 text-faint">{new Date(i.seenAt).toLocaleString()}</span>
          </div>
        );
      })}
    </div>
  );
}

function ConfirmDelete({
  token,
  onCancel,
  onConfirm,
  busy,
}: {
  token: TokenDetail;
  onCancel: () => void;
  onConfirm: () => void;
  busy: boolean;
}) {
  return (
    <div className="space-y-3 rounded-md border border-danger/30 bg-danger-dim p-3">
      <p className="text-xs text-foreground">
        Permanently delete token <span className="font-mono">{token.id}</span>, its files,
        and <strong>{token.hitCount ?? 0} incident(s)</strong>? This cannot be undone —
        revoke keeps history instead.
      </p>
      <div className="flex gap-2">
        <Button variant="destructive" size="sm" disabled={busy} onClick={onConfirm}>
          <Trash2 className="h-3.5 w-3.5" />
          {busy ? "deleting…" : "delete permanently"}
        </Button>
        <Button variant="outline" size="sm" onClick={onCancel}>
          cancel
        </Button>
      </div>
    </div>
  );
}

function CloneStatusCard({ token, onRecloned }: { token: TokenDetail; onRecloned: () => void }) {
  const [busy, setBusy] = useState(false);
  const cfg = token.config;
  const str = (k: string) => (typeof cfg[k] === "string" ? String(cfg[k]) : null);
  const status = str("clone_status");
  const error = str("clone_error");
  const target = str("target_url") ?? "";

  return (
    <div className="space-y-2">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Cloned page</h3>
      <div className="space-y-2 rounded-md border border-border bg-background p-3 text-xs">
        <div className="flex items-center gap-2">
          {status === "ok" ? (
            <Badge variant="accent">clone ok</Badge>
          ) : status === "failed" ? (
            <Badge variant="high">clone failed</Badge>
          ) : (
            <Badge variant="default">not cloned</Badge>
          )}
          <span className="min-w-0 flex-1 truncate font-mono text-muted">
            <InertText value={target} />
          </span>
          <CopyButton value={target} label="copy target url" />
        </div>
        {error && (
          <p className="text-danger">
            <InertText value={error} />
          </p>
        )}
        {status !== "ok" && (
          <p className="text-faint">
            {"The gateway 404s /<id>/site until a clone succeeds."}
          </p>
        )}
        <Can permission="tokens:write">
          <Button
            size="sm"
            variant="outline"
            disabled={busy}
            onClick={() => {
              setBusy(true);
              void api
                .recloneToken(token.id)
                .then(() => toast.success("page re-cloned — gateway serves the fresh copy"))
                .catch((err: unknown) =>
                  toast.error(errorText(err)),
                )
                .finally(() => {
                  setBusy(false);
                  onRecloned();
                });
            }}
          >
            {busy ? "re-cloning…" : "re-clone now"}
          </Button>
        </Can>
      </div>
    </div>
  );
}

/**
 * A cloud decoy (aws_keys, azure_config): its state for every role; for
 * tokens:write, the module download, the arm form and, once armed, the
 * credentials download (the two downloads also need credentials:reveal).
 *
 * Nothing secret is shown or kept: a download goes straight to a file; the
 * arm form's secret field is uncontrolled and emptied as it is read, before
 * the request is sent (takeArmBody), so the secret is in no state, URL,
 * toast or log, and the form is reset once the key is stored. The result
 * of each action is said in a live region; after an arming, focus moves to
 * the state line, after a refusal to the field it names.
 */
function CloudDecoySection({ token, onChanged }: { token: TokenDetail; onChanged: () => void }) {
  const { can } = useSession();
  const base = useId();
  const provider = cloudProviderOf(token.type);
  const [busy, setBusy] = useState<"module" | "arm" | "credentials" | null>(null);
  // What the last action did: words only, never a value it carried.
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  // The arm field a refusal named: marked invalid and described by the result.
  const [refusedField, setRefusedField] = useState<string | null>(null);
  const stateLine = useRef<HTMLParagraphElement>(null);
  // A session that last confirmed its key over 5 minutes ago is asked for it.
  const stepUp = useStepUp("reveal");
  if (provider === null) return null;
  const status = token.cloud ?? { provider, state: "not_armed" as const, keyId: null, armedAt: null, breadcrumbId: null };
  const controls = cloudControls(can, token.status, status);
  const fields = ARM_FIELDS[provider];
  const fieldId = (name: string) => `${base}-${name}`;
  const resultId = `${base}-result`;

  async function download(which: "module" | "credentials") {
    setBusy(which);
    setResult(null);
    try {
      const name = await withStepUp(() => downloadCloudFile(token.id, which), stepUp.ask);
      setResult({ ok: true, text: `Downloaded ${name}.` });
    } catch (err) {
      setResult({
        ok: false,
        text: err instanceof StepUpRequiredError ? "Nothing was downloaded: your access key was not confirmed." : cloudFailureWords(err),
      });
    } finally {
      setBusy(null);
    }
  }

  async function arm(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy !== null || provider === null) return;
    const form = e.currentTarget;
    // Read, and the secret field emptied, before anything is sent.
    const body = takeArmBody(provider, (name) => {
      const el = form.elements.namedItem(name);
      return el instanceof HTMLInputElement ? el : null;
    });
    setBusy("arm");
    setResult(null);
    setRefusedField(null);
    try {
      await api.armCloudToken(token.id, body);
      form.reset();
      setResult({ ok: true, text: "Armed: the key is stored, and the state line names its key id." });
      onChanged();
      stateLine.current?.focus();
    } catch (err) {
      setResult({ ok: false, text: cloudFailureWords(err) });
      // A refused shape names its fields: focus the first one named, else the first field.
      // Only a refused shape (invalid_key) is a field's fault: its message names each field.
      // Another refusal (the gateway origin, a key in use, a revoked token) marks no field.
      if (err instanceof ApiError && err.code === "invalid_key") {
        const named = fields.find((f) => err.detail.includes(`${f.name}:`));
        const field = (named ?? fields[0])?.name ?? null;
        setRefusedField(field);
        if (field !== null) document.getElementById(fieldId(field))?.focus();
      }
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-2" data-testid="cloud-decoy">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">{PROVIDER_WORDS[provider]} cloud decoy</h3>
      <div className="space-y-3 rounded-md border border-border bg-background p-3 text-xs">
        <p ref={stateLine} tabIndex={-1} data-testid="cloud-state" className={status.state === "armed" ? "text-accent" : "text-warning"}>
          {cloudStateLine(status)}
        </p>
        <p className="text-muted">
          {status.state !== "armed" ? "Created. Provision the test resources before arming." :
            token.checks?.[0]?.outcome === "observed" ? "Operator verified key delivery on " + new Date(token.checks[0].checkedAt).toLocaleDateString() :
              "Use a verified key-use incident to record a delivery check. A probe does not validate delivery."}
          {" "}Retiring a token does not remove provider resources.
        </p>
        {status.breadcrumbId !== null && (
          <p className="text-faint wrap-anywhere">{cloudHeldLine(status.breadcrumbId)}</p>
        )}
        {controls.notes.map((n) => (
          <p key={n} className="text-faint">
            {n}
          </p>
        ))}
        {controls.module && (
          <div className="space-y-1">
            <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void download("module")}>
              <FileDown className="h-3.5 w-3.5" />
              {busy === "module" ? "downloading…" : "Download Terraform module"}
            </Button>
            <p className="text-faint">{CLOUD_MODULE_STEPS[provider]}</p>
          </div>
        )}
        {controls.arm && (
          <form onSubmit={(e) => void arm(e)} className="space-y-2" aria-label={`Arm the ${PROVIDER_WORDS[provider]} decoy`} autoComplete="off">
            {fields.map((f) => (
              <div key={f.name} className="space-y-1">
                <Label htmlFor={fieldId(f.name)}>{f.label}</Label>
                <Input
                  id={fieldId(f.name)}
                  name={f.name}
                  type={f.secret ? "password" : "text"}
                  autoComplete="off"
                  spellCheck={false}
                  required
                  aria-invalid={refusedField === f.name ? true : undefined}
                  aria-describedby={refusedField === f.name ? resultId : undefined}
                  onChange={() => {
                    if (refusedField === f.name) setRefusedField(null);
                  }}
                  className="h-8 font-mono text-xs"
                />
              </div>
            ))}
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" size="sm" disabled={busy !== null}>
                {busy === "arm" ? "arming…" : status.state === "armed" ? "Re-arm with this key" : "Arm"}
              </Button>
              <span className="text-faint">The key is checked by its shape only: nothing contacts your cloud.</span>
            </div>
          </form>
        )}
        {controls.credentials && (
          <Button size="sm" variant="outline" disabled={busy !== null} onClick={() => void download("credentials")}>
            <FileDown className="h-3.5 w-3.5" />
            {busy === "credentials" ? "downloading…" : "Download credentials file"}
          </Button>
        )}
        <div id={resultId} aria-live="polite" data-testid="cloud-result">
          {result !== null &&
            (result.ok ? (
              <p className="text-accent">{result.text}</p>
            ) : (
              <p role="alert" className="text-danger wrap-anywhere">
                <InertText value={result.text} />
              </p>
            ))}
        </div>
      </div>
      {stepUp.dialog}
    </div>
  );
}

/** The fields of an ad_account token: the kind, and only what the kind takes. */
function AdAccountFields({
  form,
  onChange,
  issues,
}: {
  form: AdForm;
  onChange: (f: AdForm) => void;
  issues: ReturnType<typeof adFormIssues>;
}) {
  const base = useId();
  const set = (patch: Partial<AdForm>) => onChange({ ...form, ...patch });
  // An issue is said once the field holds something; an empty required one only blocks Create.
  const said = (field: keyof typeof issues, value: string) => (value.trim() !== "" ? issues[field] : undefined);
  const field = (name: "sam" | "spn" | "dnsHostName" | "description", label: string, value: string, placeholder: string, patch: (v: string) => Partial<AdForm>, mono = true) => (
    <div className="space-y-1.5">
      <Label htmlFor={`${base}-${name}`}>{label}</Label>
      <Input
        id={`${base}-${name}`}
        placeholder={placeholder}
        value={value}
        spellCheck={false}
        autoComplete="off"
        aria-invalid={said(name, value) !== undefined ? true : undefined}
        aria-describedby={said(name, value) !== undefined ? `${base}-${name}-issue` : undefined}
        onChange={(e) => set(patch(e.target.value))}
        className={mono ? "font-mono text-xs" : undefined}
      />
      {said(name, value) !== undefined && (
        <p id={`${base}-${name}-issue`} className="text-xs text-danger">
          {said(name, value)}
        </p>
      )}
    </div>
  );
  return (
    <div className="space-y-3" data-testid="ad-account-fields">
      <div className="space-y-1.5">
        <Label>Kind of account</Label>
        <Select value={form.kind} onValueChange={(v) => set({ kind: v as AdForm["kind"] })}>
          <SelectTrigger aria-label="Kind of account">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {AD_KINDS.map((k) => (
              <SelectItem key={k} value={k}>
                {AD_KIND_WORDS[k].label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-xs text-faint">{AD_KIND_WORDS[form.kind].hint}</p>
      </div>
      {field("sam", form.kind === "computer" ? "Computer name" : "Account name", form.sam, form.kind === "computer" ? "FS9" : "svc-backup", (v) => ({ sam: v }))}
      {form.kind === "kerberoast" &&
        field("spn", "Service principal name", form.spn, "MSSQLSvc/db1.example.test:1433", (v) => ({ spn: v }))}
      {form.kind === "computer" &&
        field("dnsHostName", "DNS host name", form.dnsHostName, "fs9.example.test", (v) => ({ dnsHostName: v }))}
      {field("description", "Description (optional)", form.description, "what the account looks like it is for", (v) => ({ description: v }), false)}
      <p className="text-xs text-faint">{AD_RUN_NOTE}</p>
    </div>
  );
}

/**
 * An ad_account token: its two scripts, the GUID note and who watches it.
 * The agents are read once when the card opens (no polling): their sensor
 * configs hold the winlog token lists.
 */
function AdAccountCard({ token }: { token: TokenDetail }) {
  const [agents, setAgents] = useState<AgentRow[] | null | "failed">(null);
  const [downloaded, setDownloaded] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => {
    let live = true;
    api
      .listAgents()
      .then((rows) => live && setAgents(rows))
      .catch(() => live && setAgents("failed"));
    return () => {
      live = false;
    };
  }, [token.id]);
  const watchers = Array.isArray(agents) ? watchedBy(token.id, agents) : [];
  return (
    <div className="space-y-2" data-testid="ad-account-card">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Active Directory account</h3>
      <div className="space-y-3 rounded-md border border-border bg-background p-3 text-xs">
        <div className="flex flex-wrap gap-2">
          {AD_SCRIPTS.map((f) => (
            <Button
              key={f.idx}
              size="sm"
              variant="outline"
              onClick={() => {
                setDownloaded(null);
                downloadFile(`/tokens/${token.id}/files/${f.idx}`, f.filename)
                  .then(() => setDownloaded({ ok: true, text: `Downloaded ${f.filename}.` }))
                  .catch((err: unknown) => setDownloaded({ ok: false, text: errorText(err) }));
              }}
            >
              <FileDown className="h-3.5 w-3.5" />
              {f.label}
            </Button>
          ))}
        </div>
        <div aria-live="polite">
          {downloaded !== null && (
            <p className={downloaded.ok ? "text-accent" : "text-danger wrap-anywhere"}>
              <InertText value={downloaded.text} />
            </p>
          )}
        </div>
        <p className="text-faint">{AD_RUN_NOTE}</p>
        <p className="text-faint">{AD_GUID_NOTE}</p>
        <div className="space-y-1" data-testid="ad-watched-by">
          <p className="font-medium text-muted">Watched by</p>
          {agents === null && <p className="text-faint">loading…</p>}
          {agents === "failed" && <p className="text-warning">{AD_AGENTS_UNREAD}</p>}
          {Array.isArray(agents) &&
            (watchers.length === 0 ? (
              <>
                <p className="text-faint">—</p>
                <p className="text-faint">{AD_NOT_WATCHED}</p>
              </>
            ) : (
              <ul className="space-y-0.5">
                {watchers.map((a) => (
                  <li key={a.id} className="text-foreground">
                    <InertText value={a.hostname} /> <span className="font-mono text-faint">{a.id}</span>
                  </li>
                ))}
              </ul>
            ))}
          <p className="text-faint">{AD_WATCH_NOTE}</p>
        </div>
      </div>
    </div>
  );
}

/** A token's fields as the Organisation card's form starts them. */
function metaFormOf(t: TokenDetail): MetaForm {
  return {
    tags: (t.tags ?? []).join(", "),
    owner: t.owner ?? "",
    placement: t.placement ?? "",
    reviewDay: t.reviewAt ? localDay(t.reviewAt) : "",
  };
}

/**
 * The drawer's Organisation card: tags, owner, placement and review date,
 * edited with tokens:write (only the fields changed are sent), read by
 * every role. Every value is operator text: shown inert.
 */
function OrganisationCard({ token, onSaved }: { token: TokenDetail; onSaved: () => void }) {
  const { can } = useSession();
  const canWrite = can("tokens:write");
  const [form, setForm] = useState<MetaForm>(() => metaFormOf(token));
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const initial = metaFormOf(token);
  useEffect(() => {
    setForm(metaFormOf(token));
    setRefused(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token.id, token.tags?.join(","), token.owner, token.placement, token.reviewAt]);
  const review = reviewLabel(token.reviewAt ?? null, Date.now());
  const error = metaFormError(form);

  const patch: TokenMetaFields = {};
  if (parseTagInput(form.tags).tags.join(",") !== (token.tags ?? []).join(",")) patch.tags = parseTagInput(form.tags).tags;
  if (form.owner.trim() !== initial.owner) patch.owner = form.owner.trim() === "" ? null : form.owner.trim();
  if (form.placement.trim() !== initial.placement) patch.placement = form.placement.trim() === "" ? null : form.placement.trim();
  if (form.reviewDay !== initial.reviewDay) patch.reviewAt = form.reviewDay === "" ? null : dayToIso(form.reviewDay);
  const changed = Object.keys(patch).length > 0;

  async function save() {
    setBusy(true);
    setRefused(null);
    try {
      await api.patchTokenMeta(token.id, patch);
      toast.success("organisation saved");
      onSaved();
    } catch (err) {
      setRefused(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-2" data-testid="token-organisation">
      <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Organisation</h3>
      <div className="space-y-3 rounded-md border border-border bg-background p-3 text-xs">
        {review !== null && (
          <p className={review.due && token.status === "active" ? "text-warning" : "text-muted"} data-testid="token-review">
            {review.text}
          </p>
        )}
        {canWrite ? (
          <>
            <MetaFields form={form} onChange={setForm} />
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="outline" disabled={busy || !changed || error !== null} onClick={() => void save()}>
                {busy ? "saving…" : "save"}
              </Button>
              {error !== null && <span className="text-danger">{error}</span>}
            </div>
            {refused !== null && (
              <p role="alert" className="text-danger wrap-anywhere">
                Not saved: <InertText value={refused} />
              </p>
            )}
          </>
        ) : (
          <dl className="grid grid-cols-[6rem_1fr] gap-x-3 gap-y-1.5">
            <dt className="text-faint">Tags</dt>
            <dd>{(token.tags ?? []).length > 0 ? <TagChips tags={token.tags ?? []} /> : "—"}</dd>
            <dt className="text-faint">Owner</dt>
            <dd className="min-w-0 wrap-anywhere">{token.owner ? <InertText value={token.owner} /> : "—"}</dd>
            <dt className="text-faint">Placement</dt>
            <dd className="min-w-0">{token.placement ? <ClampedText value={token.placement} /> : "—"}</dd>
          </dl>
        )}
      </div>
    </div>
  );
}

function TokenDrawer({
  tokenId,
  onClose,
  onChanged,
}: {
  tokenId: string | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [detail, setDetail] = useState<TokenDetail | null>(null);
  const [memo, setMemo] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const { can } = useSession();

  const refresh = () => {
    if (tokenId)
      api
        .getToken(tokenId)
        .then((d) => {
          setDetail(d);
          setMemo(d.memo ?? "");
        })
        .catch(() => setDetail(null));
  };
  // Clear first: without this the drawer renders the previously opened
  // token's data until the new fetch resolves.
  useEffect(() => {
    setDetail(null);
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tokenId]);
  useEffect(() => setConfirming(false), [tokenId]);

  async function act(fn: () => Promise<unknown>, done: string) {
    setBusy(true);
    try {
      await fn();
      toast.success(done);
      refresh();
      onChanged();
    } catch (err) {
      toast.error(tokenActionFailure(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Sheet open={tokenId !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent>
        {detail ? (
          <>
            <SheetHeader>
              <SheetTitle className="flex items-center gap-2">
                <Badge variant="outline">{detail.type}</Badge>
                <StatusBadge status={detail.status} />
              </SheetTitle>
              <SheetDescription className="flex items-center gap-1 font-mono text-xs">
                {detail.id} <CopyButton value={detail.id} label="copy token id" />
              </SheetDescription>
            </SheetHeader>
            <SheetBody className="space-y-5">
              <div className="space-y-2">
                <div className="flex gap-2">
                  <Input
                    placeholder="memo — a short note"
                    value={memo}
                    onChange={(e) => setMemo(e.target.value)}
                    readOnly={!can("tokens:write")}
                    className="h-8 text-xs"
                  />
                  <Can permission="tokens:write">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy || memo === (detail.memo ?? "")}
                      onClick={() =>
                        void act(() => api.patchToken(detail.id, memo.trim() || null), "memo saved")
                      }
                    >
                      save
                    </Button>
                  </Can>
                </div>
                <p className="text-xs text-muted">
                  created {new Date(detail.createdAt).toLocaleString()} · {detail.hitCount ?? 0} hit(s)
                </p>
              </div>

              <OrganisationCard token={detail} onSaved={() => { refresh(); onChanged(); }} />

              <div className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Artifacts</h3>
                <ArtifactsList type={detail.type} artifacts={detail.artifacts ?? []} files={detail.files} />
              </div>

              {detail.type === "cloned_website" && (
                <CloneStatusCard token={detail} onRecloned={() => { refresh(); onChanged(); }} />
              )}

              {detail.type === "custom_image" && (
                <ImageUploadCard token={detail} onUploaded={() => { refresh(); onChanged(); }} />
              )}

              {isDirectoryTokenType(detail.type) && <AdAccountCard token={detail} />}

              {cloudProviderOf(detail.type) !== null && (
                <CloudDecoySection token={detail} onChanged={() => { refresh(); onChanged(); }} />
              )}

              <Can permission="tokens:write">
                <Separator />

                <div className="space-y-2">
                  <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Actions</h3>
                  <div className="flex flex-wrap gap-2">
                    {detail.status === "active" && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => void act(() => api.setTokenStatus(detail.id, "paused"), "token paused")}
                      >
                        pause
                      </Button>
                    )}
                    {detail.status === "paused" && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => void act(() => api.setTokenStatus(detail.id, "active"), "token resumed")}
                      >
                        resume
                      </Button>
                    )}
                    {detail.status !== "revoked" && (
                      <Button
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => void act(() => api.deleteToken(detail.id), "token revoked (history kept)")}
                      >
                        revoke
                      </Button>
                    )}
                  </div>
                  {confirming ? (
                    <ConfirmDelete
                      token={detail}
                      busy={busy}
                      onCancel={() => setConfirming(false)}
                      onConfirm={() =>
                        void act(async () => {
                          await api.deleteToken(detail.id, true);
                          onClose();
                        }, "token deleted with its history")
                      }
                    />
                  ) : (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-danger hover:text-danger"
                      onClick={() => setConfirming(true)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      delete permanently…
                    </Button>
                  )}
                </div>
              </Can>

              <Separator />

              <div className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wider text-faint">
                  Incident history
                </h3>
                <TokenIncidents key={detail.id} token={detail} reload={refresh} />
              </div>
            </SheetBody>
          </>
        ) : (
          <SheetHeader>
            <SheetTitle>Loading…</SheetTitle>
          </SheetHeader>
        )}
      </SheetContent>
    </Sheet>
  );
}

/** Rows a page of the token list shows at first, and adds on "load more". */
const TOKEN_PAGE = 100;

/**
 * The filtered token list, read a page at a time: the first page when the
 * filters change, the next on `loadMore` (by its cursor), and every 15
 * seconds (or on `reload`) as many rows as are shown, read again from the
 * start. An answer that arrives after a newer request was made is dropped.
 */
function useTokenPages(query: Record<string, string | string[]>) {
  const key = JSON.stringify(query);
  const [rows, setRows] = useState<TokenListRow[] | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  const generation = useRef(0);
  const shown = useRef(0);
  const queryRef = useRef(query);
  queryRef.current = query;

  const fail = (err: unknown) => {
    if (!(err instanceof UnauthorizedError)) setError(errorText(err));
  };

  const reload = useCallback(async () => {
    const mine = ++generation.current;
    try {
      const r = await collectPages(
        (limit, cursor) =>
          api.listTokensPage({ ...queryRef.current, limit: String(limit), ...(cursor !== null ? { cursor } : {}) }),
        (p) => p.tokens,
        Math.max(TOKEN_PAGE, shown.current),
        TOKEN_LIST_PAGE_MAX,
      );
      if (mine !== generation.current) return;
      shown.current = r.items.length;
      setRows(r.items);
      setNextCursor(r.nextCursor);
      setTotal(r.last.total);
      setError(null);
    } catch (err) {
      if (mine === generation.current) fail(err);
    }
  }, []);

  async function loadMore() {
    if (nextCursor === null || rows === null) return;
    const mine = ++generation.current;
    setLoadingMore(true);
    try {
      const page = await api.listTokensPage({ ...query, limit: String(TOKEN_PAGE), cursor: nextCursor });
      if (mine !== generation.current) return;
      const next = [...rows, ...page.tokens];
      shown.current = next.length;
      setRows(next);
      setNextCursor(page.nextCursor);
      setTotal(page.total);
      setError(null);
    } catch (err) {
      if (mine === generation.current) fail(err);
    } finally {
      setLoadingMore(false);
    }
  }

  // New filters: from the first page again.
  useEffect(() => {
    shown.current = 0;
    setRows(null);
    setNextCursor(null);
    // Every 15 s, paused while the tab is hidden.
    return startPolling(() => void reload(), 15_000, { immediate: true });
  }, [key, reload]);

  return { rows, nextCursor, total, error, loadingMore, reload, loadMore };
}

/** "add tags…" / "remove tags…" on the selected tokens. */
function BulkTagsDialog({
  mode,
  ids,
  onClose,
  onDone,
}: {
  mode: "add" | "remove" | null;
  ids: readonly string[];
  onClose: () => void;
  onDone: () => void;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const parsed = parseTagInput(text);
  const tooMany = ids.length > TOKEN_BULK_TAGS_MAX_IDS;
  useEffect(() => {
    setText("");
    setRefused(null);
  }, [mode]);

  async function apply() {
    if (mode === null) return;
    setBusy(true);
    setRefused(null);
    try {
      const r = await api.bulkTagTokens([...ids], mode === "add" ? parsed.tags : [], mode === "remove" ? parsed.tags : []);
      toast.success(`${r.updated} token(s) changed`);
      onDone();
      onClose();
    } catch (err) {
      // The API's words: too_many_tags names the tokens and says nothing changed.
      setRefused(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={mode !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{mode === "remove" ? "Remove tags" : "Add tags"}</DialogTitle>
          <DialogDescription>
            {mode === "remove" ? "From" : "To"} the {ids.length} selected token{ids.length === 1 ? "" : "s"}. A token carries at
            most 16 tags.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-1.5">
          <Label htmlFor="bulk-tags">Tags</Label>
          <Input
            id="bulk-tags"
            placeholder="prod, finance"
            value={text}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={parsed.error !== null ? true : undefined}
            onChange={(e) => setText(e.target.value)}
            className="font-mono text-xs"
          />
          {parsed.error !== null && <p className="text-xs text-danger">{parsed.error}</p>}
          {tooMany && (
            <p className="text-xs text-danger">At most {TOKEN_BULK_TAGS_MAX_IDS} tokens at once: select fewer.</p>
          )}
          {refused !== null && (
            <p role="alert" data-testid="bulk-tags-refused" className="text-xs text-danger wrap-anywhere">
              <InertText value={refused} />
            </p>
          )}
        </div>
        <DialogFooter>
          <Button
            onClick={() => void apply()}
            disabled={busy || tooMany || parsed.error !== null || parsed.tags.length === 0}
          >
            {busy ? "saving…" : mode === "remove" ? "Remove tags" : "Add tags"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function TokensPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  // Filters, read from the address once and mirrored back into it.
  const [initial] = useState(() => tokenFiltersFromParams(searchParams));
  const [type, setType] = useState(initial.type);
  const [status, setStatus] = useState(initial.status);
  const [tagText, setTagText] = useState(initial.tags.join(" "));
  const [ownerText, setOwnerText] = useState(initial.owner);
  const [searchText, setSearchText] = useState(initial.q);
  const [reviewDue, setReviewDue] = useState(initial.reviewDue);
  const [owner, setOwner] = useState(initial.owner);
  const [q, setQ] = useState(initial.q);
  const tagFilter = parseTagInput(tagText);
  const [tags, setTags] = useState(initial.tags);
  // Typed filters are applied once typing pauses; a tag list that is not one waits.
  useEffect(() => {
    const t = setTimeout(() => {
      setOwner(ownerText.trim());
      setQ(searchText.trim());
      if (tagFilter.error === null && tagFilter.tags.join(",") !== tags.join(",")) setTags(tagFilter.tags);
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ownerText, searchText, tagText]);

  const query = tokenFiltersToQuery({ type, status, tags, owner, q, reviewDue });
  const queryKey = JSON.stringify(query);
  const { rows, nextCursor, total, error, loadingMore, reload, loadMore } = useTokenPages(query);

  useEffect(() => {
    const next = new URLSearchParams();
    // The drawer's deep link stays.
    const id = searchParams.get("id");
    if (id !== null) next.set("id", id);
    for (const [k, v] of Object.entries(query)) for (const one of typeof v === "string" ? [v] : v) next.append(k, one);
    if (next.toString() !== searchParams.toString()) setSearchParams(next, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryKey]);

  const [createOpen, setCreateOpen] = useState(false);
  // Deep link: /tokens?id=<id> opens that token's drawer.
  const [selected, setSelected] = useState<string | null>(() => searchParams.get("id"));
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [tagMode, setTagMode] = useState<"add" | "remove" | null>(null);
  const { can } = useSession();
  const canWrite = can("tokens:write");
  const list = rows ?? [];
  const filtered = Object.keys(query).length > 0;

  // Other filters, other tokens: a selection never acts on rows no longer shown.
  useEffect(() => {
    setChecked(new Set());
    setConfirmBulkDelete(false);
  }, [queryKey]);

  // A refresh that drops a row drops it from the selection too.
  useEffect(() => {
    if (rows === null) return;
    const kept = keepShown(checked, rows);
    if (kept !== checked) {
      setChecked(kept);
      setConfirmBulkDelete(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows]);

  const allChecked = list.length > 0 && list.every((t) => checked.has(t.id));

  function toggleAll() {
    setChecked(allChecked ? new Set() : new Set(list.map((t) => t.id)));
    setConfirmBulkDelete(false);
  }

  function toggleOne(id: string) {
    const next = new Set(checked);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setChecked(next);
    setConfirmBulkDelete(false);
  }

  async function bulk(action: "revoke" | "delete") {
    setBulkBusy(true);
    try {
      const r = await api.bulkTokenAction([...checked], action);
      toast.success(
        action === "revoke"
          ? `${r.updated} token(s) revoked`
          : `${r.updated} token(s) deleted with their history`,
      );
      setChecked(new Set());
      setConfirmBulkDelete(false);
      void reload();
    } catch (err) {
      toast.error(tokenActionFailure(err));
    } finally {
      setBulkBusy(false);
    }
  }

  return (
    <section className="space-y-4">
      <PageHeader title="Tokens" description="Create, plant, and manage canarytokens">
        <Can permission="tokens:write">
          <Button onClick={() => setCreateOpen(true)}>
            <Plus className="h-4 w-4" />
            New token
          </Button>
        </Can>
      </PageHeader>
      <Packs reload={() => void reload()} />
      {error && <p className="text-sm text-danger wrap-anywhere"><InertText value={error} /></p>}

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-64 flex-1">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
          <Input
            id="page-search"
            placeholder="search id, memo, owner, placement or AD account name…"
            value={searchText}
            maxLength={200}
            onChange={(e) => setSearchText(e.target.value)}
            className="pl-9"
          />
        </div>
        <Select value={type} onValueChange={setType}>
          <SelectTrigger className="w-44" aria-label="Token type">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all types</SelectItem>
            {TOKEN_TYPES.map((t) => (
              <SelectItem key={t.id} value={t.id}>
                {t.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select value={status} onValueChange={setStatus}>
          <SelectTrigger className="w-40" aria-label="Status">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">all statuses</SelectItem>
            <SelectItem value="active">active</SelectItem>
            <SelectItem value="paused">paused</SelectItem>
            <SelectItem value="revoked">revoked</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div className="flex flex-wrap items-start gap-3">
        <div className="w-64 space-y-1">
          <Input
            aria-label="Tags (every one must match)"
            placeholder="tags: every one must match"
            value={tagText}
            spellCheck={false}
            autoComplete="off"
            aria-invalid={tagFilter.error !== null ? true : undefined}
            onChange={(e) => setTagText(e.target.value)}
            className="font-mono text-xs"
          />
          {tagFilter.error !== null && <p className="text-xs text-danger">{tagFilter.error}</p>}
        </div>
        <Input
          aria-label="Owner"
          placeholder="owner"
          value={ownerText}
          maxLength={TOKEN_OWNER_MAX}
          onChange={(e) => setOwnerText(e.target.value)}
          className="w-48"
        />
        <label className="flex h-9 items-center gap-2 text-xs text-muted">
          <Switch checked={reviewDue} onCheckedChange={setReviewDue} aria-label="review due" />
          review due
        </label>
      </div>

      {canWrite && checked.size > 0 && (
        <Card className="flex flex-wrap items-center gap-3 p-3">
          <span className="text-sm font-medium">{checked.size} selected</span>
          <Button variant="outline" size="sm" disabled={bulkBusy} onClick={() => setTagMode("add")}>
            <Tags className="h-3.5 w-3.5" />
            add tags…
          </Button>
          <Button variant="outline" size="sm" disabled={bulkBusy} onClick={() => setTagMode("remove")}>
            remove tags…
          </Button>
          <Button
            variant="outline"
            size="sm"
            disabled={bulkBusy}
            onClick={() => void bulk("revoke")}
          >
            revoke selected
          </Button>
          {confirmBulkDelete ? (
            <>
              <Button
                variant="destructive"
                size="sm"
                disabled={bulkBusy}
                onClick={() => void bulk("delete")}
              >
                <Trash2 className="h-3.5 w-3.5" />
                {bulkBusy ? "deleting…" : "confirm permanent delete"}
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setConfirmBulkDelete(false)}>
                cancel
              </Button>
            </>
          ) : (
            <Button
              variant="ghost"
              size="sm"
              className="text-danger hover:text-danger"
              onClick={() => setConfirmBulkDelete(true)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              delete selected…
            </Button>
          )}
          <Button variant="ghost" size="sm" className="ml-auto" onClick={() => setChecked(new Set())}>
            clear
          </Button>
        </Card>
      )}

      <Card>
        <Table className="inventory">
          <TableHeader>
            <TableRow>
              {canWrite && (
                <TableHead className="w-8">
                  <input
                    type="checkbox"
                    aria-label="select every token shown"
                    className="h-3.5 w-3.5 accent-accent"
                    checked={allChecked}
                    onChange={toggleAll}
                  />
                </TableHead>
              )}
              <TableHead>Token ID</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Memo</TableHead>
              <TableHead>Tags and owner</TableHead>
              <TableHead>Hits</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Created</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {list.map((t) => (
              <TableRow key={t.id} className="cursor-pointer" onClick={() => setSelected(t.id)} data-testid="token-row">
                {canWrite && (
                  <TableCell data-field="select" onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      aria-label={`select ${t.id}`}
                      className="h-3.5 w-3.5 accent-accent"
                      checked={checked.has(t.id)}
                      onChange={() => toggleOne(t.id)}
                    />
                  </TableCell>
                )}
                <TableCell data-field="identity" className="font-mono text-xs"><button type="button" className="cursor-pointer hover:underline">{t.id}</button></TableCell>
                <TableCell data-field="Type">
                  <Badge variant="outline">{t.type}</Badge>
                </TableCell>
                <TableCell data-field="Memo" className="max-w-56 truncate text-muted">
                  <InertText value={t.memo ?? "—"} />
                </TableCell>
                <TableCell data-field="Tags and owner" className="max-w-72">
                  <div className="space-y-1">
                    <TagChips tags={t.tags} />
                    {t.owner !== null && (
                      <div className="truncate text-xs text-muted" data-testid="token-owner">
                        <InertText value={t.owner} />
                      </div>
                    )}
                  </div>
                </TableCell>
                <TableCell data-field="Hits" className={t.hitCount ? "font-medium text-accent" : "text-faint"}>
                  {t.hitCount}
                </TableCell>
                <TableCell data-field="Status">
                  <div className="flex flex-wrap items-center gap-1">
                    <StatusBadge status={t.status} />
                    {t.reviewDue && (
                      <Badge variant="medium" data-testid="review-due" title={t.reviewAt ? `review date ${localDay(t.reviewAt)}` : undefined}>
                        review due
                      </Badge>
                    )}
                  </div>
                </TableCell>
                <TableCell data-field="Created" className="text-muted">{new Date(t.createdAt).toLocaleString()}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {list.length === 0 && (
          <p className="p-5 text-sm text-faint">
            {rows === null ? "Loading tokens…" : filtered ? "No tokens match the filter." : "No tokens yet — create one."}
          </p>
        )}
        {rows !== null && list.length > 0 && (
          <div className="flex items-center gap-3 border-t border-border p-3 text-xs text-faint">
            <span data-testid="token-count">
              showing {list.length} of {total}
            </span>
            {nextCursor !== null && (
              <Button variant="outline" size="sm" disabled={loadingMore} onClick={() => void loadMore()}>
                {loadingMore ? "loading…" : "load more"}
              </Button>
            )}
          </div>
        )}
      </Card>

      <CreateTokenDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={() => void reload()}
      />
      <TokenDrawer
        tokenId={selected}
        onClose={() => setSelected(null)}
        onChanged={() => void reload()}
      />
      <BulkTagsDialog
        mode={tagMode}
        ids={[...checked]}
        onClose={() => setTagMode(null)}
        onDone={() => void reload()}
      />
    </section>
  );
}
