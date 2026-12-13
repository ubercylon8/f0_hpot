import { useEffect, useId, useMemo, useRef, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { FileDown, Globe, Link2, Plus, Search, Trash2, Upload } from "lucide-react";
import { toast } from "sonner";
import {
  api,
  ApiError,
  downloadCloudFile,
  downloadFile,
  StepUpRequiredError,
  type AgentRow,
  type Incident,
  type TokenArtifact,
  type TokenDetail,
  type TokenFileRow,
  type TokenRow,
} from "../api.js";
import { usePoll } from "@/lib/use-poll";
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
import { isDirectoryTokenType } from "@f0/deception-shared";
import { PageHeader } from "@/components/layout/PageHeader";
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

/** Artifact rows with copy/download affordances (create dialog + drawer). */
function ArtifactsList({
  artifacts,
  files,
}: {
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
        toast.error(err instanceof Error ? err.message : String(err)),
      );
  }

  return (
    <div className="space-y-1.5">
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
  const [memo, setMemo] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [decoyPath, setDecoyPath] = useState("");
  const [serverKind, setServerKind] = useState("nginx");
  const [cmdName, setCmdName] = useState("ifconfig");
  const [filename, setFilename] = useState("");
  const [ad, setAd] = useState<AdForm>(EMPTY_AD_FORM);
  const [busy, setBusy] = useState(false);
  const blockedId = useId();
  const [created, setCreated] = useState<{
    id: string;
    artifacts: TokenArtifact[];
    files: TokenFileRow[];
  } | null>(null);

  const typeInfo = TOKEN_TYPES.find((t) => t.id === type);

  function reset() {
    setCreated(null);
    setMemo("");
    setTargetUrl("");
    setDecoyPath("");
    setFilename("");
    setAd(EMPTY_AD_FORM);
  }

  const adIssues = isDirectoryTokenType(type) ? adFormIssues(ad) : {};
  const adBlocked = Object.keys(adIssues).length > 0;
  // Said beside the button: an empty required field marks nothing until it holds something.
  const adReason = isDirectoryTokenType(type) ? adBlockedReason(ad) : null;

  async function create() {
    const config: Record<string, unknown> = {};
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
    setBusy(true);
    try {
      const t = await api.createToken(type, memo || undefined, config);
      setCreated({ id: t.id, artifacts: t.artifacts ?? [], files: t.files ?? [] });
      toast.success(`Token ${t.id} created`);
      onCreated();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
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
      <DialogContent>
        {created === null ? (
          <>
            <DialogHeader>
              <DialogTitle>New token</DialogTitle>
              <DialogDescription>
                Plant the artifact where an attacker will trip over it.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3">
              <div className="space-y-1.5">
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
              </div>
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
                  placeholder="where this is planted"
                  value={memo}
                  onChange={(e) => setMemo(e.target.value)}
                />
              </div>
            </div>
            <DialogFooter className="items-center">
              {adReason !== null && (
                <p id={blockedId} className="text-xs text-faint">
                  {adReason}
                </p>
              )}
              <Button
                onClick={() => void create()}
                disabled={busy || adBlocked}
                aria-describedby={adReason !== null ? blockedId : undefined}
              >
                {busy ? "creating…" : "Create token"}
              </Button>
            </DialogFooter>
          </>
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>
                Token <span className="font-mono text-accent">{created.id}</span> ready
              </DialogTitle>
              <DialogDescription>
                Deploy these artifacts — the URL/hostname ones copy to your clipboard.
              </DialogDescription>
            </DialogHeader>
            <ArtifactsList artifacts={created.artifacts} files={created.files} />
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
      toast.error(err instanceof Error ? err.message : String(err));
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

function TokenIncidents({ tokenId }: { tokenId: string }) {
  const [incidents, setIncidents] = useState<Incident[] | null>(null);

  useEffect(() => {
    api
      .tokenIncidents(tokenId)
      .then(setIncidents)
      .catch(() => setIncidents([]));
  }, [tokenId]);

  if (incidents === null) return <p className="text-xs text-faint">loading…</p>;
  if (incidents.length === 0)
    return <p className="text-xs text-faint">No incidents for this token yet.</p>;
  return (
    <div className="space-y-1.5">
      {incidents.map((i) => {
        const { label, sourceIp } = incidentSummary(i);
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
                  toast.error(err instanceof Error ? err.message : String(err)),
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
  const stepUp = useStepUp();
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
                  .catch((err: unknown) => setDownloaded({ ok: false, text: err instanceof Error ? err.message : String(err) }));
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
                    placeholder="memo — where is this planted?"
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

              <div className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wider text-faint">Artifacts</h3>
                <ArtifactsList artifacts={detail.artifacts ?? []} files={detail.files} />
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
                <TokenIncidents tokenId={detail.id} />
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

export function TokensPage() {
  const { data: tokens, error, loading, reload } = usePoll<TokenRow[]>(() => api.listTokens());
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [createOpen, setCreateOpen] = useState(false);
  const [searchParams] = useSearchParams();
  // Deep link: /tokens?id=<id> opens that token's drawer.
  const [selected, setSelected] = useState<string | null>(() => searchParams.get("id"));
  const [checked, setChecked] = useState<ReadonlySet<string>>(new Set());
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);
  const [bulkBusy, setBulkBusy] = useState(false);
  const { can } = useSession();
  const canWrite = can("tokens:write");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (tokens ?? []).filter((t) => {
      if (statusFilter !== "all" && t.status !== statusFilter) return false;
      if (!q) return true;
      return (
        t.id.toLowerCase().includes(q) ||
        t.type.toLowerCase().includes(q) ||
        (t.memo ?? "").toLowerCase().includes(q)
      );
    });
  }, [tokens, search, statusFilter]);

  const allChecked = filtered.length > 0 && filtered.every((t) => checked.has(t.id));

  function toggleAll() {
    setChecked(allChecked ? new Set() : new Set(filtered.map((t) => t.id)));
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
      {error && <p className="text-sm text-danger">{error}</p>}

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-64 flex-1">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
          <Input
            id="page-search"
            placeholder="search id, type, or memo…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9"
          />
        </div>
        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="w-40">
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

      {canWrite && checked.size > 0 && (
        <Card className="flex items-center gap-3 p-3">
          <span className="text-sm font-medium">{checked.size} selected</span>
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
        <Table>
          <TableHeader>
            <TableRow>
              {canWrite && (
                <TableHead className="w-8">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-accent"
                    checked={allChecked}
                    onChange={toggleAll}
                  />
                </TableHead>
              )}
              <TableHead>Token ID</TableHead>
              <TableHead>Type</TableHead>
              <TableHead>Memo</TableHead>
              <TableHead>Hits</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Created</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.map((t) => (
              <TableRow key={t.id} className="cursor-pointer" onClick={() => setSelected(t.id)}>
                {canWrite && (
                  <TableCell onClick={(e) => e.stopPropagation()}>
                    <input
                      type="checkbox"
                      className="h-3.5 w-3.5 accent-accent"
                      checked={checked.has(t.id)}
                      onChange={() => toggleOne(t.id)}
                    />
                  </TableCell>
                )}
                <TableCell className="font-mono text-xs">{t.id}</TableCell>
                <TableCell>
                  <Badge variant="outline">{t.type}</Badge>
                </TableCell>
                <TableCell className="max-w-56 truncate text-muted">
                  <InertText value={t.memo ?? "—"} />
                </TableCell>
                <TableCell className={t.hitCount ? "font-medium text-accent" : "text-faint"}>
                  {t.hitCount ?? 0}
                </TableCell>
                <TableCell>
                  <StatusBadge status={t.status} />
                </TableCell>
                <TableCell className="text-muted">{new Date(t.createdAt).toLocaleString()}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {filtered.length === 0 && (
          <p className="p-5 text-sm text-faint">
            {loading && !tokens ? "Loading tokens…" : (tokens ?? []).length === 0 ? "No tokens yet — create one." : "No tokens match the filter."}
          </p>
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
    </section>
  );
}
