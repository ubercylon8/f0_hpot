// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";

export const watchSources = {
  s3: ["AWS S3 object read", "CloudTrail bucket name", "AWS account ID"],
  entra: ["Entra sign-in", "Decoy user ID", "Directory scope"],
  saml: ["SAML app sign-in", "Decoy app ID", "Directory scope"],
  m365: ["Microsoft 365 file access", "SharePoint or OneDrive object URL", "Organization ID"],
  drive: ["Google Drive access", "Document or spreadsheet ID", "Customer ID"],
  slack: ["Slack file activity", "File ID", "Workspace or enterprise ID"],
  smb: ["Windows share access", "Share name", "File server name"],
  mapping: ["Mapped drive present", "UNC share path", "Workstation name"],
} as const;
export const watchSourceSchema = z.enum(Object.keys(watchSources) as [keyof typeof watchSources, ...(keyof typeof watchSources)[]]);
const identifier = z.string().trim().min(1).max(512).regex(/^[^\x00-\x1f\x7f?#]+$/);
export const watchConfigSchema = z.object({
  source: watchSourceSchema, scope: identifier.max(128), resource: identifier,
}).strict();
export type WatchConfig = z.infer<typeof watchConfigSchema>;
export const watchEventSchema = z.object({
  kind: z.literal("audit"), timestamp: z.string().datetime(), tokenHint: z.string().min(1),
  sourceIp: z.union([z.ipv4(), z.ipv6()]).optional(), detail: watchConfigSchema,
}).strict();
export type WatchEvent = z.infer<typeof watchEventSchema>;
export function watchLabel(source: unknown) {
  const parsed = watchSourceSchema.safeParse(source);
  return parsed.success ? watchSources[parsed.data][0] : "Audit watch";
}

function object(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function list(value: unknown) {
  return Array.isArray(value) ? value.slice(0, 128).map(object) : [];
}

/** Project one record locally. Never send a raw audit record, actor or file body. */
export function projectWatch(tokenHint: string, config: WatchConfig, input: unknown): WatchEvent | null {
  const row = object(input);
  const windows = config.source === "smb" || config.source === "mapping";
  const equal = (a: unknown, b: string) => typeof a === "string" && (windows ? a.toLowerCase() === b.toLowerCase() : a === b);
  function hit(scope: unknown, resource: unknown, date: unknown, ip?: unknown): WatchEvent | null {
    if (!equal(scope, config.scope) || !equal(resource, config.resource)) return null;
    if (typeof date !== "string" || !/^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(date) || !Number.isFinite(Date.parse(date))) return null;
    const addr = z.union([z.ipv4(), z.ipv6()]).safeParse(ip);
    return { kind: "audit", tokenHint, timestamp: new Date(date).toISOString(), detail: config,
      ...(addr.success ? { sourceIp: addr.data } : {}) };
  }
  switch (config.source) {
    case "s3":
      if (row.eventSource !== "s3.amazonaws.com" || row.eventName !== "GetObject" || row.errorCode || row.errorMessage) return null;
      return hit(row.recipientAccountId, object(row.requestParameters).bucketName, row.eventTime, row.sourceIPAddress);
    case "entra":
    case "saml": {
      // Graph exports do not always carry the owning directory. Require the collector's envelope.
      const entry = object(row.signIn);
      if (object(entry.status).errorCode !== 0) return null;
      if (config.source === "saml" && entry.authenticationProtocol !== "saml20") return null;
      return hit(row.directoryId, config.source === "entra" ? entry.userId : entry.appId, entry.createdDateTime, entry.ipAddress);
    }
    case "m365":
      if ((row.Workload !== "SharePoint" && row.Workload !== "OneDrive") ||
          (row.Operation !== "FileAccessed" && row.Operation !== "FileDownloaded") ||
          (row.ResultStatus !== undefined && row.ResultStatus !== "Succeeded" && row.ResultStatus !== "Success")) return null;
      return hit(row.OrganizationId, row.ObjectId, row.CreationTime, row.ClientIP);
    case "drive": {
      const id = object(row.id);
      if (id.applicationName !== "drive") return null;
      for (const event of list(row.events)) {
        if (event.name !== "view" && event.name !== "download") continue;
        const doc = list(event.parameters).find(p => p.name === "doc_id");
        const result = hit(id.customerId, doc?.value, id.time, row.ipAddress);
        if (result) return result;
      }
      return null;
    }
    case "slack": {
      const ctx = object(row.context);
      if (row.action !== "file_downloaded" || typeof row.date_create !== "number") return null;
      const when = new Date(row.date_create * 1000);
      if (!Number.isFinite(when.getTime())) return null;
      return hit(object(ctx.location).id, object(object(row.entity).file).id, when.toISOString(), ctx.ip_address);
    }
    case "smb":
      if (row.EventID !== 5140 || row.Success !== true || typeof row.ShareName !== "string") return null;
      return hit(row.Computer, row.ShareName.split("\\").at(-1), row.TimeCreated, row.IpAddress);
    case "mapping":
      if (row.Status !== "OK" || typeof row.LocalPath !== "string" || !/^[a-z]:$/i.test(row.LocalPath)) return null;
      return hit(row.Computer, row.RemotePath, row.TimeCreated);
  }
}
