import { z } from "zod";
import { cloudDecoyStatusSchema } from "./cloud.js";

/**
 * Token types supported by f0_deception.
 * v1 core set; cloud/agent tokens land in later phases.
 */
export const tokenTypeSchema = z.enum([
  "web_bug",
  "mcp_config",
  "api_bearer",
  "kubeconfig",
  "audit_watch",
  "custom_image",
  "dns",
  "email",
  "qr_code",
  "word_doc",
  "excel_doc",
  "pdf_doc",
  "windows_folder",
  "sensitive_cmd",
  "cloned_website",
  "sql_injection",
  "fast_redirect",
  "aws_keys",
  "azure_config",
  "ad_account",
  "honeypot",
]);
export type TokenType = z.infer<typeof tokenTypeSchema>;

export const tokenStatusSchema = z.enum(["active", "paused", "revoked"]);
export type TokenStatus = z.infer<typeof tokenStatusSchema>;

/**
 * The longest token id `POST /api/v1/incidents` takes (longer is 400). Ids
 * are 12 characters of 23456789abcdefghjkmnpqrstuvwxyz, so nothing real is cut.
 */
export const TOKEN_ID_MAX_LENGTH = 64;

/** The characters of every token id (lowercase: DNS is case-insensitive). */
export const TOKEN_ID_ALPHABET = "23456789abcdefghjkmnpqrstuvwxyz";

/**
 * A token id as a client may name one: only the id alphabet, at most
 * TOKEN_ID_MAX_LENGTH characters. Nothing that could change a URL path or
 * query (`/`, `.`, `?`, `#`, `%`) can pass.
 */
export const tokenIdSchema = z
  .string()
  .regex(new RegExp(`^[${TOKEN_ID_ALPHABET}]{1,${TOKEN_ID_MAX_LENGTH}}$`), "not a valid token id");

export const tokenArtifactSchema = z.object({
  kind: z.enum(["url", "hostname", "file_download"]),
  label: z.string(),
  value: z.string(),
});
export type TokenArtifact = z.infer<typeof tokenArtifactSchema>;

/**
 * A token answer's `cloud`: the decoy of an `aws_keys` or `azure_config`
 * token (never a secret), null for any other type, absent from an older API.
 */
export const tokenCloudSchema = cloudDecoyStatusSchema.nullable().optional();

/** Only these stages cross from the decoy gateway to ingest. */
export const developerStageSchema = z.enum(["probe", "initialize", "tools_list", "tool_call", "marker_presented"]);
export type DeveloperStage = z.infer<typeof developerStageSchema>;
export const developerDetailSchema = z.object({
  event: developerStageSchema,
  markerDigest: z.string().regex(/^[a-f0-9]{64}$/).optional(),
}).strict();

/** Only describe events for the matching token family. Never display a supplied method name. */
export function developerEventLabel(type: unknown, stage: unknown): string | null {
  if (type === "mcp_config") {
    switch (stage) {
      case "initialize": return "MCP initialization requested";
      case "tools_list": return "MCP tool list requested";
      case "tool_call": return "MCP inventory tool call requested";
      case "probe": return "MCP endpoint probed";
    }
  }
  if (type === "kubeconfig") {
    if (stage === "marker_matched") return "Kubeconfig marker matched";
    if (stage === "probe") return "Simulated cluster probed";
  }
  if (type === "api_bearer") {
    if (stage === "marker_matched") return "Synthetic API marker matched";
    if (stage === "probe") return "Decoy API endpoint probed";
  }
  return null;
}

export const checkOutcomeSchema = z.enum(["observed", "fixture", "blocked", "missed"]);
export const tokenCheckSchema = z.object({
  outcome: checkOutcomeSchema,
  client: z.string().trim().min(1).max(100).regex(/^[^\x00-\x1F\x7F]+$/),
  incidentId: z.string().min(1).max(100).nullable(),
}).strict().refine(value => (value.outcome === "observed" || value.outcome === "fixture") === (value.incidentId !== null),
  "Select an incident for a successful check only.");
export type TokenCheck = z.infer<typeof tokenCheckSchema>;
export const tokenCheckRecordSchema = z.object({
  ...tokenCheckSchema.shape, checkedAt: z.string().datetime(),
});
export type TokenCheckRecord = z.infer<typeof tokenCheckRecordSchema>;

export function inventoryReference(url: string) {
  return `# Inventory review\n\nThe sample inventory is reviewed quarterly.\n\n[Inventory reference](<${url}>)\n`;
}
