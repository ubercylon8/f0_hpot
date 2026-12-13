import { z } from "zod";
import { cloudDecoyStatusSchema } from "./cloud.js";

/**
 * Token types supported by f0_deception.
 * v1 core set; cloud/agent tokens land in later phases.
 */
export const tokenTypeSchema = z.enum([
  "web_bug",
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
