import type { TokenType } from "@f0/deception-shared";

/** Token type catalog for the create form (mirrors the tokens-core registry). */
export const TOKEN_TYPES = [
  { id: "web_bug", label: "Web Bug", hint: "1x1 pixel URL", fields: [], group: "Network" },
  { id: "custom_image", label: "Custom Image", hint: "operator-uploaded image URL", fields: [], group: "Network" },
  { id: "dns", label: "DNS Token", hint: "unique hostname", fields: [], group: "Network" },
  { id: "email", label: "Unique Email", hint: "trigger address (needs MX)", fields: [], group: "Network" },
  { id: "qr_code", label: "QR Code", hint: "scan-to-trigger", fields: ["filename"], group: "Documents" },
  { id: "word_doc", label: "Word Document", hint: "remote-image .docx", fields: ["filename"], group: "Documents" },
  { id: "excel_doc", label: "Excel Workbook", hint: "hyperlink .xlsx", fields: ["filename"], group: "Documents" },
  { id: "pdf_doc", label: "PDF Document", hint: "open-action + link", fields: ["filename"], group: "Documents" },
  { id: "windows_folder", label: "Windows Folder", hint: "DNS-resolving folder name", fields: [], group: "Network" },
  { id: "cloned_website", label: "Cloned Website", hint: "beaconed page clone", fields: ["target_url"], group: "Documents" },
  { id: "sql_injection", label: "SQL Injection Canary", hint: "decoy endpoint rules", fields: ["decoy_path", "server_kind", "filename"], group: "Network" },
  { id: "sensitive_cmd", label: "Sensitive Command", hint: "fake cmd output page", fields: ["cmd_name"], group: "Network" },
  { id: "fast_redirect", label: "Fast Redirect", hint: "capture + 302", fields: ["target_url"], group: "Network" },
  { id: "aws_keys", label: "AWS Key Decoy", hint: "decoy credentials + wiring", fields: [], group: "Cloud Decoys" },
  { id: "azure_config", label: "Azure SP Decoy", hint: "decoy client-id/secret", fields: [], group: "Cloud Decoys" },
  { id: "ad_account", label: "AD Account", hint: "decoy Active Directory account, created by a script you run", fields: ["ad_kind", "ad_name", "ad_spn", "ad_dns_host_name", "ad_description"], group: "Agent" },
  { id: "honeypot", label: "Honeypot Link", hint: "reference token for agent sensors", fields: [], group: "Agent" },
] as const;

export type TokenField = "target_url" | "decoy_path" | "server_kind" | "cmd_name" | "filename"
  // an ad_account's: kind, account name, and the ones only some kinds take (lib/directory.ts)
  | "ad_kind" | "ad_name" | "ad_spn" | "ad_dns_host_name" | "ad_description";

export function tokenFields(type: string): readonly TokenField[] {
  return TOKEN_TYPES.find((t) => t.id === type)?.fields ?? [];
}

/**
 * The types whose token has a file the API stores (token_files): the ones
 * a decoy file can serve. Mirrors tokens-core (each type's `file`
 * artifacts, the PNG a qr_code renders, a custom_image's upload, a
 * cloned_website's page). A type missing here is not offered; one listed
 * whose token has no file is refused by the API on save, with a message.
 */
export const FILE_TOKEN_TYPES: ReadonlySet<TokenType> = new Set<TokenType>([
  "word_doc",
  "excel_doc",
  "pdf_doc",
  "qr_code",
  "windows_folder",
  "sql_injection",
  "aws_keys",
  "azure_config",
  "custom_image",
  "cloned_website",
]);
