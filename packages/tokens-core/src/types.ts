import type { ZodType } from "zod";
import type { IncidentSeverity, TriggerEvent } from "@f0/deception-shared";

export interface TokenFileSpec {
  filename: string;
  contentType: string;
  /** Base64-encoded file contents (kept transport-friendly). */
  bodyBase64: string;
}

export interface TokenArtifactSpec {
  kind: "url" | "hostname" | "file_download";
  label: string;
  value: string;
  /** Present for file_download artifacts created at token-generation time. */
  file?: TokenFileSpec;
}

export interface GenerateContext {
  tokenId: string;
  /** Base domain under which token hostnames are served, e.g. tokens.example.com */
  baseDomain: string;
  /** Public origin of the gateway, e.g. https://tokens.example.com */
  gatewayOrigin: string;
  config: Record<string, unknown>;
}

export type MatchResult =
  | { matched: false }
  | {
      matched: true;
      /** The shared severity type; no shipped token type returns `critical`. */
      severity: IncidentSeverity;
    };

export interface TokenTypeDefinition<C = Record<string, unknown>> {
  id: string;
  label: string;
  description: string;
  group: "network" | "document" | "agent" | "cloud";

  /** Creation-time config validation. */
  configSchema: ZodType<C>;

  /**
   * Hostname prefix used for DNS/HTTP matching. The full trigger hostname is
   * `<tokenId>.<baseDomain>` unless the definition overrides `hostnameFor`.
   */
  hostnameFor?(ctx: GenerateContext): string;

  /** User-facing artifacts (URL to plant, file to download, ...). */
  generate(ctx: GenerateContext): TokenArtifactSpec[];

  /**
   * Which of the files generate() returns is the one to plant on a host or
   * a share (a deployment, a decoy file), counted among the artifacts that
   * carry a `file` (so the token's `token_files` index); 0 when absent.
   * Absent on a type that returns no file.
   */
  plantFileIndex?: number;

  /** Decide whether an inbound trigger event belongs to this token. */
  matchTrigger(event: TriggerEvent, tokenId: string): MatchResult;
}
