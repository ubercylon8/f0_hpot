import type { ZodType } from "zod";
import type { CloudOutcome, CloudSecretVerdict, IncidentSeverity, TriggerEvent } from "@f0/deception-shared";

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
  syntheticMarker?: string;
  tokenId: string;
  /** Base domain under which token hostnames are served, e.g. tokens.example.com */
  baseDomain: string;
  /** Public origin of the gateway, e.g. https://tokens.example.com */
  gatewayOrigin: string;
  config: Record<string, unknown>;
}

/**
 * What the API knows about an event that a gateway rule cannot: given only
 * by the API. `cloudSecret` is its verdict on the secret a cloud event
 * presented, compared in the API's cloud store (tokens-core never holds a
 * token's secret); absent reads as "not_checked".
 */
export interface MatchContext {
  gateway?: boolean;
  lowDiscovery?: boolean;
  watchConfig?: unknown;
  markerDigest?: string;
  cloudSecret?: CloudSecretVerdict;
}

export type MatchResult =
  | { matched: false }
  | {
      matched: true;
      /**
       * The shared severity type. `aws_keys` and `azure_config` return
       * `critical` only when `ctx.cloudSecret === "matched"`, which only the
       * API gives.
       */
      severity: IncidentSeverity;
      /** The event's own name for what happened, written to detail.event by the API. */
      outcome?: CloudOutcome;
      /** Facts the event states about itself, used only by a rule that authenticated it. */
      stated?: { sourceIp: string | null; time: string | null; keyId: string | null };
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

  /**
   * Decide whether an inbound trigger event belongs to this token. `ctx` is
   * the API's (the gateway gives none).
   */
  matchTrigger(event: TriggerEvent, tokenId: string, ctx?: MatchContext): MatchResult;
}
