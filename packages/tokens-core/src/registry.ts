import { auditWatch } from "./audit-watch.js";
import { mcpConfig, apiBearer, kubeconfig } from "./developer-tokens.js";
import type { TokenType } from "@f0/deception-shared";
import {
  webBugToken,
  customImageToken,
  dnsToken,
  fastRedirectToken,
  qrCodeToken,
  emailToken,
  sensitiveCmdToken,
} from "./network-tokens.js";
import {
  wordDocToken,
  excelDocToken,
  windowsFolderToken,
  sqlInjectionToken,
} from "./document-tokens.js";
import { pdfDocToken, clonedWebsiteToken } from "./pdf-clone-tokens.js";
import { awsKeysToken, azureConfigToken, honeypotToken } from "./cloud-tokens.js";
import { adAccountToken } from "./directory-tokens.js";
import type { TokenTypeDefinition, GenerateContext, TokenArtifactSpec, MatchContext, MatchResult } from "./types.js";

export type {
  TokenTypeDefinition,
  GenerateContext,
  TokenArtifactSpec,
  MatchContext,
  MatchResult,
};

const definitions: TokenTypeDefinition[] = [
  mcpConfig, apiBearer, kubeconfig, auditWatch,
  webBugToken,
  customImageToken,
  dnsToken,
  fastRedirectToken,
  qrCodeToken,
  emailToken,
  sensitiveCmdToken,
  wordDocToken,
  excelDocToken,
  windowsFolderToken,
  sqlInjectionToken,
  pdfDocToken,
  clonedWebsiteToken,
  awsKeysToken,
  azureConfigToken,
  adAccountToken,
  honeypotToken,
];

const registry = new Map<string, TokenTypeDefinition>(
  definitions.map((d) => [d.id, d]),
);

export function listTokenTypes(): TokenTypeDefinition[] {
  return definitions;
}

export function getTokenType(type: TokenType): TokenTypeDefinition | undefined {
  return registry.get(type);
}

export function registerTokenType(definition: TokenTypeDefinition): void {
  if (registry.has(definition.id)) {
    throw new Error(`token type already registered: ${definition.id}`);
  }
  registry.set(definition.id, definition);
  definitions.push(definition);
}

/**
 * Find the token definition whose trigger rules match this event for a given
 * tokenId. Returns the first matching definition. `ctx` is the API's only.
 */
export function matchEventToType(
  event: Parameters<TokenTypeDefinition["matchTrigger"]>[0],
  tokenId: string,
  ctx?: MatchContext,
): TokenTypeDefinition | null {
  for (const def of definitions) {
    if (def.matchTrigger(event, tokenId, ctx).matched) return def;
  }
  return null;
}
