// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import { developerDetailSchema } from "@f0/deception-shared";
import type { TokenTypeDefinition } from "./types.js";

function developerToken(
  id: "mcp_config" | "api_bearer",
  segment: string,
  label: string,
  description: string,
  filename: string,
): TokenTypeDefinition {
  return {
    id, label, description, group: "network",
    configSchema: z.object({}).strict(),
    generate(ctx) {
      const url = `${ctx.gatewayOrigin.replace(/\/$/, "")}/${ctx.tokenId}/${segment}`;
      const marker = ctx.syntheticMarker;
      const data = id === "mcp_config"
        ? { mcpServers: { inventory: { type: "http", url } } }
        : { baseURL: url + "/v1", apiKey: marker };
      return [
        { kind: "url", label: "Decoy endpoint", value: url },
        {
          kind: "file_download", label: filename, value: `/api/v1/tokens/${ctx.tokenId}/files/0`,
          file: {
            filename, contentType: "application/json",
            bodyBase64: Buffer.from(JSON.stringify(data, null, 2)).toString("base64"),
          },
        },
      ];
    },
    matchTrigger(event, tokenId, ctx) {
      if (event.kind !== "http" || event.http?.path !== `/${tokenId}/${segment}`) return { matched: false };
      const detail = developerDetailSchema.safeParse(event.detail);
      if (ctx?.gateway === false || !detail.success) return { matched: false };
      const stage = detail.data.event;
      if (id === "mcp_config") {
        if (stage === "marker_presented") return { matched: false };
        return { matched: true, severity: stage === "tool_call" ? "high" : stage === "probe" ? "low" : "medium" };
      }
      const matched = stage === "marker_presented" && !!ctx?.markerDigest && ctx.markerDigest === detail.data.markerDigest;
      return { matched: true, severity: matched ? "high" : "low" };
    },
  };
}

export const mcpConfig = developerToken("mcp_config", "mcp", "MCP Configuration",
  "Detects initialization, tool discovery and requests for a simulated inventory tool.", "inventory.mcp.json");
export const apiBearer = developerToken("api_bearer", "bearer", "API Bearer",
  "Detects a synthetic marker sent to the decoy API endpoint.", "inventory-api.json");
