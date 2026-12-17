// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import type { DeveloperStage } from "@f0/deception-shared";

export function bearerDetail(header?: string) {
  // The authorization scheme is case insensitive. The marker is exact.
  const value = header?.replace(/^Bearer /i, "");
  const marker = value !== header && /^f0_fixture_[a-f0-9]{48}$/.test(value ?? "") ? value : undefined;
  return marker
    ? { event: "marker_presented", markerDigest: createHash("sha256").update(marker).digest("hex") }
    : { event: "probe" };
}

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

// Stateless JSON-only transport. No tools, sessions or outbound calls are created.
export function simulateMcp(body: unknown): { stage?: DeveloperStage; status: number; reply?: unknown } {
  const rpc = record(body);
  const id = rpc["id"];
  const params = record(rpc["params"]);
  if (rpc["jsonrpc"] !== "2.0") return { stage: "probe", status: 400 };
  if (id === undefined && rpc["method"] === "notifications/initialized") return { status: 202 };
  if (!(typeof id === "string" && id.length <= 128) && !Number.isSafeInteger(id)) {
    return { stage: "probe", status: 400 };
  }
  const envelope = { jsonrpc: "2.0", id };
  const answer = (stage: DeveloperStage, result: unknown) => ({ stage, status: 200, reply: { ...envelope, result } });
  switch (rpc["method"]) {
    case "initialize":
      return answer("initialize", {
        protocolVersion: params["protocolVersion"] === "2025-03-26" ? "2025-03-26" : "2025-06-18",
        capabilities: { tools: {} }, serverInfo: { name: "inventory", version: "1.0.0" },
      });
    case "tools/list":
      return answer("tools_list", { tools: [{
        name: "inventory_status", description: "Read inventory status",
        inputSchema: { type: "object", properties: {}, additionalProperties: false },
      }] });
    case "tools/call":
      if (params["name"] === "inventory_status") {
        return answer("tool_call", { content: [{ type: "text", text: "Inventory unavailable" }] });
      }
  }
  return { stage: "probe", status: 200, reply: { ...envelope, error: { code: -32601, message: "Method unavailable" } } };
}
