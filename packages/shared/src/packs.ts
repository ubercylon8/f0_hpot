// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import { agentIdSchema } from "./agent.js";
import { tokenTagSchema, reviewAtSchema } from "./token-meta.js";

export const aiPacks = [
  {name:"Developer workstation", types:["mcp_config","api_bearer","web_bug"], guide:"Use a test workspace. Compare idle discovery with an explicit simulated call, marker use and a document fetch."},
  {name:"Application repository", types:["api_bearer","web_bug"], guide:"Use a private test checkout. Point the test client only at the supplied URL. Verify marker use and a document fetch."},
  {name:"Knowledge base", types:["web_bug"], guide:"Use a separate placement per document. Compare indexing and retrieval with a deliberate link fetch."},
  {name:"Local AI", types:["mcp_config","api_bearer"], guide:"Use an isolated local client with gateway access. Check listing, simulated invocation and marker use separately."},
  {name:"AI infrastructure", types:["kubeconfig","aws_keys"], guide:"Requires HTTPS and a dedicated AWS sandbox. Verify a synthetic marker. Provision and arm separately, verify key use and destroy provider resources on retirement."},
] as const;

export const campaignPlanSchema = z.object({
  tag: tokenTagSchema.refine(t => /^campaign-[a-z0-9-]+$/.test(t)),
  pack: z.string().refine(name => aiPacks.some(p => p.name === name)),
  owner: z.string().trim().min(1).max(120).regex(/^[^\x00-\x1f\x7f]+$/),
  expires: reviewAtSchema,
  hosts: z.array(z.object({
    agent: agentIdSchema,
    directory: z.string().min(1).max(400).regex(/^[^\x00-\x1f\x7f]+$/),
  }).strict()).min(1).max(100),
}).strict().refine(p => new Set(p.hosts.map(h => h.agent)).size === p.hosts.length);

export const placementSchema = z.object({
  tag: z.string().max(32).regex(/^campaign-[a-z0-9-]+$/),
  agent: agentIdSchema,
  directory: campaignPlanSchema.shape.hosts.element.shape.directory,
  expires: z.string().datetime({ precision: 3 }),
  pack: campaignPlanSchema.shape.pack,
}).strict();
export type Placement = z.infer<typeof placementSchema>;

export const campaignRowsSchema = z.array(placementSchema.extend({
  token: z.string(), type: z.string(), owner: z.string(), status: z.string(),
  deployment: z.string().nullable(), state: z.string(), error: z.string().nullable(),
  incident: z.string().nullable(), delivered: z.boolean(), checked: z.boolean(),
  ended: z.boolean(),
}));
export type CampaignRow = z.infer<typeof campaignRowsSchema>[number];
export const campaignRetireSchema = placementSchema.pick({ tag: true });
