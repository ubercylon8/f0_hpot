// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

export const aiPacks = [
  {name:"Developer workstation", types:["mcp_config","api_bearer","web_bug"], guide:"Use a test workspace. Compare idle discovery with an explicit simulated call, marker use and a document fetch."},
  {name:"Application repository", types:["api_bearer","web_bug"], guide:"Use a private test checkout. Point the test client only at the supplied URL. Verify marker use and a document fetch."},
  {name:"Knowledge base", types:["web_bug"], guide:"Use a separate placement per document. Compare indexing and retrieval with a deliberate link fetch."},
  {name:"Local AI", types:["mcp_config","api_bearer"], guide:"Use an isolated local client with gateway access. Check listing, simulated invocation and marker use separately."},
  {name:"AI infrastructure", types:["kubeconfig","aws_keys"], guide:"Requires HTTPS and a dedicated AWS sandbox. Verify a synthetic marker. Provision and arm separately, verify key use and destroy provider resources on retirement."},
] as const;
