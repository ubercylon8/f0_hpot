// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0
import { z } from "zod";
import { permissionSchema } from "@f0/deception-shared";

// Keep the original document for Swagger and export. Only consume the fields
// used by the console index and sample generator here.
const operation = z.object({
  operationId: z.string(), tags: z.array(z.string()), summary: z.string(),
  description: z.string().optional(), requestBody: z.unknown().optional(),
  parameters: z.array(z.object({ name: z.string(), in: z.string() })).optional(),
  "x-f0-permission": permissionSchema.nullable(), "x-f0-scopes": z.array(z.string()),
});
const paths = z.record(z.string().regex(/^\/api\/v1\/[\w./{}-]+$/),
  z.record(z.string().regex(/^(get|post|delete|patch|put)$/), operation));

export function operations(document: unknown) {
  const { paths: routes } = z.object({ paths }).parse(document);
  return Object.entries(routes).flatMap(([path, methods]) => Object.entries(methods).map(([method, op]) => ({
    ...op, path, method: method.toUpperCase(), area: op.tags[0] ?? "Other",
    permission: op["x-f0-permission"], scopes: op["x-f0-scopes"],
  })));
}
export type Operation = ReturnType<typeof operations>[number];

export function search(ops: Operation[], query: string) {
  const words = query.trim().toLowerCase().split(/\s+/);
  return ops.filter(op => {
    const text = [op.method, op.path, op.area, op.operationId, op.summary, op.description, op.permission, ...op.scopes].join(" ").toLowerCase();
    return words.every(word => text.includes(word));
  });
}

export function collection(ops: Operation[], origin: string) {
  // Exclude gateway, agent, browser login and callback operations. Never put
  // an integration bearer on a route that cannot use it.
  const requests = ops.filter(op => op.permission);
  return {
    info: { name: "f0_hpot API v1", schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
    variable: [{ key: "baseUrl", value: origin }, { key: "apiKey", value: "" }],
    auth: { type: "bearer", bearer: [{ key: "token", value: "{{apiKey}}", type: "string" }] },
    item: [...new Set(requests.map(op => op.area))].map(name => ({
      name, item: requests.filter(op => op.area === name).map(op => {
        const path = op.path.replace(/\{(\w+)\}/g, ":$1");
        const params = op.parameters ?? [];
        return {
          name: op.summary,
          request: {
            method: op.method,
            description: [op.operationId, op.permission, op.description, op.requestBody && "Replace {} with JSON matching the request schema."].filter(Boolean).join("\n\n"),
            url: {
              raw: "{{baseUrl}}" + path, host: ["{{baseUrl}}"], path: path.slice(1).split("/"),
              variable: params.filter(p => p.in === "path").map(p => ({ key: p.name, value: "" })),
              query: params.filter(p => p.in === "query").map(p => ({ key: p.name, value: "", disabled: true })),
            },
            ...(op.requestBody ? { body: { mode: "raw", raw: "{}", options: { raw: { language: "json" } } },
              header: [{ key: "Content-Type", value: "application/json" }] } : {}),
          },
        };
      }),
    })),
  };
}

export const languages = ["cURL", "Python", "PowerShell", "JavaScript"] as const;
export function example(op: Operation, language: typeof languages[number]) {
  if (!op.permission) return "";
  const { method, path, requestBody: body } = op;
  const pdf = path.endsWith(".pdf");
  const url = "$F0_BASE_URL" + path;
  switch (language) {
    case "cURL":
      return `curl --fail-with-body --silent --show-error --globoff -X ${method} "${url}" \\\n  -H "Authorization: Bearer $F0_API_KEY"${body ? " \\\n  -H 'Content-Type: application/json' --data-binary @request.json" : ""}${pdf ? " -o executive.pdf" : ""}`;
    case "Python":
      return `import os, urllib.request
from pathlib import Path

req = urllib.request.Request(
    os.environ["F0_BASE_URL"] + "${path}",
    method="${method}",${body ? '\n    data=Path("request.json").read_bytes(),' : ""}
    headers={"Authorization": "Bearer " + os.environ["F0_API_KEY"]${body ? ', "Content-Type": "application/json"' : ""}},
)
with urllib.request.urlopen(req, timeout=30) as response:
    ${pdf ? 'Path("executive.pdf").write_bytes(response.read())' : 'print(response.read().decode())'}`;
    case "PowerShell":
      return `$headers = @{ Authorization = "Bearer $env:F0_API_KEY" }
Invoke-RestMethod -Method ${method} -Uri "$env:F0_BASE_URL${path}" -Headers $headers${body ? ' -ContentType "application/json" -InFile request.json' : ""}${pdf ? " -OutFile executive.pdf" : ""}`;
    case "JavaScript":
      return `${body || pdf ? 'import { ' + (pdf ? 'writeFile' : 'readFile') + ' } from "node:fs/promises";\n' : ""}const res = await fetch(process.env.F0_BASE_URL + "${path}", {
  method: "${method}",
  headers: { Authorization: "Bearer " + process.env.F0_API_KEY${body ? ', "Content-Type": "application/json"' : ""} },${body ? '\n  body: await readFile("request.json"),' : ""}
});
if (!res.ok) throw new Error(String(res.status));
${pdf ? 'await writeFile("executive.pdf", new Uint8Array(await res.arrayBuffer()));' : 'console.log(await res.text());'}`;
  }
}
