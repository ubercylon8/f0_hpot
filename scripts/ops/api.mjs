// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

export function consoleClient() {
  const origin = new URL(process.env.F0_API_BASE_URL);
  const key = process.env.F0_API_TOKEN;
  if (!key || origin.username || origin.password || origin.href !== origin.origin + "/" ||
      !(origin.protocol === "https:" || (origin.protocol === "http:" && origin.hostname === "127.0.0.1"))) throw Error("console settings");
  return async (path, body, method = body ? "POST" : "GET") => {
    const res = await fetch(origin.origin + "/api/v1/" + path, {
      method, redirect: "error", signal: AbortSignal.timeout(15000),
      headers: { authorization: "Bearer " + key, ...(body ? {"content-type":"application/json"} : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) throw Error("console HTTP " + res.status);
    return res.status === 204 ? null : res.json();
  };
}
