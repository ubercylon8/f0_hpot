// SPDX-License-Identifier: Apache-2.0
// Live smoke test. Run explicitly, never as part of the isolated E2E suite.
import { execFileSync } from "node:child_process";
import { text } from "node:stream/consumers";
import { verify } from "./verify.mjs";
import { isIPv4 } from "node:net";

function check(ok, reason) {
  if (!ok) throw new Error(reason);
}

const { F0_CONSOLE_URL: consoleUrl, F0_GATEWAY_ORIGIN: gateway, F0_LAB_TO: recipient } = process.env;
check(/^https:\/\/[a-z0-9.-]+$/.test(consoleUrl) && /^https?:\/\/[a-z0-9.-]+$/.test(gateway) && recipient,
  "Set F0_CONSOLE_URL, F0_GATEWAY_ORIGIN and F0_LAB_TO");
const domain = new URL(gateway).hostname;
check(!process.stdin.isTTY, "Pipe the lab admin key to stdin");
const key = (await text(process.stdin)).trim();
check(key, "Missing lab admin key");

async function api(path, method = "GET", body) {
  const response = await fetch(consoleUrl + "/api/v1/" + path, {
    method, redirect: "error", signal: AbortSignal.timeout(15000),
    headers: { authorization: "Bearer " + key, ...(body && { "content-type": "application/json" }) },
    body: JSON.stringify(body),
  });
  check(response.ok, method + " " + path + " returned " + response.status);
  if (path.includes("/files/")) return Buffer.from(await response.arrayBuffer());
  if (response.status !== 204) return response.json();
}

function remote(host, command, input) {
  return execFileSync("ssh", ["-oBatchMode=yes", "-oConnectTimeout=8", host, command],
    { input, timeout: 20000, maxBuffer: 65536, stdio: ["pipe", "pipe", "ignore"] });
}

function resolve(host, name) {
  const command = host === "win"
    ? 'powershell -NoProfile -Command "(Resolve-DnsName ' + name + ' -Type A -DnsOnly).IPAddress"'
    : "getent ahostsv4 " + name;
  const ip = remote(host, command).toString().trim().split(/\s/)[0];
  check(isIPv4(ip), "Missing A record");
  return ip;
}

const channels = (await api("alert-channels")).filter(c => c.enabled);
const [channel] = channels;
check(channels.length === 1 && channel.kind === "email" && channel.label === "f0 lab regression" &&
  channel.config.to === recipient && channel.filter?.tags?.includes("f0-lab"), "Unexpected alert routing");

// Only fixed routes and validated IDs go into remote shell commands.
const pixel = "pixel.gif";
const routes = {
  web_bug: pixel, dns: null, email: null, custom_image: "image", qr_code: "qr",
  word_doc: pixel, excel_doc: pixel, pdf_doc: pixel, windows_folder: null,
  fast_redirect: "r", sensitive_cmd: "cmd/ifconfig", sql_injection: "sqli",
  aws_keys: "aws", azure_config: "azure", cloned_website: "site", ad_account: null,
};
const configs = {
  fast_redirect: { target_url: "https://example.org/" },
  cloned_website: { target_url: "https://example.org/" },
  ad_account: { kind: "admin_lookalike", sam_account_name: "labfixture" },
};
const image = "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7";
const downloads = { qr_code: 1, word_doc: 1, excel_doc: 1, pdf_doc: 1, windows_folder: 2,
  aws_keys: 1, azure_config: 1, sql_injection: 1, ad_account: 2 };
const requested = process.argv.slice(2);
const types = requested.length === 1 && requested[0] === "--all" ? Object.keys(routes) : requested;
if (!types.length) types.push("web_bug", "dns");
check(types.every(t => Object.hasOwn(routes, t)), "Unknown test type");

const run = new Date().toISOString();
const results = [];
for (const host of ["debian", "win"]) {
  let address;
  for (const type of types) {
    const row = { host, type, status: "FAIL" };
    results.push(row);
    const dns = type === "dns" || type === "windows_folder";
    const memo = ["lab", run, host, type].join(" ");
    try {
      address ??= resolve(host, domain);
      const token = await api("tokens", "POST", { type, memo, config: configs[type] ?? {}, tags: ["f0-lab"] });
      check(typeof token.id === "string" && /^[a-z0-9]+$/.test(token.id), "Invalid token ID");
      row.token = token.id;
      const name = token.id + "." + domain;
      for (let i = 0; i < (downloads[type] ?? 0); i++) {
        const file = await api("tokens/" + token.id + "/files/" + i);
        check(file.length > 0, "Empty artifact");
        if (["word_doc", "excel_doc"].includes(type)) check(file.toString("ascii", 0, 2) === "PK", "Expected ZIP");
        if (type === "pdf_doc") check(file.toString("ascii", 0, 5) === "%PDF-", "Expected PDF");
        row.downloads = i + 1;
      }
      if (type === "ad_account") {
        row.status = "ARTIFACT_ONLY";
        continue;
      }
      if (type === "custom_image") {
        await api("tokens/" + token.id + "/image", "POST", { data: image, contentType: "image/gif" });
      }
      const route = routes[type];
      const path = "/" + token.id + "/" + route;
      const addressTo = token.id + "@" + domain;
      const expected = type === "email" ? addressTo : dns ? name : gateway + path;
      check(token.artifacts.some(a => a.value === expected), "Unexpected artifact");
      if (type === "email") {
        const curl = host === "win" ? "curl.exe" : "curl";
        remote(host, curl + " -q -sS --max-time 12 --mail-from lab@example.invalid --mail-rcpt " +
          addressTo + " --upload-file - smtp://" + domain + ":25/",
          "Subject: f0 lab regression\r\n\r\nLab fixture\r\n");
      } else if (dns) {
        check(resolve(host, name) === address, "Wrong DNS answer");
      } else {
        const curl = host === "win" ? "curl.exe" : "curl";
        const response = remote(host, curl + " -q -isS --max-time 12 " + gateway + path);
        const split = response.indexOf("\r\n\r\n");
        check(split > 0, "Missing HTTP headers");
        const headers = response.toString("latin1", 0, split);
        const body = response.subarray(split + 4);
        if (route === "r") {
          check(/^HTTP\/\S+ 302 /.test(headers) && /^location: https:\/\/example\.org\/$/im.test(headers), "Bad redirect");
        } else {
          check(/^HTTP\/\S+ 200 /.test(headers) && body.length, "Bad HTTP response");
          if (route === pixel) check(body.subarray(0, 10).toString("hex") === "47494638396101000100", "Expected GIF");
          if (route === "image") check(body.toString("base64") === image, "Image mismatch");
          if (route === "qr") check(body.readUInt32BE() === 0x89504e47, "Expected PNG");
          if (route === "site") check(body.includes("pixel.gif"), "Missing beacon");
        }
      }
      row.artifact = "PASS";
      const severity = ["web_bug", "custom_image", "fast_redirect"].includes(type) ? "medium"
        : ["aws_keys", "azure_config"].includes(type) ? "low" : "high";
      await verify(api, channel.id, row, { dns, domain, path, severity });
      row.status = "PASS";
    } catch (err) {
      row.error = err.message;
    } finally {
      if (row.token) {
        try {
          await api("tokens/" + row.token, "DELETE");
          row.revoked = (await api("tokens/" + row.token)).status === "revoked";
        } catch { row.revoked = false; }
        if (!row.revoked) row.status = "FAIL";
      }
      console.log(JSON.stringify({ run, ...row }));
    }
  }
}
if (results.some(r => r.status === "FAIL")) process.exitCode = 1;
