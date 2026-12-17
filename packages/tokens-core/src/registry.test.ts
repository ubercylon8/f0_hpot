import { describe, it, expect } from "vitest";
import { listTokenTypes, getTokenType, matchEventToType } from "./registry.js";
import { tokenTypeSchema, type TriggerEvent } from "@f0/deception-shared";

function httpEvent(overrides: Partial<TriggerEvent> = {}): TriggerEvent {
  return {
    kind: "http",
    tokenHint: "tok123",
    timestamp: new Date().toISOString(),
    sourceIp: "203.0.113.9",
    http: { method: "GET", host: "tok123.tokens.example.com", path: "/" },
    ...overrides,
  };
}

describe("registry", () => {
  // packages/shared is meant to be the single source of truth for token
  // types, but nothing checked that its enum still matched what the
  // registry actually registers. It had already drifted somewhere else:
  // the MCP server hand-wrote its own 14-entry copy and silently lost
  // pdf_doc and cloned_website, so neither could be created through it
  // while every document promised 16. This guards the pair that every
  // other consumer derives from.
  it("tokenTypeSchema matches the registered types exactly", () => {
    const registered = listTokenTypes().map((d) => d.id).sort();
    const declared = [...tokenTypeSchema.options].sort();
    expect(declared).toEqual(registered);
  });

  it("lists v1 network tokens", () => {
    const ids = listTokenTypes().map((d) => d.id);
    expect(ids).toContain("web_bug");
    expect(ids).toContain("dns");
    expect(ids).toContain("fast_redirect");
  });

  it("web_bug matches pixel path fetch", () => {
    const def = getTokenType("web_bug")!;
    const ev = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/pixel.gif" },
    });
    expect(def.matchTrigger(ev, "tok123").matched).toBe(true);
  });

  it("web_bug does not match unrelated path", () => {
    const def = getTokenType("web_bug")!;
    expect(def.matchTrigger(httpEvent(), "tok123").matched).toBe(false);
  });

  it("custom_image matches /image path fetch", () => {
    const def = getTokenType("custom_image")!;
    const ev = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/image" },
    });
    const match = def.matchTrigger(ev, "tok123");
    expect(match.matched).toBe(true);
    if (match.matched) expect(match.severity).toBe("medium");
  });

  it("custom_image and web_bug do not match each other's paths", () => {
    const customImage = getTokenType("custom_image")!;
    const webBug = getTokenType("web_bug")!;
    const pixel = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/pixel.gif" },
    });
    const image = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/image" },
    });
    expect(customImage.matchTrigger(pixel, "tok123").matched).toBe(false);
    expect(webBug.matchTrigger(image, "tok123").matched).toBe(false);
  });

  it("dns token matches dns queries", () => {
    const def = getTokenType("dns")!;
    const ev = httpEvent({
      kind: "dns",
      dns: { queryName: "sub.tok123.tokens.example.com", queryType: "A" },
    });
    expect(matchEventToType(ev, "tok123")?.id).toBe("dns");
  });

  it("fast_redirect requires /r suffix and valid config", () => {
    const def = getTokenType("fast_redirect")!;
    expect(
      def.configSchema.safeParse({ target_url: "not a url" }).success,
    ).toBe(false);
    expect(
      def.configSchema.safeParse({ target_url: "https://corp.example.com/" })
        .success,
    ).toBe(true);
    const ev = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/r" },
    });
    expect(def.matchTrigger(ev, "tok123").matched).toBe(true);
  });

  it("qr_code token matches /qr path with high severity", () => {
    const def = getTokenType("qr_code")!;
    expect(def).toBeDefined();
    const ev = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/qr" },
    });
    const match = def.matchTrigger(ev, "tok123");
    expect(match.matched).toBe(true);
    if (match.matched) expect(match.severity).toBe("high");
  });

  it("sensitive_cmd matches /cmd/* paths and defaults cmd_name", () => {
    const def = getTokenType("sensitive_cmd")!;
    expect(def.configSchema.parse({})).toEqual({ cmd_name: "ifconfig" });
    const ev = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/cmd/ipconfig" },
    });
    const match = def.matchTrigger(ev, "tok123");
    expect(match.matched).toBe(true);
  });

  it("web_bug does not swallow qr or redirect paths of same token id", () => {
    const webBug = getTokenType("web_bug")!;
    const ev = httpEvent({
      http: { method: "GET", host: "tok123.tokens.example.com", path: "/tok123/qr" },
    });
    // web_bug requires the pixel path specifically
    expect(webBug.matchTrigger(ev, "tok123").matched).toBe(false);
    expect(matchEventToType(ev, "tok123")?.id).toBe("qr_code");
  });
});

describe("P3 matcher and config corrections", () => {
  it("sensitive_cmd matches the bare /cmd path it already serves", () => {
    const def = getTokenType("sensitive_cmd")!;
    const ev = (path: string): TriggerEvent => ({
      kind: "http",
      tokenHint: "tok123",
      timestamp: new Date().toISOString(),
      sourceIp: "203.0.113.5",
      http: { method: "GET", path, host: "tokens.example.com", headers: {} },
    });
    // The gateway serves this (default command output), so it must alert.
    expect(def.matchTrigger(ev("/tok123/cmd"), "tok123").matched).toBe(true);
    expect(def.matchTrigger(ev("/tok123/cmd/whoami"), "tok123").matched).toBe(true);
    expect(def.matchTrigger(ev("/tok123/cmdother"), "tok123").matched).toBe(false);
  });

  it("email token honours a configured mail_domain", () => {
    const def = getTokenType("email")!;
    const cfg = def.configSchema.parse({ mail_domain: "mail.example.net" }) as Record<string, unknown>;
    // Previously the empty schema stripped this and the address was always
    // <id>@<baseDomain>.
    expect(cfg["mail_domain"]).toBe("mail.example.net");
    const [artifact] = def.generate({
      tokenId: "tok123",
      baseDomain: "tokens.example.com",
      gatewayOrigin: "https://tokens.example.com",
      config: cfg,
    });
    expect(artifact?.value).toBe("tok123@mail.example.net");
  });

  it("cloned_website no longer advertises the dead strip_assets option", () => {
    const def = getTokenType("cloned_website")!;
    const cfg = def.configSchema.parse({
      target_url: "https://example.com/",
      strip_assets: true,
    }) as Record<string, unknown>;
    expect(cfg["strip_assets"]).toBeUndefined();
  });
});

describe("the file a token plants", () => {
  // What a host or a share is given of a token (a deployment, a decoy
  // file): the file at plantFileIndex among those generate() returns.
  const sample = (def: { generate: (ctx: never) => { file?: { filename: string } }[] }) =>
    def.generate({
      tokenId: "tok123",
      baseDomain: "tokens.example.com",
      gatewayOrigin: "https://tokens.example.com",
      config: {},
    } as never);

  it("every type's plantFileIndex names a file generate() returns", () => {
    for (const def of listTokenTypes()) {
      const files = sample(def).filter((a) => a.file !== undefined);
      if (files.length === 0) {
        expect(def.plantFileIndex, def.id).toBeUndefined();
        continue;
      }
      expect(files[def.plantFileIndex ?? 0], def.id).toBeDefined();
    }
  });

  it("the cloud types plant nothing", () => {
    // Their only file is the operator's readme: the key exists once the
    // operator applies the module and pastes it back, and the API renders
    // the credentials file from its sealed store, never from generate().
    for (const id of ["aws_keys", "azure_config"] as const) {
      const def = getTokenType(id)!;
      expect(def.plantFileIndex, id).toBeUndefined();
      const files = sample(def).filter((a) => a.file !== undefined);
      expect(files.map((f) => f.file?.filename), id).toEqual([`${id === "aws_keys" ? "aws" : "azure"}_decoy_readme.txt`]);
    }
    const word = getTokenType("word_doc")!;
    expect(sample(word).filter((a) => a.file !== undefined)[word.plantFileIndex ?? 0]?.file?.filename).toBe(
      "quarterly_report.docx",
    );
  });
});

describe("the cloud token types", () => {
  const ID = "abcdefghjkmn";
  const ctx = {
    tokenId: ID,
    baseDomain: "tokens.example.com",
    gatewayOrigin: "https://tokens.example.com",
    config: {},
  };
  // A cloud event as the gateway forwards it: the path after its rewrite,
  // the fields it took from the body, the provider's own claims.
  const cloudEvent = (path: string, cloud?: unknown): TriggerEvent =>
    ({
      kind: "http",
      tokenHint: ID,
      timestamp: "2026-12-12T10:00:05.000Z",
      sourceIp: "198.51.100.20",
      http: { method: "POST", host: "tokens.example.com", path },
      ...(cloud === undefined ? {} : { detail: { cloud } }),
    }) as TriggerEvent;
  const awsCloud = {
    provider: "aws",
    body: "read",
    aws: {
      eventName: "GetCallerIdentity",
      eventSource: "sts.amazonaws.com",
      sourceIPAddress: "203.0.113.10",
      eventTime: "2026-12-12T10:00:00Z",
      accessKeyId: ["AKIA", "IOSFODNN7EXAMPLE"].join(""),
    },
  };
  const azureCloud = {
    provider: "azure",
    body: "read",
    azure: {
      appId: "00000000-0000-0000-0000-000000000000",
      ipAddress: "198.51.100.7",
      resultType: "0",
      createdDateTime: "2026-12-12T09:58:00Z",
      firedDateTime: "2026-12-12T10:03:00Z",
    },
  };
  const aws = getTokenType("aws_keys")!;
  const azure = getTokenType("azure_config")!;
  const nothingStated = { sourceIp: null, time: null, keyId: null };

  it("matched gives critical key_used with what the event states", () => {
    expect(aws.matchTrigger(cloudEvent(`/${ID}/aws`, awsCloud), ID, { cloudSecret: "matched" })).toEqual({
      matched: true,
      severity: "critical",
      outcome: "key_used",
      stated: { sourceIp: "203.0.113.10", time: "2026-12-12T10:00:00Z", keyId: awsCloud.aws.accessKeyId },
    });
    expect(azure.matchTrigger(cloudEvent(`/${ID}/azure`, azureCloud), ID, { cloudSecret: "matched" })).toEqual({
      matched: true,
      severity: "critical",
      outcome: "key_used",
      stated: { sourceIp: "198.51.100.7", time: "2026-12-12T09:58:00Z", keyId: azureCloud.azure.appId },
    });

    // A body the gateway could not read, a detail the schema refuses, or the
    // other provider's fields: still key_used, with nothing stated.
    const unreadable = [
      undefined,
      { provider: "aws", body: "too_large" },
      { ...awsCloud, aws: { ...awsCloud.aws, sourceIPAddress: "x".repeat(65) } },
      { ...awsCloud, extra: 1 },
      { ...awsCloud, provider: "azure" },
      azureCloud,
      "not an object",
      null,
    ];
    for (const cloud of unreadable) {
      const m = aws.matchTrigger(cloudEvent(`/${ID}/aws`, cloud), ID, { cloudSecret: "matched" });
      expect(m, JSON.stringify(cloud)).toEqual({
        matched: true,
        severity: "critical",
        outcome: "key_used",
        stated: nothingStated,
      });
    }
    const m = azure.matchTrigger(cloudEvent(`/${ID}/azure`, awsCloud), ID, { cloudSecret: "matched" });
    expect(m).toEqual({ matched: true, severity: "critical", outcome: "key_used", stated: nothingStated });
  });

  it("without a context it is a low probe", () => {
    const probe = { matched: true, severity: "low", outcome: "probe" };
    for (const [def, path, cloud] of [
      [aws, `/${ID}/aws`, awsCloud],
      [azure, `/${ID}/azure`, azureCloud],
    ] as const) {
      expect(def.matchTrigger(cloudEvent(path, cloud), ID)).toEqual(probe);
      for (const cloudSecret of ["wrong", "absent", "not_checked"] as const) {
        expect(def.matchTrigger(cloudEvent(path, cloud), ID, { cloudSecret }), cloudSecret).toEqual(probe);
      }
      expect(def.matchTrigger(cloudEvent(path, cloud), ID, {})).toEqual(probe);
      // Below the cloud path, or with a query, is the same path.
      expect(def.matchTrigger(cloudEvent(`${path}/more`), ID)).toEqual(probe);
      expect(def.matchTrigger(cloudEvent(`${path}?x=1`), ID)).toEqual(probe);
    }

    // Anything else is not this token's.
    for (const path of [`/${ID}/awsx`, `/${ID}/azure`, `/${ID}`, `/other/aws`, "/aws", `/x/${ID}/aws`]) {
      expect(aws.matchTrigger(cloudEvent(path), ID, { cloudSecret: "matched" }).matched, path).toBe(false);
    }
    for (const path of [`/${ID}/azurex`, `/${ID}/aws`, `/${ID}`]) {
      expect(azure.matchTrigger(cloudEvent(path), ID, { cloudSecret: "matched" }).matched, path).toBe(false);
    }
    expect(aws.matchTrigger(cloudEvent(`/${ID}/aws`), "zz2345", { cloudSecret: "matched" }).matched).toBe(false);
    // The gateway, which gives no context, sees only probes.
    expect(matchEventToType(cloudEvent(`/${ID}/aws`, awsCloud), ID)?.id).toBe("aws_keys");
  });

  it("generate is deterministic and holds no secret", () => {
    for (const [def, provider] of [
      [aws, "aws"],
      [azure, "azure"],
    ] as const) {
      const first = def.generate(ctx);
      expect(def.generate(ctx)).toEqual(first);
      expect(first).toHaveLength(2);
      expect(first[0]).toEqual({ kind: "url", label: "Ingest endpoint", value: `https://tokens.example.com/${ID}/${provider}` });
      const readme = first[1]!;
      expect(readme.kind).toBe("file_download");
      expect(readme.value).toBe(`/api/v1/tokens/${ID}/files/0`);
      const text = Buffer.from(readme.file!.bodyBase64, "base64").toString("utf8");
      // It describes the two steps, and names the address without a secret.
      expect(text).toMatch(/^1\. /m);
      expect(text).toMatch(/^2\. /m);
      expect(text).toContain("terraform apply");
      expect(text).toContain(`https://tokens.example.com/${ID}/${provider}`);
      expect(text).not.toContain(`/${ID}/${provider}/`);
      // It says what is needed and what is, and is not, reported.
      const claims =
        provider === "aws"
          ? [/read-only or\s+not/, /us-east-1/, /GetSessionToken/, /any other region/, /data events/, /provider 5\.27/, /aws partition/]
          : [/P1 or P2/, /Security\s+Administrator/, /every\s+service principal sign-in of the tenant/, /billed per GB/, /three\s+days/, /Reader/, /one incident per sign-in/];
      // Deleting the token leaves the cloud side in place: the readme says to destroy it.
      claims.push(/terraform destroy/, /answers as unknown/);
      for (const claim of claims) expect(text, `${provider} ${claim}`).toMatch(claim);
      // No key material of any shape: no key id, no secret, no credentials file.
      const bodiless = first.map((a) => (a.file ? { ...a, file: { ...a.file, bodyBase64: "" } } : a));
      const all = JSON.stringify(bodiless) + text;
      expect(all).not.toMatch(/AKIA[A-Z2-7]{16}/);
      expect(all).not.toMatch(/[A-Za-z0-9/+]{40}/);
      expect(all).not.toMatch(/aws_secret_access_key|AZURE_CLIENT_SECRET|client_secret\s*=/);
      expect(all).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/);
    }
  });
});

it.each([
  ["excel_doc", "pixel.gif"],
  ["sensitive_cmd", "cmd/whoami"],
  ["cloned_website", "site"],
  ["cloned_website", "pixel.gif"],
] as const)("%s recognizes the advertised %s request", (type, path) => {
  const definition = getTokenType(type)!;
  const match = (suffix: string) => definition.matchTrigger(httpEvent({
    http: { method: "GET", host: "tokens.example.com", path: `/tok123/${suffix}` },
  }), "tok123");
  expect(match(path)).toMatchObject({ matched: true, severity: "high" });
  expect(match("unrelated")).toMatchObject({ matched: false });
});
