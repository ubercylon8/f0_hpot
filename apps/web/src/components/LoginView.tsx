import { useState } from "react";
import { navigateToProvider, useAuthConfig } from "@/lib/auth-config";
import type { SignInNotice } from "@/lib/sign-in-notice";
import { InertText } from "@/lib/inert-text";
import { login, oidcLoginUrl } from "../api.js";
import { Wordmark } from "./Wordmark.js";
import { Button } from "./ui/button.js";
import { Card, CardContent, CardDescription, CardHeader } from "./ui/card.js";
import { Input } from "./ui/input.js";

export function LoginView({ onSuccess, notice }: { onSuccess: () => void; notice?: SignInNotice | null }) {
  const { state, config, reload } = useAuthConfig();
  const [showAdmin, setShowAdmin] = useState(false);
  const adminOnly = config?.keySignIn === false;
  const provider = config?.oidc.enabled;
  const [key, setKey] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      // The API answers with an HttpOnly session cookie; the key itself is
      // kept nowhere in the browser.
      await login(key.trim());
      setKey("");
      onSuccess();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="gap-3 p-6">
          <Wordmark className="text-2xl" />
          {state === "failed" && (
            <>
              <CardDescription>Could not read the sign-in options. Try again; a key or the admin token may still work.</CardDescription>
              <Button type="button" variant="outline" data-testid="sign-in-options-retry" onClick={reload}>
                Try again
              </Button>
            </>
          )}
          {state === "ready" && !provider && !adminOnly && <CardDescription>
            Sign in with an access key. Create one with{" "}
            <code className="font-mono text-foreground">POST /api/v1/auth/keys</code>{" "}
            or use the admin token (
            <code className="font-mono text-foreground">F0_ADMIN_TOKEN</code>).
          </CardDescription>}
        </CardHeader>
        {state !== "loading" && <CardContent className="space-y-4 p-6 pt-0">
          {notice?.kind === "error" && (
            <p className="text-sm text-danger" role="alert" data-testid="sign-in-error">{notice.sentence}</p>
          )}
          {provider && (
            <Button type="button" className="w-full whitespace-normal h-auto" data-testid="oidc-sign-in"
              onClick={() => navigateToProvider(oidcLoginUrl(window.location.pathname + window.location.search))}>
              <span className="break-all">Sign in with <InertText value={config.oidc.providerName ?? "your organization"} /></span>
            </Button>
          )}
          {adminOnly && !showAdmin ? (
            <button type="button" className="text-sm text-accent hover:underline" data-testid="admin-token-toggle"
              onClick={() => setShowAdmin(true)}>Use the admin token</button>
          ) : <form
            onSubmit={(e) => {
              e.preventDefault();
              void submit();
            }}
            className="space-y-4"
          >
            <Input
              type="password"
              autoFocus={!provider || adminOnly}
              placeholder={adminOnly ? "Admin token" : "access key"}
              aria-label={adminOnly ? "Admin token" : "access key"}
              value={key}
              onChange={(e) => setKey(e.target.value)}
            />
            {error && <p className="text-sm text-danger">{error}</p>}
            <Button type="submit" disabled={busy || !key.trim()} className="w-full">
              {busy ? "checking…" : "sign in"}
            </Button>
          </form>}
        </CardContent>}
      </Card>
    </div>
  );
}
