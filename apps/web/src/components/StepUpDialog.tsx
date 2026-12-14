// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useCallback, useEffect, useId, useRef, useState, type JSX } from "react";
import { oidcStepUpUrl } from "@/api";
import { useAuthConfig, navigateToProvider } from "@/lib/auth-config";
import { InertText } from "@/lib/inert-text";
import { useSession } from "@/lib/session";
import { Button } from "./ui/button.js";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "./ui/dialog.js";
import { Input } from "./ui/input.js";
import { stepUpQuestion, type StepUpAction } from "../lib/step-up.js";

/**
 * The dialog that asks for the session's access key before `action` (a
 * reveal, creating a key, allowing a re-enrollment; lib/step-up.ts,
 * withStepUp), naming it. `ask` opens it and answers the key typed
 * when "Confirm" is pressed, or null when it is cancelled or closed; called
 * again with a `failure` (the API's words for a key it refused), it shows
 * them. Render `dialog` anywhere in the page that uses `ask`.
 *
 * The key lives in this hook's state only while the dialog is open: never
 * storage, the URL, the title, a toast or a log. The field is emptied as
 * the dialog closes, whatever the outcome, and the key goes only to
 * `ask`'s caller, which sends it once.
 */
export function useStepUp(action: StepUpAction): { ask: (failure?: string) => Promise<string | null>; dialog: JSX.Element } {
  const provider = useSession().me?.kind === "user";
  const { config } = useAuthConfig();
  const [open, setOpen] = useState(false);
  const [key, setKey] = useState("");
  const [failure, setFailure] = useState<string | null>(null);
  const pending = useRef<((key: string | null) => void) | null>(null);
  const failureId = useId();

  const settle = useCallback((answer: string | null) => {
    const resolve = pending.current;
    pending.current = null;
    setKey("");
    setFailure(null);
    setOpen(false);
    resolve?.(answer);
  }, []);

  const ask = useCallback(
    (reason?: string) =>
      new Promise<string | null>((resolve) => {
        // A question still open is answered as cancelled: one at a time.
        pending.current?.(null);
        pending.current = resolve;
        setKey("");
        setFailure(reason ?? null);
        setOpen(true);
      }),
    [],
  );

  // A page that goes away mid-question cancels it, so no reveal waits for ever.
  useEffect(
    () => () => {
      pending.current?.(null);
      pending.current = null;
    },
    [],
  );

  const typed = key.trim();
  const dialog = (
    <Dialog open={open} onOpenChange={(next) => !next && settle(null)}>
      <DialogContent className="max-w-md" data-testid="step-up-dialog">
        <form
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            // The dialog is a portal: React still bubbles its submit to a
            // form around the component that opened it (the create-key dialog).
            e.stopPropagation();
            if (provider) {
              // Leave the promise pending. The user repeats the action after returning.
              navigateToProvider(oidcStepUpUrl(window.location.pathname + window.location.search));
            } else if (typed !== "") settle(typed);
          }}
        >
          <DialogHeader>
            <DialogTitle>{provider ? "Confirm your sign-in" : "Confirm your access key"}</DialogTitle>
            <DialogDescription>
              {provider ? <>
                {stepUpQuestion(action, "user")} You will confirm with{" "}
                <InertText value={config?.oidc.providerName ?? "your identity provider"} className="break-all" />
                {" "}and come back to this page.
              </> : stepUpQuestion(action)}
            </DialogDescription>
          </DialogHeader>
          {!provider && <Input
            type="password"
            autoComplete="off"
            autoFocus
            placeholder="access key"
            aria-label="access key"
            aria-invalid={failure !== null}
            aria-describedby={failure !== null ? failureId : undefined}
            value={key}
            onChange={(e) => setKey(e.target.value)}
          />}
          {failure !== null && (
            <p id={failureId} role="alert" className="text-sm text-danger">
              {failure}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => settle(null)}>
              Cancel
            </Button>
            <Button type="submit" data-testid={provider ? "step-up-provider" : undefined} disabled={!provider && typed === ""}>
              Confirm
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
  return { ask, dialog };
}
