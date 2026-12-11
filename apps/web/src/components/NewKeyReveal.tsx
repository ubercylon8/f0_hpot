/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createContext, useCallback, useContext, useState, type ReactNode } from "react";
import { Copy } from "lucide-react";
import { login, type CreatedAuthKey } from "../api.js";
import { localDateTime } from "@/lib/time";
import { InertText } from "@/lib/inert-text";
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

/** How signing the console in with a first key went; null when no sign-in was needed. */
type SignIn = null | { state: "pending" } | { state: "done" } | { state: "failed"; message: string };

export interface RevealOptions {
  /** Sign the console in with the key (the first key, which ends open mode). */
  signIn: boolean;
  /** Where focus goes when the dialog closes, if that element is still on the page. */
  returnFocus?: () => HTMLElement | null;
}

type Revealed = { created: CreatedAuthKey; signIn: SignIn; returnFocus?: () => HTMLElement | null };
type Reveal = (created: CreatedAuthKey, opts: RevealOptions) => void;

const RevealContext = createContext<Reveal | null>(null);
const KEY_FIELD_ID = "new-access-key";

/**
 * Shows a newly created access key until the operator dismisses it. It sits
 * above the app's session gate: creating the first key ends open mode, and
 * the console may be signed out (any request then answers 401) before the
 * sign-in with that key completes. The key must stay on screen through
 * that. It lives in this component's state only (never storage, the URL or
 * the title) and is dropped when the dialog closes.
 *
 * `onSignedIn` re-reads who is signed in once a first key has opened a
 * session.
 */
export function NewKeyRevealProvider({
  onSignedIn,
  children,
}: {
  onSignedIn: () => void;
  children: ReactNode;
}) {
  const [shown, setShown] = useState<Revealed | null>(null);
  const [copy, setCopy] = useState<"idle" | "copied" | "selected">("idle");

  const reveal = useCallback<Reveal>(
    (created, { signIn, returnFocus }) => {
      setCopy("idle");
      setShown({ created, signIn: signIn ? { state: "pending" } : null, returnFocus });
      if (!signIn) return;
      // Only for the dialog still showing this key.
      const update = (s: SignIn) =>
        setShown((cur) => (cur && cur.created.id === created.id ? { ...cur, signIn: s } : cur));
      login(created.key).then(
        () => {
          update({ state: "done" });
          onSignedIn();
        },
        (err: unknown) => update({ state: "failed", message: err instanceof Error ? err.message : String(err) }),
      );
    },
    [onSignedIn],
  );

  function close() {
    setShown(null);
    setCopy("idle");
  }

  async function copyKey(key: string) {
    try {
      await navigator.clipboard.writeText(key);
      setCopy("copied");
    } catch {
      // No clipboard (insecure origin, permission refused): select the key
      // so the operator can copy it by hand.
      const field = document.getElementById(KEY_FIELD_ID);
      if (field instanceof HTMLInputElement) {
        field.focus();
        field.select();
      }
      setCopy("selected");
    }
  }

  const k = shown?.created;
  const signIn = shown?.signIn ?? null;
  const returnFocus = shown?.returnFocus;
  return (
    <RevealContext.Provider value={reveal}>
      {children}
      <Dialog open={shown !== null} onOpenChange={(open) => !open && close()}>
        {k && (
          <DialogContent
            className="max-w-xl"
            // Dismissed on purpose only: a stray click or Esc must not lose the key.
            onPointerDownOutside={(e) => e.preventDefault()}
            onInteractOutside={(e) => e.preventDefault()}
            onEscapeKeyDown={(e) => e.preventDefault()}
            // Back to the control that led here; the page may have changed
            // under the dialog (a first key signs the console in or out).
            onCloseAutoFocus={(e) => {
              const target = returnFocus?.();
              if (target?.isConnected) {
                e.preventDefault();
                target.focus();
              }
            }}
          >
            <DialogHeader>
              <DialogTitle>Copy your new access key</DialogTitle>
              <DialogDescription>
                Key{" "}
                <strong className="text-foreground">
                  <InertText value={k.label} />
                </strong> ({k.role},{" "}
                {k.expiresAt ? `expires ${localDateTime(k.expiresAt)}` : "no expiry"}). It will never be
                shown again: copy it now and keep it somewhere safe.
              </DialogDescription>
            </DialogHeader>
            <div className="flex items-center gap-2">
              <Input
                id={KEY_FIELD_ID}
                readOnly
                aria-label="new access key"
                value={k.key}
                spellCheck={false}
                autoComplete="off"
                className="font-mono text-xs text-accent"
                onFocus={(e) => e.currentTarget.select()}
              />
              <Button variant="outline" size="sm" aria-label="copy new access key" onClick={() => void copyKey(k.key)}>
                <Copy className="h-3.5 w-3.5" />
                {copy === "copied" ? "copied" : "copy"}
              </Button>
            </div>
            {copy === "selected" && (
              <p className="text-xs text-warning">
                The clipboard is not available here. The key is selected: copy it with Ctrl+C (⌘C on a Mac).
              </p>
            )}
            {signIn?.state === "pending" && (
              <p className="text-xs text-muted">Signing in with the new key…</p>
            )}
            {signIn?.state === "done" && (
              <p className="text-xs text-muted">Open mode is over. This console is now signed in with the new key.</p>
            )}
            {signIn?.state === "failed" && (
              <p className="text-xs text-danger" role="alert">
                Signing in with the new key failed: {signIn.message} Open mode is over, so copy the key now and
                sign in with it once this dialog is closed.
              </p>
            )}
            <DialogFooter>
              <Button onClick={close}>Done</Button>
            </DialogFooter>
          </DialogContent>
        )}
      </Dialog>
    </RevealContext.Provider>
  );
}

/** Shows a new key once, in the dialog of the enclosing NewKeyRevealProvider. */
export function useReveal(): Reveal {
  const reveal = useContext(RevealContext);
  if (!reveal) throw new Error("useReveal outside NewKeyRevealProvider");
  return reveal;
}
