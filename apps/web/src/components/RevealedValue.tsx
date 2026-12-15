// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useRef, useState } from "react";
import { Copy } from "lucide-react";
import { InertText, inertSegments } from "@/lib/inert-text";
import { Button } from "@/components/ui/button";

/**
 * A revealed value: inert (invisible characters shown as code points), in
 * a monospace field, with a copy button. Copying uses the Clipboard API;
 * where that is unavailable the field is selected for a manual copy.
 *
 * Every reveal in the console shows its value through this (an incident's
 * captured values, a breadcrumb's password), so they behave alike. The
 * value is a prop only: it lives in the state of whoever revealed it.
 * `onCopied` tells the caller the value went to the clipboard, which
 * nothing here clears: the caller says so when it forgets the value
 * (CLIPBOARD_STILL_HOLDS).
 */
export function RevealedValue({ value, onCopied }: { value: string; onCopied?: () => void }) {
  const field = useRef<HTMLElement>(null);
  const [copy, setCopy] = useState<"idle" | "copied" | "selected">("idle");
  // A selection of the field copies what it shows, so a value with hidden
  // characters copies right only through the Clipboard API.
  const hidden = inertSegments(value).some((s) => "codePoint" in s);

  async function copyValue() {
    try {
      await navigator.clipboard.writeText(value);
      setCopy("copied");
      onCopied?.();
    } catch {
      const el = field.current;
      const selection = window.getSelection();
      if (el && selection) {
        const range = document.createRange();
        range.selectNodeContents(el);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      setCopy("selected");
    }
  }

  return (
    <span className="flex min-w-0 max-w-full items-center gap-2">
      {/* A long value wraps anywhere and scrolls inside the field. */}
      <code
        ref={field}
        className="max-h-32 min-w-0 overflow-y-auto rounded border border-border bg-background px-2 py-1 font-mono text-xs text-foreground wrap-anywhere"
      >
        {value === "" ? <span className="text-faint">(empty)</span> : <InertText value={value} />}
      </code>
      <Button variant="ghost" size="sm" className="h-7 shrink-0 px-2" onClick={() => void copyValue()}>
        <Copy className="h-3.5 w-3.5" />
        copy
      </Button>
      {/* Always present, so a screen reader announces what lands in it. */}
      <span role="status" aria-live="polite" className="shrink-0 text-faint">
        {copy === "copied"
          ? "copied"
          : copy === "selected"
            ? hidden
              ? "selected: copying it by hand gives the code points as text"
              : "selected: press Ctrl+C to copy"
            : ""}
      </span>
    </span>
  );
}

/** Said when a revealed value that was copied is forgotten: the console does not touch the clipboard. */
export const CLIPBOARD_STILL_HOLDS =
  "The copied value is still on your clipboard: forgetting it here does not clear the clipboard. Copy something else over it.";
