// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { useId, useState } from "react";
import { InertText } from "@/lib/inert-text";
import { cn } from "@/lib/utils";

/** Longer than this, a value is cut to two lines until it is asked for in full. */
const CLAMP_CHARS = 120;

/**
 * Text that came from an agent (a path, an error, a host name): shown inert
 * (InertText: as text, invisible characters as code points, in its own
 * bidirectional isolate), cut to two lines when long, with a button that
 * shows all of it and back. Nothing of the value reaches an attribute,
 * a link or a style.
 */
export function ClampedText({ value, className }: { value: string; className?: string }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const long = [...value].length > CLAMP_CHARS;
  return (
    <span className={cn("min-w-0 wrap-anywhere", className)}>
      <span id={id} className={long && !open ? "line-clamp-2" : undefined}>
        <InertText value={value} />
      </span>
      {long && (
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          onClick={(e) => {
            e.stopPropagation();
            setOpen(!open);
          }}
          className="cursor-pointer rounded-sm text-[11px] text-faint underline decoration-dotted underline-offset-2 hover:text-foreground focus-visible:outline-2 focus-visible:outline-accent"
        >
          {open ? "show less" : "show all"}
        </button>
      )}
    </span>
  );
}
