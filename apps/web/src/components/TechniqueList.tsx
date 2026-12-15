// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import type { AttackTechnique } from "@f0/deception-shared";
import { techniqueUrl } from "@/lib/coverage";
import { inertString } from "@/lib/inert-text";
import { cn } from "@/lib/utils";

const CHIP =
  "inline-flex items-center rounded border border-border bg-raised px-1.5 py-0.5 font-mono text-[11px] text-muted";

/**
 * ATT&CK techniques as id chips, each with its name in the title and
 * linking to its page on attack.mitre.org. Nothing when there are none (an
 * older API sends no `attack`). The ids and names are the API's table, not
 * an event's; an id that is not one gets no link.
 */
export function TechniqueList({
  techniques,
  className,
}: {
  techniques: readonly AttackTechnique[];
  className?: string;
}) {
  if (techniques.length === 0) return null;
  return (
    <ul className={cn("flex flex-wrap items-center gap-1", className)} aria-label="ATT&CK techniques" data-testid="techniques">
      {techniques.map((t) => {
        const url = techniqueUrl(t.id);
        const title = inertString(t.name);
        return (
          <li key={t.id} data-testid="technique">
            {url !== null ? (
              <a
                href={url}
                target="_blank"
                rel="noreferrer noopener"
                title={title}
                className={cn(CHIP, "hover:border-accent/40 hover:text-accent")}
                onClick={(e) => e.stopPropagation()}
              >
                {t.id}
              </a>
            ) : (
              <span title={title} className={CHIP}>
                {inertString(t.id)}
              </span>
            )}
          </li>
        );
      })}
    </ul>
  );
}
