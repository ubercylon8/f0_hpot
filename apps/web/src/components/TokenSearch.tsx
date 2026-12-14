// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { Input } from "@/components/ui/input";
import { PICKER_SEARCH_MAX, TOKEN_PICKER_LIMIT, type TokenPick } from "@/lib/token-picker";

/**
 * A token picker's search box: what is typed is the token list's search
 * (a token's id, memo, owner or placement), read once typing settles.
 * Below it, when more tokens match than one read holds, "type to narrow".
 */
export function TokenSearch({
  value,
  onChange,
  pick,
  label,
  className,
}: {
  value: string;
  onChange: (next: string) => void;
  pick: TokenPick | null | "unreadable";
  label: string;
  className?: string;
}) {
  const more = pick !== null && pick !== "unreadable" && pick.more;
  return (
    <div className={className}>
      <Input
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-label={label}
        placeholder="search tokens by name or id…"
        maxLength={PICKER_SEARCH_MAX}
        spellCheck={false}
        className="h-8 text-xs"
      />
      {more && (
        <p className="mt-1 text-[11px] text-faint" data-testid="token-search-more">
          More tokens match than the {TOKEN_PICKER_LIMIT} read: type to narrow.
        </p>
      )}
    </div>
  );
}
