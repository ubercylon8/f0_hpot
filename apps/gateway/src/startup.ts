/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { placeholderSecretRefusal } from "@f0/deception-shared";

/**
 * Why the gateway must not start with this environment, or null. The one
 * secret it reads is F0_INTERNAL_SECRET, which it sends to the API with
 * every forward: a placeholder there is a value anyone can send too. The
 * API refuses the same value, so the two fail together and say why.
 */
export function startupRefusal(env: Readonly<Record<string, string | undefined>>): string | null {
  return placeholderSecretRefusal(env, ["F0_INTERNAL_SECRET"]);
}
