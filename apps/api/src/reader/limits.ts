// SPDX-License-Identifier: Apache-2.0
import { createRequire } from "node:module";
import type rateLimit from "@fastify/rate-limit";

type Store = rateLimit.FastifyRateLimitStore;
export type LimitCallback = Parameters<Store["incr"]>[1];

// Use the plugin's own fixed-window LRU, including its per-route child stores.
// Only the shared IP counter crosses threads. The verified agent bucket and
// route-specific budgets (login, enrollment, signing, ...) stay on the writer.
export function localStore(): Store {
  const LocalStore = createRequire(import.meta.url)("@fastify/rate-limit/store/LocalStore.js") as
    new (extend: boolean, backoff: boolean) => Store;
  return new LocalStore(false, false);
}

export function sharedStore(increment: Store["incr"]): rateLimit.FastifyRateLimitStoreCtor {
  return class {
    private readonly own = localStore();
    incr(key: string, cb: LimitCallback, window: number, max: number): void {
      if (key.startsWith("agent:")) this.own.incr(key, cb, window, max);
      else increment(key, cb, window, max);
    }
    child(options: Parameters<Store["child"]>[0]): Store {
      return this.own.child(options);
    }
  };
}
