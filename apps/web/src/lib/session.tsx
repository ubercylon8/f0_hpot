/*
 * Copyright 2026 The f0_hpot Authors
 * SPDX-License-Identifier: Apache-2.0
 */
import { createContext, useCallback, useContext, useMemo, type ReactNode } from "react";
import { toast } from "sonner";
import type { MeResponse, Permission } from "@f0/deception-shared";
import { api, logout, UnauthorizedError } from "../api.js";

/**
 * The signed-in principal, as GET /auth/me describes it, for the whole
 * console. `can` only decides what the console shows: the API checks every
 * request against the role on its own, so a hidden control is a courtesy,
 * not the enforcement.
 */
export interface Session {
  me: MeResponse | null;
  can(permission: Permission): boolean;
  /**
   * End the session on the API. The console returns to the sign-in form
   * only once the session is known to be over; otherwise it stays signed
   * in and says the sign-out failed.
   */
  signOut(): Promise<void>;
  /** Read GET /auth/me again (after a sign-in the page itself made). */
  refresh(): Promise<void>;
}

const SessionContext = createContext<Session | null>(null);

/**
 * Holds the principal the app signed in with. The app owns the value (it
 * runs the sign-in at load); `onChange(null)` sends it back to the form.
 */
export function SessionProvider({
  me,
  onChange,
  children,
}: {
  me: MeResponse | null;
  onChange: (me: MeResponse | null) => void;
  children: ReactNode;
}) {
  const refresh = useCallback(async () => {
    try {
      onChange(await api.getMe());
    } catch (err) {
      if (err instanceof UnauthorizedError) onChange(null);
      else throw err;
    }
  }, [onChange]);

  // The console leaves the session only once it is known to be over: the
  // API confirmed the sign-out, or no longer accepts the cookie. The cookie
  // is HttpOnly, so a sign-out that failed cannot be finished here, and
  // showing the form would leave a live session behind it for whoever
  // opens the console next.
  const signOut = useCallback(async () => {
    try {
      await logout();
    } catch {
      let ended = false;
      try {
        await api.getMe();
      } catch (err) {
        ended = err instanceof UnauthorizedError;
      }
      if (!ended) {
        toast.error("Sign-out failed: your session is still active. Try again.", {
          id: "sign-out-failed",
        });
        return;
      }
    }
    onChange(null);
  }, [onChange]);

  const value = useMemo<Session>(
    () => ({
      me,
      can: (permission) => me?.permissions.includes(permission) ?? false,
      signOut,
      refresh,
    }),
    [me, signOut, refresh],
  );

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error("useSession outside SessionProvider");
  return session;
}

/** Renders its children only when the signed-in role holds `permission`. */
export function Can({ permission, children }: { permission: Permission; children: ReactNode }) {
  const { can } = useSession();
  return can(permission) ? <>{children}</> : null;
}
