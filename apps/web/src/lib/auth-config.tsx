// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import type { AuthConfigResponse } from "@f0/deception-shared";
import { getAuthConfig } from "../api";
import type { SignInNotice } from "./sign-in-notice";

type Options =
  | { state: "loading" | "failed"; config: null }
  | { state: "ready"; config: AuthConfigResponse };

const AuthConfig = createContext<Options>({ state: "loading", config: null });

export function AuthConfigProvider({ children }: { children: ReactNode }) {
  const [options, setOptions] = useState<Options>({ state: "loading", config: null });
  const pending = useRef<Promise<AuthConfigResponse> | null>(null);
  useEffect(() => {
    let active = true;
    pending.current ??= getAuthConfig();
    pending.current.then(
      config => { if (active) setOptions({ state: "ready", config }); },
      () => { if (active) setOptions({ state: "failed", config: null }); },
    );
    return () => { active = false; };
  }, []);
  return <AuthConfig.Provider value={options}>{children}</AuthConfig.Provider>;
}

export function useAuthConfig() {
  return useContext(AuthConfig);
}

export function navigateToProvider(url: string) {
  window.location.assign(url);
}

/** The session can still be live when the provider refuses confirmation. */
export function SignInFeedback({ notice }: { notice: SignInNotice }) {
  const shown = useRef(false);
  useEffect(() => {
    if (shown.current) return;
    shown.current = true;
    if (notice.kind === "stepped_up") toast.success("Confirmed. You can repeat the action for the next 5 minutes.");
    else toast.error(notice.sentence);
  }, [notice]);
  return null;
}
