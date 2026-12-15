// Copyright 2026 The f0_hpot Authors
// SPDX-License-Identifier: Apache-2.0

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { toast } from "sonner";
import type { AuthConfigResponse } from "@f0/deception-shared";
import { getAuthConfig } from "../api";
import type { SignInNotice } from "./sign-in-notice";

type Options =
  | { state: "loading" | "failed"; config: null }
  | { state: "ready"; config: AuthConfigResponse };

type AuthOptions = Options & { reload: () => void };
const AuthConfig = createContext<AuthOptions>({ state: "loading", config: null, reload: () => {} });

export function AuthConfigProvider({ children }: { children: ReactNode }) {
  const [options, setOptions] = useState<Options>({ state: "loading", config: null });
  const pending = useRef<Promise<AuthConfigResponse> | null>(null);
  const reload = useCallback(() => {
    if (pending.current) return;
    setOptions({ state: "loading", config: null });
    const request = getAuthConfig();
    pending.current = request;
    function finish(result: Options) {
      if (pending.current !== request) return;
      pending.current = null;
      setOptions(result);
    }
    void request.then(
      config => finish({ state: "ready", config }),
      () => finish({ state: "failed", config: null }),
    );
  }, []);
  useEffect(reload, [reload]);
  return <AuthConfig.Provider value={{ ...options, reload }}>{children}</AuthConfig.Provider>;
}

export function useAuthConfig(): AuthOptions {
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
