import { useCallback, useEffect, useRef, useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import type { MeResponse } from "@f0/deception-shared";
import { api, login, setUnauthorizedHandler, takeLegacyKey, UnauthorizedError } from "./api.js";
import { AuthConfigProvider, SignInFeedback, useAuthConfig } from "@/lib/auth-config";
import type { SignInNotice } from "@/lib/sign-in-notice";
import { SessionProvider } from "@/lib/session";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Toaster } from "@/components/ui/sonner";
import { Button } from "@/components/ui/button";
import { AppShell } from "@/components/layout/AppShell";
import { LoginView } from "@/components/LoginView";
import { DashboardPage } from "@/pages/dashboard";
import { ReportPage } from "@/pages/report";
import { CampaignsPage } from "@/pages/campaigns";
import { TokensPage } from "@/pages/tokens";
import { IncidentsPage } from "@/pages/incidents";
import { AgentsPage } from "@/pages/agents";
import { BreadcrumbsPage } from "@/pages/breadcrumbs";
import { ChannelsPage } from "@/pages/channels";
import { DevelopersPage } from "@/pages/developers";
import { SwaggerPage } from "@/pages/developers/Swagger";
import { SettingsPage } from "@/pages/settings";
import { NewKeyRevealProvider } from "@/components/NewKeyReveal";
import { AuditPage } from "@/pages/audit";
import { SourcesPage } from "@/pages/sources";
import { CoveragePage } from "@/pages/coverage";

/** Who is signed in: null when no one is (401), or the error that stopped the check. */
type Boot = { state: "loading" } | { state: "ready"; me: MeResponse | null } | { state: "error"; message: string };

async function currentPrincipal(): Promise<MeResponse | null> {
  try {
    return await api.getMe();
  } catch (err) {
    if (err instanceof UnauthorizedError) return null;
    throw err;
  }
}

/**
 * The load-time sign-in, run once per page load even when StrictMode
 * mounts the app twice. A console from before cookie sessions left the
 * key in localStorage: it is taken out (and removed) here and exchanged
 * for a session; if that fails it is dropped and the form is shown.
 */
let loadSignIn: Promise<MeResponse | null> | null = null;
function signInAtLoad(): Promise<MeResponse | null> {
  loadSignIn ??= (async () => {
    const legacy = takeLegacyKey();
    if (legacy) await login(legacy).catch(() => {});
    return currentPrincipal();
  })();
  return loadSignIn;
}

export default function App({ initialNotice = null }: { initialNotice?: SignInNotice | null }) {
  const [notice, setNotice] = useState(initialNotice);
  const [boot, setBoot] = useState<Boot>({ state: "loading" });
  const setMe = useCallback((me: MeResponse | null) => setBoot({ state: "ready", me }), []);

  const check = useCallback((run: () => Promise<MeResponse | null>) => {
    setBoot({ state: "loading" });
    run()
      .then(setMe)
      .catch((err: unknown) =>
        setBoot({ state: "error", message: err instanceof Error ? err.message : String(err) }),
      );
  }, [setMe]);

  useEffect(() => {
    setUnauthorizedHandler(() => setMe(null));
    check(signInAtLoad);
    return () => setUnauthorizedHandler(null);
  }, [check, setMe]);

  useEffect(() => {
    if (boot.state === "ready" && boot.me) setNotice(null);
  }, [boot]);

  // A first key signed the console in: read who that is, without passing
  // through the loading state (the page behind the key dialog stays).
  const onKeySignedIn = useCallback(() => {
    currentPrincipal()
      .then(setMe)
      .catch((err: unknown) =>
        setBoot({ state: "error", message: err instanceof Error ? err.message : String(err) }),
      );
  }, [setMe]);

  // The toaster and the new-key dialog sit outside every state, so an error
  // or a key shown once stays visible whichever of them the app is in or
  // moves to.
  return (
    <AuthConfigProvider>
      <NewKeyRevealProvider onSignedIn={onKeySignedIn}>
        {boot.state === "ready" && boot.me && notice && <SignInFeedback notice={notice} />}
        <Console boot={boot} setMe={setMe} notice={notice} retry={() => { setNotice(null); check(currentPrincipal); }} />
      </NewKeyRevealProvider>
      <Toaster />
    </AuthConfigProvider>
  );
}

function Console({
  boot,
  setMe,
  retry,
  notice,
}: {
  notice: SignInNotice | null;
  boot: Boot;
  setMe: (me: MeResponse | null) => void;
  retry: () => void;
}) {
  const { state, reload } = useAuthConfig();
  const retried = useRef(false);
  const signedIn = boot.state === "ready" && boot.me !== null;
  useEffect(() => {
    if (!signedIn) retried.current = false;
    else if (state === "failed" && !retried.current) {
      retried.current = true;
      reload();
    }
  }, [signedIn, state, reload]);

  if (boot.state === "loading") return null;
  if (boot.state === "error") {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-3 p-4 text-sm">
        <p className="text-danger">Could not reach the API: {boot.message}</p>
        <Button variant="outline" size="sm" onClick={() => { reload(); retry(); }}>
          retry
        </Button>
      </div>
    );
  }
  if (boot.me === null) {
    return <LoginView onSuccess={retry} notice={notice} />;
  }

  return (
    <SessionProvider me={boot.me} onChange={setMe}>
      <BrowserRouter>
        <TooltipProvider>
          <Routes>
            <Route path="developers/reference" element={<SwaggerPage />} />
            <Route path="report" element={<ReportPage />} />
            <Route element={<AppShell />}>
              <Route index element={<DashboardPage />} />
              <Route path="tokens" element={<TokensPage />} />
              <Route path="campaigns" element={<CampaignsPage />} />
              <Route path="incidents" element={<IncidentsPage />} />
              <Route path="sources" element={<SourcesPage />} />
              <Route path="coverage" element={<CoveragePage />} />
              <Route path="agents" element={<AgentsPage />} />
              <Route path="breadcrumbs" element={<BreadcrumbsPage />} />
              <Route path="channels" element={<ChannelsPage />} />
              <Route path="audit" element={<AuditPage />} />
              <Route path="developers" element={<DevelopersPage />} />
              <Route path="settings" element={<SettingsPage />} />
              <Route path="*" element={<Navigate to="/" replace />} />
            </Route>
          </Routes>
        </TooltipProvider>
      </BrowserRouter>
    </SessionProvider>
  );
}
