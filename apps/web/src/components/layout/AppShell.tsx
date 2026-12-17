import { useEffect, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  ArrowUpRight,
  Layers,
  Bell,
  Crosshair,
  CodeXml,
  Footprints,
  Keyboard,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Radar,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  Siren,
} from "lucide-react";
import type { Permission } from "@f0/deception-shared";
import { cn } from "@/lib/utils";
import { StatusProvider, useServerStatus } from "@/lib/server-status";
import { useSession } from "@/lib/session";
import { InertText, inertString } from "@/lib/inert-text";
import { Wordmark } from "../Wordmark.js";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "../ui/sheet.js";
import { Button } from "../ui/button.js";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog.js";

/** `permission`: shown only to a role that holds it (the API enforces it anyway). */
const NAV: { to: string; label: string; icon: typeof Settings; end: boolean; permission?: Permission }[] = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/tokens", label: "Tokens", icon: Crosshair, end: false },
  { to: "/campaigns", label: "Campaigns", icon: Layers, end: false },
  { to: "/incidents", label: "Incidents", icon: Siren, end: false },
  { to: "/sources", label: "Sources", icon: Network, end: false },
  { to: "/coverage", label: "Coverage", icon: Radar, end: false },
  { to: "/agents", label: "Agents", icon: Server, end: false },
  { to: "/breadcrumbs", label: "Breadcrumbs", icon: Footprints, end: false },
  { to: "/channels", label: "Alert Channels", icon: Bell, end: false },
  { to: "/audit", label: "Audit", icon: ScrollText, end: false, permission: "audit:read" },
  { to: "/developers", label: "Developers", icon: CodeXml, end: false },
  { to: "/settings", label: "Settings", icon: Settings, end: false },
];

function Banner({ testId, title, children }: { testId: string; title: string; children: React.ReactNode }) {
  return (
    <div
      role="alert"
      data-testid={testId}
      className="flex items-start gap-3 rounded-lg border border-warning/40 bg-warning-dim px-4 py-3"
    >
      <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-warning" />
      <div className="text-sm">
        <p className="font-medium text-warning">{title}</p>
        <p className="mt-1 text-muted">{children}</p>
      </div>
    </div>
  );
}

/**
 * Standing risks, for admins only (the API sends the security fields only
 * to them). Not dismissible: each stays while the risk does. Nothing shows
 * until the status has loaded, so nothing flashes. The status is the
 * shell's (StatusProvider), the one every page reads.
 */
function SecurityBanners() {
  const { status } = useServerStatus();
  if (!status) return null;
  const banners = [];
  if (status.authOpenMode) {
    banners.push(
      <Banner key="open" testId="banner-open-mode" title="API is running in open mode">
        F0_OPEN_MODE=1 is set and no credential exists (no access key, F0_ADMIN_TOKEN or F0_INTERNAL_SECRET):
        anyone who can reach the console or the API acts as an admin. Create an access key in Settings to close it
        (no restart needed).
      </Banner>,
    );
  }
  if (status.secretsAtRest === "plaintext") {
    banners.push(
      <Banner key="plaintext" testId="banner-plaintext" title="Secrets are stored unencrypted">
        F0_MASTER_KEY is not set, so channel credentials, signing keys and captured credentials sit in plaintext
        in the database file. Settings → Security says how to turn encryption on.
      </Banner>,
    );
  }
  return banners.length > 0 ? <div className="mb-4 space-y-2">{banners}</div> : null;
}

const SHORTCUTS = [
  { keys: "1 – 6", action: "Jump to Dashboard / Tokens / Incidents / Agents / Channels / Settings" },
  { keys: "/", action: "Focus the page search box (Tokens and Incidents pages)" },
  { keys: "?", action: "Show this help" },
  { keys: "Esc", action: "Close dialogs and drawers" },
];

/** The console's frame, under the one GET /status poll (a new sign-in reads it afresh). */
export function AppShell() {
  const { me } = useSession();
  return (
    <StatusProvider principal={me?.id ?? "none"}>
      <Shell />
    </StatusProvider>
  );
}

function SuiteLink() {
  const { status } = useServerStatus();
  const href = status?.achillesUrl;
  if (!href) return null;
  try {
    const url = new URL(href);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password) return null;
  } catch {
    return null;
  }
  return (
    <a
      data-testid="suite-link"
      className="mt-1 inline-flex items-center font-mono text-[11px] hover:underline"
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title="Open f0_csv (ProjectAchilles)"
    >
      <span className="text-foreground">f0</span><span className="text-accent">_csv</span>
      <ArrowUpRight aria-hidden="true" className="ml-1 h-3 w-3 text-muted" />
    </a>
  );
}

function Shell() {
  const navigate = useNavigate();
  const { me, can, signOut } = useSession();
  const [menuOpen, setMenuOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);

  useEffect(() => {
    if (!menuOpen) return;
    const desktop = window.matchMedia("(min-width: 64rem)");
    const closeOnDesktop = () => { if (desktop.matches) setMenuOpen(false); };
    desktop.addEventListener("change", closeOnDesktop);
    return () => desktop.removeEventListener("change", closeOnDesktop);
  }, [menuOpen]);

  useEffect(() => {
    const routes: Record<string, string> = {
      "1": "/",
      "2": "/tokens",
      "3": "/incidents",
      "4": "/agents",
      "5": "/channels",
      "6": "/settings",
    };
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement | null;
      if (
        t &&
        (t.tagName === "INPUT" ||
          t.tagName === "TEXTAREA" ||
          t.tagName === "SELECT" ||
          t.isContentEditable)
      ) {
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      // A Radix dialog/sheet trigger is a <button>, not a <select>, so the
      // tag check above does not cover it: pressing 1-6 mid-edit navigated
      // away and unmounted the open dialog. Ignore navigation while any
      // modal layer is open (Esc still closes it).
      if (document.querySelector('[role="dialog"][data-state="open"]')) return;
      const to = routes[e.key];
      if (to) {
        void navigate(to);
        return;
      }
      if (e.key === "/") {
        const box = document.getElementById("page-search");
        if (box) {
          e.preventDefault();
          box.focus();
        }
        return;
      }
      if (e.key === "?") setHelpOpen(true);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [navigate]);

  const navigation = (
    <>
      <div className="border-b border-border px-5 py-5">
        <Wordmark className="text-xl" />
        <p className="mt-1 font-mono text-[11px] text-faint">deception platform</p>
        <SuiteLink />
      </div>
      <nav className="flex-1 space-y-1 overflow-y-auto p-3">
        {NAV.filter((n) => !n.permission || can(n.permission)).map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            onClick={() => setMenuOpen(false)}
            to={to}
            end={end}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-md border px-3 py-2 text-sm transition-colors max-lg:min-h-11",
                isActive
                  ? "border-accent/25 bg-accent-dim text-accent"
                  : "border-transparent text-muted hover:bg-raised hover:text-foreground",
              )
            }
          >
            <Icon className="h-4 w-4" />
            {label}
          </NavLink>
        ))}
      </nav>
      <div className="space-y-2 border-t border-border p-3">
        <Button
          variant="ghost"
          size="sm"
          className="w-full justify-start"
          onClick={() => { setMenuOpen(false); setHelpOpen(true); }}
        >
          <Keyboard className="h-4 w-4" />
          shortcuts
        </Button>
        {me && (
          <div className="px-1 text-xs" data-testid="signed-in-as">
            <p className="truncate text-foreground" title={inertString(me.label)}>
              <InertText value={me.label} />
            </p>
            <p className="font-mono text-[11px] text-muted">{me.role}</p>
          </div>
        )}
        {me && me.kind !== "anonymous" && (
          <Button
            variant="ghost"
            size="sm"
            className="w-full justify-start"
            onClick={() => void signOut()}
          >
            <LogOut className="h-4 w-4" />
            Sign out
          </Button>
        )}
        <p className="px-1 font-mono text-[10px] text-faint">f0_hpot console</p>
      </div>
    </>
  );

  return (
    <div className="min-h-screen">
      <aside className="fixed inset-y-0 left-0 hidden w-60 flex-col border-r border-border bg-surface lg:flex">
        {navigation}
      </aside>
      <div className="sticky top-0 z-30 flex items-center justify-between border-b border-border bg-surface px-4 py-3 lg:hidden">
        <Wordmark className="text-lg" />
        <Sheet open={menuOpen} onOpenChange={setMenuOpen}>
          <SheetTrigger asChild>
            <Button variant="outline"><Menu aria-hidden="true" />Menu</Button>
          </SheetTrigger>
          <SheetContent side="left" className="w-72 max-w-full gap-0" aria-describedby={undefined}>
            <SheetTitle className="sr-only">Console navigation</SheetTitle>
            {navigation}
          </SheetContent>
        </Sheet>
      </div>
      <main className="lg:pl-60">
        <div className="mx-auto max-w-7xl px-4 py-5 sm:px-6 sm:py-6">
          {can("keys:manage") && <SecurityBanners />}
          <Outlet />
        </div>
      </main>

      <Dialog open={helpOpen} onOpenChange={setHelpOpen}>
        <DialogContent className="max-w-sm">
          <DialogHeader>
            <DialogTitle>Keyboard shortcuts</DialogTitle>
            <DialogDescription>Active anywhere outside text inputs.</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            {SHORTCUTS.map((s) => (
              <div key={s.keys} className="flex items-center gap-3 text-sm">
                <kbd className="w-16 shrink-0 rounded border border-border bg-raised px-1.5 py-0.5 text-center font-mono text-xs">
                  {s.keys}
                </kbd>
                <span className="text-muted">{s.action}</span>
              </div>
            ))}
          </div>
        </DialogContent>
      </Dialog>
    </div>
  );
}
