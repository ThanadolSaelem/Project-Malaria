"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import type { ComponentType, CSSProperties, ReactNode } from "react";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import type { UnifiedModuleProps } from "@/modules/types";
import { AccountSwitcher } from "@/app/(main)/_components/sidebar/account-switcher";
import { AppSidebar } from "@/app/(main)/_components/sidebar/app-sidebar";
import { LayoutControls } from "@/app/(main)/_components/sidebar/layout-controls";
import { SearchDialog } from "@/app/(main)/_components/sidebar/search-dialog";
import { ThemeSwitcher } from "@/app/(main)/_components/sidebar/theme-switcher";
import { Button } from "@/components/ui/button";
import { Separator } from "@/components/ui/separator";
import { SidebarInset, SidebarProvider, SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { getClientCookie } from "@/lib/cookie.client";
import {
  SIDEBAR_COLLAPSIBLE_VALUES,
  SIDEBAR_VARIANT_VALUES,
  type SidebarCollapsible,
  type SidebarVariant,
} from "@/lib/preferences/layout";
import { PREFERENCE_DEFAULTS } from "@/lib/preferences/preferences-config";
import { ARTEX_AUTH_REQUIRED_EVENT } from "@/lib/unified-auth-navigation";
import {
  moduleForPath,
  modulePath,
  namespacedModulePath,
  SCOPE_SENTRY_ASSETS,
  type UnifiedModuleId,
  UNIFIED_MODULES,
} from "@/lib/unified-modules";
import { applyUnifiedTheme } from "@/lib/unified-theme";
import { cn } from "@/lib/utils";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

function isViewportLockedRoute(pathname: string, moduleId: UnifiedModuleId | null) {
  if (moduleId === "qwen" || moduleId === "observer") return true;
  const normalized = pathname.replace(/\/+$/, "");
  return (
    normalized === "/chat" ||
    normalized.startsWith("/chat/") ||
    normalized === "/function/tasks/detail" ||
    normalized.startsWith("/function/tasks/detail/")
  );
}

interface WorkspaceModeTab {
  id: string;
  label: string;
  subtitle: string;
  url: string;
}

interface WorkspaceModeGroup {
  id: string;
  title: string;
  showSyncButton?: boolean;
  tabs: WorkspaceModeTab[];
}

const UNIFIED_WORKSPACE_GROUPS: readonly WorkspaceModeGroup[] = [
  {
    id: "ai-pentest-studio",
    title: "AI Pentest Studio",
    showSyncButton: true,
    tabs: [
      {
        id: "pentest-chat",
        label: "Agent Chat",
        subtitle: "Standalone Agent Chat, File/Image Audit, Retest & Report Writer (Multi-Agent Tasks live in Pentest Missions)",
        url: "/chat",
      },
    ],
  },
  {
    id: "pentest-missions",
    title: "Pentest Missions",
    tabs: [
      {
        id: "pentest-tasks",
        label: "Tasks",
        subtitle: "Autonomous Planner/Worker Missions & Coverage Graph",
        url: "/function/tasks",
      },
      {
        id: "autonomous-goals",
        label: "Goals",
        subtitle: "Long-Running Verify-Loop Objectives",
        url: "/ai/goals",
      },
      {
        id: "scheduled-workflows",
        label: "Scheduled",
        subtitle: "Recurring Cron & Playbook Automation",
        url: "/ai/scheduled-tasks",
      },
    ],
  },
  {
    id: "target-assets",
    title: "Assets & Recon",
    showSyncButton: true,
    tabs: [
      {
        id: "target-assets",
        label: "Target Scope",
        subtitle: "Pentest Scope, Companies & Attack Graph Assets",
        url: "/function/assets",
      },
      {
        id: "recon-inventory",
        label: "Recon Inventory",
        subtitle: "Subdomains, Ports, Fingerprints & Screenshots",
        url: "/scopesentry/asset-information/index",
      },
      {
        id: "recon-sync",
        label: "Sync Control",
        subtitle: "ScopeSentry MCP Data Source & Selective Sync",
        url: "/function/sync",
      },
    ],
  },
  {
    id: "monitor-logs",
    title: "Monitor & Logs",
    tabs: [
      {
        id: "http-traffic",
        label: "HTTP Traffic",
        subtitle: "Captured Proxy & Agent HTTP Requests/Responses",
        url: "/function/traffic",
      },
      {
        id: "commands",
        label: "Commands",
        subtitle: "Shell & Security Tool Execution History",
        url: "/function/commands",
      },
      {
        id: "llm-records",
        label: "LLM Logs",
        subtitle: "Model Prompt/Completion Audit & Token Usage",
        url: "/function/llm-records",
      },
      {
        id: "workspace",
        label: "Workspace",
        subtitle: "Task Artifacts, Exploits & Downloaded Files",
        url: "/function/workspace",
      },
    ],
  },
  {
    id: "safety-approvals",
    title: "Safety & Approvals",
    tabs: [
      {
        id: "approvals",
        label: "Approvals",
        subtitle: "Human-in-the-Loop Command Decisions",
        url: "/system/intercept/approvals",
      },
      {
        id: "intercept-rules",
        label: "Intercept Rules",
        subtitle: "Regex & Tool Safety Policies",
        url: "/system/intercept",
      },
      {
        id: "asset-blocklist",
        label: "Blocklist",
        subtitle: "Out-of-Scope Domains, IPs & CIDRs",
        url: "/system/intercept/assets",
      },
      {
        id: "threat-intel",
        label: "Threat Intel & Guard",
        subtitle: "Threat Feeds, Sigma/STIX Rules, Runtime Risk Guard, Audit Chain, Safety Lab & Signed Releases",
        url: "/system/threat-intel",
      },
    ],
  },
  {
    id: "agents-tools",
    title: "Agents & Tools",
    tabs: [
      {
        id: "ide-subagents",
        label: "Extensions",
        subtitle: "Plugins & Runtime Add-ons",
        url: "/ai/plugins",
      },
      {
        id: "mcp-servers",
        label: "MCP",
        subtitle: "MCP Servers, Access Control & Tool Discovery",
        url: "/system/mcp",
      },
      {
        id: "pentest-agents",
        label: "Agents",
        subtitle: "Pentest Agents, System Prompts & Subagent Profiles",
        url: "/system/agents",
      },
      {
        id: "skills",
        label: "Skills",
        subtitle: "Workflows & SKILL.md Knowledge Base",
        url: "/system/skills",
      },
      {
        id: "playbooks",
        label: "Playbooks",
        subtitle: "Semantic pgvector Playbook Library & Reusable Techniques",
        url: "/system/playbooks",
      },
      {
        id: "custom-tools",
        label: "Tools",
        subtitle: "Python/Shell Custom Tools & Schemas",
        url: "/system/tools",
      },
    ],
  },
  {
    id: "system-admin",
    title: "System & Admin",
    tabs: [
      {
        id: "system-settings",
        label: "General",
        subtitle: "Concurrency, Egress Proxy & Global Engine Config",
        url: "/system/settings",
      },
      {
        id: "access-control",
        label: "Access & Audit",
        subtitle: "Users, RBAC Roles, Permissions & Audit Trail",
        url: "/system/access",
      },
      {
        id: "security-users",
        label: "Security Users",
        subtitle: "7-Role Security RBAC Accounts (admin, security_admin, approver, auditor)",
        url: "/system/users",
      },
      {
        id: "webhooks",
        label: "Webhooks",
        subtitle: "Vulnerability Push Notifications",
        url: "/system/notify",
      },
      {
        id: "bot-channels",
        label: "Bot Channels",
        subtitle: "Two-Way ChatOps & Messaging Channels",
        url: "/ai/channels",
      },
      {
        id: "system-logs",
        label: "System Logs",
        subtitle: "Live Backend Audit & Engine Logs",
        url: "/system/logs",
      },
    ],
  },
];

function isModeTabActive(pathname: string, tabUrl: string): boolean {
  if (tabUrl === "/system/intercept") {
    return pathname === "/system/intercept";
  }
  if (tabUrl === "/scopesentry/asset-information/index") {
    return pathname === "/scopesentry" || pathname.startsWith("/scopesentry/");
  }
  if (tabUrl === "/models") {
    return pathname === "/models" || pathname.startsWith("/models/") || pathname === "/system/llm";
  }
  if (tabUrl === "/function/tasks") {
    return pathname === "/function/tasks";
  }
  return pathname === tabUrl || pathname.startsWith(`${tabUrl}/`);
}

function resolveWorkspaceGroup(pathname: string): WorkspaceModeGroup | null {
  for (const group of UNIFIED_WORKSPACE_GROUPS) {
    if (group.tabs.some((tab) => isModeTabActive(pathname, tab.url))) {
      return group;
    }
  }
  return null;
}

function readPref<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  if (typeof document === "undefined") return fallback;
  const value = getClientCookie(key);
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

const QwenModule = dynamic(() => import("@/modules/qwen").then((module) => module.default), {
  ssr: false,
  loading: () => <ModuleLoading label="Loading AI Studio…" />,
});
const ScopeSentryModule = dynamic(() => import("@/modules/scopesentry").then((module) => module.default), {
  ssr: false,
  loading: () => <ModuleLoading label="Loading Attack Surface & Recon…" />,
});
const ObserverModule = dynamic(() => import("@/modules/observer").then((module) => module.default), {
  ssr: false,
  loading: () => <ModuleLoading label="Loading Live Monitor…" />,
});

const MODULE_COMPONENTS: Record<UnifiedModuleId, ComponentType<UnifiedModuleProps>> = {
  qwen: QwenModule,
  scopesentry: ScopeSentryModule,
  observer: ObserverModule,
};

function ModuleLoading({ label }: { label: string }) {
  return (
    <div className="flex min-h-[calc(100dvh-2.5rem)] items-center justify-center bg-[var(--qwen-background)] p-8 text-sm text-[var(--qwen-foreground)]">
      {label}
    </div>
  );
}

function useHash(pathname: string, search: string) {
  const [hash, setHash] = useState("");

  useEffect(() => {
    const sync = () => setHash(window.location.hash);
    sync();
    window.addEventListener("hashchange", sync);
    window.addEventListener("popstate", sync);
    return () => {
      window.removeEventListener("hashchange", sync);
      window.removeEventListener("popstate", sync);
    };
  }, [pathname, search]);

  return { hash, setHash };
}

function ModuleSurface({
  id,
  active,
  theme,
  path,
  onNavigate,
}: UnifiedModuleProps & { id: UnifiedModuleId }) {
  const Module = MODULE_COMPONENTS[id];

  useEffect(() => {
    if (active) window.dispatchEvent(new Event("resize"));
  }, [active]);

  const lockedModule = id === "qwen" || id === "observer";

  return (
    <section
      aria-hidden={!active}
      data-unified-module={id}
      className={
        active
          ? lockedModule
            ? "flex h-full min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden"
            : "flex min-h-[calc(100dvh-3rem)] w-full min-w-0 flex-1 flex-col"
          : "hidden"
      }
    >
      <Module active={active} theme={theme} path={path} onNavigate={onNavigate} />
    </section>
  );
}

function UnifiedHostInner({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const router = useRouter();
  const currentUser = useCurrentUser();
  const currentSearch = searchParams.toString();
  const { hash, setHash } = useHash(pathname, currentSearch);
  const resolvedThemeMode = usePreferencesStore((state) => state.resolvedThemeMode);
  const currentModule = moduleForPath(pathname);
  const activeModuleRef = useRef<UnifiedModuleId | null>(currentModule?.id ?? null);
  activeModuleRef.current = currentModule?.id ?? null;
  const currentPath = currentModule
    ? modulePath(pathname, currentModule.prefix, currentSearch, hash)
    : "/";
  const [visited, setVisited] = useState<ReadonlySet<UnifiedModuleId>>(() =>
    currentModule ? new Set([currentModule.id]) : new Set(),
  );
  const [modulePaths, setModulePaths] = useState<Partial<Record<UnifiedModuleId, string>>>(() =>
    currentModule ? { [currentModule.id]: currentPath } : {},
  );
  const [version, setVersion] = useState("");
  const [syncing, setSyncing] = useState(false);
  const autoSyncedRef = useRef(false);
  const activeWorkspaceGroup = useMemo(() => resolveWorkspaceGroup(pathname), [pathname]);

  const isAuthRoute =
    pathname === "/login" ||
    pathname === "/setup" ||
    pathname.startsWith("/login/") ||
    pathname.startsWith("/setup/");

  const runUnifiedSync = useCallback(async (silent = false) => {
    if (!auth.getToken()) return;
    if (!silent) setSyncing(true);
    try {
      const res = await api.syncUnified();
      if (!silent) {
        const assetTotal = Object.values(res.synced ?? {}).reduce((a, b) => a + b, 0);
        const findingsCount = res.findings_synced ?? 0;
        toast.success(
          `Synced ${assetTotal} recon assets and ${findingsCount} new findings across Malaria engines`,
        );
      }
    } catch (err) {
      if (!silent) {
        toast.error(`Sync failed: ${(err as Error).message}`);
      }
    } finally {
      if (!silent) setSyncing(false);
    }
  }, []);

  useEffect(() => {
    if (isAuthRoute || autoSyncedRef.current || !auth.getToken()) return;
    autoSyncedRef.current = true;
    void runUnifiedSync(true);
  }, [isAuthRoute, runUnifiedSync]);

  useEffect(() => {
    applyUnifiedTheme(resolvedThemeMode);
  }, [resolvedThemeMode]);

  useEffect(() => {
    if (isAuthRoute) return;
    if (!auth.getToken()) {
      auth.clearToken();
      router.replace("/login");
      router.refresh();
    }
  }, [isAuthRoute, pathname, router]);

  useEffect(() => {
    if (isAuthRoute) return;
    api
      .health()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, [isAuthRoute]);

  useEffect(() => {
    const login = () => {
      router.replace("/login");
      router.refresh();
    };
    window.addEventListener(ARTEX_AUTH_REQUIRED_EVENT, login);
    return () => window.removeEventListener(ARTEX_AUTH_REQUIRED_EVENT, login);
  }, [router]);

  useEffect(() => {
    if (!currentModule) return;
    setVisited((previous) => {
      if (previous.has(currentModule.id)) return previous;
      return new Set([...previous, currentModule.id]);
    });
  }, [currentModule]);

  useEffect(() => {
    if (!currentModule) return;
    setModulePaths((previous) => {
      if (previous[currentModule.id] === currentPath) return previous;
      return { ...previous, [currentModule.id]: currentPath };
    });
  }, [currentModule, currentPath]);

  useEffect(() => {
    if (!visited.has("scopesentry")) return;
    const existing = document.querySelector<HTMLLinkElement>('link[data-unified-module="scopesentry-styles"]');
    if (existing) return;

    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = SCOPE_SENTRY_ASSETS.stylesheet;
    link.dataset.unifiedModule = "scopesentry-styles";
    document.head.appendChild(link);
  }, [visited]);

  const navigateModule = useMemo(
    () =>
      (id: UnifiedModuleId, path: string, replace = false) => {
        const definition = UNIFIED_MODULES.find((module) => module.id === id);
        if (!definition) return;
        setModulePaths((previous) =>
          previous[id] === path ? previous : { ...previous, [id]: path },
        );
        // A background module may reconcile its route, but cannot take over
        // another module's active document or carry its auth state across it.
        if (activeModuleRef.current !== id) return;
        const target = namespacedModulePath(definition.prefix, path);
        if (
          id === "qwen" &&
          (target === "/ai" ||
            target === "/ai/" ||
            target.startsWith("/ai/s/") ||
            target.startsWith("/ai/session"))
        ) {
          router.replace("/chat");
          return;
        }
        if (id === "qwen" && (target === "/ai/settings" || target.startsWith("/ai/settings/"))) {
          router.replace("/system/settings");
          return;
        }
        if (id === "qwen" && (target === "/ai/live" || target.startsWith("/ai/live/"))) {
          router.replace("/function/traffic");
          return;
        }
        setHash(new URL(target, window.location.origin).hash);
        if (replace) router.replace(target);
        else router.push(target);
      },
    [router, setHash],
  );
  const moduleNavigation = useMemo(() => {
    const callbacks = {} as Record<UnifiedModuleId, UnifiedModuleProps["onNavigate"]>;
    for (const definition of UNIFIED_MODULES) {
      callbacks[definition.id] = (path, replace) => navigateModule(definition.id, path, replace);
    }
    return callbacks;
  }, [navigateModule]);

  const theme = resolvedThemeMode;
  const isModuleRoute = currentModule !== null;
  const fullBleed = !isModuleRoute && isFullBleed(pathname);
  const viewportLocked = isViewportLockedRoute(pathname, currentModule?.id ?? null);

  const defaultOpen = typeof document === "undefined" ? true : getClientCookie("sidebar_state") !== "false";
  const variant = readPref<SidebarVariant>(
    "sidebar_variant",
    SIDEBAR_VARIANT_VALUES,
    PREFERENCE_DEFAULTS.sidebar_variant,
  );
  const collapsible = readPref<SidebarCollapsible>(
    "sidebar_collapsible",
    SIDEBAR_COLLAPSIBLE_VALUES,
    PREFERENCE_DEFAULTS.sidebar_collapsible,
  );

  const moduleSurfaces = UNIFIED_MODULES.map((definition) => {
    if (!visited.has(definition.id)) return null;
    const active = currentModule?.id === definition.id;
    const path = modulePaths[definition.id] ?? "/";
    return (
      <ModuleSurface
        key={definition.id}
        id={definition.id}
        active={active}
        theme={theme}
        path={path}
        onNavigate={moduleNavigation[definition.id]}
      />
    );
  });

  if (isAuthRoute) {
    return <div className="min-h-dvh">{children}</div>;
  }

  return (
    <SidebarProvider
      defaultOpen={defaultOpen}
      className={cn(viewportLocked && "h-dvh max-h-dvh overflow-hidden")}
      style={
        {
          "--sidebar-width": "calc(var(--spacing) * 68)",
        } as CSSProperties
      }
    >
      <AppSidebar variant={variant} collapsible={collapsible} />
      <SidebarInset
        className={cn(
          !isModuleRoute && "[html[data-content-layout=centered]_&>*]:mx-auto",
          !isModuleRoute && "[html[data-content-layout=centered]_&>*]:w-full",
          !isModuleRoute && "[html[data-content-layout=centered]_&>*]:max-w-screen-2xl",
          "peer-data-[variant=inset]:border",
          "[--dashboard-header-height:--spacing(12)]",
          "min-w-0 overflow-x-clip",
          viewportLocked &&
          "h-dvh max-h-dvh min-h-0 overflow-hidden md:peer-data-[variant=inset]:h-[calc(100dvh-1rem)] md:peer-data-[variant=inset]:max-h-[calc(100dvh-1rem)]",
        )}
      >
        {!fullBleed && (
          <header
            className={cn(
              "flex h-12 shrink-0 items-center gap-2 border-b transition-[width,height] ease-linear group-has-data-[collapsible=icon]/sidebar-wrapper:h-12",
              "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
            )}
          >
            <div className="flex w-full min-w-0 items-center justify-between gap-2 px-4 lg:px-6">
              <div className="flex min-w-0 items-center gap-1 lg:gap-2">
                <SidebarTrigger className="-ml-1 shrink-0" />
                <Separator
                  orientation="vertical"
                  className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
                />
                <SearchDialog />
              </div>
              <div className="flex shrink-0 items-center gap-2">
                {version && (
                  <span className="font-medium text-muted-foreground text-xs tabular-nums">Version · {version}</span>
                )}
                <LayoutControls />
                <ThemeSwitcher />
                <AccountSwitcher users={[currentUser]} />
              </div>
            </div>
          </header>
        )}
        {!fullBleed && activeWorkspaceGroup && (
          <div
            data-unified-mode-bar={activeWorkspaceGroup.id}
            className="flex min-h-11 shrink-0 flex-wrap items-center justify-between gap-2 border-b bg-muted/30 px-4 py-1.5 lg:px-6"
          >
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1.5 font-semibold text-muted-foreground text-xs uppercase tracking-wider">
                {activeWorkspaceGroup.title}
              </span>
              {activeWorkspaceGroup.tabs.map((tab) => {
                const active = isModeTabActive(pathname, tab.url);
                return (
                  <Link
                    key={tab.id}
                    href={tab.url}
                    prefetch={false}
                    title={tab.subtitle}
                    className={cn(
                      "inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 font-medium text-xs transition-colors",
                      active
                        ? "bg-foreground text-background shadow-xs"
                        : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
                    )}
                  >
                    <span>{tab.label}</span>
                  </Link>
                );
              })}
            </div>
            <div className="flex items-center gap-2">
              {activeWorkspaceGroup.tabs.map((tab) =>
                isModeTabActive(pathname, tab.url) ? (
                  <span key={tab.id} className="hidden text-muted-foreground text-xs lg:inline">
                    {tab.subtitle}
                  </span>
                ) : null,
              )}
              {activeWorkspaceGroup.showSyncButton && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-7 gap-1.5 px-2.5 text-xs"
                  disabled={syncing}
                  onClick={() => void runUnifiedSync(false)}
                >
                  <RefreshCwIcon className={cn("size-3.5", syncing && "animate-spin")} />
                  <span>{syncing ? "Syncing…" : "Sync Recon & Findings"}</span>
                </Button>
              )}
            </div>
          </div>
        )}
        {!isModuleRoute && children}
        {moduleSurfaces}
      </SidebarInset>
    </SidebarProvider>
  );
}

export function UnifiedHost({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={children}>
      <UnifiedHostInner>{children}</UnifiedHostInner>
    </Suspense>
  );
}
