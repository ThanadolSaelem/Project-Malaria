import {
  Activity,
  Bot,
  Brain,
  Bug,
  LayoutDashboard,
  type LucideIcon,
  Network,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
  matchUrls?: string[];
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  url?: string;
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 0,
    label: "Operations",
    items: [
      { id: "dashboard", title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      {
        id: "chat",
        title: "AI Pentest Studio",
        url: "/chat",
        icon: Sparkles,
        matchUrls: ["/chat", "/ai"],
      },
      {
        id: "tasks",
        title: "Pentest Missions",
        url: "/function/tasks",
        icon: Target,
        matchUrls: ["/function/tasks", "/ai/goals", "/ai/scheduled-tasks"],
      },
      { id: "findings", title: "Findings", url: "/function/findings", icon: Bug },
    ],
  },
  {
    id: 1,
    label: "Recon & Telemetry",
    items: [
      {
        id: "assets",
        title: "Assets & Recon",
        url: "/function/assets",
        icon: Network,
        matchUrls: ["/function/assets", "/scopesentry", "/function/sync"],
      },
      {
        id: "monitor-logs",
        title: "Monitor & Logs",
        url: "/observer",
        icon: Activity,
        matchUrls: [
          "/observer",
          "/ai/live",
          "/function/traffic",
          "/function/commands",
          "/function/llm-records",
          "/function/workspace",
        ],
      },
    ],
  },
  {
    id: 2,
    label: "Configuration",
    items: [
      {
        id: "approvals",
        title: "Safety & Approvals",
        url: "/system/intercept/approvals",
        icon: ShieldAlert,
        matchUrls: ["/system/intercept/approvals", "/system/intercept", "/system/intercept/assets"],
      },
      {
        id: "model-studio",
        title: "AI Models & Routing",
        url: "/models",
        icon: Brain,
        matchUrls: ["/models", "/system/llm"],
      },
      {
        id: "agents",
        title: "Agents & Tools",
        url: "/system/agents",
        icon: Bot,
        matchUrls: ["/system/agents", "/system/mcp", "/system/skills", "/system/playbooks", "/system/tools", "/ai/plugins"],
      },
      {
        id: "settings",
        title: "System & Admin",
        url: "/system/settings",
        icon: Settings2,
        matchUrls: ["/system/settings", "/ai/settings", "/system/access", "/system/notify", "/ai/channels", "/system/logs"],
      },
    ],
  },
];
