"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import {
  Activity,
  BellRing,
  Bot,
  Brain,
  Eye,
  FolderOpen,
  FolderSync,
  Plug,
  Radio,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wrench,
  Zap,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import type { NavMainItem } from "@/navigation/sidebar/sidebar-items";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";

type SearchItem = {
  id: string;
  group: string;
  label: string;
  url: string;
  icon?: NavMainItem["icon"];
  disabled?: boolean;
  newTab?: boolean;
};

const sidebarGroupLabels = new Set(sidebarItems.flatMap((group) => (group.label ? [group.label] : [])));

function getSubItemGroup(groupLabel: string | undefined, itemTitle: string) {
  return sidebarGroupLabels.has(itemTitle) ? (groupLabel ?? "Other") : itemTitle;
}

const primaryItems: SearchItem[] = sidebarItems.flatMap((group) =>
  group.items.flatMap((item) => {
    if (item.subItems) {
      return item.subItems.map((sub) => ({
        id: sub.id,
        group: getSubItemGroup(group.label, item.title),
        label: sub.title,
        url: sub.url,
        icon: item.icon,
        disabled: sub.disabled,
        newTab: sub.newTab,
      }));
    }
    return [
      {
        id: item.id,
        group: group.label ?? "Other",
        label: item.title,
        url: item.url,
        icon: item.icon,
        disabled: item.disabled,
        newTab: item.newTab,
      },
    ];
  }),
);

// Direct shortcuts to consolidated sub-views so ⌘J still reaches every tool in one keystroke
const quickJumpItems: SearchItem[] = [
  { id: "qj-deep-ide", group: "Quick Views", label: "Deep Agent IDE & Terminal", url: "/ai", icon: Terminal },
  { id: "qj-goals", group: "Quick Views", label: "Autonomous Goals", url: "/ai/goals", icon: Zap },
  { id: "qj-sched", group: "Quick Views", label: "Scheduled Workflows", url: "/ai/scheduled-tasks", icon: Zap },
  { id: "qj-recon-inv", group: "Quick Views", label: "Recon Asset Inventory (ScopeSentry)", url: "/scopesentry/asset-information/index", icon: Eye },
  { id: "qj-sync", group: "Quick Views", label: "Recon Sync Control", url: "/function/sync", icon: FolderSync },
  { id: "qj-traffic", group: "Quick Views", label: "HTTP Traffic", url: "/function/traffic", icon: Activity },
  { id: "qj-commands", group: "Quick Views", label: "Tool Execution (Commands)", url: "/function/commands", icon: Terminal },
  { id: "qj-llm-logs", group: "Quick Views", label: "LLM Recording Logs", url: "/function/llm-records", icon: Radio },
  { id: "qj-workspace", group: "Quick Views", label: "Workspace Files", url: "/function/workspace", icon: FolderOpen },
  { id: "qj-intercept", group: "Quick Views", label: "Command Interception Rules", url: "/system/intercept", icon: ShieldAlert },
  { id: "qj-blocklist", group: "Quick Views", label: "Asset Blocklist", url: "/system/intercept/assets", icon: ShieldAlert },
  { id: "qj-agent-profiles", group: "Quick Views", label: "Agent Routing Profiles & Pool", url: "/models?view=profiles", icon: Brain },
  { id: "qj-failover-pool", group: "Quick Views", label: "Failover Pool & Circuit Breaker", url: "/models?view=pool", icon: Zap },
  { id: "qj-retry-policy", group: "Quick Views", label: "Retry & Backoff Policy", url: "/models?view=retry", icon: ShieldCheck },
  { id: "qj-mcp", group: "Quick Views", label: "MCP Servers", url: "/system/mcp", icon: Plug },
  { id: "qj-skills", group: "Quick Views", label: "Agent Skills (SKILL.md)", url: "/system/skills", icon: Wrench },
  { id: "qj-playbooks", group: "Quick Views", label: "Playbook Library (pgvector)", url: "/system/playbooks", icon: Brain },
  { id: "qj-tools", group: "Quick Views", label: "Custom & Built-in Tools", url: "/system/tools", icon: Wrench },
  { id: "qj-plugins", group: "Quick Views", label: "IDE Subagents & Plugins", url: "/ai/plugins", icon: Bot },
  { id: "qj-ide-runtime", group: "Quick Views", label: "IDE Runtime Settings", url: "/ai/settings", icon: Settings2 },
  { id: "qj-access", group: "Quick Views", label: "Access Control (RBAC) & Audit Trail", url: "/system/access", icon: ShieldCheck },
  { id: "qj-notify", group: "Quick Views", label: "Alert Webhooks", url: "/system/notify", icon: BellRing },
  { id: "qj-channels", group: "Quick Views", label: "Interactive Bot Channels", url: "/ai/channels", icon: BellRing },
  { id: "qj-logs", group: "Quick Views", label: "System Backend Logs", url: "/system/logs", icon: Settings2 },
];

const searchItems: SearchItem[] = [...primaryItems, ...quickJumpItems];

function getAvailableItems(items: SearchItem[]) {
  return items.filter((item) => !item.disabled && !item.url.includes("coming-soon"));
}

const recommendations = getAvailableItems(searchItems);

function groupBy(items: SearchItem[]) {
  const groups = [...new Set(items.map((item) => item.group))];
  return groups.map((group) => ({
    group,
    items: items.filter((item) => item.group === group),
  }));
}

export function SearchDialog() {
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const router = useRouter();

  React.useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "j" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, []);

  const handleOpenChange = (value: boolean) => {
    setOpen(value);
    if (!value) setQuery("");
  };

  const handleSelect = (item: SearchItem) => {
    if (item.disabled) return;
    handleOpenChange(false);
    if (item.newTab) {
      window.open(item.url, "_blank", "noopener,noreferrer");
    } else {
      router.push(item.url);
    }
  };

  const renderGroups = (items: SearchItem[]) =>
    groupBy(items).map(({ group, items: groupItems }, index) => (
      <React.Fragment key={group}>
        {index > 0 && <CommandSeparator />}
        <CommandGroup heading={group}>
          {groupItems.map((item) => (
            <CommandItem
              disabled={item.disabled}
              key={`${group}-${item.id}`}
              value={`${item.group} ${item.label}`}
              onSelect={() => handleSelect(item)}
            >
              <span className="flex min-w-0 items-center gap-2">
                {item.icon && <item.icon />}
                <span className="truncate">{item.label}</span>
              </span>
            </CommandItem>
          ))}
        </CommandGroup>
      </React.Fragment>
    ));

  return (
    <>
      <Button
        onClick={() => handleOpenChange(true)}
        variant="link"
        className="px-0! font-normal text-muted-foreground hover:no-underline"
      >
        <Search data-icon="inline-start" />
        Search
        <kbd className="inline-flex h-5 select-none items-center gap-1 rounded border bg-muted px-1.5 font-medium text-[10px]">
          <span className="text-xs">⌘</span>J
        </kbd>
      </Button>
      <CommandDialog open={open} onOpenChange={handleOpenChange}>
        <Command>
          <CommandInput placeholder="Search pages, tools, MCP, traffic, profiles…" value={query} onValueChange={setQuery} />
          <CommandList>
            <CommandEmpty>No results found.</CommandEmpty>
            {renderGroups(recommendations)}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  );
}
