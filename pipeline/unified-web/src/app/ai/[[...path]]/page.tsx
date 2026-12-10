import { redirect } from "next/navigation";

export const dynamic = "force-dynamic";

export default async function AIHostRoute({
  params,
}: {
  params: Promise<{ path?: string[] }>;
}) {
  const { path } = await params;
  // Retired IDE-duplicated views redirect cleanly to their unified counterparts:
  //   /ai, /ai/s/*, /ai/session* -> /chat (Agent Chat)
  //   /ai/settings               -> /system/settings (System Settings)
  //   /ai/live                   -> /function/traffic (Monitor & Logs)
  // Remaining unique automation modules (/ai/goals, /ai/scheduled-tasks,
  // /ai/plugins, /ai/channels) continue to mount seamlessly via UnifiedHost.
  if (!path || path.length === 0 || path[0] === "s" || path[0].startsWith("session")) {
    redirect("/chat");
  }
  if (path[0] === "settings") {
    redirect("/system/settings");
  }
  if (path[0] === "live") {
    redirect("/function/traffic");
  }
  return null;
}
