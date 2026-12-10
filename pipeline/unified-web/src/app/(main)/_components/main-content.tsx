"use client";

import type { ReactNode } from "react";
import { usePathname } from "next/navigation";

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

function isViewportLocked(pathname: string) {
  const normalized = pathname.replace(/\/+$/, "");
  return normalized === "/chat" || normalized.startsWith("/chat/");
}

export function MainContent({ children }: { children: ReactNode }) {
  const pathname = usePathname();

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  if (isViewportLocked(pathname)) {
    return (
      <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
        {children}
      </div>
    );
  }

  return (
    <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-4 has-data-[content-padding=false]:p-0 md:p-6 md:has-data-[content-padding=false]:p-0">
      {children}
    </div>
  );
}
