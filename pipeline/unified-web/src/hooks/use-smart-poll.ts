"use client";

import * as React from "react";

/**
 * Visibility-aware, non-overlapping interval polling hook.
 * - Pauses automatically when the browser tab is hidden (`document.visibilityState === "hidden"`).
 * - Never stacks overlapping requests when an async poll is still in flight.
 * - Immediately triggers a single catch-up refresh when returning to a visible tab.
 */
export function useSmartPoll(
  callback: () => unknown | Promise<unknown>,
  intervalMs: number | null | false | undefined,
  options?: {
    enabled?: boolean;
    refreshOnVisible?: boolean;
  },
): void {
  const enabled = options?.enabled ?? true;
  const refreshOnVisible = options?.refreshOnVisible ?? true;
  const cbRef = React.useRef(callback);
  cbRef.current = callback;

  const inFlightRef = React.useRef(false);
  const lastRunAtRef = React.useRef<number>(Date.now());

  const runSafe = React.useCallback(async () => {
    if (inFlightRef.current) return;
    if (typeof document !== "undefined" && document.visibilityState === "hidden") {
      return;
    }
    inFlightRef.current = true;
    try {
      await cbRef.current();
    } finally {
      lastRunAtRef.current = Date.now();
      inFlightRef.current = false;
    }
  }, []);

  React.useEffect(() => {
    if (!enabled || !intervalMs || intervalMs <= 0) return;

    const timer = window.setInterval(() => {
      void runSafe();
    }, intervalMs);

    const onVisibilityChange = () => {
      if (
        refreshOnVisible &&
        typeof document !== "undefined" &&
        document.visibilityState === "visible" &&
        Date.now() - lastRunAtRef.current >= Math.min(intervalMs, 3000)
      ) {
        void runSafe();
      }
    };

    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibilityChange);
    }
    return () => {
      window.clearInterval(timer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibilityChange);
      }
    };
  }, [enabled, intervalMs, refreshOnVisible, runSafe]);
}
