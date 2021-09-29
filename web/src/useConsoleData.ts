import { useCallback, useEffect, useRef, useState } from "react";

import type { ApiClient } from "./api";
import { POLL_BASE_MS, nextPollDelay } from "./lib/backoff";
import type { EventRecord, StatsResponse, TokenRecord } from "./types";

export interface ConsoleSnapshot {
  stats: StatsResponse;
  tokens: TokenRecord[];
  events: EventRecord[];
}

export interface ConsoleData {
  snapshot: ConsoleSnapshot | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
  lastUpdated: Date | null;
  paused: boolean;
  refresh: () => Promise<void>;
  setPaused: (paused: boolean) => void;
}

export function useConsoleData(api: ApiClient): ConsoleData {
  const [snapshot, setSnapshot] = useState<ConsoleSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [paused, setPausedState] = useState(false);
  const delayRef = useRef(POLL_BASE_MS);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      const [stats, tokens, events] = await Promise.all([
        api.getStats(),
        api.listTokens({ limit: 100 }),
        api.listEvents(50)
      ]);
      if (!mountedRef.current) {
        return;
      }
      delayRef.current = nextPollDelay(delayRef.current, true);
      setSnapshot({ stats, tokens: tokens.items, events: events.items });
      setError(null);
      setLastUpdated(new Date());
      setLoading(false);
    } catch (caught) {
      if (!mountedRef.current) {
        return;
      }
      delayRef.current = nextPollDelay(delayRef.current, false);
      setError(caught instanceof Error ? caught.message : "request failed");
      setLoading(false);
    } finally {
      if (mountedRef.current) {
        setRefreshing(false);
      }
    }
  }, [api]);

  useEffect(() => {
    if (paused) {
      return;
    }
    let cancelled = false;
    let timer = 0;
    const schedule = (): void => {
      timer = window.setTimeout(() => {
        void refresh().then(() => {
          if (!cancelled) {
            schedule();
          }
        });
      }, delayRef.current);
    };
    void refresh().then(() => {
      if (!cancelled) {
        schedule();
      }
    });
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [paused, refresh]);

  const setPaused = useCallback((next: boolean) => {
    setPausedState(next);
  }, []);

  return {
    snapshot,
    error,
    loading,
    refreshing,
    lastUpdated,
    paused,
    refresh,
    setPaused
  };
}
