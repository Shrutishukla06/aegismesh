import { useCallback, useEffect, useMemo, useReducer, useRef } from "react";

import { ApiError, apiGet } from "./api";
import { getAutoRefreshPaused, useAutoRefreshPaused } from "./pollingControl";
import {
  initialPollState,
  pollReducer,
  type PollState,
} from "./polling";
import type { QueryParams } from "./types";

export interface PollingOptions {
  intervalMs: number;
  enabled?: boolean;
}

export interface PollingResult<T> extends PollState<T> {
  refresh: () => void;
}

function errorMessage(error: unknown): { message: string; code: string } {
  if (error instanceof ApiError) {
    return { message: error.message, code: error.code };
  }
  if (error instanceof DOMException && error.name === "AbortError") {
    return { message: "Request cancelled.", code: "aborted" };
  }
  return { message: "Unexpected dashboard request failure.", code: "unknown_error" };
}

export function usePolling<T>(
  path: string | null,
  token: string,
  params: QueryParams | null,
  options: PollingOptions,
): PollingResult<T> {
  const intervalMs = Math.max(1000, options.intervalMs);
  const enabled = (options.enabled ?? true) && !!token && !!path;
  const paused = useAutoRefreshPaused();
  const [state, dispatch] = useReducer(
    pollReducer<T>,
    enabled,
    initialPollState,
  );
  const paramsKey = useMemo(() => JSON.stringify(params ?? {}), [params]);
  const manualRequested = useRef(false);
  const [manualTick, forceRefresh] = useReducer((value: number) => value + 1, 0);

  const refresh = useCallback(() => {
    manualRequested.current = true;
    forceRefresh();
  }, []);

  useEffect(() => {
    dispatch({ type: "reset" });
  }, [path, paramsKey, token]);

  useEffect(() => {
    if (!enabled || !path) {
      return;
    }
    const manual = manualRequested.current;
    manualRequested.current = false;
    if ((paused || getAutoRefreshPaused()) && !manual) {
      dispatch({ type: "paused", at: Date.now() });
      return;
    }

    let disposed = false;
    let timer: number | null = null;
    let activeController: AbortController | null = null;
    const parsedParams = JSON.parse(paramsKey) as QueryParams;

    const scheduleNext = () => {
      if (disposed || getAutoRefreshPaused()) return;
      timer = window.setTimeout(tick, intervalMs);
    };

    const tick = async () => {
      if (disposed) return;
      if (typeof document !== "undefined" && document.hidden) {
        dispatch({ type: "paused", at: Date.now() });
        scheduleNext();
        return;
      }
      activeController?.abort();
      const controller = new AbortController();
      activeController = controller;
      const startedAt = Date.now();
      dispatch({ type: "request_started", at: startedAt });
      try {
        const data = await apiGet<T>(path, token, parsedParams, controller.signal);
        if (disposed) return;
        dispatch({ type: "request_succeeded", at: Date.now(), data });
      } catch (error) {
        if (disposed || (error instanceof DOMException && error.name === "AbortError")) {
          return;
        }
        const detail = errorMessage(error);
        dispatch({
          type: "request_failed",
          at: Date.now(),
          message: detail.message,
          code: detail.code,
        });
      } finally {
        scheduleNext();
      }
    };

    void tick();
    return () => {
      disposed = true;
      if (timer !== null) window.clearTimeout(timer);
      activeController?.abort();
    };
  }, [enabled, path, token, paramsKey, intervalMs, manualTick, paused]);

  return { ...state, refresh };
}
