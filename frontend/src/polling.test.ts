import { describe, expect, it } from "vitest";

import { initialPollState, pollReducer, type PollState } from "./polling";
import {
  getAutoRefreshPaused,
  setAutoRefreshPaused,
  subscribeAutoRefresh,
} from "./pollingControl";

interface Payload {
  value: string;
}

describe("polling reducer", () => {
  it("moves from idle to loading to live and records last success", () => {
    let state: PollState<Payload> = initialPollState(true);
    state = pollReducer(state, { type: "request_started", at: 100 });
    expect(state.status).toBe("loading");
    expect(state.data).toBeNull();
    state = pollReducer(state, {
      type: "request_succeeded",
      at: 200,
      data: { value: "real" },
    });
    expect(state.status).toBe("live");
    expect(state.data).toEqual({ value: "real" });
    expect(state.lastSuccessAt).toBe(200);
    expect(state.error).toBeNull();
  });

  it("keeps last successful data as stale on failure without advancing lastSuccessAt", () => {
    let state: PollState<Payload> = initialPollState(true);
    state = pollReducer(state, {
      type: "request_succeeded",
      at: 200,
      data: { value: "real" },
    });
    state = pollReducer(state, {
      type: "request_failed",
      at: 500,
      message: "backend down",
      code: "network_error",
    });
    expect(state.data).toEqual({ value: "real" });
    expect(state.status).toBe("stale");
    expect(state.lastSuccessAt).toBe(200);
    expect(state.lastAttemptAt).toBe(500);
    expect(state.error).toBe("backend down");
    expect(state.errorCode).toBe("network_error");
  });

  it("reports idle with no data after a first-request failure", () => {
    let state: PollState<Payload> = initialPollState(true);
    state = pollReducer(state, {
      type: "request_failed",
      at: 50,
      message: "unreachable",
      code: "network_error",
    });
    expect(state.data).toBeNull();
    expect(state.status).toBe("idle");
    expect(state.lastSuccessAt).toBeNull();
    expect(state.errorCode).toBe("network_error");
  });

  it("marks data stale when paused after a successful sync", () => {
    let state: PollState<Payload> = initialPollState(true);
    state = pollReducer(state, {
      type: "request_succeeded",
      at: 10,
      data: { value: "real" },
    });
    state = pollReducer(state, { type: "paused", at: 20 });
    expect(state.status).toBe("stale");
    expect(state.data).toEqual({ value: "real" });
  });

  it("clears error state on the next success", () => {
    let state: PollState<Payload> = initialPollState(true);
    state = pollReducer(state, {
      type: "request_failed",
      at: 10,
      message: "down",
      code: "http_503",
    });
    state = pollReducer(state, {
      type: "request_succeeded",
      at: 20,
      data: { value: "ok" },
    });
    expect(state.error).toBeNull();
    expect(state.errorCode).toBeNull();
    expect(state.status).toBe("live");
  });
});

describe("auto-refresh control", () => {
  it("notifies subscribers once per pause/resume change", () => {
    setAutoRefreshPaused(false);
    const seen: boolean[] = [];
    const unsubscribe = subscribeAutoRefresh(() => {
      seen.push(getAutoRefreshPaused());
    });
    try {
      setAutoRefreshPaused(true);
      setAutoRefreshPaused(true);
      setAutoRefreshPaused(false);
      unsubscribe();
      setAutoRefreshPaused(true);
      expect(seen).toEqual([true, false]);
    } finally {
      setAutoRefreshPaused(false);
    }
  });
});
