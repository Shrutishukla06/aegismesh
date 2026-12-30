import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ApiError, apiGet, buildDashboardUrl } from "./api";
import {
  connectionState,
  getSyncSnapshot,
  recordSyncSuccess,
  resetSyncState,
  type SyncState,
} from "./syncStore";
import { formatDuration, humanize, sortedEntries } from "./format";

function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

describe("apiGet", () => {
  beforeEach(() => {
    resetSyncState();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("sends the operator bearer token and records a successful sync", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await apiGet<{ ok: boolean }>("/overview", "secret-token");

    expect(result).toEqual({ ok: true });
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/operator/dashboard/overview");
    expect(options.method).toBe("GET");
    expect(options.headers.Authorization).toBe("Bearer secret-token");
    expect(options.cache).toBe("no-store");
    expect(getSyncSnapshot().lastSuccessAt).not.toBeNull();
    expect(getSyncSnapshot().consecutiveFailures).toBe(0);
  });

  it("turns API error envelopes into ApiError and records failure", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(
          {
            error: {
              code: "operator_auth_unconfigured",
              message: "Operator auth is not configured.",
              request_id: "req-123",
            },
          },
          503,
          { "x-request-id": "req-header" },
        ),
      ),
    );

    await expect(apiGet("/overview", "token")).rejects.toMatchObject({
      name: "ApiError",
      status: 503,
      code: "operator_auth_unconfigured",
      message: "Operator auth is not configured.",
      requestId: "req-123",
    });
    expect(getSyncSnapshot().consecutiveFailures).toBe(1);
    expect(getSyncSnapshot().lastError).toBe("Operator auth is not configured.");
  });

  it("reports network errors without fabricating data", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Failed to fetch")));

    const error = await apiGet("/overview", "token").catch((err: unknown) => err);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(0);
    expect((error as ApiError).code).toBe("network_error");
    expect(getSyncSnapshot().consecutiveFailures).toBe(1);
  });

  it("rejects unexpected non-JSON successes instead of treating them as data", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response("<!doctype html><html></html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        }),
      ),
    );

    await expect(apiGet("/overview", "token")).rejects.toMatchObject({
      code: "invalid_response",
    });
    expect(getSyncSnapshot().consecutiveFailures).toBe(1);
  });

  it("does not count an aborted request as a backend failure", async () => {
    recordSyncSuccess(123);
    const abortError = new DOMException("Aborted", "AbortError");
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(abortError));

    await expect(apiGet("/overview", "token")).rejects.toBe(abortError);
    expect(getSyncSnapshot().consecutiveFailures).toBe(0);
    expect(getSyncSnapshot().lastSuccessAt).toBe(123);
  });
});

describe("sync connection state", () => {
  const base: SyncState = {
    lastSuccessAt: null,
    lastAttemptAt: null,
    lastError: null,
    lastErrorAt: null,
    consecutiveFailures: 0,
  };

  it("distinguishes idle, connected, degraded and disconnected", () => {
    expect(connectionState(base)).toBe("idle");
    expect(connectionState({ ...base, lastAttemptAt: 1, lastSuccessAt: 1 })).toBe(
      "connected",
    );
    expect(
      connectionState({
        ...base,
        lastAttemptAt: 2,
        lastSuccessAt: 1,
        consecutiveFailures: 1,
      }),
    ).toBe("degraded");
    expect(
      connectionState({ ...base, lastAttemptAt: 1, consecutiveFailures: 1 }),
    ).toBe("disconnected");
  });
});

describe("dashboard URL builder", () => {
  it("builds dashboard endpoints with sorted query parameters", () => {
    expect(buildDashboardUrl("/agents", { limit: 20, offset: 0, status: "" })).toBe(
      "/api/v1/operator/dashboard/agents?limit=20&offset=0",
    );
  });
});

describe("format helpers", () => {
  it("formats durations and identifiers", () => {
    expect(formatDuration(45)).toBe("45s");
    expect(formatDuration(125)).toBe("2m 5s");
    expect(formatDuration(3725)).toBe("1h 2m");
  });

  it("humanizes backend enum values and sorts counts descending", () => {
    expect(humanize("awaiting_approval")).toBe("Awaiting Approval");
    expect(sortedEntries({ pending: 2, approved: 5, rejected: 5 })).toEqual([
      ["approved", 5],
      ["rejected", 5],
      ["pending", 2],
    ]);
  });
});
