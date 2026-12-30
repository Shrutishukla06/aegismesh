import { recordSyncFailure, recordSyncSuccess } from "./syncStore";
import type { QueryParams } from "./types";

const RAW_API_BASE = import.meta.env.VITE_API_BASE_URL as string | undefined;
const API_BASE = RAW_API_BASE ? RAW_API_BASE.replace(/\/+$/, "") : "";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;

  constructor(
    message: string,
    options: { status: number; code: string; requestId?: string | null },
  ) {
    super(message);
    this.name = "ApiError";
    this.status = options.status;
    this.code = options.code;
    this.requestId = options.requestId ?? null;
  }
}

export function buildQueryString(params: QueryParams = {}): string {
  const search = new URLSearchParams();
  const keys = Object.keys(params).sort();
  for (const key of keys) {
    const value = params[key];
    if (value === undefined || value === null || value === "") {
      continue;
    }
    search.set(key, String(value));
  }
  const rendered = search.toString();
  return rendered ? `?${rendered}` : "";
}

export function buildDashboardUrl(path: string, params?: QueryParams): string {
  const normalized = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE}/api/v1/operator/dashboard${normalized}${buildQueryString(params)}`;
}

export async function apiGet<T>(
  path: string,
  token: string,
  params?: QueryParams,
  signal?: AbortSignal,
): Promise<T> {
  const url = buildDashboardUrl(path, params);
  const attemptedAt = Date.now();
  let response: Response;
  try {
    response = await fetch(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${token}`,
      },
      signal,
      cache: "no-store",
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw error;
    }
    const message =
      "The dashboard backend could not be reached. No live data is being shown.";
    recordSyncFailure(attemptedAt, message);
    throw new ApiError(message, { status: 0, code: "network_error" });
  }

  let body: unknown = null;
  const contentType = response.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    try {
      body = await response.json();
    } catch {
      body = null;
    }
  }

  if (!response.ok) {
    const envelope = body as
      | {
          error?: {
            code?: string;
            message?: string;
            details?: unknown;
          };
          detail?: unknown;
        }
      | null;
    const errorObject = envelope?.error;
    const code =
      typeof errorObject?.code === "string"
        ? errorObject.code
        : `http_${response.status}`;
    let message =
      typeof errorObject?.message === "string"
        ? errorObject.message
        : `Dashboard request failed with HTTP ${response.status}.`;
    if (!errorObject && typeof envelope?.detail === "string") {
      message = envelope.detail;
    } else if (!errorObject && Array.isArray(envelope?.detail)) {
      message = "Dashboard request validation failed.";
    }
    let requestId: string | null = response.headers.get("x-request-id");
    if (
      typeof (errorObject as { request_id?: unknown } | undefined)?.request_id ===
      "string"
    ) {
      requestId = String((errorObject as { request_id: string }).request_id);
    }
    recordSyncFailure(attemptedAt, message);
    throw new ApiError(message, {
      status: response.status,
      code,
      requestId,
    });
  }

  if (!contentType.includes("application/json") || body === null) {
    const message =
      "The dashboard backend returned an unexpected non-JSON response. No live data is being shown.";
    recordSyncFailure(attemptedAt, message);
    throw new ApiError(message, {
      status: response.status,
      code: "invalid_response",
      requestId: response.headers.get("x-request-id"),
    });
  }

  recordSyncSuccess(attemptedAt);
  return body as T;
}
