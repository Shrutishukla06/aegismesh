export type ConnectionStatus = "idle" | "loading" | "live" | "stale" | "paused";

export interface PollState<T> {
  data: T | null;
  error: string | null;
  errorCode: string | null;
  status: ConnectionStatus;
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
  polling: boolean;
}

export type PollAction<T> =
  | { type: "request_started"; at: number }
  | { type: "request_succeeded"; at: number; data: T }
  | { type: "request_failed"; at: number; message: string; code: string }
  | { type: "paused"; at: number }
  | { type: "reset" };

export function initialPollState<T>(polling = true): PollState<T> {
  return {
    data: null,
    error: null,
    errorCode: null,
    status: "idle",
    lastSuccessAt: null,
    lastAttemptAt: null,
    polling,
  };
}

/**
 * Pure polling state transition. A failed refresh never fabricates data or
 * advances lastSuccessAt: old data becomes explicitly stale instead.
 */
export function pollReducer<T>(
  state: PollState<T>,
  action: PollAction<T>,
): PollState<T> {
  switch (action.type) {
    case "reset":
      return initialPollState(state.polling);
    case "paused":
      return {
        ...state,
        status: state.data === null ? "paused" : "stale",
        lastAttemptAt: action.at,
      };
    case "request_started":
      return {
        ...state,
        status: state.data === null ? "loading" : state.status,
        lastAttemptAt: action.at,
      };
    case "request_succeeded":
      return {
        ...state,
        data: action.data,
        error: null,
        errorCode: null,
        status: "live",
        lastSuccessAt: action.at,
        lastAttemptAt: action.at,
      };
    case "request_failed":
      return {
        ...state,
        // Keep the last successful payload visible only as stale data; the
        // status, error and frozen lastSuccessAt make that explicit.
        error: action.message,
        errorCode: action.code,
        status: state.data === null ? "idle" : "stale",
        lastAttemptAt: action.at,
      };
  }
}

export function selectConnectionUnavailable(polling: boolean): boolean {
  return !polling;
}
