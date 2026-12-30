import { useSyncExternalStore } from "react";

export interface SyncState {
  lastSuccessAt: number | null;
  lastAttemptAt: number | null;
  lastError: string | null;
  lastErrorAt: number | null;
  consecutiveFailures: number;
}

const INITIAL_STATE: SyncState = {
  lastSuccessAt: null,
  lastAttemptAt: null,
  lastError: null,
  lastErrorAt: null,
  consecutiveFailures: 0,
};

let state: SyncState = INITIAL_STATE;
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of listeners) {
    listener();
  }
}

export function recordSyncSuccess(at: number = Date.now()): void {
  state = {
    lastSuccessAt: at,
    lastAttemptAt: at,
    lastError: null,
    lastErrorAt: null,
    consecutiveFailures: 0,
  };
  emit();
}

export function recordSyncFailure(at: number, message: string): void {
  state = {
    ...state,
    lastAttemptAt: at,
    lastError: message,
    lastErrorAt: at,
    consecutiveFailures: state.consecutiveFailures + 1,
  };
  emit();
}

export function resetSyncState(): void {
  state = INITIAL_STATE;
  emit();
}

export function subscribeSync(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function getSyncSnapshot(): SyncState {
  return state;
}

export function useSyncSummary(): SyncState {
  return useSyncExternalStore(subscribeSync, getSyncSnapshot, getSyncSnapshot);
}

export type SyncConnectionState = "idle" | "connected" | "degraded" | "disconnected";

export function connectionState(sync: SyncState): SyncConnectionState {
  if (sync.lastAttemptAt === null) return "idle";
  if (sync.consecutiveFailures > 0) {
    return sync.lastSuccessAt === null ? "disconnected" : "degraded";
  }
  return sync.lastSuccessAt === null ? "idle" : "connected";
}
