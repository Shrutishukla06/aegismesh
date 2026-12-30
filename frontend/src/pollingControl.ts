import { useSyncExternalStore } from "react";

let paused = false;
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of listeners) {
    listener();
  }
}

export function setAutoRefreshPaused(value: boolean): void {
  if (paused === value) return;
  paused = value;
  emit();
}

export function getAutoRefreshPaused(): boolean {
  return paused;
}

export function subscribeAutoRefresh(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useAutoRefreshPaused(): boolean {
  return useSyncExternalStore(
    subscribeAutoRefresh,
    getAutoRefreshPaused,
    getAutoRefreshPaused,
  );
}
