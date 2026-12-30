export interface PageProps {
  token: string;
  refreshMs: number;
}

export function pageTitle(titles: Record<string, string>, section: string): string {
  return titles[section] ?? "AegisMesh";
}
