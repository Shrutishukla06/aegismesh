import type { SVGProps } from "react";

export type IconName =
  | "overview"
  | "agents"
  | "threats"
  | "intelligence"
  | "policy"
  | "approvals"
  | "mitigation"
  | "activity"
  | "analytics"
  | "lock"
  | "menu"
  | "collapse"
  | "expand"
  | "pause"
  | "play"
  | "refresh"
  | "shield"
  | "close";

const PATHS: Record<IconName, string[]> = {
  overview: [
    "M3.5 11.5 12 4l8.5 7.5",
    "M5.5 10.5V20h13v-9.5",
    "M9.5 20v-5.5h5V20",
  ],
  agents: [
    "M5 6.5h14v10H5z",
    "M8 20h8",
    "M12 16.5V20",
    "M8.5 10h.01M12 10h.01M15.5 10h.01",
  ],
  threats: [
    "M12 3.5 20 6.5v5c0 4.5-3 7.5-8 9-5-1.5-8-4.5-8-9v-5z",
    "M12 8v4.5",
    "M12 15.5h.01",
  ],
  intelligence: [
    "M6 7.5a2 2 0 1 0 0 .01M18 7.5a2 2 0 1 0 0 .01M12 17a2 2 0 1 0 0 .01",
    "M8 7.5h8M7 9.3l4 6.1M17 9.3l-4 6.1",
  ],
  policy: [
    "M7 4.5h10l1.5 3v12H5.5v-12z",
    "M8.5 11h7M8.5 14h7M8.5 17h4",
  ],
  approvals: [
    "M12 3.5 19 6.5v5c0 4.2-2.7 7-7 8.5-4.3-1.5-7-4.3-7-8.5v-5z",
    "m8.5 11.5 2.4 2.4 4.6-4.8",
  ],
  mitigation: [
    "M4.5 8.5h10M11 5l3.5 3.5L11 12",
    "M19.5 15.5h-10M13 12l-3.5 3.5L13 19",
  ],
  activity: [
    "M3.5 12h3l2.2-5.5L13 18l2.3-6h5.2",
  ],
  analytics: [
    "M4 19.5h16",
    "M6.5 16V9.5M11 16V5.5M15.5 16v-4M20 16V7.5",
  ],
  lock: [
    "M6.5 10.5h11v9h-11z",
    "M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5",
  ],
  menu: ["M4 7h16M4 12h16M4 17h16"],
  collapse: ["M4 5h16v14H4z", "M10 5v14", "m14.5 9-2.5 3 2.5 3"],
  expand: ["M4 5h16v14H4z", "M10 5v14", "m12.5 9 2.5 3-2.5 3"],
  pause: ["M8.5 5v14M15.5 5v14"],
  play: ["M8 5.5v13l10-6.5z"],
  refresh: [
    "M19 8.5V4.5l-2 2a8 8 0 1 0 1.8 8.5",
    "M19 4.5h-4",
  ],
  shield: [
    "M12 3.5 19 6.5v5c0 4.2-2.7 7-7 8.5-4.3-1.5-7-4.3-7-8.5v-5z",
  ],
  close: ["M6 6l12 12M18 6 6 18"],
};

export function Icon({
  name,
  size = 18,
  ...props
}: { name: IconName; size?: number } & Omit<SVGProps<SVGSVGElement>, "name">) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      {...props}
    >
      {PATHS[name].map((path) => (
        <path key={path} d={path} />
      ))}
    </svg>
  );
}

export function BrandMark({ size = 36 }: { size?: number }) {
  return (
    <span className="brand-mark" style={{ width: size, height: size }} aria-hidden="true">
      <svg viewBox="0 0 36 36" width={size} height={size} fill="none">
        <path
          d="M18 4.5 29 8.3v8.1c0 6.6-4.4 10.9-11 13.1-6.6-2.2-11-6.5-11-13.1V8.3z"
          stroke="currentColor"
          strokeWidth="1.8"
          strokeLinejoin="round"
        />
        <circle cx="18" cy="12" r="2.1" fill="currentColor" />
        <circle cx="13.2" cy="21" r="2.1" fill="currentColor" />
        <circle cx="22.8" cy="21" r="2.1" fill="currentColor" />
        <path
          d="m16.4 13.6-2.1 5.3m5.3-5.3 2.1 5.3m-7.6 1.4h6.8"
          stroke="currentColor"
          strokeWidth="1.4"
          strokeLinecap="round"
        />
      </svg>
    </span>
  );
}
