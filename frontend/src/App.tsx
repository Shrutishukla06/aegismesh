import {
  Component,
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";

import { formatClock, formatDateTime } from "./format";
import {
  setAutoRefreshPaused,
  useAutoRefreshPaused,
} from "./pollingControl";
import { connectionState, resetSyncState, useSyncSummary } from "./syncStore";
import { OverviewPage } from "./pages/OverviewPage";
import { AgentsPage } from "./pages/AgentsPage";
import { ThreatsPage } from "./pages/ThreatsPage";
import { IntelligenceSharingPage } from "./pages/IntelligenceSharingPage";
import { PolicyPage } from "./pages/PolicyPage";
import { MitigationPage } from "./pages/MitigationPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { ActivityPage } from "./pages/ActivityPage";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import type { PageProps } from "./pageTypes";
import { BrandMark, Icon, type IconName } from "./components/icons";

interface SectionDefinition {
  id: string;
  label: string;
  code: string;
  description: string;
  group: "Monitor" | "Operate" | "Investigate";
  icon: IconName;
  component: (props: PageProps) => ReactNode;
}

const SECTIONS: SectionDefinition[] = [
  {
    id: "overview",
    label: "Overview",
    code: "OV",
    description: "Security posture summary",
    group: "Monitor",
    icon: "overview",
    component: OverviewPage,
  },
  {
    id: "agents",
    label: "Agent Monitoring",
    code: "AG",
    description: "Registration, heartbeat & health",
    group: "Monitor",
    icon: "agents",
    component: AgentsPage,
  },
  {
    id: "threats",
    label: "Threat Reports",
    code: "TR",
    description: "Signed reports & verification",
    group: "Monitor",
    icon: "threats",
    component: ThreatsPage,
  },
  {
    id: "intelligence",
    label: "Intelligence Sharing",
    code: "TI",
    description: "Shared intelligence & origins",
    group: "Monitor",
    icon: "intelligence",
    component: IntelligenceSharingPage,
  },
  {
    id: "policy",
    label: "Policy Decisions",
    code: "PO",
    description: "Policy snapshots & outcomes",
    group: "Operate",
    icon: "policy",
    component: PolicyPage,
  },
  {
    id: "approvals",
    label: "Approvals & Kill Switch",
    code: "AP",
    description: "Approval queue & emergency stop",
    group: "Operate",
    icon: "approvals",
    component: ApprovalsPage,
  },
  {
    id: "mitigation",
    label: "Mitigation Lifecycle",
    code: "MI",
    description: "Attempts, retries & recovery",
    group: "Operate",
    icon: "mitigation",
    component: MitigationPage,
  },
  {
    id: "activity",
    label: "Activity Timeline",
    code: "AC",
    description: "System audit feed",
    group: "Investigate",
    icon: "activity",
    component: ActivityPage,
  },
  {
    id: "analytics",
    label: "System Analytics",
    code: "AN",
    description: "Trends, distributions & rates",
    group: "Investigate",
    icon: "analytics",
    component: AnalyticsPage,
  },
];

const NAV_GROUPS: Array<{ label: SectionDefinition["group"]; items: SectionDefinition[] }> = [
  { label: "Monitor", items: SECTIONS.filter((section) => section.group === "Monitor") },
  { label: "Operate", items: SECTIONS.filter((section) => section.group === "Operate") },
  {
    label: "Investigate",
    items: SECTIONS.filter((section) => section.group === "Investigate"),
  },
];

const SECTION_IDS = new Set(SECTIONS.map((section) => section.id));

function sectionFromHash(): string {
  if (typeof window === "undefined") return "overview";
  const raw = window.location.hash.replace(/^#\/?/, "").split("?")[0];
  return SECTION_IDS.has(raw) ? raw : "overview";
}

class DashboardErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  render() {
    if (this.state.error) {
      return (
        <div className="error-banner" role="alert">
          <div>
            <strong>Dashboard view failed to render</strong>
            <p>{this.state.error.message}</p>
          </div>
          <button
            type="button"
            className="button button-secondary"
            onClick={() => this.setState({ error: null })}
          >
            Retry view
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}

function LoginScreen({ onUnlock }: { onUnlock: (token: string) => void }) {
  const [value, setValue] = useState("");
  const [validationError, setValidationError] = useState<string | null>(null);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = value.trim();
    if (!trimmed) {
      setValidationError("Enter the operator bearer token configured on the backend.");
      return;
    }
    setValidationError(null);
    setValue("");
    onUnlock(trimmed);
  };

  return (
    <div className="auth-screen">
      <div className="auth-card">
        <div className="brand brand-large">
          <BrandMark size={44} />
          <div>
            <strong>AegisMesh</strong>
            <span>Security operations console</span>
          </div>
        </div>
        <p className="auth-kicker">
          <span className="status-dot" aria-hidden="true" />
          Restricted operator access
        </p>
        <h1>Sign in to monitor</h1>
        <p className="muted auth-lead">
          This read-only console reads live data from the authenticated operator APIs
          (<code>/api/v1/operator/dashboard/*</code>). Enter the operator bearer token
          configured as <code>AEGIS_OPERATOR_TOKEN</code> on the backend.
        </p>
        <form onSubmit={submit} className="auth-form" autoComplete="off">
          <label>
            <span>Operator token</span>
            <input
              type="password"
              name="operator-token"
              value={value}
              onChange={(event) => setValue(event.target.value)}
              placeholder="Paste operator bearer token"
              autoComplete="off"
              spellCheck={false}
              autoFocus
            />
          </label>
          {validationError && <p className="form-error">{validationError}</p>}
          <button type="submit" className="button button-primary button-wide">
            <Icon name="lock" size={15} />
            Unlock dashboard
          </button>
        </form>
        <ul className="auth-notes">
          <li>
            The token is held in memory for this browser tab only. It is never written
            to storage, cookies, URLs or logs, and is cleared on reload or lock.
          </li>
          <li>
            No dashboard data is requested until a token is entered. If the backend has
            no operator token configured, the APIs fail closed with HTTP 503.
          </li>
          <li>
            This UI is read-only and cannot evaluate policy, approve requests, change
            kill switches or execute mitigation.
          </li>
        </ul>
      </div>
    </div>
  );
}

function DashboardShell({
  token,
  onLock,
}: {
  token: string;
  onLock: () => void;
}) {
  const [activeSection, setActiveSection] = useState(sectionFromHash);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [refreshSeconds, setRefreshSeconds] = useState(10);
  const paused = useAutoRefreshPaused();
  const sync = useSyncSummary();
  const connection = connectionState(sync);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const sidebarCloseRef = useRef<HTMLButtonElement>(null);

  const closeMobileNav = useCallback((restoreFocus = true) => {
    setSidebarOpen(false);
    if (restoreFocus) {
      window.requestAnimationFrame(() => menuButtonRef.current?.focus());
    }
  }, []);

  useEffect(() => {
    const onHashChange = () => {
      setActiveSection(sectionFromHash());
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  useEffect(() => {
    if (!sidebarOpen) return;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    let frame = window.requestAnimationFrame(() => {
      frame = window.requestAnimationFrame(() => sidebarCloseRef.current?.focus());
    });
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") closeMobileNav();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.cancelAnimationFrame(frame);
      document.body.style.overflow = previousOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [sidebarOpen, closeMobileNav]);

  const navigate = useCallback((sectionId: string) => {
    const nextHash = `#/${sectionId}`;
    if (window.location.hash !== nextHash) {
      window.location.hash = nextHash;
    }
    setActiveSection(sectionId);
    setSidebarOpen(false);
    window.scrollTo({ top: 0 });
  }, []);

  const current =
    SECTIONS.find((section) => section.id === activeSection) ?? SECTIONS[0];
  const ActiveComponent = current.component;
  const refreshMs = refreshSeconds * 1000;

  const connectionLabel: Record<typeof connection, string> = {
    idle: "Waiting for first sync",
    connected: "Live · connected",
    degraded: "Degraded · stale data",
    disconnected: "Backend unreachable",
  };

  return (
    <div
      className={`app-shell ${sidebarOpen ? "sidebar-open" : ""} ${
        sidebarCollapsed ? "sidebar-collapsed" : ""
      }`}
    >
      <a className="skip-link" href="#main-content">
        Skip to main content
      </a>
      <aside id="dashboard-sidebar" className="sidebar" aria-label="Dashboard navigation">
        <div className="brand sidebar-brand">
          <BrandMark size={34} />
          <div className="brand-copy">
            <strong>AegisMesh</strong>
            <span>Security operations</span>
          </div>
          <button
            ref={sidebarCloseRef}
            type="button"
            className="button button-secondary button-small sidebar-close"
            onClick={() => closeMobileNav()}
            aria-label="Close navigation"
            title="Close navigation"
          >
            <Icon name="close" size={14} />
          </button>
        </div>
        <nav className="nav-list" aria-label="Primary modules">
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <span className="nav-group-label">{group.label}</span>
              {group.items.map((section) => (
                <button
                  key={section.id}
                  type="button"
                  className={`nav-item ${section.id === current.id ? "nav-active" : ""}`}
                  onClick={() => navigate(section.id)}
                  aria-current={section.id === current.id ? "page" : undefined}
                  aria-label={section.label}
                  title={`${section.label} — ${section.description}`}
                >
                  <span className="nav-icon" aria-hidden="true">
                    <Icon name={section.icon} size={18} />
                  </span>
                  <span className="nav-label">{section.label}</span>
                  <span className="nav-code" aria-hidden="true">
                    {section.code}
                  </span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <button
            type="button"
            className="sidebar-toggle"
            onClick={() => setSidebarCollapsed((collapsed) => !collapsed)}
            aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-pressed={sidebarCollapsed}
            title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            <Icon name={sidebarCollapsed ? "expand" : "collapse"} size={17} />
            <span className="collapse-label">
              {sidebarCollapsed ? "Expand rail" : "Collapse rail"}
            </span>
          </button>
          <div className="sidebar-footer">
            <span className="readonly-tag">
              <Icon name="shield" size={13} />
              Read-only operator view
            </span>
            <p>
              Mutations remain on the authenticated operator APIs and CLI. Dashboard
              polling only issues GET requests.
            </p>
          </div>
        </div>
      </aside>

      {sidebarOpen && (
        <button
          type="button"
          className="sidebar-scrim"
          aria-label="Close navigation"
          onClick={() => closeMobileNav()}
        />
      )}

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button
              ref={menuButtonRef}
              type="button"
              className="button button-secondary menu-button"
              onClick={() => setSidebarOpen((open) => !open)}
              aria-label="Toggle navigation"
              aria-expanded={sidebarOpen}
              aria-controls="dashboard-sidebar"
            >
              <Icon name="menu" size={17} />
              <span>Menu</span>
            </button>
            <div className="topbar-heading">
              <span className="topbar-section">{current.label}</span>
              <span className="topbar-sub">{current.description}</span>
            </div>
          </div>
          <div className="topbar-right">
            <div className="topbar-status" role="status" aria-live="polite">
              <span
                className={`connection-pill connection-${connection}`}
                title={
                  sync.lastError
                    ? `Last error: ${sync.lastError}`
                    : "Polling status across active dashboard requests"
                }
              >
                <span className="status-dot" aria-hidden="true" />
                {connectionLabel[connection]}
                {sync.consecutiveFailures > 1 && ` (${sync.consecutiveFailures} failures)`}
              </span>
              <span className="last-sync" title={formatDateTime(sync.lastSuccessAt)}>
                <span className="last-sync-label">Last sync</span>
                <strong>{sync.lastSuccessAt ? formatClock(sync.lastSuccessAt) : "never"}</strong>
              </span>
            </div>
            <span className="topbar-divider" aria-hidden="true" />
            <label className="topbar-control">
              <span>Refresh</span>
              <select
                value={refreshSeconds}
                onChange={(event) => setRefreshSeconds(Number(event.target.value))}
                aria-label="Auto-refresh interval"
              >
                <option value={5}>5s</option>
                <option value={10}>10s</option>
                <option value={30}>30s</option>
                <option value={60}>60s</option>
              </select>
            </label>
            <button
              type="button"
              className="button button-secondary button-compact"
              onClick={() => setAutoRefreshPaused(!paused)}
              aria-pressed={paused}
              aria-label={paused ? "Resume polling" : "Pause polling"}
              title="Pauses polling; existing data stays visible and is marked stale"
            >
              <Icon name={paused ? "play" : "pause"} size={14} />
              <span>{paused ? "Resume" : "Pause"}</span>
            </button>
            <span className="topbar-divider" aria-hidden="true" />
            <span className="operator-chip" title="In-memory read-only operator session">
              <Icon name="lock" size={13} />
              Operator session
            </span>
            <button
              type="button"
              className="button button-ghost button-compact"
              onClick={onLock}
              title="Clear the operator token from this tab"
            >
              Lock
            </button>
          </div>
        </header>
        <main className="page-content" id="main-content" tabIndex={-1}>
          <DashboardErrorBoundary key={current.id}>
            <ActiveComponent token={token} refreshMs={refreshMs} />
          </DashboardErrorBoundary>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const [token, setToken] = useState("");

  const unlock = (value: string) => {
    resetSyncState();
    setAutoRefreshPaused(false);
    setToken(value);
    if (!window.location.hash) {
      window.history.replaceState(null, "", "#/overview");
    }
  };

  const lock = () => {
    setToken("");
    setAutoRefreshPaused(false);
    resetSyncState();
  };

  if (!token) {
    return <LoginScreen onUnlock={unlock} />;
  }

  return <DashboardShell token={token} onLock={lock} />;
}
