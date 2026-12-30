import {
  Component,
  useCallback,
  useEffect,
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

interface SectionDefinition {
  id: string;
  label: string;
  code: string;
  description: string;
  component: (props: PageProps) => ReactNode;
}

const SECTIONS: SectionDefinition[] = [
  {
    id: "overview",
    label: "Overview",
    code: "OV",
    description: "Security posture summary",
    component: OverviewPage,
  },
  {
    id: "agents",
    label: "Agent Monitoring",
    code: "AG",
    description: "Registration, heartbeat & health",
    component: AgentsPage,
  },
  {
    id: "threats",
    label: "Threat Reports",
    code: "TR",
    description: "Signed reports & verification",
    component: ThreatsPage,
  },
  {
    id: "intelligence",
    label: "Intelligence Sharing",
    code: "TI",
    description: "Shared intelligence & origins",
    component: IntelligenceSharingPage,
  },
  {
    id: "policy",
    label: "Policy Decisions",
    code: "PO",
    description: "Policy snapshots & outcomes",
    component: PolicyPage,
  },
  {
    id: "approvals",
    label: "Approvals & Kill Switch",
    code: "AP",
    description: "Approval queue & emergency stop",
    component: ApprovalsPage,
  },
  {
    id: "mitigation",
    label: "Mitigation Lifecycle",
    code: "MI",
    description: "Attempts, retries & recovery",
    component: MitigationPage,
  },
  {
    id: "activity",
    label: "Activity Timeline",
    code: "AC",
    description: "System audit feed",
    component: ActivityPage,
  },
  {
    id: "analytics",
    label: "System Analytics",
    code: "AN",
    description: "Trends, distributions & rates",
    component: AnalyticsPage,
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
          <span className="brand-mark" aria-hidden="true">
            AM
          </span>
          <div>
            <strong>AegisMesh</strong>
            <span>Centralized security monitoring</span>
          </div>
        </div>
        <h1>Operator sign-in</h1>
        <p className="muted">
          This dashboard reads live data from the authenticated operator APIs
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
  const [refreshSeconds, setRefreshSeconds] = useState(10);
  const paused = useAutoRefreshPaused();
  const sync = useSyncSummary();
  const connection = connectionState(sync);

  useEffect(() => {
    const onHashChange = () => {
      setActiveSection(sectionFromHash());
    };
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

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
    <div className={`app-shell ${sidebarOpen ? "sidebar-open" : ""}`}>
      <aside className="sidebar" aria-label="Dashboard navigation">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            AM
          </span>
          <div>
            <strong>AegisMesh</strong>
            <span>Security monitoring</span>
          </div>
        </div>
        <nav className="nav-list">
          {SECTIONS.map((section) => (
            <button
              key={section.id}
              type="button"
              className={`nav-item ${section.id === current.id ? "nav-active" : ""}`}
              onClick={() => navigate(section.id)}
              aria-current={section.id === current.id ? "page" : undefined}
              title={section.description}
            >
              <span className="nav-code" aria-hidden="true">
                {section.code}
              </span>
              <span className="nav-label">{section.label}</span>
            </button>
          ))}
        </nav>
        <div className="sidebar-footer">
          <span className="readonly-tag">Read-only operator view</span>
          <p>
            Mutations remain on the authenticated operator APIs and CLI. Dashboard
            polling only issues GET requests.
          </p>
        </div>
      </aside>

      {sidebarOpen && (
        <button
          type="button"
          className="sidebar-scrim"
          aria-label="Close navigation"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="button button-secondary menu-button"
              onClick={() => setSidebarOpen((open) => !open)}
              aria-label="Toggle navigation"
              aria-expanded={sidebarOpen}
            >
              Menu
            </button>
            <div>
              <span className="topbar-section">{current.label}</span>
              <span className="topbar-sub">{current.description}</span>
            </div>
          </div>
          <div className="topbar-right">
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
              Last sync: {sync.lastSuccessAt ? formatClock(sync.lastSuccessAt) : "never"}
            </span>
            <label className="topbar-control">
              <span>Auto-refresh</span>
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
              className="button button-secondary"
              onClick={() => setAutoRefreshPaused(!paused)}
              aria-pressed={paused}
              title="Pauses polling; existing data stays visible and is marked stale"
            >
              {paused ? "Resume polling" : "Pause polling"}
            </button>
            <button type="button" className="button button-ghost" onClick={onLock}>
              Lock
            </button>
          </div>
        </header>
        <main className="page-content">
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
