import { useEffect, useMemo, useState } from "react";
import "./App.css";

const API = import.meta.env.VITE_API_BASE_URL || "";

/* =========================================================
   API HELPER
========================================================= */

async function api(url, options = {}) {
  const response = await fetch(`${API}${url}`, {
    ...options,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });

  const text = await response.text();

  let data;

  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }

  if (!response.ok) {
    const error = new Error(data?.detail || "Request failed");
    error.status = response.status;
    throw error;
  }

  return data;
}
function isValidReviewKey(value) {
  return /^[\x21-\x7E]+$/.test(value.trim());
}
/* =========================================================
   GENERAL HELPERS
========================================================= */

function formatDate(value) {
  if (!value) return "—";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  return date.toLocaleString();
}

function shortText(value, length = 90) {
  if (!value) return "—";

  const text = String(value);

  return text.length > length
    ? `${text.slice(0, length)}...`
    : text;
}

function getSeverityValue(value) {
  if (value === null || value === undefined) {
    return "Unknown";
  }

  if (typeof value === "object") {
    const result =
      value.level ??
      value.severity ??
      value.value ??
      value.name ??
      value.label ??
      value.category ??
      value.level_name ??
      value.type ??
      value.description;

    if (result !== null && result !== undefined) {
      return String(result);
    }

    return "Unknown";
  }

  return String(value);
}

function getRiskValue(value) {
  if (!value) return "Unknown";

  if (typeof value === "object") {
    return String(
      value.level ||
        value.risk_level ||
        value.value ||
        value.name ||
        value.label ||
        "Unknown"
    );
  }

  return String(value);
}

function getRiskScoreValue(value) {
  if (!value || typeof value !== "object") {
    return "—";
  }

  return (
    value.score ??
    value.risk_score ??
    value.value_score ??
    value.numeric_score ??
    value.fix_risk_score ??
    "—"
  );
}

function getSeverityClass(value) {
  const severity = String(value || "").toLowerCase();

  if (severity.includes("critical")) return "critical";
  if (severity.includes("high")) return "high";
  if (severity.includes("medium")) return "medium";

  return "low";
}

function getRiskClass(value) {
  const risk = String(value || "").toLowerCase();

  if (risk.includes("high")) return "risk-high";
  if (risk.includes("medium")) return "risk-medium";

  return "risk-low";
}

/* =========================================================
   APP
========================================================= */

function App() {
  const [page, setPage] = useState("dashboard");
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const [user, setUser] = useState(null);
  const [authLoading, setAuthLoading] = useState(true);

  useEffect(() => {
  let cancelled = false;

  const wait = (ms) =>
    new Promise((resolve) => setTimeout(resolve, ms));

  async function checkSession() {
    const retryDelays = [3000, 5000, 8000, 12000, 15000, 15000];

    for (let attempt = 0; attempt <= retryDelays.length; attempt++) {
      try {
        const currentUser = await api("/api/auth/me");

        if (!cancelled) {
          setUser(currentUser);
        }

        break;
      } catch (error) {
        const temporaryFailure =
          !error.status || error.status >= 500;

        if (!temporaryFailure || attempt === retryDelays.length) {
          if (!cancelled) {
            setUser(null);
          }
          break;
        }

        await wait(retryDelays[attempt]);
      }
    }

    if (!cancelled) {
      setAuthLoading(false);
    }
  }

  checkSession();

  return () => {
    cancelled = true;
  };
}, []);

  const navigate = (nextPage) => {
    setPage(nextPage);
    setSidebarOpen(false);
  };

  const openIncident = (incident) => {
    if (!incident) return;

    setSelectedIncident(incident);
    setPage("incident");
    setSidebarOpen(false);
  };

  const handleLogout = async () => {
    try {
      await api("/api/auth/logout", {
        method: "POST",
      });
    } catch (error) {
      console.error("Logout failed:", error);
    }

    setUser(null);
    setPage("dashboard");
  };

  if (authLoading) {
    return <div className="auth-loading">Loading DebugX...</div>;
  }

  if (!user) {
    return <AuthScreen onAuthenticated={setUser} />;
  }

  return (
    <div className="app-shell">
      <Sidebar
        page={page}
        navigate={navigate}
        open={sidebarOpen}
        user={user}
      />

      <div className="main-area">
        <Topbar
          page={page}
          onMenu={() => setSidebarOpen((value) => !value)}
          user={user}
          onLogout={handleLogout}
        />

        <main className="page-container">
          {page === "dashboard" && (
            <Dashboard
              navigate={navigate}
              openIncident={openIncident}
            />
          )}

          {page === "analyze" && (
            <Analyze
              navigate={navigate}
              openIncident={openIncident}
            />
          )}

          {page === "incidents" && (
            <Incidents
              navigate={navigate}
              openIncident={openIncident}
            />
          )}

          {page === "incident" && selectedIncident && (
            <IncidentDetails
              incident={selectedIncident}
              navigate={navigate}
            />
          )}

          {page === "trends" && <Trends />}

          {page === "correlation" && <Correlation />}

          {page === "fix-history" && <FixHistory />}
          {page === "users" && user.role === "admin" && (
            <UserManagement />
          )}
        </main>
      </div>
    </div>
  );
}
/* =========================================================
   AUTHENTICATION
========================================================= */

function AuthScreen({ onAuthenticated }) {
  const [mode, setMode] = useState("login");
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event) {
    event.preventDefault();

    setError("");
    setLoading(true);

    try {
      const endpoint =
        mode === "login"
          ? "/api/auth/login"
          : "/api/auth/register";

      const payload =
        mode === "login"
          ? { email, password }
          : { name, email, password };

      const result = await api(endpoint, {
        method: "POST",
        body: JSON.stringify(payload),
      });

      onAuthenticated(result.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="auth-logo">DX</div>

        <h1>Welcome to DebugX</h1>

        <p className="auth-subtitle">
          AI-powered software incident analysis
        </p>

        <div className="auth-tabs">
          <button
            type="button"
            className={mode === "login" ? "active" : ""}
            onClick={() => {
              setMode("login");
              setError("");
            }}
          >
            Login
          </button>

          <button
            type="button"
            className={mode === "register" ? "active" : ""}
            onClick={() => {
              setMode("register");
              setError("");
            }}
          >
            Register
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          {mode === "register" && (
            <div className="auth-field">
              <label>Full Name</label>
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Enter your name"
                minLength={2}
                maxLength={100}
                required
              />
            </div>
          )}

          <div className="auth-field">
            <label>Email Address</label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="Enter your email"
              required
            />
          </div>

          <div className="auth-field">
            <label>Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              minLength={mode === "register" ? 8 : 1}
              maxLength={128}
              required
            />
          </div>

          {error && (
            <div className="auth-error">
              {error}
            </div>
          )}

          <button
            className="auth-submit"
            type="submit"
            disabled={loading}
          >
            {loading
              ? "Please wait..."
              : mode === "login"
                ? "Login"
                : "Create Account"}
          </button>
        </form>

        <p className="auth-switch">
          {mode === "login"
            ? "Don't have an account?"
            : "Already have an account?"}

          <button
            type="button"
            onClick={() => {
              setMode(mode === "login" ? "register" : "login");
              setError("");
            }}
          >
            {mode === "login" ? " Register" : " Login"}
          </button>
        </p>
      </div>
    </div>
  );
}

/* =========================================================
   SIDEBAR
========================================================= */

function Sidebar({ page, navigate, open, user }) {
  const items = [
    {
      id: "dashboard",
      label: "Dashboard",
      icon: "▦",
    },
    {
      id: "analyze",
      label: "Analyze Incident",
      icon: "⌁",
    },
    {
      id: "incidents",
      label: "Incidents",
      icon: "◈",
    },
    {
      id: "trends",
      label: "Incident Trends",
      icon: "⌁",
    },
    {
      id: "correlation",
      label: "Error Correlation",
      icon: "◎",
    },
    {
      id: "fix-history",
      label: "Fix History",
      icon: "✓",
    },

    ...(user?.role === "admin"
      ? [
          {
            id: "users",
            label: "User Management",
            icon: "♙",
          },
        ]
      : []),
    ];


  return (
    <>
      {open && (
        <div
          className="sidebar-overlay"
          onClick={() => navigate(page)}
        />
      )}

      <aside
        className={`sidebar ${
          open ? "sidebar-open" : ""
        }`}
      >
        <div className="brand">
          <div className="brand-mark">D</div>

          <div>
            <div className="brand-name">
              DebugX
            </div>

            <div className="brand-subtitle">
              AI OBSERVABILITY
            </div>
          </div>
        </div>

        <div className="sidebar-section">
          <div className="sidebar-label">
            WORKSPACE
          </div>

          <nav className="navigation">
            {items.map((item) => (
              <button
                key={item.id}
                className={`nav-item ${
                  page === item.id ? "active" : ""
                }`}
                onClick={() => navigate(item.id)}
              >
                <span className="nav-icon">
                  {item.icon}
                </span>

                <span>{item.label}</span>
              </button>
            ))}
          </nav>
        </div>

        <div className="sidebar-bottom">
          <div className="system-status">
            <span className="status-dot" />

            <div>
              <strong>System Online</strong>
              <span>API connected</span>
            </div>
          </div>

          <div className="version">
            DebugX v2.0.0
          </div>
        </div>
      </aside>
    </>
  );
}

/* =========================================================
   TOPBAR
========================================================= */
function Topbar({ page, onMenu, user, onLogout }) {

  const titles = {
    dashboard: [
      "Dashboard",
      "Monitor and understand software incidents",
    ],

    analyze: [
      "Analyze Incident",
      "Turn backend failures into actionable fixes",
    ],

    incidents: [
      "Incidents",
      "Review analyzed software failures",
    ],

    incident: [
      "Incident Details",
      "Evidence, root cause and recommended fix",
    ],

    trends: [
      "Incident Trends",
      "Identify recurring patterns over time",
    ],

    correlation: [
      "Error Correlation",
      "Discover relationships between failures",
    ],

    "fix-history": [
      "Fix History",
      "Track accepted AI-generated fixes",
    ],
  };

  const current =
    titles[page] || titles.dashboard;

  return (
    <header className="topbar">
      <button
        className="mobile-menu"
        onClick={onMenu}
      >
        ☰
      </button>

      <div className="topbar-title">
        <h1>{current[0]}</h1>
        <p>{current[1]}</p>
      </div>

      <div className="topbar-right">
  <div className="connection-pill">
    <span className="status-dot" />
    <span>Backend Connected</span>
  </div>

  <div className="topbar-user-info">
  <span className="topbar-user">{user?.name}</span>
  <span className={`role-badge ${user?.role}`}>
    {user?.role?.toUpperCase()}
  </span>
</div>

  <button
    className="logout-button"
    onClick={onLogout}
  >
    Logout
  </button>
</div>
    </header>
  );
}

/* =========================================================
   PAGE HEADER
========================================================= */

function PageHeader({
  eyebrow,
  title,
  description,
  action,
}) {
  return (
    <div className="page-header">
      <div>
        {eyebrow && (
          <div className="eyebrow">
            {eyebrow}
          </div>
        )}

        <h2>{title}</h2>

        {description && (
          <p>{description}</p>
        )}
      </div>

      {action && (
        <div className="page-header-action">
          {action}
        </div>
      )}
    </div>
  );
}

/* =========================================================
   DASHBOARD
========================================================= */

function Dashboard({ navigate, openIncident }) {
  const [data, setData] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [loading, setLoading] = useState(true);

  async function loadDashboard() {
    try {
      setLoading(true);

      const [dashboard, recent] =
        await Promise.all([
          api("/api/dashboard"),
          api("/api/incidents/recent"),
        ]);

      setData(dashboard);

      setIncidents(
        Array.isArray(recent)
          ? recent
          : recent?.incidents || []
      );
    } catch (error) {
      console.error(error);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadDashboard();
  }, []);

  const stats = useMemo(() => {
    const d = data || {};

    return [
      {
        label: "Total Incidents",
        value:
          d.total_incidents ??
          d.total ??
          incidents.length ??
          0,
        icon: "◈",
      },

      {
        label: "Critical",
        value:
          d.critical ??
          d.critical_incidents ??
          0,
        icon: "!",
        tone: "critical",
      },

      {
        label: "High Priority",
        value:
          d.high_priority_incidents ?? d.high ?? d.high_incidents ?? 0,
        icon: "↑",
        tone: "high",
      },

      {
        label: "Resolved",
        value:
          d.resolved ??
          d.resolved_incidents ??
          0,
        icon: "✓",
        tone: "success",
      },
    ];
  }, [data, incidents]);

  return (
    <>
      <PageHeader
        eyebrow="OVERVIEW"
        title="System Overview"
        description="A real-time view of your AI-powered incident intelligence."
        action={
          <button
            className="primary-button"
            onClick={() => navigate("analyze")}
          >
            <span>+</span>
            Analyze Incident
          </button>
        }
      />

      <section className="stats-grid">
        {stats.map((stat) => (
          <StatCard
            key={stat.label}
            {...stat}
          />
        ))}
      </section>

      <section className="dashboard-grid">
        <div className="panel panel-large">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">
                RECENT ACTIVITY
              </span>

              <h3>Recent Incidents</h3>
            </div>

            <button
              className="text-button"
              onClick={() =>
                navigate("incidents")
              }
            >
              View all →
            </button>
          </div>

          {loading ? (
            <LoadingState />
          ) : incidents.length === 0 ? (
            <EmptyState
              title="No incidents yet"
              description="Analyze your first backend failure to see it here."
              action={
                <button
                  className="primary-button small"
                  onClick={() =>
                    navigate("analyze")
                  }
                >
                  Analyze Incident
                </button>
              }
            />
          ) : (
            <IncidentTable
              incidents={incidents.slice(0, 6)}
              openIncident={openIncident}
            />
          )}
        </div>

        <div className="panel">
          <div className="panel-header">
            <div>
              <span className="panel-kicker">
                INTELLIGENCE
              </span>

              <h3>DebugX Pipeline</h3>
            </div>
          </div>

          <div className="pipeline">
            <PipelineStep
              number="01"
              title="Detect"
              text="API failure captured"
              active
            />

            <PipelineLine />

            <PipelineStep
              number="02"
              title="Analyze"
              text="Root cause identified"
              active
            />

            <PipelineLine />

            <PipelineStep
              number="03"
              title="Enrich"
              text="GitHub + external intelligence"
              active
            />

            <PipelineLine />

            <PipelineStep
              number="04"
              title="Fix"
              text="Actionable code suggestion"
            />
          </div>
        </div>
      </section>
    </>
  );
}

/* =========================================================
   STAT CARD
========================================================= */

function StatCard({
  label,
  value,
  icon,
  tone,
}) {
  return (
    <div
      className={`stat-card ${
        tone || ""
      }`}
    >
      <div className="stat-top">
        <span>{label}</span>

        <div className="stat-icon">
          {icon}
        </div>
      </div>

      <div className="stat-value">
        {value}
      </div>

      <div className="stat-footer">
        AI incident intelligence
      </div>
    </div>
  );
}

/* =========================================================
   ANALYZE
========================================================= */

function Analyze({ navigate, openIncident }) {
  const [form, setForm] = useState({
    error_message: "",
    stack_trace: "",
    endpoint: "",
    method: "POST",
    service: "",
    repository: "",
    branch: "main",
    commit_sha: "",
    source_file: "",
    source_code: "",
  });

  const [loading, setLoading] =
    useState(false);

  const [result, setResult] =
    useState(null);

  const [error, setError] =
    useState("");

  function updateField(field, value) {
    setForm((current) => ({
      ...current,
      [field]: value,
    }));
  }

  async function submitAnalysis(event) {
    event.preventDefault();

    setError("");
    setResult(null);

    if (!form.error_message.trim()) {
      setError(
        "Please enter an error message."
      );
      return;
    }

    if (!form.stack_trace.trim()) {
      setError(
        "Please enter a stack trace."
      );
      return;
    }

    /*
     * Source code is required for the new
     * source-grounded fix validation.
     */
    if (!form.source_code.trim()) {
      setError(
        "Please provide the affected source code so DebugX can validate the proposed fix against the original source."
      );
      return;
    }

    try {
      setLoading(true);

      const payload = {
        error_message:
          form.error_message.trim(),

        stack_trace:
          form.stack_trace.trim(),

        endpoint:
          form.endpoint.trim(),

        method:
          form.method,

        service_name:
          form.service.trim(),

        repository:
          form.repository.trim(),

        branch:
          form.branch.trim() || "main",

        commit_sha:
          form.commit_sha.trim(),

        source_file:
          form.source_file.trim(),

        source_code:
          form.source_code.trim(),
      };

      const analysisResult =
        await api("/api/analyze", {
          method: "POST",
          body: JSON.stringify(payload),
        });

      setResult(analysisResult);
    } catch (err) {
      setError(
        err?.message ||
          "Incident analysis failed."
      );
    } finally {
      setLoading(false);
    }
  }

  function clearForm() {
    setForm({
      error_message: "",
      stack_trace: "",
      endpoint: "",
      method: "POST",
      service: "",
      repository: "",
      branch: "main",
      commit_sha: "",
      source_file: "",
      source_code: "",
    });

    setResult(null);
    setError("");
  }

  return (
    <>
      <PageHeader
        eyebrow="AI ANALYSIS"
        title="Analyze a Backend Failure"
        description="Submit a structured API failure and let DebugX investigate the root cause."
      />

      <div className="analyze-layout">
        <form
          className="panel analyze-form"
          onSubmit={submitAnalysis}
        >
          <div className="form-section">
            <div className="form-section-title">
              Incident Input
            </div>

            <div className="field-grid">
              {/* ERROR MESSAGE */}
              <div className="field field-full">
                <label>
                  Error Message
                </label>

                <input
                  value={
                    form.error_message
                  }
                  onChange={(e) =>
                    updateField(
                      "error_message",
                      e.target.value
                    )
                  }
                  placeholder="Example: IndexError: list index out of range"
                />
              </div>

              {/* ENDPOINT */}
              <div className="field">
                <label>Endpoint</label>

                <input
                  value={form.endpoint}
                  onChange={(e) =>
                    updateField(
                      "endpoint",
                      e.target.value
                    )
                  }
                  placeholder="/api/orders"
                />
              </div>

              {/* METHOD */}
              <div className="field">
                <label>
                  HTTP Method
                </label>

                <select
                  value={form.method}
                  onChange={(e) =>
                    updateField(
                      "method",
                      e.target.value
                    )
                  }
                >
                  <option>GET</option>
                  <option>POST</option>
                  <option>PUT</option>
                  <option>PATCH</option>
                  <option>DELETE</option>
                </select>
              </div>

              {/* SERVICE */}
              <div className="field field-full">
                <label>Service</label>

                <input
                  value={form.service}
                  onChange={(e) =>
                    updateField(
                      "service",
                      e.target.value
                    )
                  }
                  placeholder="orders-service"
                />
              </div>

              {/* GITHUB REPOSITORY */}
              <div className="field field-full">
                <label>
                  GitHub Repository
                </label>

                <input
                  value={form.repository}
                  onChange={(e) =>
                    updateField(
                      "repository",
                      e.target.value
                    )
                  }
                  placeholder="owner/repository"
                />

                <small>
                  Example:
                  abhirami010406/debugx-demo-repo
                </small>
              </div>

              {/* BRANCH */}
              <div className="field">
                <label>Branch</label>

                <input
                  value={form.branch}
                  onChange={(e) =>
                    updateField(
                      "branch",
                      e.target.value
                    )
                  }
                  placeholder="main"
                />
              </div>

              {/* COMMIT */}
              <div className="field">
                <label>
                  Commit SHA
                </label>

                <input
                  value={
                    form.commit_sha
                  }
                  onChange={(e) =>
                    updateField(
                      "commit_sha",
                      e.target.value
                    )
                  }
                  placeholder="Optional"
                />
              </div>

              {/* STACK TRACE */}
              <div className="field field-full">
                <label>Stack Trace</label>

                <textarea
                  className="code-input"
                  value={
                    form.stack_trace
                  }
                  onChange={(e) =>
                    updateField(
                      "stack_trace",
                      e.target.value
                    )
                  }
                  placeholder={`Traceback (most recent call last):
  File "orders.py", line 2, in get_order
    return orders[3]
IndexError: list index out of range`}
                  rows={8}
                />
              </div>

              {/* SOURCE FILE */}
              <div className="field field-full">
                <label>
                  Source File
                </label>

                <input
                  type="text"
                  value={
                    form.source_file
                  }
                  onChange={(e) =>
                    updateField(
                      "source_file",
                      e.target.value
                    )
                  }
                  placeholder="e.g. orders.py"
                />

                <small>
                  The file containing the
                  failing code.
                </small>
              </div>

              {/* SOURCE CODE */}
              <div className="field field-full">
                <label>
                  Source Code
                </label>

                <textarea
                  className="code-input"
                  value={
                    form.source_code
                  }
                  onChange={(e) =>
                    updateField(
                      "source_code",
                      e.target.value
                    )
                  }
                  placeholder={`Paste the affected source code here...

Example:
def get_order():
    orders = ["A", "B"]
    return orders[3]`}
                  rows={10}
                />

                <small>
                  Required for source-grounded
                  fix validation.
                </small>
              </div>
            </div>

            {/* ERROR */}
            {error && (
              <div className="error-box">
                <span>!</span>
                {error}
              </div>
            )}

            {/* ACTIONS */}
            <div className="form-actions">
              <button
                type="button"
                className="secondary-button"
                onClick={clearForm}
              >
                Clear
              </button>

              <button
                type="submit"
                className="primary-button"
                disabled={loading}
              >
                {loading ? (
                  <>
                    <span className="spinner" />
                    Analyzing...
                  </>
                ) : (
                  <>
                    Analyze Failure
                    <span>→</span>
                  </>
                )}
              </button>
            </div>
          </div>
        </form>

        <div className="analysis-side">
          {!result && (
            <div className="panel info-panel">
              <div className="info-icon">
                ✦
              </div>

              <h3>
                What DebugX analyzes
              </h3>

              <div className="feature-list">
                <FeatureItem
                  title="Root Cause"
                  text="Identify the underlying failure."
                />

                <FeatureItem
                  title="Affected Location"
                  text="Find the relevant file and code section."
                />

                <FeatureItem
                  title="Evidence Chain"
                  text="Connect stack traces with supporting evidence."
                />

                <FeatureItem
                  title="External Intelligence"
                  text="Enrich analysis using GitHub and external sources."
                />

                <FeatureItem
                  title="Fix Risk"
                  text="Estimate the risk of applying the suggested fix."
                />

                <FeatureItem
                  title="Source Validation"
                  text="Validate the proposed fix against the supplied source code."
                />
              </div>
            </div>
          )}

          {result && (
            <AnalysisResult
              result={result}
              navigate={navigate}
              openIncident={openIncident}
            />
          )}
        </div>
      </div>
    </>
  );
}

/* =========================================================
   ANALYSIS RESULT
========================================================= */

function AnalysisResult({
  result,
  navigate,
  openIncident,
}) {
  const [acceptingFix, setAcceptingFix] =
    useState(false);

  const [fixResult, setFixResult] =
    useState(null);

  const [fixError, setFixError] =
    useState("");

  const severity = getSeverityValue(
    result?.severity
  );

  const risk = getRiskValue(
    result?.fix_risk
  );

  const confidence =
    Number(result?.confidence) || 0;

  const confidencePercent =
    confidence <= 1
      ? Math.round(confidence * 100)
      : Math.round(confidence);

  /*
   * Only a validated fixed_code should unlock
   * Developer Review.
   *
   * Do NOT use fix_preview.changed alone because
   * a rejected LLM fix may still contain preview
   * metadata.
   */
  const hasValidatedFix = Boolean(
    result?.fixed_code
  );

  const fixWasRejected =
    Boolean(result?.llm_fix_rejected) ||
    Boolean(
      result?.llm_fix_rejection_reasons?.length
    );

  async function acceptFix() {
    setFixError("");
    setFixResult(null);

    if (!result?.incident_id) {
      setFixError(
        "Incident ID is missing."
      );
      return;
    }

    if (!result?.fixed_code) {
      setFixError(
        "No validated fix is available for this incident."
      );
      return;
    }

    if (!result?.repository) {
      setFixError(
        "GitHub repository information is missing. Please analyze the incident with a repository."
      );
      return;
    }

    try {
      setAcceptingFix(true);

      const repositoryParts =
        result.repository
          .split("/")
          .map((part) => part.trim())
          .filter(Boolean);

      if (
        repositoryParts.length !== 2
      ) {
        throw new Error(
          "Repository must use the format owner/repository."
        );
      }

      const [owner, repo] =
        repositoryParts;

      const response = await api(
        "/api/accept-fix",
        {
          method: "POST",
          body: JSON.stringify({
            incident_id:
              result.incident_id,

            owner,
            repo,

            file_path:
              result.affected_file ||
              result.source_file ||
              "",

            new_content:
              result.fixed_code,

            base_branch:
              result.branch || "main",

            branch_name: "",

            commit_message:
              `fix: resolve ${
                result.error_type ||
                "backend incident"
              }`,

            pull_request_title:
              `DebugX: Fix ${
                result.error_type ||
                "backend incident"
              }`,

            pull_request_body:
              `Automated fix generated and validated by DebugX.

Incident ID: ${
                result.incident_id
              }

Root Cause:
${
  result.root_cause ||
  "Not available"
}

Suggested Fix:
${
  result.suggested_fix ||
  "Not available"
}

Fix Risk:
${
  result.fix_risk?.risk_level ||
  result.fix_risk?.level ||
  "Unknown"
} (${
                result.fix_risk
                  ?.fix_risk_score ??
                result.fix_risk?.score ??
                "N/A"
              })

AI Confidence:
${confidencePercent}%`,
          }),
        }
      );

      setFixResult(response);
    } catch (err) {
      setFixError(
        err?.message ||
          "Failed to create Pull Request."
      );
    } finally {
      setAcceptingFix(false);
    }
  }

  function openIncidentDetails() {
    if (result?.incident_id) {
      openIncident(result.incident_id);
    }
  }

  return (
    <div className="analysis-result">
      {/* RESULT HEADER */}
      <div className="result-header">
        <div>
          <div className="section-eyebrow">
            ANALYSIS COMPLETE
          </div>

          <h2>Incident Analysis</h2>

          <p>
            DebugX identified the likely root
            cause and generated a remediation
            recommendation.
          </p>
        </div>

        <div className="result-status">
          <span
            className={getSeverityClass(
              severity
            )}
          >
            {severity}
          </span>
        </div>
      </div>

      {/* METRICS */}
      <div className="result-metrics">
        <div className="metric-card">
          <span className="metric-label">
            Severity
          </span>

          <strong
            className={getSeverityClass(
              severity
            )}
          >
            {severity}
          </strong>
        </div>

        <div className="metric-card">
          <span className="metric-label">
            Fix Risk
          </span>

          <strong
            className={getRiskClass(risk)}
          >
            {risk}
          </strong>
        </div>

        <div className="metric-card">
          <span className="metric-label">
            AI Confidence
          </span>

          <strong>
            {confidencePercent}%
          </strong>
        </div>

        <div className="metric-card">
          <span className="metric-label">
            Processing
          </span>

          <strong>
            {result?.processing_time_ms
              ? `${result.processing_time_ms} ms`
              : "—"}
          </strong>
        </div>
      </div>

      {/* ROOT CAUSE */}
      <div className="result-section">
        <div className="result-section-title">
          Root Cause
        </div>

        <div className="result-content">
          {result?.root_cause ||
            "No root cause available."}
        </div>
      </div>

      {/* AFFECTED LOCATION */}
      <div className="result-section">
        <div className="result-section-title">
          Affected Location
        </div>

        <div className="location-card">
          <div>
            <span>File</span>

            <strong>
              {result?.affected_file ||
                result?.source_file ||
                "Unknown"}
            </strong>
          </div>

          <div>
            <span>Line</span>

            <strong>
              {result?.affected_line ||
                "Unknown"}
            </strong>
          </div>

          <div>
            <span>Function</span>

            <strong>
              {result?.affected_function ||
                "Unknown"}
            </strong>
          </div>
        </div>
      </div>

      {/* SUGGESTED FIX */}
      <div className="result-section">
        <div className="result-section-title">
          Suggested Fix
        </div>

        <div className="result-content">
          {result?.suggested_fix ||
            "No suggested fix available."}
        </div>
      </div>

      {/* CODE FIX PREVIEW */}
      {hasValidatedFix && (
        <div className="result-section">
          <div className="result-section-title">
            Code Fix Preview
          </div>

          <div className="code-preview">
            <pre>
              <code>
                {result.fixed_code}
              </code>
            </pre>
          </div>
        </div>
      )}

      {/* FIX REJECTION */}
      {!hasValidatedFix &&
        fixWasRejected && (
          <div className="result-section">
            <div className="result-section-title">
              Fix Validation
            </div>

            <div className="error-box">
              <span>!</span>

              <div>
                <strong>
                  Proposed LLM fix rejected
                </strong>

                <p
                  style={{
                    marginTop: "6px",
                    marginBottom: 0,
                  }}
                >
                  DebugX did not expose the
                  proposed code because it
                  failed source-grounding,
                  safety, or semantic
                  validation.
                </p>
              </div>
            </div>
          </div>
        )}

      {/* GITHUB STATUS */}
      <div className="result-section">
        <div className="result-section-title">
          Remediation
        </div>

        <div className="remediation-card">
          <div>
            <span>Repository</span>

            <strong>
              {result?.repository ||
                "Not connected"}
            </strong>
          </div>

          <div>
            <span>Branch</span>

            <strong>
              {result?.branch || "main"}
            </strong>
          </div>

          <div>
            <span>Incident</span>

            <strong>
              {result?.incident_id
                ? result.incident_id.slice(
                    0,
                    8
                  )
                : "Unknown"}
            </strong>
          </div>
        </div>
      </div>

      {/* RESULT ACTIONS */}
      <div className="result-actions">
        <button
          className="secondary-button"
          onClick={() =>
            navigate("incidents")
          }
        >
          View Incidents
        </button>

        <button
          className="secondary-button"
          onClick={openIncidentDetails}
        >
          Open Incident
        </button>
      </div>

      {/* =====================================================
          DEVELOPER REVIEW
      ===================================================== */}

      {hasValidatedFix && (
        <div className="panel detail-panel developer-review-panel">
          <PanelTitle
            eyebrow="DEVELOPER REVIEW"
            title="Review Proposed Fix"
            subtitle="DebugX has validated this remediation. Developer approval is required before creating a Pull Request."
          />

          <div className="review-validation-list">
            <div className="review-validation-item">
              <span className="review-check">
                ✓
              </span>

              <div>
                <strong>
                  Syntax validation
                </strong>

                <span>
                  Python syntax is valid.
                </span>
              </div>
            </div>

            <div className="review-validation-item">
              <span className="review-check">
                ✓
              </span>

              <div>
                <strong>
                  Source grounding
                </strong>

                <span>
                  The fix is grounded in the
                  affected source code.
                </span>
              </div>
            </div>

            <div className="review-validation-item">
              <span className="review-check">
                ✓
              </span>

              <div>
                <strong>
                  Safety validation
                </strong>

                <span>
                  No dangerous operation was
                  detected.
                </span>
              </div>
            </div>

            <div className="review-validation-item">
              <span className="review-check">
                ✓
              </span>

              <div>
                <strong>
                  Semantic validation
                </strong>

                <span>
                  Referenced variables and
                  functions were validated.
                </span>
              </div>
            </div>
          </div>

          {/* CODE UNDER REVIEW */}
          <div className="review-code-section">
            <div className="review-code-header">
              <div>
                <strong>
                  Validated Code
                </strong>

                <span>
                  {result.affected_file ||
                    result.source_file ||
                    "Source file"}
                </span>
              </div>
            </div>

            <div className="code-preview">
              <pre>
                <code>
                  {result.fixed_code ||
                    "No validated code available."}
                </code>
              </pre>
            </div>
          </div>

          {/* REVIEW NOTICE */}
          <div className="review-notice">
            <span className="review-notice-icon">
              !
            </span>

            <div>
              <strong>
                Developer approval required
              </strong>

              <p>
                Review the proposed code before
                approving it. DebugX will not
                automatically merge the Pull
                Request.
              </p>
            </div>
          </div>

          {/* FIX ERROR */}
          {fixError && (
            <div className="error-box">
              <span>!</span>
              {fixError}
            </div>
          )}

          {/* SUCCESS */}
          {fixResult && (
            <div className="success-box">
              <strong>
                Pull Request created successfully.
              </strong>

              <p>
                The validated fix was approved
                and submitted to GitHub for
                developer review.
              </p>

              {fixResult.pull_request_url && (
                <a
                  href={
                    fixResult.pull_request_url
                  }
                  target="_blank"
                  rel="noreferrer"
                  className="ci-link"
                >
                  Open Pull Request →
                </a>
              )}
            </div>
          )}

          {/* REVIEW ACTIONS */}
          {!fixResult && (
            <div className="review-actions">
              <button
                type="button"
                className="secondary-button"
                onClick={() => {
                  setFixError(
                    "Fix rejected by developer. No Pull Request was created."
                  );
                }}
                disabled={acceptingFix}
              >
                Reject Fix
              </button>

              <button
                type="button"
                className="primary-button"
                onClick={acceptFix}
                disabled={acceptingFix}
              >
                {acceptingFix
                  ? "Creating Pull Request..."
                  : "Accept & Create Pull Request"}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}

/* =========================================================
   RESULT HELPERS
========================================================= */

function ResultMetric({ label, value }) {
  return (
    <div className="result-metric">
      <span>{label}</span>
      <strong>
        {String(value)}
      </strong>
    </div>
  );
}

function ResultSection({
  title,
  value,
  code = false,
}) {
  return (
    <div className="result-section">
      <div className="result-section-title">
        {title}
      </div>

      <div
        className={`result-section-content ${
          code ? "code-block" : ""
        }`}
      >
        {value}
      </div>
    </div>
  );
}

/* =========================================================
   INCIDENTS
========================================================= */

function Incidents({
  navigate,
  openIncident,
}) {
  const [incidents, setIncidents] =
    useState([]);

  const [loading, setLoading] =
    useState(true);

  const [error, setError] =
    useState("");

  const [search, setSearch] =
    useState("");

  const [severityFilter, setSeverityFilter] =
    useState("ALL");

  async function loadIncidents() {
    try {
      setLoading(true);
      setError("");

      const data =
        await api("/api/incidents");

      const items = Array.isArray(data)
        ? data
        : Array.isArray(
            data?.incidents
          )
        ? data.incidents
        : [];

      setIncidents(items);
    } catch (err) {
      setError(
        err?.message ||
          "Failed to load incidents."
      );
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadIncidents();
  }, []);

  const filteredIncidents =
    useMemo(() => {
      const query =
        search.trim().toLowerCase();

      return incidents.filter(
        (incident) => {
          const severity =
            getSeverityValue(
              incident.severity
            ).toUpperCase();

          const matchesSeverity =
            severityFilter === "ALL" ||
            severity === severityFilter;

          if (!matchesSeverity) {
            return false;
          }

          if (!query) {
            return true;
          }

          const searchableText = [
            incident.incident_id,
            incident.error_type,
            incident.error_message,
            incident.endpoint,
            incident.service_name,
            incident.source_file,
            incident.affected_file,
            incident.repository,
            incident.root_cause,
          ]
            .filter(Boolean)
            .join(" ")
            .toLowerCase();

          return searchableText.includes(
            query
          );
        }
      );
    }, [
      incidents,
      search,
      severityFilter,
    ]);

  function handleOpenIncident(
    incident
  ) {
    if (!incident) return;

    openIncident(incident);
  }

  if (loading) {
    return (
      <>
        <PageHeader
          eyebrow="INCIDENTS"
          title="Incident Explorer"
          description="Browse and investigate incidents analyzed by DebugX."
        />

        <LoadingState text="Loading incidents..." />
      </>
    );
  }

  return (
    <>
      <PageHeader
        eyebrow="INCIDENTS"
        title="Incident Explorer"
        description="Browse and investigate incidents analyzed by DebugX."
      />

      {/* CONTROLS */}
      <div className="panel incidents-toolbar">
        <div className="search-box">
          <span>⌕</span>

          <input
            value={search}
            onChange={(e) =>
              setSearch(e.target.value)
            }
            placeholder="Search incidents, errors, services..."
          />
        </div>

        <div className="filter-group">
          {[
            "ALL",
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW",
          ].map((level) => (
            <button
              key={level}
              className={
                severityFilter === level
                  ? "filter-button active"
                  : "filter-button"
              }
              onClick={() =>
                setSeverityFilter(
                  level
                )
              }
            >
              {level}
            </button>
          ))}
        </div>

        <button
          className="secondary-button"
          onClick={loadIncidents}
        >
          ↻ Refresh
        </button>
      </div>

      {/* ERROR */}
      {error && (
        <div className="error-box">
          <span>!</span>
          {error}
        </div>
      )}

      {/* EMPTY */}
      {!error &&
        filteredIncidents.length ===
          0 && (
          <EmptyState
            title={
              incidents.length === 0
                ? "No incidents yet"
                : "No matching incidents"
            }
            description={
              incidents.length === 0
                ? "Analyze your first backend failure to create an incident."
                : "Try changing the search text or severity filter."
            }
          />
        )}

      {/* TABLE */}
      {filteredIncidents.length >
        0 && (
        <div className="panel incidents-panel">
          <PanelTitle
            title="All Incidents"
            subtitle={`${filteredIncidents.length} incident${
              filteredIncidents.length ===
              1
                ? ""
                : "s"
            }`}
          />

          <div className="table-wrapper">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Incident</th>
                  <th>Error</th>
                  <th>Service</th>
                  <th>Severity</th>
                  <th>Priority</th>
                  <th>Location</th>
                  <th>Created</th>
                  <th></th>
                </tr>
              </thead>

              <tbody>
                {filteredIncidents.map(
                  (incident) => {
                    const severity =
                      getSeverityValue(
                        incident.severity
                      );

                    return (
                      <tr
                        key={
                          incident.incident_id
                        }
                        className="clickable-row"
                        onClick={() =>
                          handleOpenIncident(
                            incident
                          )
                        }
                      >
                        <td>
                          <div className="incident-id-cell">
                            <strong>
                              {incident.incident_id
                                ? incident.incident_id.slice(
                                    0,
                                    8
                                  )
                                : "—"}
                            </strong>

                            <span>
                              {formatDate(
                                incident.created_at
                              )}
                            </span>
                          </div>
                        </td>

                        <td>
                          <div className="incident-error-cell">
                            <strong>
                              {incident.error_type ||
                                "Unknown Error"}
                            </strong>

                            <span>
                              {shortText(
                                incident.error_message ||
                                  "",
                                70
                              )}
                            </span>
                          </div>
                        </td>

                        <td>
                          {incident.service_name ||
                            "—"}
                        </td>

                        <td>
                          <span
                            className={getSeverityClass(
                              severity
                            )}
                          >
                            {severity}
                          </span>
                        </td>

                        <td>
                          <span className="priority-badge">
                            {incident.priority ||
                              "—"}
                          </span>
                        </td>

                        <td>
                          <div className="location-cell">
                            <strong>
                              {incident.affected_file ||
                                incident.source_file ||
                                "—"}
                            </strong>

                            {incident.affected_line && (
                              <span>
                                Line{" "}
                                {
                                  incident.affected_line
                                }
                              </span>
                            )}
                          </div>
                        </td>

                        <td>
                          {formatDate(
                            incident.created_at
                          )}
                        </td>

                        <td>
                          <button
                            className="icon-button"
                            onClick={(event) => {
                              event.stopPropagation();

                              handleOpenIncident(
                                incident
                              );
                            }}
                            aria-label="Open incident"
                          >
                            →
                          </button>
                        </td>
                      </tr>
                    );
                  }
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* SUMMARY */}
      {incidents.length > 0 && (
        <div className="incident-summary">
          <div>
            <span>Total</span>
            <strong>
              {incidents.length}
            </strong>
          </div>

          <div>
            <span>Critical</span>
            <strong>
              {
                incidents.filter(
                  (item) =>
                    getSeverityValue(
                      item.severity
                    ).toUpperCase() ===
                    "CRITICAL"
                ).length
              }
            </strong>
          </div>

          <div>
            <span>High</span>
            <strong>
              {
                incidents.filter(
                  (item) =>
                    getSeverityValue(
                      item.severity
                    ).toUpperCase() ===
                    "HIGH"
                ).length
              }
            </strong>
          </div>

          <div>
            <span>With PR</span>
            <strong>
              {
                incidents.filter(
                  (item) =>
                    Boolean(
                      item.pull_request_url
                    )
                ).length
              }
            </strong>
          </div>
        </div>
      )}
    </>
  );
}

/* =========================================================
   INCIDENT TABLE
========================================================= */

function IncidentTable({
  incidents,
  openIncident,
}) {
  return (
    <div className="table-wrapper">
      <table className="data-table">
        <thead>
          <tr>
            <th>Incident</th>
            <th>Severity</th>
            <th>Root Cause</th>
            <th>Location</th>
            <th>Time</th>
            <th></th>
          </tr>
        </thead>

        <tbody>
          {incidents.map(
            (incident, index) => {
              const severity =
                getSeverityValue(
                  incident.severity ||
                    incident.priority ||
                    "Low"
                );

              return (
                <tr
                  key={
                    incident.id ||
                    incident.incident_id ||
                    index
                  }
                  onClick={() =>
                    openIncident(incident)
                  }
                >
                  <td>
                    <div className="incident-cell">
                      <div className="incident-symbol">
                        !
                      </div>

                      <div>
                        <strong>
                          {incident.title ||
                            incident.error_type ||
                            incident.error_message ||
                            "Unknown Incident"}
                        </strong>

                        <span>
                          #
                          {incident.id ||
                            incident.incident_id ||
                            index + 1}
                        </span>
                      </div>
                    </div>
                  </td>

                  <td>
                    <span
                      className={`severity-badge ${getSeverityClass(
                        severity
                      )}`}
                    >
                      {severity}
                    </span>
                  </td>

                  <td className="table-description">
                    {shortText(
                      incident.root_cause ||
                        incident.analysis ||
                        incident.summary
                    )}
                  </td>

                  <td>
                    <span className="location-text">
                      {shortText(
                        incident.affected_location ||
                          incident.file ||
                          incident.filename,
                        45
                      )}
                    </span>
                  </td>

                  <td>
                    <span className="time-text">
                      {formatDate(
                        incident.created_at ||
                          incident.timestamp ||
                          incident.time
                      )}
                    </span>
                  </td>

                  <td>
                    <span className="row-arrow">
                      →
                    </span>
                  </td>
                </tr>
              );
            }
          )}
        </tbody>
      </table>
    </div>
  );
}

/* =========================================================
   INCIDENT DETAILS
========================================================= */

function IncidentDetails({
  incident,
  navigate,
}) {
  const [incidentData, setIncidentData] =
    useState(
      typeof incident === "object" &&
        incident !== null
        ? incident
        : null
    );

  const [loadingIncident, setLoadingIncident] =
    useState(
      !(
        typeof incident === "object" &&
        incident !== null
      )
    );

  const [incidentError, setIncidentError] =
    useState("");

  const [ci, setCi] = useState(null);

  const [loadingCI, setLoadingCI] =
    useState(true);

  const [ciError, setCiError] =
    useState("");

  const [acceptingFix, setAcceptingFix] =
    useState(false);

  const [fixResult, setFixResult] =
    useState(null);

  const [fixError, setFixError] =
    useState("");

  const [reviewKey, setReviewKey] =
    useState("");

  const [reviewingFix, setReviewingFix] =
    useState(false);

  /* LOAD COMPLETE INCIDENT */
  useEffect(() => {
    let active = true;

    async function loadIncident() {
      const incidentId =
        typeof incident === "string"
          ? incident
          : incident?.incident_id;

      if (!incidentId) {
        if (active) {
          setLoadingIncident(false);
          setIncidentError(
            "No incident ID was provided."
          );
        }

        return;
      }

      if (
        typeof incident === "object" &&
        incident !== null &&
        incident.incident_id
      ) {
        if (active) {
          setIncidentData(incident);
          setLoadingIncident(false);
        }

        return;
      }

      try {
        if (active) {
          setLoadingIncident(true);
          setIncidentError("");
        }

        const data = await api(
          `/api/incidents/${encodeURIComponent(
            incidentId
          )}`
        );

        if (active) {
          setIncidentData(data);
        }
      } catch (err) {
        if (active) {
          setIncidentError(
            err?.message ||
              "Failed to load incident."
          );
        }
      } finally {
        if (active) {
          setLoadingIncident(false);
        }
      }
    }

    loadIncident();

    return () => {
      active = false;
    };
  }, [incident]);

  /* LOAD CI */
  useEffect(() => {
    let active = true;

    async function loadCI() {
      const incidentId =
        incidentData?.incident_id;

      if (!incidentId) {
        if (active) {
          setLoadingCI(false);
        }

        return;
      }

      try {
        if (active) {
          setLoadingCI(true);
          setCiError("");
        }

        const data = await api(
          `/api/incidents/${encodeURIComponent(
            incidentId
          )}/ci`
        );

        if (active) {
          setCi(data);
        }
      } catch (err) {
        if (active) {
          setCiError(
            err?.message ||
              "Failed to load CI status."
          );
        }
      } finally {
        if (active) {
          setLoadingCI(false);
        }
      }
    }

    loadCI();

    return () => {
      active = false;
    };
  }, [incidentData?.incident_id]);

  async function reviewCurrentIncidentFix(decision) {
    setFixError("");

    if (!reviewKey.trim()) {
      setFixError("Enter the developer review key first.");
      return;
    }
if (!isValidReviewKey(reviewKey)) {
  setFixError(
    "Invalid review key format. Use the original ASCII Developer Review Key."
  );
  return;
}

    try {
      setReviewingFix(true);

      await api(
        `/api/incidents/${encodeURIComponent(
          incidentData.incident_id
        )}/review-fix`,
        {
          method: "POST",
          headers: {
            "X-DebugX-Review-Key": reviewKey.trim(),
          },
          body: JSON.stringify({
            decision,
            review_note:
              decision === "approve"
                ? "Approved through the DebugX developer dashboard."
                : "Rejected through the DebugX developer dashboard.",
          }),
        }
      );

      const refreshedIncident = await api(
        `/api/incidents/${encodeURIComponent(
          incidentData.incident_id
        )}`
      );

      setIncidentData(refreshedIncident);
      setFixResult(null);
    } catch (err) {
      setFixError(
        err?.message || "Developer review failed."
      );
    } finally {
      setReviewingFix(false);
    }
  }

  async function acceptCurrentIncidentFix() {
    setFixError("");
    setFixResult(null);

    if (!reviewKey.trim()) {
      setFixError(
        "Enter the developer review key before creating the Pull Request."
      );
      return;
    }
if (!isValidReviewKey(reviewKey)) {
  setFixError(
    "Invalid review key format. Use the original ASCII Developer Review Key."
  );
  return;
}

    if (!currentIncident?.incident_id) {
      setFixError(
        "Incident ID is missing."
      );
      return;
    }

    if (!currentIncident?.fixed_code) {
      setFixError(
        "No validated fix is available for this incident."
      );
      return;
    }

    if (!currentIncident?.repository) {
      setFixError(
        "GitHub repository information is missing."
      );
      return;
    }

    const repositoryParts =
      currentIncident.repository
        .split("/")
        .map((part) => part.trim())
        .filter(Boolean);

    if (repositoryParts.length !== 2) {
      setFixError(
        "Repository must use the format owner/repository."
      );
      return;
    }

    const [owner, repo] =
      repositoryParts;

    try {
      setAcceptingFix(true);

      const response = await api(
        "/api/accept-fix",
        {
          method: "POST",
          headers: {
            "X-DebugX-Review-Key": reviewKey.trim(),
          },

          body: JSON.stringify({
            incident_id:
              currentIncident.incident_id,

            owner,
            repo,

            file_path:
              currentIncident.affected_file ||
              currentIncident.source_file ||
              "",

            new_content:
              currentIncident.fixed_code,

            base_branch:
              currentIncident.branch ||
              "main",

            branch_name: "",

            commit_message:
              `fix: resolve ${
                currentIncident.error_type ||
                "backend incident"
              }`,

            pull_request_title:
              `DebugX: Fix ${
                currentIncident.error_type ||
                "backend incident"
              }`,
          }),
        }
      );

      setFixResult(response);

      const refreshedIncident =
        await api(
          `/api/incidents/${encodeURIComponent(
            currentIncident.incident_id
          )}`
        );

      setIncidentData(
        refreshedIncident
      );

      try {
        const refreshedCI =
          await api(
            `/api/incidents/${encodeURIComponent(
              currentIncident.incident_id
            )}/ci`
          );

        setCi(refreshedCI);
        setCiError("");
      } catch (ciErr) {
        setCiError(
          ciErr?.message ||
            "Pull Request created, but CI status could not be loaded yet."
        );
      }
    } catch (err) {
      setFixError(
        err?.message ||
          "Failed to create Pull Request."
      );
    } finally {
      setAcceptingFix(false);
    }
  }

  if (loadingIncident) {
    return (
      <>
        <PageHeader
          eyebrow="INCIDENT DETAILS"
          title="Loading Incident"
          description="Retrieving incident analysis from DebugX."
        />

        <LoadingState text="Loading incident details..." />
      </>
    );
  }

  if (incidentError || !incidentData) {
    return (
      <>
        <PageHeader
          eyebrow="INCIDENT DETAILS"
          title="Unable to Load Incident"
          description="DebugX could not retrieve this incident."
        />

        <div className="error-box">
          <span>!</span>
          {incidentError ||
            "Incident not found."}
        </div>

        <div className="page-actions">
          <button
            className="secondary-button"
            onClick={() =>
              navigate("incidents")
            }
          >
            ← Back to Incidents
          </button>
        </div>
      </>
    );
  }

  const currentIncident =
    incidentData;

  const severity = getSeverityValue(
    currentIncident.severity
  );

  const risk =
    typeof currentIncident.fix_risk ===
      "object" &&
    currentIncident.fix_risk !== null
      ? getRiskValue(
          currentIncident.fix_risk
        )
      : String(
          currentIncident.fix_risk ||
            currentIncident.fix_risk_level ||
            "Unknown"
        );

  const riskScore =
    typeof currentIncident.fix_risk ===
      "object" &&
    currentIncident.fix_risk !== null
      ? getRiskScoreValue(
          currentIncident.fix_risk
        )
      : currentIncident.fix_risk_score ??
        currentIncident.risk_score ??
        "—";

  const riskReason =
    typeof currentIncident.fix_risk ===
      "object" &&
    currentIncident.fix_risk !== null
      ? currentIncident.fix_risk.reason ||
        currentIncident.fix_risk.explanation ||
        currentIncident.fix_risk.description ||
        "Risk assessment generated by DebugX."
      : "Risk assessment generated by DebugX.";

  const confidence =
    Number(
      currentIncident.confidence
    ) || 0;

  const confidencePercent =
    confidence <= 1
      ? Math.round(confidence * 100)
      : Math.round(confidence);

  const evidence =
    Array.isArray(
      currentIncident.evidence
    )
      ? currentIncident.evidence
      : [];

  const intelligence =
    Array.isArray(
      currentIncident.github_intelligence
    )
      ? currentIncident.github_intelligence
      : [];

  const rag =
    Array.isArray(
      currentIncident.rag_intelligence
    )
      ? currentIncident.rag_intelligence
      : [];

  /*
   * Only expose a validated fixed_code as
   * an actionable fix.
   */
  const hasFix =
    Boolean(currentIncident.fixed_code) &&
    currentIncident.fix_validated === true;

  const prUrl =
    currentIncident.pull_request_url ||
    ci?.pull_request_url;

  const workflowUrl =
    ci?.workflow_url;

  const hasPR = Boolean(prUrl);

  return (
    <>
      <PageHeader
        eyebrow="INCIDENT DETAILS"
        title={
          currentIncident.error_type ||
          "Software Incident"
        }
        description={
          currentIncident.error_message ||
          "Detailed analysis and remediation information."
        }
      />

      {/* TOP ACTIONS */}
      <div className="page-actions">
        <button
          className="secondary-button"
          onClick={() =>
            navigate("incidents")
          }
        >
          ← Back to Incidents
        </button>

        {prUrl && (
          <a
            href={prUrl}
            target="_blank"
            rel="noreferrer"
            className="secondary-button"
          >
            Open Pull Request →
          </a>
        )}
      </div>

      {/* INCIDENT OVERVIEW */}
      <div className="detail-grid">
        <div className="panel">
          <PanelTitle
            title="Overview"
            subtitle="Incident metadata"
          />

          <div className="detail-list">
            <DetailRow
              label="Incident ID"
              value={
                currentIncident.incident_id ||
                "—"
              }
            />

            <DetailRow
              label="Created"
              value={
                currentIncident.created_at
                  ? formatDate(
                      currentIncident.created_at
                    )
                  : "—"
              }
            />

            <DetailRow
              label="Error Type"
              value={
                currentIncident.error_type ||
                "—"
              }
            />

            <DetailRow
              label="HTTP Method"
              value={
                currentIncident.method ||
                "—"
              }
            />

            <DetailRow
              label="Endpoint"
              value={
                currentIncident.endpoint ||
                "—"
              }
            />

            <DetailRow
              label="Status Code"
              value={
                currentIncident.status_code ??
                "—"
              }
            />

            <DetailRow
              label="Service"
              value={
                currentIncident.service_name ||
                "—"
              }
            />

            <DetailRow
              label="Environment"
              value={
                currentIncident.environment ||
                "—"
              }
            />

            <DetailRow
              label="Severity"
              value={
                <span
                  className={getSeverityClass(
                    severity
                  )}
                >
                  {severity}
                </span>
              }
            />

            <DetailRow
              label="Priority"
              value={
                currentIncident.priority ||
                "—"
              }
            />

            <DetailRow
              label="AI Confidence"
              value={`${confidencePercent}%`}
            />

            <DetailRow
              label="Occurrences"
              value={
                currentIncident.occurrence_count ??
                1
              }
            />

            <DetailRow
              label="First Seen"
              value={
                currentIncident.first_seen_at
                  ? formatDate(
                      currentIncident.first_seen_at
                    )
                  : "-"
              }
            />

            <DetailRow
              label="Last Seen"
              value={
                currentIncident.last_seen_at
                  ? formatDate(
                      currentIncident.last_seen_at
                    )
                  : "-"
              }
            />

            <DetailRow
              label="Fingerprint"
              value={
                currentIncident.fingerprint
                  ? currentIncident.fingerprint
                  : "-"
              }
            />
          </div>
        </div>

        {/* SOURCE REPOSITORY */}
        <div className="panel">
          <PanelTitle
            title="Source Repository"
            subtitle="Deployment context"
          />

          <div className="detail-list">
            <DetailRow
              label="Repository"
              value={
                currentIncident.repository ||
                "Not connected"
              }
            />

            <DetailRow
              label="Branch"
              value={
                currentIncident.branch ||
                "main"
              }
            />

            <DetailRow
              label="Commit SHA"
              value={
                currentIncident.commit_sha ||
                "—"
              }
            />

            <DetailRow
              label="Affected File"
              value={
                currentIncident.affected_file ||
                currentIncident.source_file ||
                "Unknown"
              }
            />

            <DetailRow
              label="Affected Line"
              value={
                currentIncident.affected_line ??
                "—"
              }
            />

            <DetailRow
              label="Function"
              value={
                currentIncident.affected_function ||
                "—"
              }
            />

            <DetailRow
              label="Location"
              value={
                currentIncident.affected_location ||
                "Unknown"
              }
            />
          </div>
        </div>
      </div>

      {/* ROOT CAUSE */}
      <div className="panel detail-panel">
        <PanelTitle
          title="Root Cause"
          subtitle="Why the incident occurred"
        />

        <div className="large-detail-text">
          {currentIncident.root_cause ||
            "No root cause information available."}
        </div>
      </div>

      {/* EVIDENCE CHAIN */}
      <div className="panel detail-panel">
        <PanelTitle
          title="Evidence Chain"
          subtitle="Signals used by DebugX to reach its conclusion"
        />

        {evidence.length === 0 ? (
          <EmptyInline text="No evidence recorded." />
        ) : (
          <div className="evidence-list">
            {evidence.map(
              (item, index) => (
                <div
                  className="evidence-item"
                  key={index}
                >
                  <div className="evidence-number">
                    {String(
                      index + 1
                    ).padStart(2, "0")}
                  </div>

                  <div className="evidence-content">
                    <strong>
                      {item.title ||
                        item.type ||
                        `Evidence ${
                          index + 1
                        }`}
                    </strong>

                    <p>
                      {item.description ||
                        item.value ||
                        item.content ||
                        "Evidence recorded by DebugX."}
                    </p>

                    {item.source && (
                      <span className="evidence-source">
                        Source: {item.source}
                      </span>
                    )}
                  </div>
                </div>
              )
            )}
          </div>
        )}
      </div>

      {/* SUGGESTED FIX + RISK */}
      <div className="detail-grid">
        <div className="panel">
          <PanelTitle
            title="Suggested Fix"
            subtitle="Recommended remediation"
          />

          <div className="large-detail-text">
            {currentIncident.suggested_fix ||
              "No suggested fix available."}
          </div>
        </div>

        <div className="panel">
          <PanelTitle
            title="Fix Risk"
            subtitle="Safety assessment"
          />

          <div className="risk-summary">
            <div
              className={getRiskClass(risk)}
            >
              {risk}
            </div>

            <div>
              <strong>
                Score: {riskScore}
              </strong>

              <p>
                {riskReason}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* CODE FIX PREVIEW */}
      {hasFix && (
        <div className="panel detail-panel">
          <PanelTitle
            title="Code Fix Preview"
            subtitle="Validated remediation generated by DebugX"
          />

          <div className="fix-preview-status">
            <span className="success-dot" />
            Proposed code changes available
          </div>

          <div className="code-preview">
            <pre>
              <code>
                {currentIncident.fixed_code}
              </code>
            </pre>
          </div>
        </div>
      )}

      {/* REMEDIATION STATUS */}
      <div className="panel detail-panel">
        <PanelTitle
          title="Remediation Status"
          subtitle="Developer approval, GitHub pull request and validation"
        />

        {!hasPR &&
        !currentIncident.fix_accepted &&
        hasFix ? (
          <>
            <div className="empty-remediation">
              <div className="remediation-icon">
                ?
              </div>

              <strong>
                Fix ready for developer review
              </strong>

              <p>
                DebugX has generated and validated
                a source-grounded fix. Review the
                proposed change before creating a
                Pull Request.
              </p>
            </div>

            {fixError && (
              <div className="error-box">
                <span>!</span>
                {fixError}
              </div>
            )}

            {fixResult?.pull_request_url && (
              <div className="success-box">
                <strong>
                  Pull Request created successfully.
                </strong>

                <p>
                  The validated fix has been submitted
                  to GitHub for developer review.
                </p>

                <a
                  href={fixResult.pull_request_url}
                  target="_blank"
                  rel="noreferrer"
                  className="secondary-button"
                >
                  Open Pull Request ?
                </a>
              </div>
            )}

            {!fixResult && (
              <div className="review-controls">
                <label>
                  Developer Review Key
                  <input
                    type="password"
                    value={reviewKey}
                    onChange={(event) =>
                      setReviewKey(event.target.value)
                    }
                    placeholder="Enter developer review key"
                    autoComplete="off"
                  />
                </label>

                {currentIncident.fix_review_status === "approved" ? (
                  <div>
                    <div className="success-box">
                      Developer approval recorded. The fix is ready for PR creation.
                    </div>

                    <button
                      type="button"
                      className="primary-button"
                      onClick={acceptCurrentIncidentFix}
                      disabled={
                        acceptingFix ||
                        !currentIncident.fixed_code
                      }
                    >
                      {acceptingFix
                        ? "Creating Pull Request..."
                        : "Create GitHub Pull Request"}
                    </button>
                  </div>
                ) : (
                  <>
                    <div className="review-actions">
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() =>
                          reviewCurrentIncidentFix("reject")
                        }
                        disabled={reviewingFix || acceptingFix}
                      >
                        Reject Fix
                      </button>

                      <button
                        type="button"
                        className="primary-button"
                        onClick={() =>
                          reviewCurrentIncidentFix("approve")
                        }
                        disabled={
                          reviewingFix ||
                          acceptingFix ||
                          !currentIncident.fixed_code
                        }
                      >
                        Approve Fix
                      </button>
                    </div>

                    {reviewingFix && (
                      <p>Recording developer decision...</p>
                    )}
                  </>
                )}
              </div>
            )}
          </>
        ) : hasFix || hasPR ? (
          <RemediationStatus
            incident={currentIncident}
            ci={ci}
            loading={loadingCI}
            error={ciError}
          />
        ) : (
          <div className="error-box">
            <span>!</span>
            Fix validation failed. Developer approval
            and Pull Request creation are disabled.
            Review the validation errors before retrying.
          </div>
        )}
      </div>

      {/* CI VALIDATION */}
      {(hasPR ||
        currentIncident.fix_accepted) && (
        <div className="panel detail-panel">
          <PanelTitle
            title="CI Validation"
            subtitle="Automated GitHub Actions verification"
          />

          {loadingCI ? (
            <LoadingState text="Checking GitHub Actions..." />
          ) : ciError ? (
            <div className="error-box">
              <span>!</span>
              {ciError}
            </div>
          ) : ci ? (
            <CIValidation ci={ci} />
          ) : (
            <EmptyInline
              text="CI validation is not available yet."
            />
          )}

          {workflowUrl && (
            <div className="page-actions">
              <a
                href={workflowUrl}
                target="_blank"
                rel="noreferrer"
                className="secondary-button"
              >
                Open GitHub Actions →
              </a>
            </div>
          )}
        </div>
      )}

      {/* EXTERNAL INTELLIGENCE */}
      {(intelligence.length > 0 ||
        rag.length > 0) && (
        <div className="detail-grid">
          {intelligence.length > 0 && (
            <div className="panel">
              <PanelTitle
                title="GitHub Intelligence"
                subtitle="Related engineering evidence"
              />

              <div className="intelligence-list">
                {intelligence.map(
                  (item, index) => (
                    <div
                      className="intelligence-item"
                      key={index}
                    >
                      <strong>
                        {item.title ||
                          item.name ||
                          `GitHub Result ${
                            index + 1
                          }`}
                      </strong>

                      <p>
                        {shortText(
                          item.description ||
                            item.summary ||
                            item.content ||
                            "",
                          220
                        )}
                      </p>

                      {item.url && (
                        <a
                          href={item.url}
                          target="_blank"
                          rel="noreferrer"
                        >
                          View source →
                        </a>
                      )}
                    </div>
                  )
                )}
              </div>
            </div>
          )}

          {rag.length > 0 && (
            <div className="panel">
              <PanelTitle
                title="RAG Intelligence"
                subtitle="External knowledge supporting the analysis"
              />

              <div className="intelligence-list">
                {rag.map(
                  (item, index) => (
                    <div
                      className="intelligence-item"
                      key={index}
                    >
                      <strong>
                        {item.title ||
                          item.name ||
                          `Knowledge Result ${
                            index + 1
                          }`}
                      </strong>

                      <p>
                        {shortText(
                          item.description ||
                            item.summary ||
                            item.content ||
                            "",
                          220
                        )}
                      </p>

                      {item.url && (
                        <a
                          href={item.url}
                          target="_blank"
                          rel="noreferrer"
                        >
                          View source →
                        </a>
                      )}
                    </div>
                  )
                )}
              </div>
            </div>
          )}
        </div>
      )}

      {/* API REQUEST */}
      <div className="panel detail-panel">
        <PanelTitle
          title="API Request"
          subtitle="Original incident payload"
        />

        <div className="code-preview">
          <pre>
            <code>
              {JSON.stringify(
                {
                  method:
                    currentIncident.method,

                  endpoint:
                    currentIncident.endpoint,

                  status_code:
                    currentIncident.status_code,

                  error_type:
                    currentIncident.error_type,

                  error_message:
                    currentIncident.error_message,

                  source_file:
                    currentIncident.source_file,

                  service_name:
                    currentIncident.service_name,

                  repository:
                    currentIncident.repository,

                  branch:
                    currentIncident.branch,

                  commit_sha:
                    currentIncident.commit_sha,

                  source_code:
                    currentIncident.source_code
                      ? "[captured]"
                      : "",
                },
                null,
                2
              )}
            </code>
          </pre>
        </div>
      </div>
    </>
  );
}

/* =========================================================
   REMEDIATION STATUS
========================================================= */

function RemediationStatus({
  incident,
  ci,
  loading,
  error,
}) {
  if (loading) {
    return (
      <div className="panel">
        <PanelTitle
          eyebrow="REMEDIATION PIPELINE"
          title="Fix → Review → CI → GitHub Review"
        />

        <div className="loading-state compact">
          <div className="spinner" />

          <span>
            Loading remediation status...
          </span>
        </div>
      </div>
    );
  }

  if (error || !ci) {
    return (
      <div className="panel">
        <PanelTitle
          eyebrow="REMEDIATION PIPELINE"
          title="Fix → Review → CI → GitHub Review"
        />

        <div className="ci-status ci-unavailable">
          <div className="ci-status-header">
            <div className="ci-icon">
              ○
            </div>

            <div>
              <strong>
                Pull Request submitted
              </strong>

              <span>
                GitHub validation status unavailable
              </span>
            </div>
          </div>

          <p className="ci-message">
            {error ||
              "A validated fix has been submitted to GitHub. CI status is not available yet."}
          </p>
        </div>
      </div>
    );
  }

  const passed =
    ci.tests_passed === true ||
    ci.conclusion === "success";

  const running =
    ci.status &&
    ci.status !== "completed";

  const failed =
    ci.status === "completed" &&
    ci.conclusion &&
    ci.conclusion !== "success";

  return (
    <div className="panel">
      <PanelTitle
        eyebrow="REMEDIATION PIPELINE"
        title="Fix → Review → CI → GitHub Review"
      />

      <div className="pipeline">
        <PipelineStep
          number="01"
          title="Fix"
          text="Validated code approved"
          active
        />

        <PipelineLine />

        <PipelineStep
          number="02"
          title="Review"
          text="Developer approved"
          active={
            incident?.developer_approved ===
              true ||
            incident?.fix_accepted === true
          }
        />

        <PipelineLine />

        <PipelineStep
          number="03"
          title="CI"
          text={
            passed
              ? "Automated tests passed"
              : running
              ? "Tests are running"
              : failed
              ? "Automated tests failed"
              : "Validation pending"
          }
          active={
            passed || running
          }
        />

        <PipelineLine />

        <PipelineStep
          number="04"
          title="GitHub Review"
          text={
            ci.pull_request_state ===
            "open"
              ? "Developer review required"
              : "Pull Request closed"
          }
          active={
            Boolean(
              ci.pull_request_state
            )
          }
        />
      </div>

      <div
        style={{
          marginTop: "20px",
          paddingTop: "18px",
          borderTop:
            "1px solid rgba(255,255,255,0.08)",
        }}
      >
        <div className="detail-row">
          <span>
            Pull Request
          </span>

          {ci.pull_request_url ? (
            <a
              href={
                ci.pull_request_url
              }
              target="_blank"
              rel="noreferrer"
              className="ci-link"
            >
              #
              {ci.pull_request_number ||
                "View PR"}{" "}
              →
            </a>
          ) : (
            <strong>—</strong>
          )}
        </div>

        <div className="detail-row">
          <span>Branch</span>

          <strong>
            {shortText(
              ci.branch,
              30
            )}
          </strong>
        </div>

        <div className="detail-row">
          <span>Commit</span>

          <strong>
            {ci.commit_sha
              ? ci.commit_sha.slice(
                  0,
                  10
                )
              : "—"}
          </strong>
        </div>

        <div className="detail-row">
          <span>CI</span>

          <strong>
            {passed
              ? "PASSED"
              : running
              ? "RUNNING"
              : failed
              ? "FAILED"
              : "PENDING"}
          </strong>
        </div>
      </div>

      {ci.pull_request_state ===
        "open" && (
        <div
          style={{
            marginTop: "18px",
            padding: "14px 16px",
            borderRadius: "10px",
            border:
              "1px solid rgba(255,255,255,0.08)",
          }}
        >
          <strong>
            Developer Review Required
          </strong>

          <p
            style={{
              marginBottom: 0,
            }}
          >
            The fix has been submitted to
            GitHub. DebugX does not
            automatically merge Pull
            Requests.
          </p>
        </div>
      )}

      {ci.workflow_url && (
        <div
          style={{
            marginTop: "16px",
          }}
        >
          <a
            className="ci-link"
            href={
              ci.workflow_url
            }
            target="_blank"
            rel="noreferrer"
          >
            View GitHub Actions Run →
          </a>
        </div>
      )}
    </div>
  );
}

/* =========================================================
   CI VALIDATION
========================================================= */

function CIValidation({
  ci,
  loading,
  error,
}) {
  if (loading) {
    return (
      <div className="panel">
        <PanelTitle
          eyebrow="AUTOMATED VALIDATION"
          title="CI Status"
        />

        <div className="loading-state compact">
          <div className="spinner" />

          <span>
            Checking GitHub Actions...
          </span>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="panel">
        <PanelTitle
          eyebrow="AUTOMATED VALIDATION"
          title="CI Status"
        />

        <div className="ci-status ci-unavailable">
          <div className="ci-status-header">
            <div className="ci-icon">
              ?
            </div>

            <div>
              <strong>
                CI unavailable
              </strong>

              <span>
                No automated result available
              </span>
            </div>
          </div>

          <p className="ci-message">
            {error}
          </p>
        </div>
      </div>
    );
  }

  if (!ci) {
    return null;
  }

  const passed =
    ci.tests_passed === true ||
    ci.conclusion === "success";

  const running =
    ci.status &&
    ci.status !== "completed";

  const failed =
    ci.status === "completed" &&
    ci.conclusion &&
    ci.conclusion !== "success";

  let statusLabel =
    "NOT AVAILABLE";

  let statusClass =
    "ci-neutral";

  let statusIcon = "○";

  if (passed) {
    statusLabel = "PASSED";
    statusClass = "ci-passed";
    statusIcon = "✓";
  } else if (running) {
    statusLabel = "RUNNING";
    statusClass = "ci-running";
    statusIcon = "◌";
  } else if (failed) {
    statusLabel = "FAILED";
    statusClass = "ci-failed";
    statusIcon = "!";
  }

  return (
    <div className="panel">
      <PanelTitle
        eyebrow="AUTOMATED VALIDATION"
        title="CI Status"
      />

      <div
        className={`ci-status ${statusClass}`}
      >
        <div className="ci-status-header">
          <div className="ci-icon">
            {statusIcon}
          </div>

          <div className="ci-status-title">
            <strong>
              {statusLabel}
            </strong>

            <span>
              {ci.workflow_name ||
                "GitHub Actions"}
            </span>
          </div>
        </div>

        <div className="ci-details">
          <DetailRow
            label="Workflow"
            value={
              ci.workflow_name ||
              "—"
            }
          />

          <DetailRow
            label="Run"
            value={
              ci.run_number
                ? `#${ci.run_number}`
                : "—"
            }
          />

          <DetailRow
            label="Tests"
            value={
              ci.tests_passed
                ? "All passed"
                : ci.conclusion ||
                  ci.status ||
                  "—"
            }
          />

          <DetailRow
            label="Branch"
            value={
              ci.branch
                ? shortText(
                    ci.branch,
                    28
                  )
                : "—"
            }
          />

          <DetailRow
            label="Commit"
            value={
              ci.commit_sha
                ? ci.commit_sha.slice(
                    0,
                    10
                  )
                : "—"
            }
          />

          <DetailRow
            label="PR"
            value={
              ci.pull_request_number
                ? `#${ci.pull_request_number}`
                : "—"
            }
          />
        </div>

        <p className="ci-message">
          {ci.message ||
            "No CI message available."}
        </p>

        <div
          style={{
            display: "flex",
            gap: "12px",
            flexWrap: "wrap",
            marginTop: "14px",
          }}
        >
          {ci.workflow_url && (
            <a
              className="ci-link"
              href={
                ci.workflow_url
              }
              target="_blank"
              rel="noreferrer"
            >
              View GitHub Actions →
            </a>
          )}

          {ci.pull_request_url && (
            <a
              className="ci-link"
              href={
                ci.pull_request_url
              }
              target="_blank"
              rel="noreferrer"
            >
              Open Pull Request →
            </a>
          )}
        </div>
      </div>
    </div>
  );
}

/* =========================================================
   TRENDS
========================================================= */

function Trends() {
  const [data, setData] =
    useState(null);

  const [loading, setLoading] =
    useState(true);

  useEffect(() => {
    async function load() {
      try {
        const result =
          await api(
            "/api/incidents/trends"
          );

        setData(result);
      } catch (error) {
        console.error(error);
      } finally {
        setLoading(false);
      }
    }

    load();
  }, []);

  const points =
    extractTrendPoints(data);

  const max = Math.max(
    ...points.map(
      (point) => point.value
    ),
    1
  );

  return (
    <>
      <PageHeader
        eyebrow="PATTERN DETECTION"
        title="Incident Trends"
        description="Understand how failures change across your system."
      />

      <div className="trend-grid">
        <div className="panel trend-chart-panel">
          <PanelTitle
            eyebrow="INCIDENT VOLUME"
            title="Failures over time"
          />

          {loading ? (
            <LoadingState />
          ) : points.length === 0 ? (
            <EmptyState
              title="Not enough trend data"
              description="Analyze more incidents to populate this view."
            />
          ) : (
            <div className="chart-area">
              <div className="chart-y-axis">
                <span>{max}</span>

                <span>
                  {Math.round(
                    max * 0.75
                  )}
                </span>

                <span>
                  {Math.round(
                    max * 0.5
                  )}
                </span>

                <span>
                  {Math.round(
                    max * 0.25
                  )}
                </span>

                <span>0</span>
              </div>

              <div className="bar-chart">
                {points.map(
                  (point, index) => (
                    <div
                      className="bar-column"
                      key={index}
                    >
                      <div className="bar-value">
                        {point.value}
                      </div>

                      <div className="bar-track">
                        <div
                          className="bar-fill"
                          style={{
                            height: `${Math.max(
                              5,
                              (point.value /
                                max) *
                                100
                            )}%`,
                          }}
                        />
                      </div>

                      <span className="bar-label">
                        {shortText(
                          point.label,
                          12
                        )}
                      </span>
                    </div>
                  )
                )}
              </div>
            </div>
          )}
        </div>

        <div className="panel">
          <PanelTitle
            eyebrow="SUMMARY"
            title="Trend Signals"
          />

          <div className="signal-list">
            <Signal
              label="Peak activity"
              value={
                points.length
                  ? points.reduce(
                      (a, b) =>
                        a.value > b.value
                          ? a
                          : b
                    ).label
                  : "—"
              }
            />

            <Signal
              label="Highest volume"
              value={
                points.length
                  ? Math.max(
                      ...points.map(
                        (p) =>
                          p.value
                      )
                    )
                  : "—"
              }
            />

            <Signal
              label="Data points"
              value={points.length}
            />
          </div>
        </div>
      </div>
    </>
  );
}

function extractTrendPoints(
  data
) {
  if (!data) return [];

  const raw =
    Array.isArray(data)
      ? data
      : data.trends ||
        data.data ||
        data.timeline ||
        [];

  if (!Array.isArray(raw)) {
    return [];
  }

  return raw
    .map((item, index) => {
      if (
        typeof item === "number"
      ) {
        return {
          label: `${index + 1}`,
          value: item,
        };
      }

      return {
        label:
          item.date ||
          item.day ||
          item.period ||
          item.label ||
          `${index + 1}`,

        value:
          Number(
            item.count ??
              item.value ??
              item.incidents ??
              0
          ) || 0,
      };
    })
    .filter(
      (item) => item.value >= 0
    );
}

/* =========================================================
   CORRELATION
========================================================= */

function Correlation() {
  const [data, setData] =
    useState(null);

  const [loading, setLoading] =
    useState(true);

  useEffect(() => {
    async function load() {
      try {
        const result =
          await api(
            "/api/incidents/correlation"
          );

        setData(result);
      } catch (error) {
        console.error(error);
      } finally {
        setLoading(false);
      }
    }

    load();
  }, []);

  const items =
    extractCorrelation(data);

  return (
    <>
      <PageHeader
        eyebrow="ERROR INTELLIGENCE"
        title="Error Correlation"
        description="Find incidents that share common technical patterns."
      />

      <div className="panel">
        <PanelTitle
          eyebrow="CORRELATED PATTERNS"
          title="Failure relationships"
        />

        {loading ? (
          <LoadingState />
        ) : items.length === 0 ? (
          <EmptyState
            title="No correlations detected"
            description="More incident data is required to identify recurring relationships."
          />
        ) : (
          <div className="correlation-list">
            {items.map(
              (item, index) => (
                <div
                  className="correlation-card"
                  key={index}
                >
                  <div className="correlation-icon">
                    ◎
                  </div>

                  <div className="correlation-content">
                    <div className="correlation-title">
                      {item.title}
                    </div>

                    <p>
                      {item.description}
                    </p>
                  </div>

                  <div className="correlation-score">
                    <span>
                      Correlation
                    </span>

                    <strong>
                      {item.score}
                    </strong>
                  </div>
                </div>
              )
            )}
          </div>
        )}
      </div>
    </>
  );
}

function extractCorrelation(data) {
  if (!data) return [];

  const raw = Array.isArray(data)
    ? data
    : data.correlations ||
      data.data ||
      data.items ||
      [];

  if (!Array.isArray(raw)) {
    return [];
  }

  return raw.map((item, index) => ({
    title:
      item.title ||
      item.relationship ||
      `Correlation ${index + 1}`,

    description:
      item.description ||
      (Array.isArray(item.evidence)
        ? item.evidence.join("; ")
        : "No supporting evidence available."),

    score:
      item.score != null
        ? `${item.score}%`
        : "—",
  }));
}
/* =========================================================
   FIX HISTORY
========================================================= */

function FixHistory() {
  const [data, setData] =
    useState([]);

  const [ciByIncident, setCiByIncident] =
    useState({});

  const [loading, setLoading] =
    useState(true);

  const [ciLoading, setCiLoading] =
    useState(false);

  useEffect(() => {
    async function load() {
      try {
        setLoading(true);

        const result =
          await api(
            "/api/fix-history"
          );

        const history =
          Array.isArray(result)
            ? result
            : result?.history || [];

        setData(history);

        if (history.length > 0) {
          setCiLoading(true);

          const entries =
            await Promise.all(
              history.map(
                async (item) => {
                  const incidentId =
                    item.incident_id;

                  if (!incidentId) {
                    return [
                      null,
                      null,
                    ];
                  }

                  try {
                    const ci =
                      await api(
                        `/api/incidents/${encodeURIComponent(
                          incidentId
                        )}/ci`
                      );

                    return [
                      incidentId,
                      ci,
                    ];
                  } catch {
                    return [
                      incidentId,
                      null,
                    ];
                  }
                }
              )
            );

          const ciMap = {};

          entries.forEach(
            ([incidentId, ci]) => {
              if (incidentId) {
                ciMap[incidentId] =
                  ci;
              }
            }
          );

          setCiByIncident(ciMap);
        }
      } catch (error) {
        console.error(error);
      } finally {
        setLoading(false);
        setCiLoading(false);
      }
    }

    load();
  }, []);

  function getCIState(ci) {
    if (!ci) {
      return {
        label: "NOT AVAILABLE",
        className: "ci-neutral",
      };
    }

    if (
      ci.tests_passed === true ||
      ci.conclusion === "success"
    ) {
      return {
        label: "PASSED",
        className: "ci-passed",
      };
    }

    if (
      ci.status &&
      ci.status !== "completed"
    ) {
      return {
        label: "RUNNING",
        className: "ci-running",
      };
    }

    if (
      ci.status === "completed" &&
      ci.conclusion &&
      ci.conclusion !== "success"
    ) {
      return {
        label: "FAILED",
        className: "ci-failed",
      };
    }

    return {
      label: "PENDING",
      className: "ci-neutral",
    };
  }

  return (
    <>
      <PageHeader
        eyebrow="REMEDIATION"
        title="Fix History"
        description="Track fixes accepted from DebugX recommendations."
      />

      <div className="panel">
        <PanelTitle
          eyebrow="ACCEPTED FIXES"
          title="Fix activity"
        />

        {loading ? (
          <LoadingState />
        ) : data.length === 0 ? (
          <EmptyState
            title="No accepted fixes"
            description="Accepted AI fixes will appear here."
          />
        ) : (
          <div className="history-list">
            {data.map(
              (item, index) => {
                const incidentId =
                  item.incident_id;

                const ci =
                  incidentId
                    ? ciByIncident[
                        incidentId
                      ]
                    : null;

                const ciState =
                  getCIState(ci);

                const prNumber =
                  item.pull_request_number ??
                  ci?.pull_request_number;

                const prUrl =
                  item.pull_request_url ??
                  ci?.pull_request_url;

                const repository =
                  item.repository ||
                  ci?.repository ||
                  "—";

                const filePath =
                  item.file_path ||
                  item.file ||
                  item.affected_file ||
                  "—";

                const branch =
                  item.branch ||
                  ci?.branch ||
                  "—";

                const commitSha =
                  item.commit_sha ||
                  ci?.commit_sha;

                const prState =
                  item.pull_request_state ||
                  ci?.pull_request_state;

                return (
                  <div
                    className="history-item"
                    key={
                      item.id ||
                      `${incidentId || "fix"}-${index}`
                    }
                    style={{
                      alignItems:
                        "flex-start",
                    }}
                  >
                    <div className="history-check">
                      ✓
                    </div>

                    <div
                      className="history-main"
                      style={{
                        minWidth: 0,
                        flex: 1,
                      }}
                    >
                      <strong>
                        {item.title ||
                          item.incident_id ||
                          `Fix #${
                            index + 1
                          }`}
                      </strong>

                      <p>
                        {shortText(
                          item.fix ||
                            item.suggested_fix ||
                            item.description
                        )}
                      </p>

                      <div
                        style={{
                          display:
                            "grid",
                          gridTemplateColumns:
                            "repeat(auto-fit, minmax(180px, 1fr))",
                          gap:
                            "10px 18px",
                          marginTop:
                            "14px",
                          paddingTop:
                            "12px",
                          borderTop:
                            "1px solid rgba(255,255,255,0.07)",
                        }}
                      >
                        <HistoryDetail
                          label="Repository"
                          value={
                            repository
                          }
                        />

                        <HistoryDetail
                          label="File Changed"
                          value={
                            filePath
                          }
                        />

                        <HistoryDetail
                          label="Branch"
                          value={shortText(
                            branch,
                            32
                          )}
                        />

                        <HistoryDetail
                          label="Commit"
                          value={
                            commitSha
                              ? commitSha.slice(
                                  0,
                                  10
                                )
                              : "—"
                          }
                        />
                      </div>

                      <div
                        style={{
                          display:
                            "flex",
                          alignItems:
                            "center",
                          gap: "10px",
                          flexWrap:
                            "wrap",
                          marginTop:
                            "14px",
                        }}
                      >
                        {prUrl ? (
                          <a
                            href={prUrl}
                            target="_blank"
                            rel="noreferrer"
                            className="ci-link"
                          >
                            GitHub PR
                            {prNumber
                              ? ` #${prNumber}`
                              : ""}{" "}
                            →
                          </a>
                        ) : (
                          <span
                            style={{
                              fontSize:
                                "12px",
                              opacity:
                                0.55,
                            }}
                          >
                            No Pull Request
                          </span>
                        )}

                        {ci?.workflow_url && (
                          <a
                            href={
                              ci.workflow_url
                            }
                            target="_blank"
                            rel="noreferrer"
                            className="ci-link"
                          >
                            GitHub Actions →
                          </a>
                        )}

                        <span
                          className={`ci-status ${ciState.className}`}
                          style={{
                            display:
                              "inline-flex",
                            alignItems:
                              "center",
                            padding:
                              "5px 9px",
                            borderRadius:
                              "6px",
                            fontSize:
                              "11px",
                          }}
                        >
                          CI:{" "}
                          {
                            ciState.label
                          }
                        </span>

                        {prState && (
                          <span
                            style={{
                              fontSize:
                                "12px",
                              opacity:
                                0.75,
                            }}
                          >
                            PR:{" "}
                            {String(
                              prState
                            ).toUpperCase()}
                          </span>
                        )}
                      </div>

                      {prState ===
                        "open" &&
                        ci?.tests_passed ===
                          true && (
                          <div
                            style={{
                              marginTop:
                                "12px",
                              fontSize:
                                "12px",
                              opacity:
                                0.8,
                            }}
                          >
                            ✓ CI passed Â·
                            Developer
                            review required
                          </div>
                        )}

                      {prState ===
                        "closed" && (
                        <div
                          style={{
                            marginTop:
                              "12px",
                            fontSize:
                              "12px",
                            opacity:
                              0.8,
                          }}
                        >
                          Pull Request
                          closed
                        </div>
                      )}
                    </div>

                    <div
                      className="history-date"
                      style={{
                        whiteSpace:
                          "nowrap",
                      }}
                    >
                      {formatDate(
                        item.created_at ||
                          item.timestamp ||
                          item.accepted_at
                      )}
                    </div>
                  </div>
                );
              }
            )}
          </div>
        )}

        {ciLoading &&
          data.length > 0 && (
            <div
              style={{
                marginTop: "16px",
                fontSize: "12px",
                opacity: 0.55,
              }}
            >
              Checking GitHub Actions
              status...
            </div>
          )}
      </div>
    </>
  );
}

function HistoryDetail({
  label,
  value,
}) {
  return (
    <div>
      <span
        style={{
          display: "block",
          fontSize: "11px",
          opacity: 0.55,
          marginBottom: "4px",
          textTransform:
            "uppercase",
          letterSpacing:
            "0.08em",
        }}
      >
        {label}
      </span>

      <strong
        style={{
          fontSize: "13px",
          wordBreak:
            "break-word",
        }}
      >
        {value}
      </strong>
    </div>
  );
}

/* =========================================================
   SHARED COMPONENTS
========================================================= */

function PanelTitle({
  eyebrow,
  title,
  subtitle,
}) {
  return (
    <div className="panel-title">
      {eyebrow && (
        <span>{eyebrow}</span>
      )}

      <h3>{title}</h3>

      {subtitle && (
        <p className="panel-subtitle">
          {subtitle}
        </p>
      )}
    </div>
  );
}

function FeatureItem({
  title,
  text,
}) {
  return (
    <div className="feature-item">
      <div className="feature-check">
        ✓
      </div>

      <div>
        <strong>{title}</strong>

        <p>{text}</p>
      </div>
    </div>
  );
}

function PipelineStep({
  number,
  title,
  text,
  active,
}) {
  return (
    <div className="pipeline-step">
      <div
        className={`pipeline-number ${
          active ? "active" : ""
        }`}
      >
        {number}
      </div>

      <div>
        <strong>{title}</strong>

        <span>{text}</span>
      </div>
    </div>
  );
}

function PipelineLine() {
  return (
    <div className="pipeline-line" />
  );
}

function DetailRow({
  label,
  value,
  badge = false,
}) {
  return (
    <div className="detail-row">
      <span>{label}</span>

      {badge ? (
        <span
          className={`severity-badge ${getSeverityClass(
            value
          )}`}
        >
          {value}
        </span>
      ) : (
        <strong>
          {value}
        </strong>
      )}
    </div>
  );
}

function Signal({
  label,
  value,
}) {
  return (
    <div className="signal">
      <span>{label}</span>

      <strong>{value}</strong>
    </div>
  );
}

function LoadingState({
  text = "Loading DebugX intelligence...",
}) {
  return (
    <div className="loading-state">
      <div className="spinner large" />

      <span>{text}</span>
    </div>
  );
}

function EmptyState({
  title,
  description,
  action,
}) {
  return (
    <div className="empty-state">
      <div className="empty-icon">
        ◌
      </div>

      <h3>{title}</h3>

      <p>
        {description ||
          "No data available."}
      </p>

      {action && (
        <div className="empty-action">
          {action}
        </div>
      )}
    </div>
  );
}

function EmptyInline({
  text,
}) {
  return (
    <div className="empty-inline">
      {text}
    </div>
  );
}
/* =========================================================
   USER MANAGEMENT - ADMIN ONLY
========================================================= */

function UserManagement() {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [savingUserId, setSavingUserId] = useState(null);

  async function loadUsers() {
    setLoading(true);
    setError("");

    try {
      const data = await api("/api/auth/users");
      setUsers(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadUsers();
  }, []);

  async function toggleUserStatus(user) {
    const nextStatus = !user.is_active;

    const confirmed = window.confirm(
      `${nextStatus ? "Activate" : "Deactivate"} ${user.name}'s account?`
    );

    if (!confirmed) return;

    setSavingUserId(user.id);
    setError("");

    try {
      await api(`/api/auth/users/${user.id}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          is_active: nextStatus,
        }),
      });

      await loadUsers();
    } catch (err) {
      setError(err.message);
    } finally {
      setSavingUserId(null);
    }
  }

  return (
    <section className="user-management">
      <div className="page-header">
        <div>
          <h1>User Management</h1>
          <p>Manage registered DebugX accounts.</p>
        </div>

        <button
          className="secondary-button"
          onClick={loadUsers}
          disabled={loading}
        >
          Refresh
        </button>
      </div>

      <div className="user-summary">
        <div className="user-summary-card">
          <span>Total Users</span>
          <strong>{users.length}</strong>
        </div>

        <div className="user-summary-card">
          <span>Active Users</span>
          <strong>
            {users.filter((user) => user.is_active).length}
          </strong>
        </div>

        <div className="user-summary-card">
          <span>Inactive Users</span>
          <strong>
            {users.filter((user) => !user.is_active).length}
          </strong>
        </div>
      </div>

      {error && (
        <div className="user-error">
          {error}
        </div>
      )}

      {loading ? (
        <div className="empty-inline">
          Loading users...
        </div>
      ) : users.length === 0 ? (
        <div className="empty-inline">
          No registered users found.
        </div>
      ) : (
        <div className="user-table-container">
          <table className="user-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Role</th>
                <th>Registered</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <td>{user.name}</td>

                  <td>{user.email}</td>

                  <td>
                    <span className={`role-badge ${user.role}`}>
                      {user.role?.toUpperCase()}
                    </span>
                  </td>

                  <td>{formatDate(user.created_at)}</td>

                  <td>
                    <span
                      className={`account-status ${
                        user.is_active ? "active" : "inactive"
                      }`}
                    >
                      {user.is_active ? "Active" : "Inactive"}
                    </span>
                  </td>

                  <td>
                    {user.role === "admin" ? (
                      <span className="protected-account">
                        Protected
                      </span>
                    ) : (
                      <button
                        className={`user-action-button ${
                          user.is_active ? "deactivate" : "activate"
                        }`}
                        disabled={savingUserId === user.id}
                        onClick={() => toggleUserStatus(user)}
                      >
                        {savingUserId === user.id
                          ? "Updating..."
                          : user.is_active
                            ? "Deactivate"
                            : "Activate"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}


export default App;











