import React, { useCallback, useEffect, useState } from "react";
import "./App.css";
import bg from "./bg.jpg";
import AuthView from "./components/AuthView";
import DashboardView from "./components/DashboardView";
import HistoryView from "./components/HistoryView";
import ReportViewer from "./components/ReportViewer";
import SettingsView from "./components/SettingsView";
import SubmitScanView from "./components/SubmitScanView";
import { clearToken, fetchCurrentUser, getToken, listScans } from "./services/api";

const NAV_TABS = [
  { id: "dashboard", label: "Dashboard" },
  { id: "scan", label: "New Scan" },
  { id: "history", label: "Scan History" },
  { id: "report", label: "Report Viewer" },
  { id: "settings", label: "Settings" },
];

function App() {
  const [user, setUser] = useState(null);
  const [authChecking, setAuthChecking] = useState(Boolean(getToken()));
  const [activeTab, setActiveTab] = useState("dashboard");
  const [scans, setScans] = useState([]);
  const [selectedScanId, setSelectedScanId] = useState("");

  const refreshScans = useCallback(async () => {
    try {
      const data = await listScans();
      setScans(data.scans || []);
    } catch (err) {
      if (err.status === 401) {
        clearToken();
        setUser(null);
      }
    }
  }, []);

  useEffect(() => {
    const token = getToken();
    if (!token) {
      setAuthChecking(false);
      return;
    }

    fetchCurrentUser()
      .then((me) => {
        setUser(me);
        return refreshScans();
      })
      .catch(() => {
        clearToken();
        setUser(null);
      })
      .finally(() => setAuthChecking(false));
  }, [refreshScans]);

  const handleAuthenticated = (loggedInUser) => {
    setUser(loggedInUser);
    setActiveTab("dashboard");
    refreshScans();
  };

  const handleLogout = () => {
    clearToken();
    setUser(null);
    setScans([]);
    setSelectedScanId("");
  };

  const handleOpenReport = (scanId) => {
    setSelectedScanId(scanId);
    setActiveTab("report");
    refreshScans();
  };

  return (
    <div
      className="app-backdrop"
      style={{
        backgroundImage: `url(${bg})`,
        backgroundPosition: "center",
        backgroundSize: "cover",
        backgroundAttachment: "fixed",
      }}
    >
      <div className="app-overlay">
        {authChecking ? (
          <div className="auth-wrapper">
            <div className="glass-panel">Restoring VULKN session...</div>
          </div>
        ) : !user ? (
          <AuthView onAuthenticated={handleAuthenticated} />
        ) : (
          <>
            <header className="vulkn-nav">
              <span className="nav-brand" onClick={() => setActiveTab("dashboard")}>
                VULKN
              </span>

              <nav className="nav-links">
                {NAV_TABS.map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    className={`nav-tab ${activeTab === tab.id ? "active" : ""}`}
                    onClick={() => setActiveTab(tab.id)}
                  >
                    {tab.label}
                  </button>
                ))}
              </nav>

              <div className="nav-user">
                <span>{user.email}</span>
                <button type="button" className="btn-secondary" onClick={handleLogout}>
                  Sign Out
                </button>
              </div>
            </header>

            <main className="page-shell">
              {activeTab === "dashboard" && (
                <DashboardView
                  scans={scans}
                  onNavigate={setActiveTab}
                  onSelectScan={handleOpenReport}
                />
              )}
              {activeTab === "scan" && (
                <SubmitScanView
                  onScanComplete={refreshScans}
                  onOpenReport={handleOpenReport}
                />
              )}
              {activeTab === "history" && (
                <HistoryView
                  scans={scans}
                  onRefresh={refreshScans}
                  onOpenReport={handleOpenReport}
                />
              )}
              {activeTab === "report" && (
                <ReportViewer
                  scans={scans}
                  selectedScanId={selectedScanId}
                  onSelectScanId={setSelectedScanId}
                />
              )}
              {activeTab === "settings" && (
                <SettingsView user={user} onLogout={handleLogout} />
              )}
            </main>
          </>
        )}
      </div>
    </div>
  );
}

export default App;
