import React from "react";

export default function DashboardView({ scans, onNavigate, onSelectScan }) {
  const totalScans = scans.length;
  const completedScans = scans.filter((s) => s.status === "completed").length;

  const totals = scans.reduce(
    (acc, scan) => {
      const counts = scan.severity_counts || {};
      acc.Critical += counts.Critical || 0;
      acc.High += counts.High || 0;
      acc.Medium += counts.Medium || 0;
      acc.Low += counts.Low || 0;
      acc.total += scan.total_findings || 0;
      return acc;
    },
    { Critical: 0, High: 0, Medium: 0, Low: 0, total: 0 }
  );

  const recentScans = scans.slice(0, 5);

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "20px", flexWrap: "wrap", gap: "12px" }}>
        <div>
          <h2 className="section-title" style={{ marginBottom: "4px" }}>Security Overview</h2>
          <p style={{ margin: 0, color: "#94a3b8", fontSize: "0.9rem" }}>
            Monitor recent scans, AI-verified vulnerabilities, and severity distribution.
          </p>
        </div>
        <button type="button" className="scan-btn" onClick={() => onNavigate("scan")}>
          + New Scan
        </button>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Total Scans</div>
          <div className="stat-value">{totalScans}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Completed</div>
          <div className="stat-value">{completedScans}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Total Findings</div>
          <div className="stat-value" style={{ color: "#00e5ff" }}>{totals.total}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Critical + High</div>
          <div className="stat-value" style={{ color: totals.Critical + totals.High > 0 ? "#f87171" : "#00ff9f" }}>
            {totals.Critical + totals.High}
          </div>
        </div>
      </div>

      <div className="glass-panel" style={{ marginBottom: "24px" }}>
        <h3 className="section-title">Severity Breakdown</h3>
        <div style={{ display: "flex", gap: "12px", flexWrap: "wrap" }}>
          <span className="badge badge-critical">Critical: {totals.Critical}</span>
          <span className="badge badge-high">High: {totals.High}</span>
          <span className="badge badge-medium">Medium: {totals.Medium}</span>
          <span className="badge badge-low">Low: {totals.Low}</span>
        </div>
      </div>

      <div className="glass-panel">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "12px" }}>
          <h3 className="section-title" style={{ margin: 0 }}>Recent Scans</h3>
          <button type="button" className="btn-secondary" onClick={() => onNavigate("history")}>
            View All History
          </button>
        </div>

        {recentScans.length === 0 ? (
          <p style={{ color: "#94a3b8" }}>No scans yet. Launch your first AI scan to inspect a target.</p>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="vulkn-table">
              <thead>
                <tr>
                  <th>Target URL</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Created</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {recentScans.map((scan) => (
                  <tr key={scan.scan_id}>
                    <td style={{ wordBreak: "break-all" }}>{scan.target_url}</td>
                    <td>
                      <span className={`badge badge-${scan.status}`}>{scan.status}</span>
                    </td>
                    <td>{scan.total_findings}</td>
                    <td>{scan.created_at ? new Date(scan.created_at).toLocaleString() : "-"}</td>
                    <td>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => onSelectScan(scan.scan_id)}
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
