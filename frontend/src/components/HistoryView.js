import React, { useState } from "react";
import { deleteScan, downloadReportPdf } from "../services/api";

export default function HistoryView({ scans, onRefresh, onOpenReport }) {
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [actionError, setActionError] = useState("");

  const filtered = scans.filter((scan) => {
    const matchesSearch = scan.target_url.toLowerCase().includes(search.toLowerCase());
    const matchesStatus = statusFilter === "all" || scan.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const handleDelete = async (scanId) => {
    setActionError("");
    try {
      await deleteScan(scanId);
      onRefresh();
    } catch (err) {
      setActionError(err.message || "Failed to delete scan");
    }
  };

  const handlePdf = async (scanId) => {
    setActionError("");
    try {
      await downloadReportPdf(scanId);
    } catch (err) {
      setActionError(err.message || "Failed to download PDF");
    }
  };

  return (
    <div className="glass-panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "16px", flexWrap: "wrap", gap: "12px" }}>
        <h2 className="section-title" style={{ margin: 0 }}>Scan History</h2>
        <button type="button" className="btn-secondary" onClick={onRefresh}>
          Refresh
        </button>
      </div>

      {actionError && <div className="error-banner">{actionError}</div>}

      <div style={{ display: "flex", gap: "12px", marginBottom: "16px", flexWrap: "wrap" }}>
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Filter by target URL..."
          className="glass-input"
          style={{ maxWidth: "340px" }}
        />
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="glass-input"
          style={{ maxWidth: "180px" }}
        >
          <option value="all">All Statuses</option>
          <option value="completed">Completed</option>
          <option value="running">Running</option>
          <option value="queued">Queued</option>
          <option value="failed">Failed</option>
        </select>
      </div>

      {filtered.length === 0 ? (
        <p style={{ color: "#94a3b8" }}>No matching scans found.</p>
      ) : (
        <div style={{ overflowX: "auto" }}>
          <table className="vulkn-table">
            <thead>
              <tr>
                <th>Target URL</th>
                <th>Status</th>
                <th>Progress</th>
                <th>Severity Summary</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((scan) => {
                const counts = scan.severity_counts || {};
                return (
                  <tr key={scan.scan_id}>
                    <td style={{ wordBreak: "break-all" }}>{scan.target_url}</td>
                    <td>
                      <span className={`badge badge-${scan.status}`}>{scan.status}</span>
                    </td>
                    <td>
                      {scan.scanners_run}/{scan.scanners_total}
                    </td>
                    <td>
                      <div style={{ display: "flex", gap: "4px", flexWrap: "wrap" }}>
                        {counts.Critical > 0 && <span className="badge badge-critical">C:{counts.Critical}</span>}
                        {counts.High > 0 && <span className="badge badge-high">H:{counts.High}</span>}
                        {counts.Medium > 0 && <span className="badge badge-medium">M:{counts.Medium}</span>}
                        {counts.Low > 0 && <span className="badge badge-low">L:{counts.Low}</span>}
                        {scan.total_findings === 0 && <span style={{ color: "#64748b" }}>Clean</span>}
                      </div>
                    </td>
                    <td>{scan.created_at ? new Date(scan.created_at).toLocaleString() : "-"}</td>
                    <td>
                      <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => onOpenReport(scan.scan_id)}
                        >
                          Report
                        </button>
                        {scan.status === "completed" && (
                          <button
                            type="button"
                            className="btn-secondary"
                            onClick={() => handlePdf(scan.scan_id)}
                          >
                            PDF
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn-danger"
                          onClick={() => handleDelete(scan.scan_id)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
