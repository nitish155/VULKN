import React, { useEffect, useState } from "react";
import { downloadReportPdf, getScanResults } from "../services/api";

export default function ReportViewer({ scans, selectedScanId, onSelectScanId }) {
  const [reportData, setReportData] = useState(null);
  const [severityFilter, setSeverityFilter] = useState("ALL");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    const activeId = selectedScanId || (scans[0] && scans[0].scan_id);
    if (!activeId) {
      setReportData(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError("");
    getScanResults(activeId)
      .then((data) => {
        if (!cancelled) setReportData(data);
      })
      .catch((err) => {
        if (!cancelled) setError(err.message || "Failed to load scan report");
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [selectedScanId, scans]);

  const findings = (reportData && reportData.findings) || [];
  const visibleFindings = findings.filter(
    (f) => severityFilter === "ALL" || (f.severity || "").toUpperCase() === severityFilter
  );

  return (
    <div className="glass-panel">
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "12px", marginBottom: "18px" }}>
        <h2 className="section-title" style={{ margin: 0 }}>Vulnerability Report Viewer</h2>

        <div style={{ display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" }}>
          <select
            value={selectedScanId || (scans[0] && scans[0].scan_id) || ""}
            onChange={(e) => onSelectScanId(e.target.value)}
            className="glass-input"
            style={{ maxWidth: "340px" }}
          >
            {scans.length === 0 && <option value="">No scans available</option>}
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.target_url} ({s.status})
              </option>
            ))}
          </select>

          {reportData && reportData.status === "completed" && (
            <button
              type="button"
              className="scan-btn"
              style={{ padding: "10px 18px", fontSize: "0.8rem" }}
              onClick={() => downloadReportPdf(reportData.scan_id)}
            >
              Download PDF
            </button>
          )}
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}
      {loading && <p style={{ color: "#67e8f9" }}>Loading report...</p>}

      {!loading && reportData && reportData.status !== "completed" && (
        <div className="finding-card">
          <p style={{ margin: 0 }}>
            Scan status: <span className={`badge badge-${reportData.status}`}>{reportData.status}</span>
            {" "}({reportData.scanners_run}/{reportData.scanners_total} scanners complete). {reportData.message}
          </p>
        </div>
      )}

      {!loading && reportData && reportData.status === "completed" && (
        <div>
          <div className="finding-card" style={{ marginBottom: "18px" }}>
            <div><strong>Target:</strong> {reportData.target_url}</div>
            <div><strong>Scan ID:</strong> {reportData.scan_id}</div>
            <div>
              <strong>Pages Crawled ({(reportData.crawled_urls || []).length}):</strong>{" "}
              {(reportData.crawled_urls || []).join(", ")}
            </div>
          </div>

          <div style={{ display: "flex", gap: "8px", marginBottom: "16px", flexWrap: "wrap" }}>
            {["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"].map((sev) => (
              <button
                key={sev}
                type="button"
                className={`nav-tab ${severityFilter === sev ? "active" : ""}`}
                onClick={() => setSeverityFilter(sev)}
              >
                {sev}
              </button>
            ))}
          </div>

          {visibleFindings.length === 0 ? (
            <div className="result safe">No findings match the selected severity filter.</div>
          ) : (
            visibleFindings.map((f, idx) => (
              <div key={f.id || idx} className="finding-card">
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
                  <strong style={{ color: "#fbbf24", fontSize: "1.05rem" }}>
                    {f.vuln_type || f.type}
                  </strong>
                  <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                    {f.cvss_score !== null && f.cvss_score !== undefined && (
                      <span style={{ color: "#94a3b8", fontSize: "0.85rem" }}>
                        CVSS {f.cvss_score}
                      </span>
                    )}
                    <span className={`badge badge-${(f.severity || "medium").toLowerCase()}`}>
                      {f.severity}
                    </span>
                  </div>
                </div>

                <p style={{ margin: "8px 0" }}>{f.description}</p>

                {f.request_url && (
                  <div style={{ fontSize: "0.85rem", color: "#94a3b8", marginBottom: "4px" }}>
                    <strong>Endpoint:</strong> {f.request_method || "GET"} {f.request_url}
                  </div>
                )}

                {f.payload_used && (
                  <div style={{ fontSize: "0.85rem", color: "#fde047", marginBottom: "6px" }}>
                    <strong>Payload:</strong> <code>{f.payload_used}</code>
                  </div>
                )}

                {(f.ai_label || f.ai_reasoning) && (
                  <div style={{ fontSize: "0.85rem", color: "#67e8f9", marginBottom: "6px" }}>
                    <strong>AI Analysis:</strong>{" "}
                    {f.ai_label ? `IF=${f.ai_label} (score=${f.ai_score}) — ` : ""}
                    {f.ai_reasoning}
                  </div>
                )}

                {f.nlp_summary && f.nlp_summary !== "No sensitive info detected" && (
                  <div style={{ fontSize: "0.85rem", color: "#fca5a5", marginBottom: "6px" }}>
                    <strong>NLP Leaks Extracted:</strong> {f.nlp_summary}
                  </div>
                )}

                {f.evidence && (
                  <div className="code-box">{f.evidence}</div>
                )}
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
