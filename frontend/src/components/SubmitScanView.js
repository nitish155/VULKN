import React, { useEffect, useRef, useState } from "react";
import { getScanResults, getScanStatus, startScan } from "../services/api";

export default function SubmitScanView({ onScanComplete, onOpenReport }) {
  const [urlInput, setUrlInput] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [maxPages, setMaxPages] = useState(5);
  const [cookiesText, setCookiesText] = useState("");
  const [status, setStatus] = useState(null);
  const [progress, setProgress] = useState({ run: 0, total: 7 });
  const [isScanning, setIsScanning] = useState(false);
  const [scanResults, setScanResults] = useState(null);
  const [errorMsg, setErrorMsg] = useState("");

  const pollInterval = useRef(null);

  useEffect(() => {
    return () => {
      if (pollInterval.current) {
        clearInterval(pollInterval.current);
      }
    };
  }, []);

  const handleScan = async () => {
    if (!urlInput.trim()) {
      setErrorMsg("Please enter a target URL starting with http:// or https://");
      return;
    }

    let parsedCookies = null;
    if (cookiesText.trim()) {
      try {
        parsedCookies = JSON.parse(cookiesText);
      } catch (_e) {
        setErrorMsg("Target cookies must be valid JSON (e.g. {\"PHPSESSID\": \"abc\"})");
        return;
      }
    }

    if (pollInterval.current) {
      clearInterval(pollInterval.current);
    }

    setErrorMsg("");
    setIsScanning(true);
    setStatus(null);
    setScanResults(null);
    setProgress({ run: 0, total: 7 });

    try {
      const kickoff = await startScan(urlInput.trim(), {
        cookies: parsedCookies,
        maxPages: Number(maxPages) || 5,
      });
      const scanId = kickoff.scan_id;

      pollInterval.current = setInterval(async () => {
        try {
          const statusData = await getScanStatus(scanId);
          setProgress({
            run: statusData.scanners_run || 0,
            total: statusData.scanners_total || 7,
          });

          if (statusData.status === "completed") {
            clearInterval(pollInterval.current);
            const resultsData = await getScanResults(scanId);
            setScanResults(resultsData);
            setStatus(resultsData.findings && resultsData.findings.length > 0 ? "danger" : "safe");
            setIsScanning(false);
            if (onScanComplete) onScanComplete();
          } else if (statusData.status === "failed") {
            clearInterval(pollInterval.current);
            setIsScanning(false);
            setErrorMsg("Scan failed during execution. Check worker logs.");
            if (onScanComplete) onScanComplete();
          }
        } catch (err) {
          console.error("Polling error:", err);
        }
      }, 3000);
    } catch (err) {
      setIsScanning(false);
      setErrorMsg(err.message || "Could not start scan.");
    }
  };

  return (
    <div className="container">
      <h1 className="main-title">VULKN</h1>
      <p className={`tagline ${status || ""}`}>Spot Vulnerabilities of your website</p>

      {errorMsg && <div className="error-banner" style={{ maxWidth: "520px", width: "100%" }}>{errorMsg}</div>}

      <input
        type="text"
        value={urlInput}
        onChange={(e) => {
          setUrlInput(e.target.value);
          setStatus(null);
          setScanResults(null);
          setErrorMsg("");
        }}
        placeholder="Enter URL (e.g., http://testphp.vulnweb.com)"
        className="glass-input"
      />

      <button
        type="button"
        className="btn-secondary"
        onClick={() => setShowAdvanced((prev) => !prev)}
      >
        {showAdvanced ? "Hide Scan Options" : "Advanced Scan Options"}
      </button>

      {showAdvanced && (
        <div className="glass-panel" style={{ width: "100%", maxWidth: "520px" }}>
          <div style={{ marginBottom: "10px" }}>
            <label style={{ display: "block", fontSize: "0.85rem", marginBottom: "4px", color: "#94a3b8" }}>
              Max Pages to Crawl (1–10)
            </label>
            <input
              type="number"
              min={1}
              max={10}
              value={maxPages}
              onChange={(e) => setMaxPages(e.target.value)}
              className="glass-input"
              style={{ maxWidth: "120px" }}
            />
          </div>
          <div>
            <label style={{ display: "block", fontSize: "0.85rem", marginBottom: "4px", color: "#94a3b8" }}>
              Optional Target Session Cookies (JSON)
            </label>
            <input
              type="text"
              value={cookiesText}
              onChange={(e) => setCookiesText(e.target.value)}
              placeholder='{"PHPSESSID": "...", "security": "low"}'
              className="glass-input"
            />
          </div>
        </div>
      )}

      <div className={`scan-box ${isScanning ? "scanning" : ""}`}>
        <img className="fingerprint" src="/fingerprint.png" alt="fingerprint" />
        <div className="scan-line" />
      </div>

      <button type="button" className="scan-btn" onClick={handleScan} disabled={isScanning}>
        <span>
          {isScanning
            ? `Scanning Target (${progress.run}/${progress.total})...`
            : "Launch AI Scan"}
        </span>
      </button>

      {status && !isScanning && (
        <div className={`result ${status}`}>
          {status === "danger"
            ? `THREATS DETECTED — ${scanResults.findings.length} VULNERABILITY FINDING(S)`
            : "SCAN CLEAN — NO THREATS DETECTED"}
        </div>
      )}

      {scanResults && !isScanning && (
        <div className="glass-panel" style={{ width: "100%", maxWidth: "780px" }}>
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "14px", flexWrap: "wrap", gap: "8px" }}>
            <h3 className="section-title" style={{ margin: 0 }}>
              Findings ({scanResults.findings.length})
            </h3>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => onOpenReport(scanResults.scan_id)}
            >
              Open Full Report & PDF
            </button>
          </div>

          {scanResults.findings.slice(0, 6).map((finding, idx) => (
            <div key={finding.id || idx} className="finding-card">
              <div style={{ display: "flex", justifyContent: "space-between", gap: "8px", alignItems: "center", flexWrap: "wrap" }}>
                <strong style={{ color: "#fbbf24" }}>{finding.type || finding.vuln_type}</strong>
                <span className={`badge badge-${(finding.severity || "medium").toLowerCase()}`}>
                  {finding.severity}
                </span>
              </div>
              <p style={{ margin: "8px 0 4px", fontSize: "0.9rem" }}>{finding.description}</p>
              {finding.ai_reasoning && (
                <p style={{ margin: 0, fontSize: "0.8rem", color: "#67e8f9" }}>
                  AI Reasoning: {finding.ai_reasoning}
                </p>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
