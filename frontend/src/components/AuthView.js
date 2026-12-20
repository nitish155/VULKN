import React, { useState } from "react";
import { loginUser, registerUser, resendOtp, verifyOtp } from "../services/api";

export default function AuthView({ onAuthenticated }) {
  const [mode, setMode] = useState("login"); // "login" | "register" | "verify"
  const [otpPurpose, setOtpPurpose] = useState("login"); // "login" | "register"
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [info, setInfo] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setInfo("");
    setLoading(true);
    try {
      if (mode === "login") {
        const data = await loginUser(email, password);
        if (data.requires_mfa || data.requires_verification) {
          setOtpPurpose(data.otp_purpose || "login");
          setMode("verify");
          setOtp("");
          setInfo(data.message || "We sent a 6-digit verification code to your email.");
        } else if (data.user) {
          onAuthenticated(data.user);
        }
      } else if (mode === "register") {
        const data = await registerUser(email, password);
        if (data.requires_verification) {
          setOtpPurpose(data.otp_purpose || "register");
          setMode("verify");
          setOtp("");
          setInfo(data.message || "Enter the 6-digit OTP sent to your email.");
        } else if (data.user) {
          onAuthenticated(data.user);
        }
      } else if (mode === "verify") {
        const data = await verifyOtp(email, otp, otpPurpose);
        onAuthenticated(data.user);
      }
    } catch (err) {
      if (err.status === 403 && mode === "login") {
        setOtpPurpose("register");
        setMode("verify");
        setOtp("");
        setInfo("Your account is pending email verification. Enter your OTP or click Resend.");
      } else {
        setError(err.message || "Authentication failed");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleResend = async () => {
    setError("");
    setInfo("");
    setLoading(true);
    try {
      const res = await resendOtp(email, otpPurpose);
      setInfo(res.message || "A new verification code was sent.");
    } catch (err) {
      setError(err.message || "Failed to resend OTP");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-wrapper">
      <div className="glass-panel auth-card">
        <h1 className="main-title" style={{ fontSize: "2.8rem" }}>VULKN</h1>
        <p className="tagline" style={{ fontSize: "0.95rem", marginBottom: "22px" }}>
          AI Web Application Security Scanner
        </p>

        {mode !== "verify" && (
          <div style={{ display: "flex", gap: "8px", marginBottom: "18px" }}>
            <button
              type="button"
              className={`nav-tab ${mode === "login" ? "active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => {
                setMode("login");
                setError("");
                setInfo("");
              }}
            >
              Sign In
            </button>
            <button
              type="button"
              className={`nav-tab ${mode === "register" ? "active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => {
                setMode("register");
                setError("");
                setInfo("");
              }}
            >
              Create Account
            </button>
          </div>
        )}

        {info && <div className="success-banner">{info}</div>}
        {error && <div className="error-banner">{error}</div>}

        <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          {mode !== "verify" ? (
            <>
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@vulkn.dev"
                className="glass-input"
              />
              <input
                type="password"
                required
                minLength={6}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password (min 6 chars)"
                className="glass-input"
              />
              <button type="submit" className="scan-btn" disabled={loading} style={{ marginTop: "6px" }}>
                {loading ? "Processing..." : mode === "login" ? "Sign In" : "Create Account"}
              </button>
            </>
          ) : (
            <>
              <div style={{ fontSize: "0.95rem", color: "#67e8f9", fontWeight: "bold" }}>
                {otpPurpose === "login" ? "Two-Step Verification" : "Verify Your Email"}
              </div>
              <p style={{ margin: 0, fontSize: "0.85rem", color: "#94a3b8" }}>
                Enter the 6-digit verification code sent to <strong>{email}</strong>.{" "}
                <a href="http://localhost:8025" target="_blank" rel="noreferrer" style={{ color: "#67e8f9" }}>
                  Open Mailpit Inbox
                </a>
              </p>
              <input
                type="text"
                inputMode="numeric"
                pattern="\d{6}"
                maxLength={6}
                required
                value={otp}
                onChange={(e) => setOtp(e.target.value.replace(/\D/g, "").slice(0, 6))}
                placeholder="000000"
                className="glass-input"
                style={{ letterSpacing: "6px", textAlign: "center", fontSize: "1.15rem" }}
              />
              <button type="submit" className="scan-btn" disabled={loading}>
                {loading ? "Verifying..." : "Verify & Continue"}
              </button>
              <div style={{ display: "flex", gap: "8px" }}>
                <button type="button" className="btn-secondary" style={{ flex: 1 }} disabled={loading} onClick={handleResend}>
                  Resend OTP
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ flex: 1 }}
                  onClick={() => {
                    setMode("login");
                    setError("");
                    setInfo("");
                  }}
                >
                  Back to Sign In
                </button>
              </div>
            </>
          )}
        </form>
      </div>
    </div>
  );
}
