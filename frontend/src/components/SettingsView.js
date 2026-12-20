import React, { useState } from "react";
import { updatePassword } from "../services/api";

export default function SettingsView({ user, onLogout }) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setMessage("");
    setError("");
    setSaving(true);
    try {
      const res = await updatePassword(currentPassword, newPassword);
      setMessage(res.message || "Password updated");
      setCurrentPassword("");
      setNewPassword("");
    } catch (err) {
      setError(err.message || "Failed to update password");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div style={{ display: "grid", gap: "20px", maxWidth: "620px" }}>
      <div className="glass-panel">
        <h2 className="section-title">Account Profile</h2>
        <p><strong>Email:</strong> {user.email}</p>
        <p><strong>Status:</strong> {user.is_active ? "Active" : "Inactive"}</p>
        <p><strong>Total Scans Submitted:</strong> {user.scan_count ?? 0}</p>
        <button type="button" className="btn-danger" onClick={onLogout}>
          Sign Out
        </button>
      </div>

      <div className="glass-panel">
        <h2 className="section-title">Change Password</h2>
        {message && <div className="success-banner">{message}</div>}
        {error && <div className="error-banner">{error}</div>}

        <form onSubmit={handlePasswordChange} style={{ display: "flex", flexDirection: "column", gap: "12px" }}>
          <input
            type="password"
            required
            value={currentPassword}
            onChange={(e) => setCurrentPassword(e.target.value)}
            placeholder="Current password"
            className="glass-input"
          />
          <input
            type="password"
            required
            minLength={6}
            value={newPassword}
            onChange={(e) => setNewPassword(e.target.value)}
            placeholder="New password (min 6 chars)"
            className="glass-input"
          />
          <button type="submit" className="scan-btn" disabled={saving} style={{ alignSelf: "flex-start" }}>
            {saving ? "Updating..." : "Update Password"}
          </button>
        </form>
      </div>
    </div>
  );
}
