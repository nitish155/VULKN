const API_BASE = (process.env.REACT_APP_API_URL || "http://localhost:8000").replace(/\/+$/, "");
const TOKEN_KEY = "vulkn_access_token";

export function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

export function setToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  }
}

export function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

async function apiRequest(path, options = {}) {
  const token = getToken();
  const headers = {
    ...(options.body ? { "Content-Type": "application/json" } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401) {
    clearToken();
  }

  const contentType = response.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await response.json() : null;

  if (!response.ok) {
    const message = (data && (data.detail || data.message)) || `Request failed (${response.status})`;
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }

  return data;
}

export async function registerUser(email, password) {
  const data = await apiRequest("/auth/register", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  if (data.access_token) {
    setToken(data.access_token);
  }
  return data;
}

export async function verifyOtp(email, otp, purpose = null) {
  const data = await apiRequest("/auth/verify-otp", {
    method: "POST",
    body: JSON.stringify({ email, otp, ...(purpose ? { purpose } : {}) }),
  });
  setToken(data.access_token);
  return data;
}

export function resendOtp(email, purpose = null) {
  return apiRequest("/auth/resend-otp", {
    method: "POST",
    body: JSON.stringify({ email, ...(purpose ? { purpose } : {}) }),
  });
}

export async function loginUser(email, password) {
  const data = await apiRequest("/auth/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  if (data.access_token) {
    setToken(data.access_token);
  }
  return data;
}

export function fetchCurrentUser() {
  return apiRequest("/auth/me");
}

export function updatePassword(currentPassword, newPassword) {
  return apiRequest("/auth/password", {
    method: "PUT",
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword,
    }),
  });
}

export function startScan(url, { cookies = null, maxPages = 5 } = {}) {
  return apiRequest("/scan", {
    method: "POST",
    body: JSON.stringify({
      url,
      cookies,
      max_pages: maxPages,
    }),
  });
}

export function listScans() {
  return apiRequest("/scans");
}

export function getScanStatus(scanId) {
  return apiRequest(`/scan/${scanId}`);
}

export function getScanResults(scanId) {
  return apiRequest(`/scan/${scanId}/results`);
}

export function deleteScan(scanId) {
  return apiRequest(`/scan/${scanId}`, { method: "DELETE" });
}

export function generateReport(scanId) {
  return apiRequest(`/scans/${scanId}/report`, { method: "POST" });
}

export async function downloadReportPdf(scanId) {
  const token = getToken();
  const response = await fetch(`${API_BASE}/scans/${scanId}/report/download`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!response.ok) {
    throw new Error(`Failed to download report (${response.status})`);
  }
  const blob = await response.blob();
  const objectUrl = window.URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = `vulkn-report-${scanId.slice(0, 8)}.pdf`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.URL.revokeObjectURL(objectUrl);
}
