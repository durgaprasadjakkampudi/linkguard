import React, { useEffect, useState } from "react";
import {
  AlertTriangle, ArrowLeft, CheckCircle2, ExternalLink, LoaderCircle,
  Search, Shield, ShieldAlert
} from "lucide-react";
import "./style.css";

const API_BASE_URL = import.meta.env.VITE_API_URL ||
  (import.meta.env.DEV ? "http://localhost:5000" : "");

function explainDetection(label) {
  const normalized = label.toLowerCase();
  if (normalized.includes("phish")) {
    return "This commonly indicates a suspected impersonation page intended to steal credentials or payment details. It does not prove anyone submitted information.";
  }
  if (/(malware|trojan|virus|ransomware)/.test(normalized)) {
    return "This commonly indicates suspected malware hosting or delivery. A URL scan does not prove a device was infected.";
  }
  return "This is the engine's own detection label; consult its classification for the exact meaning.";
}

function RecentScans({ history }) {
  const scans = Array.isArray(history.scans) ? history.scans : [];

  return (
    <section className="panel recent-scans">
      <h2>Recent scans</h2>
      <p className="muted">Only your account can access these scan summaries. Full URLs are not stored in scan history.</p>
      {!history.enabled ? (
        <p className="muted">{history.note}</p>
      ) : scans.length ? (
        <div className="recent-scan-list">
          {scans.map((scan) => (
            <div className="recent-scan-row" key={scan._id}>
              <strong>{scan.domain}</strong>
              <span className="recent-scan-verdict">{scan.verdict}</span>
              <span>{scan.score}/100</span>
              <small>{new Date(scan.createdAt).toLocaleString()}</small>
            </div>
          ))}
        </div>
      ) : <p className="muted">No scans have been saved yet.</p>}
    </section>
  );
}

function App() {
  const [url, setUrl] = useState("");
  const [privateScan, setPrivateScan] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [authUser, setAuthUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authMode, setAuthMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [authError, setAuthError] = useState("");
  const [authNotice, setAuthNotice] = useState("");
  const [authLoading, setAuthLoading] = useState(false);
  const [history, setHistory] = useState({
    enabled: false,
    scans: [],
    note: "Loading recent scans..."
  });

  const loadHistory = async () => {
    try {
      const response = await fetch(`${API_BASE_URL}/api/history`, { credentials: "include" });
      const data = await response.json();
      if (response.status === 401) {
        setAuthUser(null);
        setReport(null);
        setUrl("");
        throw new Error("Your session expired. Please sign in again.");
      }
      if (!response.ok) throw new Error(data.note || "Could not load recent scans.");
      setHistory(data);
    } catch (historyError) {
      setHistory({
        enabled: false,
        scans: [],
        note: historyError.message || "Could not load recent scans."
      });
    }
  };

  useEffect(() => {
    let active = true;
    const checkSession = async () => {
      try {
        const response = await fetch(`${API_BASE_URL}/api/auth/me`, { credentials: "include" });
        if (response.status === 401) return;
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "Could not check your account.");
        if (active) {
          setAuthUser(data.user);
          await loadHistory();
        }
      } catch (sessionError) {
        if (active) setAuthError(sessionError.message || "Could not connect to the account service.");
      } finally {
        if (active) setAuthChecked(true);
      }
    };
    checkSession();
    return () => { active = false; };
  }, []);

  const handleAuth = async (event) => {
    event.preventDefault();
    setAuthError("");
    setAuthNotice("");
    setAuthLoading(true);
    try {
      const response = await fetch(`${API_BASE_URL}/api/auth/${authMode}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ email, password })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Could not authenticate.");
      if (data.confirmationRequired) {
        setPassword("");
        setAuthNotice(data.message || "Check your email to confirm your account, then sign in.");
        return;
      }
      setAuthUser(data.user);
      setPassword("");
      await loadHistory();
    } catch (authRequestError) {
      setAuthError(authRequestError.message || "Could not connect to the account service.");
    } finally {
      setAuthLoading(false);
    }
  };

  const handleLogout = async () => {
    setAuthError("");
    try {
      const response = await fetch(`${API_BASE_URL}/api/auth/logout`, {
        method: "POST",
        credentials: "include"
      });
      if (!response.ok) {
        const data = await response.json();
        throw new Error(data.error || "Could not sign out.");
      }
      setAuthUser(null);
      setReport(null);
      setUrl("");
      setHistory({ enabled: false, scans: [], note: "Sign in to load your private recent scans." });
    } catch (logoutError) {
      setAuthError(logoutError.message || "Could not sign out.");
    }
  };

  const handleScan = async (event) => {
    event.preventDefault();
    if (!url.trim()) {
      setError("Enter a URL to scan.");
      return;
    }

    setLoading(true);
    setError("");
    setReport(null);
    try {
      const response = await fetch(`${API_BASE_URL}/api/scan`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        credentials: "include",
        body: JSON.stringify({ url, privateMode: privateScan })
      });
      const data = await response.json();
      if (response.status === 401) setAuthUser(null);
      if (!response.ok) throw new Error(data.error || "The scan could not be completed.");
      setReport(data);
      await loadHistory();
    } catch (scanError) {
      setError(scanError.message || "Could not reach the LinkGuard API.");
    } finally {
      setLoading(false);
    }
  };

  const clearReport = () => {
    setReport(null);
    setError("");
    setUrl("");
  };
  const scoreTone = report?.score >= 80 ? "" : report?.score >= 50 ? "amber" : "red";

  return (
    <div className="page">
      <nav className="nav">
        <div className="brand"><span className="brand-icon"><Shield /></span><span>LinkGuard</span></div>
        {authUser && <div className="nav-account"><span>{authUser.email}</span><button className="ghost" onClick={handleLogout}>Sign out</button></div>}
      </nav>

      <main>
        {!authChecked ? (
          <div className="loading-card"><LoaderCircle className="spin" size={28} /><span>Checking your private account session...</span></div>
        ) : !authUser ? (
          <section className="hero auth-hero">
            <div className="eyebrow"><span className="pulse" /> PRIVATE URL SAFETY SCANNER</div>
            <h1>Your scans.<br /><span>Your account.</span></h1>
            <p className="sub">{authMode === "login" ? "Sign in to scan links and view your private recent-scan history." : "Create an account with your email and a password of at least 12 characters. Your scan history will be private to your account."}</p>
            <form className="auth-form panel" onSubmit={handleAuth}>
              <label>Email address<input type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} required /></label>
              <label>Password<input type="password" autoComplete={authMode === "login" ? "current-password" : "new-password"} value={password} onChange={(event) => setPassword(event.target.value)} minLength={authMode === "register" ? 12 : undefined} maxLength={128} required /></label>
              <button type="submit" disabled={authLoading}>{authLoading ? <LoaderCircle className="spin" size={17} /> : <Shield size={17} />}{authLoading ? "Please wait..." : authMode === "login" ? "Sign in" : "Create private account"}</button>
              <button type="button" className="auth-toggle" onClick={() => { setAuthMode(authMode === "login" ? "register" : "login"); setAuthError(""); setAuthNotice(""); }}>
                {authMode === "login" ? "New here? Create an account" : "Already have an account? Sign in"}
              </button>
            </form>
            {authError && <div className="error" role="alert"><AlertTriangle size={17} />{authError}</div>}
            {authNotice && <p className="auth-notice" role="status">{authNotice}</p>}
            <p className="privacy-note"><Shield size={13} /> Scan summaries are private to your account. Full URLs are not saved to Supabase history.</p>
          </section>
        ) : !report ? (
          <>
            <section className="hero">
              <div className="eyebrow"><span className="pulse" /> URL SAFETY SCANNER</div>
              <h1>Check before<br /><span>you click.</span></h1>
              <p className="sub">Check suspicious links against URL patterns, domain registration data, and VirusTotal threat intelligence.</p>
              <form className="scan-form" onSubmit={handleScan}>
                <Search className="input-icon" size={18} />
                <input
                  type="text"
                  aria-label="URL to scan"
                  placeholder="https://example.com"
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  disabled={loading}
                />
                <button type="submit" disabled={loading}>
                  {loading ? <LoaderCircle className="spin" size={17} /> : <Shield size={17} />}
                  {loading ? "Scanning..." : "Scan URL"}
                </button>
              </form>
              <label className="private-scan-toggle">
                <input type="checkbox" checked={privateScan} onChange={(event) => setPrivateScan(event.target.checked)} disabled={loading} />
                <span><strong>Private scan</strong> Skip RDAP and VirusTotal; don’t save this scan to Supabase.</span>
              </label>
              <div className="privacy-note">
                <AlertTriangle size={13} />
                {privateScan
                  ? "Private mode sends the URL to the LinkGuard server for heuristic checks only. It is not sent to RDAP or VirusTotal and is not saved. Use HTTPS for sensitive URLs."
                  : "Standard mode may send the URL to VirusTotal and the domain to RDAP. Only a scan summary is saved to your private history."}
              </div>
              {error && <div className="error" role="alert"><AlertTriangle size={17} />{error}</div>}
            </section>
            <section className="feature-grid">
              <article className="feature"><div className="feature-icon"><Search /></div><b>URL pattern checks</b><p>Flags suspicious patterns; these are indicators, not proof of an attack.</p></article>
              <article className="feature"><div className="feature-icon"><ExternalLink /></div><b>Domain registration</b><p>Looks up registration events when public RDAP data is available.</p></article>
              <article className="feature"><div className="feature-icon"><Shield /></div><b>Threat intelligence</b><p>VirusTotal engine verdicts are shown when an API key is configured.</p></article>
            </section>
          </>
        ) : (
          <section className="results">
            <div className="result-heading">
              <div><div className="eyebrow"><span className="pulse" />{report.privateMode ? " PRIVATE SCAN" : " SCAN REPORT"}</div><h2>URL assessment</h2></div>
              <button className="ghost" onClick={clearReport}><ArrowLeft size={15} /> New scan</button>
            </div>
            <div className="summary-card">
              <div className={`score-ring ${scoreTone}`} style={{ "--score-angle": `${report.score}%` }}>
                <div><strong>{report.score}</strong><small>INDICATOR</small></div>
              </div>
              <div className="verdict">
                <span className={`status ${scoreTone}`}>{report.score >= 80 ? <CheckCircle2 size={14} /> : <ShieldAlert size={14} />}{report.score >= 80 ? "LOWER RISK SIGNAL" : report.score >= 50 ? "CAUTION" : "HIGH RISK SIGNAL"}</span>
                <h3>{report.verdict}</h3>
                <p className="url-line">{report.url}</p>
                <small>Higher scores mean fewer signals were found in this scan; they do not prove safety or represent a probability.</small>
              </div>
            </div>
            <p className="muted analysis-basis">
              {report.privateMode
                ? "Private analysis checks URL patterns only. No RDAP or VirusTotal data was queried."
                : "This indicator combines URL patterns, available domain registration data, and completed VirusTotal results. Unavailable or pending checks are not a clean verdict."}
            </p>
            <div className="report-grid">
              <section className="panel">
                <h3><AlertTriangle size={17} /> Findings</h3>
                {report.flags.map((flag, index) => <div className="flag" key={`${index}-${flag}`}><span className="flag-dot" /><p>{flag}</p></div>)}
              </section>
              <section className="panel">
                <h3><Search size={17} /> Domain details</h3>
                <div className="info-row"><span>Domain</span><b>{report.domain}</b></div>
                <div className="info-row"><span>Protocol</span><b>{report.protocol.toUpperCase()}</b></div>
                <div className="info-row"><span>Registration age</span><b>{report.domainAgeDays === null ? "Unavailable" : `${report.domainAgeDays} days`}</b></div>
                <p className="muted">{report.domainNote}</p>
              </section>
              <section className="panel vt-panel">
                <h3><Shield size={17} /> VirusTotal analysis</h3>
                {report.virusTotal.available ? (
                  <>
                    <div className="vt-stats">
                      <div className="stat"><b>{report.virusTotal.malicious}</b><span>Malicious</span></div>
                      <div className="stat"><b>{report.virusTotal.suspicious}</b><span>Suspicious</span></div>
                      <div className="stat"><b>{report.virusTotal.harmless}</b><span>Harmless</span></div>
                      <div className="stat"><b>{report.virusTotal.undetected}</b><span>Undetected</span></div>
                    </div>
                    <h3 className="detection-heading"><ShieldAlert size={16} /> Detection labels</h3>
                    {report.virusTotal.detections.length ? report.virusTotal.detections.map((detection) => (
                      <div className="info-row" key={`${detection.engine}-${detection.category}`}>
                        <div><span>{detection.engine} ({detection.category})</span><p className="detection-result">{detection.result}</p><p className="muted">{explainDetection(detection.result)}</p></div>
                      </div>
                    )) : <p className="muted">No engines returned a malicious or suspicious label. This is not proof that the URL is safe.</p>}
                    <p className="muted">Engine labels indicate what scanners reported; they do not provide a forensic timeline or prove how a victim was attacked.</p>
                  </>
                ) : <p className="muted">{report.virusTotal.note}</p>}
              </section>
            </div>
            <p className="muted recent-scan-status">{report.history?.note}</p>
            <p className="disclaimer"><AlertTriangle size={15} />{report.disclaimer}</p>
          </section>
        )}
        {authUser && <RecentScans history={history} />}
        <footer><span>LinkGuard · private account scan history</span><span>Use independent verification before trusting a site.</span></footer>
      </main>
    </div>
  );
}

export default App;
