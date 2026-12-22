import React, { useEffect, useState } from "react";
import {
  AlertTriangle, ArrowLeft, CheckCircle2, ExternalLink, LoaderCircle, LockKeyhole,
  LogOut, Search, Shield, ShieldAlert
} from "lucide-react";
import { supabase } from "./supabase";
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

function AuthScreen({ initialError }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!supabase) {
      setError("Sign-in is not configured yet. Contact the LinkGuard administrator.");
      return;
    }

    setBusy(true);
    setError("");
    setMessage("");
    try {
      const normalizedEmail = email.trim().toLowerCase();
      if (mode === "signup") {
        const { data, error: authError } = await supabase.auth.signUp({
          email: normalizedEmail,
          password,
          options: { emailRedirectTo: `${window.location.origin}/login` }
        });
        if (authError) throw authError;
        if (data.session) {
          setMessage("Account created. Verify your email before scanning.");
        } else {
          setMessage("Check your email and confirm the address, then sign in.");
        }
      } else {
        const { error: authError } = await supabase.auth.signInWithPassword({
          email: normalizedEmail,
          password
        });
        if (authError) throw authError;
      }
    } catch (authError) {
      setError(authError.message || "Sign-in failed. Please try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <nav className="nav">
        <div className="brand"><span className="brand-icon"><Shield /></span><span>LinkGuard</span></div>
        <a className="nav-tag" href="/login">LOGIN</a>
      </nav>
      <main>
        <section className="auth-card">
          <div className="eyebrow"><LockKeyhole size={14} /> PRIVATE SCAN HISTORY</div>
          <h2>{mode === "login" ? "Sign in to LinkGuard" : "Create your account"}</h2>
          <p className="sub auth-sub">Your scans are saved to your account and are not visible to other users.</p>
          <form className="auth-form" onSubmit={handleSubmit}>
            <label htmlFor="auth-email">Email address</label>
            <input
              id="auth-email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(event) => setEmail(event.target.value)}
              required
            />
            <label htmlFor="auth-password">Password</label>
            <input
              id="auth-password"
              type="password"
              autoComplete={mode === "login" ? "current-password" : "new-password"}
              minLength={8}
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
            {!supabase && <div className="error" role="alert">Supabase sign-in is not configured yet.</div>}
            {(error || initialError) && <div className="error" role="alert"><AlertTriangle size={17} />{error || initialError}</div>}
            {message && <p className="auth-message" role="status">{message}</p>}
            <button className="auth-submit" type="submit" disabled={busy || !supabase}>
              {busy && <LoaderCircle className="spin" size={17} />}
              {mode === "login" ? "Sign in" : "Create account"}
            </button>
          </form>
          <button
            className="auth-toggle"
            type="button"
            onClick={() => {
              setMode(mode === "login" ? "signup" : "login");
              setError("");
              setMessage("");
            }}
          >
            {mode === "login" ? "New here? Create an account" : "Already have an account? Sign in"}
          </button>
          <p className="muted auth-footnote">Only the email address configured by the administrator can scan and access history. Email verification is required.</p>
        </section>
        <footer><span>LinkGuard · URL threat indicators</span><span>Use independent verification before trusting a site.</span></footer>
      </main>
    </div>
  );
}

function App() {
  const [session, setSession] = useState(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [authError, setAuthError] = useState("");
  const [url, setUrl] = useState("");
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [history, setHistory] = useState({ enabled: false, scans: [], note: "Checking your scan history..." });

  useEffect(() => {
    if (!supabase) {
      setAuthLoading(false);
      return undefined;
    }

    let active = true;
    const { data: { subscription } } = supabase.auth.onAuthStateChange((_event, nextSession) => {
      if (active) {
        setSession(nextSession);
        setAuthLoading(false);
      }
    });

    supabase.auth.getSession()
      .then(({ data, error: sessionError }) => {
        if (!active) return;
        if (sessionError) setAuthError(sessionError.message);
        setSession(data.session);
        setAuthLoading(false);
      })
      .catch((sessionError) => {
        if (active) {
          setAuthError(sessionError.message || "Could not load your sign-in session.");
          setAuthLoading(false);
        }
      });

    return () => {
      active = false;
      subscription.unsubscribe();
    };
  }, []);

  const loadHistory = async (accessToken) => {
    try {
      const response = await fetch(`${API_BASE_URL}/api/history`, {
        headers: { authorization: `Bearer ${accessToken}` }
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || data.note || "Could not load scan history.");
      setHistory(data);
    } catch (historyError) {
      setHistory({
        enabled: false,
        scans: [],
        note: historyError.message || "Could not load your scan history."
      });
    }
  };

  useEffect(() => {
    if (!session?.access_token) {
      setHistory({ enabled: false, scans: [], note: "Sign in to view your private scan history." });
      return undefined;
    }

    let active = true;
    const verifyAccount = async () => {
      try {
        const response = await fetch(`${API_BASE_URL}/api/auth/me`, {
          headers: { authorization: `Bearer ${session.access_token}` }
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || "This account is not authorized.");
        if (!active) return;
        setAuthError("");
        await loadHistory(session.access_token);
      } catch (verificationError) {
        if (!active) return;
        setAuthError(verificationError.message || "Could not verify this account.");
        if (supabase) await supabase.auth.signOut();
      }
    };
    verifyAccount();
    return () => { active = false; };
  }, [session?.access_token]);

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
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${session.access_token}`
        },
        body: JSON.stringify({ url })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The scan could not be completed.");
      setReport(data);
      await loadHistory(session.access_token);
    } catch (scanError) {
      setError(scanError.message || "Could not reach the LinkGuard API.");
    } finally {
      setLoading(false);
    }
  };

  const handleSignOut = async () => {
    if (!supabase) return;
    const { error: signOutError } = await supabase.auth.signOut();
    if (signOutError) {
      setError(signOutError.message);
      return;
    }
    setReport(null);
    setError("");
    setAuthError("");
  };

  const clearReport = () => {
    setReport(null);
    setError("");
    setUrl("");
  };
  const scoreTone = report?.score >= 80 ? "" : report?.score >= 50 ? "amber" : "red";

  if (authLoading) {
    return <div className="page"><main><div className="loading-card"><LoaderCircle className="spin" /><span>Checking your sign-in...</span></div></main></div>;
  }
  if (!session) return <AuthScreen initialError={authError} />;

  return (
    <div className="page">
      <nav className="nav">
        <div className="brand"><span className="brand-icon"><Shield /></span><span>LinkGuard</span></div>
        <div className="account-nav">
          <span className="account-email">{session.user.email}</span>
          <button className="ghost" onClick={handleSignOut}><LogOut size={15} /> Sign out</button>
        </div>
      </nav>

      <main>
        {!report ? (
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
              <div className="privacy-note"><LockKeyhole size={13} /> Submitting a URL to VirusTotal may share it with its security community. Do not scan private links.</div>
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
              <div><div className="eyebrow"><span className="pulse" /> SCAN REPORT</div><h2>URL assessment</h2></div>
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
                <small>Indicator score only — not a probability or an accuracy percentage.</small>
              </div>
            </div>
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
            <p className="muted history-save-status">{report.history?.note}</p>
            <p className="disclaimer"><AlertTriangle size={15} />{report.disclaimer}</p>
          </section>
        )}
        <section className="panel history-panel">
          <h3><Search size={17} /> Your recent scans</h3>
          {history.enabled && history.scans.length ? history.scans.map((scan) => (
            <div className="info-row" key={scan._id}>
              <span>{scan.domain} · {new Date(scan.createdAt).toLocaleString()}</span>
              <b>{scan.score}/100</b>
            </div>
          )) : <p className="muted">{history.note || "No scans have been saved yet."}</p>}
        </section>
        <footer><span>LinkGuard · private account scan history</span><span>Use independent verification before trusting a site.</span></footer>
      </main>
    </div>
  );
}

export default App;
