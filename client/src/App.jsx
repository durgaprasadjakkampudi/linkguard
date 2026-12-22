import React, { useEffect, useState } from "react";
import {
  AlertTriangle, ArrowLeft, BarChart3, CheckCircle2, ExternalLink, LoaderCircle,
  LockKeyhole, LogOut, Search, Shield, ShieldAlert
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

function getRiskCategory(score) {
  if (score < 50) return "high";
  if (score < 80) return "medium";
  return "lower";
}

function getScanDay(scan) {
  const date = new Date(scan.createdAt);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().slice(0, 10);
}

function ScanInsights({ history }) {
  const [range, setRange] = useState("30d");
  const [riskFilter, setRiskFilter] = useState("all");
  const [selectedDate, setSelectedDate] = useState("");
  const [selectedDomain, setSelectedDomain] = useState("");
  const scans = Array.isArray(history.scans) ? history.scans : [];
  const rangeDays = range === "7d" ? 7 : range === "30d" ? 30 : null;
  const cutoff = rangeDays ? Date.now() - rangeDays * 86400000 : 0;
  const periodScans = scans.filter((scan) => {
    const scannedAt = new Date(scan.createdAt).getTime();
    return !Number.isNaN(scannedAt) && scannedAt >= cutoff;
  });
  const filteredScans = periodScans.filter((scan) => {
    const matchesRisk = riskFilter === "all" || getRiskCategory(scan.score) === riskFilter;
    const matchesDate = !selectedDate || getScanDay(scan) === selectedDate;
    const matchesDomain = !selectedDomain || scan.domain === selectedDomain;
    return matchesRisk && matchesDate && matchesDomain;
  });
  const riskCounts = {
    lower: periodScans.filter((scan) => getRiskCategory(scan.score) === "lower").length,
    medium: periodScans.filter((scan) => getRiskCategory(scan.score) === "medium").length,
    high: periodScans.filter((scan) => getRiskCategory(scan.score) === "high").length
  };
  const averageScore = filteredScans.length
    ? Math.round(filteredScans.reduce((sum, scan) => sum + Number(scan.score || 0), 0) / filteredScans.length)
    : null;
  const vtDetections = filteredScans.reduce((sum, scan) => {
    if (!scan.vt?.available) return sum;
    return sum + Number(scan.vt.malicious || 0) + Number(scan.vt.suspicious || 0);
  }, 0);
  const dateKeys = rangeDays
    ? Array.from({ length: rangeDays }, (_, index) => {
      const date = new Date();
      date.setUTCHours(0, 0, 0, 0);
      date.setUTCDate(date.getUTCDate() - (rangeDays - index - 1));
      return date.toISOString().slice(0, 10);
    })
    : [...new Set(periodScans.map(getScanDay).filter(Boolean))].sort().slice(-20);
  const activity = dateKeys.map((day) => {
    const dayScans = periodScans.filter((scan) => getScanDay(scan) === day);
    return {
      day,
      count: dayScans.length,
      lower: dayScans.filter((scan) => getRiskCategory(scan.score) === "lower").length,
      medium: dayScans.filter((scan) => getRiskCategory(scan.score) === "medium").length,
      high: dayScans.filter((scan) => getRiskCategory(scan.score) === "high").length
    };
  });
  const maxActivity = Math.max(1, ...activity.map((point) => point.count));
  const domainCounts = new Map();
  filteredScans.forEach((scan) => {
    if (scan.domain) domainCounts.set(scan.domain, (domainCounts.get(scan.domain) || 0) + 1);
  });
  const topDomains = [...domainCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  const formatDay = (day) => new Date(`${day}T12:00:00Z`).toLocaleDateString(undefined, {
    month: "short", day: "numeric"
  });
  const selectRisk = (category) => {
    setRiskFilter(riskFilter === category ? "all" : category);
    setSelectedDate("");
    setSelectedDomain("");
  };

  if (!history.enabled) {
    return (
      <section className="panel insights-panel">
        <div className="insights-heading">
          <div><h2><BarChart3 size={19} /> Scan insights</h2><p className="muted">Interactive analysis of your private scan history.</p></div>
        </div>
        <p className="muted">{history.note || "Private scan history is unavailable."}</p>
      </section>
    );
  }

  return (
    <section className="panel insights-panel">
      <div className="insights-heading">
        <div>
          <h2><BarChart3 size={19} /> Scan insights</h2>
          <p className="muted">Explore patterns in your private scan history. Current data covers up to 20 recent scans.</p>
        </div>
        <label className="range-control">
          <span>Time range</span>
          <select
            aria-label="Insights time range"
            value={range}
            onChange={(event) => {
              setRange(event.target.value);
              setSelectedDate("");
              setSelectedDomain("");
            }}
          >
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
            <option value="all">All recent</option>
          </select>
        </label>
      </div>

      <div className="insight-metrics">
        <article className="insight-metric"><span>Scans in view</span><strong>{filteredScans.length}</strong><small>With selected filters</small></article>
        <article className="insight-metric"><span>High-risk indicators</span><strong className="metric-high">{filteredScans.filter((scan) => getRiskCategory(scan.score) === "high").length}</strong><small>Scores below 50</small></article>
        <article className="insight-metric"><span>Average indicator score</span><strong>{averageScore === null ? "N/A" : averageScore}</strong><small>Not an accuracy percentage</small></article>
        <article className="insight-metric"><span>VT detections</span><strong>{vtDetections}</strong><small>Malicious + suspicious engine results</small></article>
      </div>

      <div className="insights-grid">
        <section className="insight-card activity-card">
          <div className="insight-card-heading">
            <div><h3>Scan activity</h3><p className="muted">Select a day to filter the results below.</p></div>
            {selectedDate && <button className="text-button" onClick={() => setSelectedDate("")}>Clear day</button>}
          </div>
          {activity.length ? (
            <div className="activity-chart" aria-label="Daily scan activity chart">
              {activity.map((point) => (
                <button
                  type="button"
                  className={`activity-column${selectedDate === point.day ? " selected" : ""}`}
                  key={point.day}
                  title={`${formatDay(point.day)}: ${point.count} scan${point.count === 1 ? "" : "s"}`}
                  aria-label={`${formatDay(point.day)}, ${point.count} scans`}
                  aria-pressed={selectedDate === point.day}
                  onClick={() => setSelectedDate(selectedDate === point.day ? "" : point.day)}
                >
                  <span className="activity-track">
                    <span className="activity-stack" style={{ height: `${point.count ? Math.max(5, point.count / maxActivity * 100) : 0}%` }}>
                      <i className="activity-high" style={{ flexGrow: point.high }} />
                      <i className="activity-medium" style={{ flexGrow: point.medium }} />
                      <i className="activity-lower" style={{ flexGrow: point.lower }} />
                    </span>
                  </span>
                  <small>{formatDay(point.day)}</small>
                </button>
              ))}
            </div>
          ) : <p className="empty-insights">No saved scans fall within this time range.</p>}
          <div className="chart-legend">
            <span><i className="legend-high" /> High risk</span>
            <span><i className="legend-medium" /> Some indicators</span>
            <span><i className="legend-lower" /> Lower indicators</span>
          </div>
        </section>

        <section className="insight-card">
          <div className="insight-card-heading"><div><h3>Risk distribution</h3><p className="muted">Choose a category to filter results.</p></div></div>
          <div className="risk-filter-list">
            <button type="button" className={riskFilter === "all" ? "active" : ""} onClick={() => selectRisk("all")} aria-pressed={riskFilter === "all"}>
              <span><i className="legend-all" /> All scans</span><b>{periodScans.length}</b>
            </button>
            <button type="button" className={riskFilter === "high" ? "active" : ""} onClick={() => selectRisk("high")} aria-pressed={riskFilter === "high"}>
              <span><i className="legend-high" /> High risk (&lt;50)</span><b>{riskCounts.high}</b>
            </button>
            <button type="button" className={riskFilter === "medium" ? "active" : ""} onClick={() => selectRisk("medium")} aria-pressed={riskFilter === "medium"}>
              <span><i className="legend-medium" /> Some indicators (50-79)</span><b>{riskCounts.medium}</b>
            </button>
            <button type="button" className={riskFilter === "lower" ? "active" : ""} onClick={() => selectRisk("lower")} aria-pressed={riskFilter === "lower"}>
              <span><i className="legend-lower" /> Lower indicators (80+)</span><b>{riskCounts.lower}</b>
            </button>
          </div>
          <div className="domain-insights">
            <h4>Most scanned domains</h4>
            {topDomains.length ? topDomains.map(([domain, count]) => (
              <button
                type="button"
                key={domain}
                className={selectedDomain === domain ? "selected" : ""}
                onClick={() => setSelectedDomain(selectedDomain === domain ? "" : domain)}
                aria-pressed={selectedDomain === domain}
              >
                <span>{domain}</span><b>{count}</b>
              </button>
            )) : <p className="empty-insights">No domain data for these filters.</p>}
          </div>
        </section>
      </div>

      <div className="insight-results-heading">
        <h3>Filtered scans <span>{filteredScans.length}</span></h3>
        {(selectedDomain || selectedDate || riskFilter !== "all") && (
          <button className="text-button" onClick={() => {
            setRiskFilter("all");
            setSelectedDate("");
            setSelectedDomain("");
          }}>Clear filters</button>
        )}
      </div>
      {filteredScans.length ? (
        <div className="insight-scan-list">
          {filteredScans.map((scan) => (
            <div className="insight-scan-row" key={scan._id}>
              <div><strong>{scan.domain || scan.url}</strong><small>{new Date(scan.createdAt).toLocaleString()}</small></div>
              <span className={`scan-risk ${getRiskCategory(scan.score)}`}>{getRiskCategory(scan.score) === "lower" ? "Lower indicators" : getRiskCategory(scan.score) === "medium" ? "Some indicators" : "High risk"}</span>
              <b>{scan.score}/100</b>
            </div>
          ))}
        </div>
      ) : <p className="empty-insights">{scans.length ? "No scans match the selected filters." : "Your saved scans will appear here after your first scan."}</p>}
      <p className="insights-footnote">Risk categories describe LinkGuard indicator scores, not verified attack outcomes. A higher score means fewer risk indicators; it is not a probability or accuracy measure.</p>
    </section>
  );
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
        <ScanInsights history={history} />
        <footer><span>LinkGuard · private account scan history</span><span>Use independent verification before trusting a site.</span></footer>
      </main>
    </div>
  );
}

export default App;
