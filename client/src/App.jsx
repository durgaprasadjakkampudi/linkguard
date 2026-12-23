import React, { useState } from "react";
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

function App() {
  const [url, setUrl] = useState("");
  const [privateScan, setPrivateScan] = useState(false);
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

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
        body: JSON.stringify({ url, privateMode: privateScan })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The scan could not be completed.");
      setReport(data);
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
        <span className="nav-tag">NO ACCOUNT REQUIRED</span>
      </nav>

      <main>
        {!report ? (
          <>
            <section className="hero">
              <div className="eyebrow"><span className="pulse" /> URL SAFETY SCANNER</div>
              <h1>Check before<br /><span>you click.</span></h1>
              <p className="sub">No account or sign-in required. Check links against URL patterns, domain registration data, and VirusTotal threat intelligence. Scan results are not saved.</p>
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
                <span><strong>Private scan</strong> Run URL-pattern checks only; skip RDAP and VirusTotal.</span>
              </label>
              <div className="privacy-note">
                <AlertTriangle size={13} />
                {privateScan
                  ? "Private mode sends the URL to the LinkGuard server for heuristic checks only. It is not sent to RDAP or VirusTotal. Use HTTPS for sensitive URLs."
                  : "Standard mode may send the URL to VirusTotal and the domain to RDAP. Scan results are not saved."}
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
            <p className="disclaimer"><AlertTriangle size={15} />{report.disclaimer}</p>
          </section>
        )}
        <footer><span>LinkGuard · no account or history required</span><span>Use independent verification before trusting a site.</span></footer>
      </main>
    </div>
  );
}

export default App;
