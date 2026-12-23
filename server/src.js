import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import { URL, domainToASCII, fileURLToPath } from "node:url";
import net from "node:net";
import { dirname, resolve } from "node:path";
import { calculateScore, heuristicScan } from "./analysis.js";
import {
  getSupabaseConfig,
  isEmailConfirmationError,
  requestSupabase,
  supabaseErrorMessage
} from "./supabase.js";

const serverRoot = dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: resolve(serverRoot, ".env") });
const app = express();
const projectRoot = resolve(serverRoot, "..");
const clientDist = resolve(projectRoot, "client", "dist");
const clientOrigins = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  process.env.CLIENT_ORIGIN
].filter(Boolean);
app.use(cors({ origin: clientOrigins, credentials: true }));
app.use(express.json({ limit: "10kb" }));
app.use(express.static(clientDist));

const accessCookieName = "linkguard_access";
const refreshCookieName = "linkguard_refresh";
const refreshCookieDurationMs = 30 * 24 * 60 * 60 * 1000;
const sessionCookieOptions = {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/"
};

function getCookieValue(req, name) {
  const cookie = req.headers.cookie?.split(";").map(part => part.trim())
    .find(part => part.startsWith(`${name}=`));
  if (!cookie) return "";
  try {
    return decodeURIComponent(cookie.slice(name.length + 1));
  } catch {
    return "";
  }
}

function setSessionCookies(res, session) {
  if (!session?.access_token || !session?.refresh_token) {
    throw new Error("Supabase did not return a complete session.");
  }
  const accessDurationMs = Math.max(1, Number(session.expires_in) || 3600) * 1000;
  res.cookie(accessCookieName, session.access_token, {
    ...sessionCookieOptions,
    maxAge: accessDurationMs
  });
  res.cookie(refreshCookieName, session.refresh_token, {
    ...sessionCookieOptions,
    maxAge: refreshCookieDurationMs
  });
}

function clearSessionCookies(res) {
  res.clearCookie(accessCookieName, sessionCookieOptions);
  res.clearCookie(refreshCookieName, sessionCookieOptions);
}

function setAuthenticatedRequest(req, user, accessToken) {
  if (!user?.id) return false;
  req.userId = user.id;
  req.userEmail = user.email || "";
  req.supabaseAccessToken = accessToken;
  return true;
}

async function requireAuth(req, res, next) {
  if (!getSupabaseConfig()) {
    return res.status(503).json({ error: accountServiceUnavailableMessage() });
  }

  const accessToken = getCookieValue(req, accessCookieName);
  const refreshToken = getCookieValue(req, refreshCookieName);
  try {
    if (accessToken) {
      const { response, payload } = await requestSupabase("/auth/v1/user", { accessToken });
      if (response.ok && setAuthenticatedRequest(req, payload, accessToken)) return next();
      if (response.status !== 401) {
        console.error("Supabase session validation failed:", response.status);
        return res.status(503).json({ error: "Could not validate your account session." });
      }
    }

    if (!refreshToken) {
      clearSessionCookies(res);
      return res.status(401).json({ error: "Please sign in to continue." });
    }

    const { response, payload } = await requestSupabase("/auth/v1/token?grant_type=refresh_token", {
      method: "POST",
      body: { refresh_token: refreshToken }
    });
    if (response.ok && setAuthenticatedRequest(req, payload?.user, payload?.access_token)) {
      setSessionCookies(res, payload);
      return next();
    }
    clearSessionCookies(res);
    if (response.status === 400 || response.status === 401) {
      return res.status(401).json({ error: "Your session expired. Please sign in again." });
    }
    console.error("Supabase session refresh failed:", response.status);
    return res.status(503).json({ error: "Could not refresh your account session." });
  } catch (error) {
    console.error("Failed to validate account session:", error.name);
    return res.status(503).json({ error: "Could not validate your account session." });
  }
}

function accountServiceUnavailableMessage(action = "Account service") {
  if (!getSupabaseConfig()) {
    return `${action} is not configured on this website yet. Please contact the site owner.`;
  }
  return "The account service is temporarily unavailable. Please try again later.";
}

function normalizeAndValidate(input) {
  if (typeof input !== "string" || !input.trim()) throw new Error("Please enter a URL.");
  let candidate = input.trim();
  if (!/^https?:\/\//i.test(candidate)) candidate = `https://${candidate}`;
  let parsed;
  try { parsed = new URL(candidate); } catch { throw new Error("Enter a valid URL, such as https://example.com"); }
  if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("Only HTTP and HTTPS URLs are supported.");
  if (!parsed.hostname || parsed.username || parsed.password) throw new Error("URL host is invalid or contains embedded credentials.");
  const host = domainToASCII(parsed.hostname.toLowerCase());
  if (!host || host.length > 253) throw new Error("Invalid domain name.");
  parsed.hostname = host;
  return parsed;
}

async function getDomainAge(domain) {
  const ipHost = domain.startsWith("[") && domain.endsWith("]") ? domain.slice(1, -1) : domain;
  if (net.isIP(ipHost)) return { ageDays: null, createdAt: null, note: "IP address: domain registration age is not applicable." };
  try {
    const response = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      headers: { accept: "application/rdap+json, application/json" },
      signal: AbortSignal.timeout(7000)
    });
    if (!response.ok) throw new Error(`RDAP returned ${response.status}`);
    const data = await response.json();
    const event = (data.events || []).find(e => ["registration", "registered"].includes(String(e.eventAction).toLowerCase()));
    if (!event?.eventDate) return { ageDays: null, createdAt: null, note: "RDAP did not provide a domain creation date." };
    const created = new Date(event.eventDate);
    if (Number.isNaN(created.getTime())) return { ageDays: null, createdAt: null, note: "RDAP creation date was invalid." };
    const ageDays = Math.max(0, Math.floor((Date.now() - created.getTime()) / 86400000));
    return { ageDays, createdAt: created.toISOString(), note: ageDays < 30 ? "Recently registered domain (under 30 days)." : "Registration date retrieved from RDAP." };
  } catch {
    return { ageDays: null, createdAt: null, note: "Domain registration data is unavailable; age is not assumed." };
  }
}

async function scanWithVirusTotal(url) {
  const key = process.env.VT_API_KEY;
  if (!key || key.includes("PASTE_")) return { configured: false, available: false, note: "VirusTotal API key is not configured." };
  const headers = { "x-apikey": key, accept: "application/json" };
  const body = new URLSearchParams({ url });
  try {
    const submit = await fetch("https://www.virustotal.com/api/v3/urls", {
      method: "POST", headers: { ...headers, "content-type": "application/x-www-form-urlencoded" },
      body, signal: AbortSignal.timeout(12000)
    });
    if (!submit.ok) {
      const message = submit.status === 429 ? "VirusTotal rate limit reached. Try again later." :
        submit.status === 401 ? "VirusTotal API key is invalid." :
        submit.status === 403 ? "VirusTotal denied access to this API operation." :
        `VirusTotal request failed (${submit.status}).`;
      return { configured: true, available: false, note: message };
    }
    const submitted = await submit.json();
    const analysisId = submitted?.data?.id;
    if (!analysisId) return { configured: true, available: false, note: "VirusTotal did not return an analysis ID." };

    // Poll briefly; never turn an unfinished analysis into a clean verdict.
    for (let attempt = 0; attempt < 3; attempt++) {
      await new Promise(resolve => setTimeout(resolve, 2000));
      const result = await fetch(`https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`, {
        headers, signal: AbortSignal.timeout(10000)
      });
      if (!result.ok) {
        const message = result.status === 429 ? "VirusTotal rate limit reached while retrieving the analysis." :
          result.status === 401 ? "VirusTotal API key is invalid." :
          result.status === 403 ? "VirusTotal denied access to the analysis." :
          `VirusTotal analysis lookup failed (${result.status}).`;
        return { configured: true, available: false, note: message };
      }
      const json = await result.json();
      const attrs = json?.data?.attributes;
      if (attrs?.status === "completed") {
        const stats = attrs.stats || {};
        const classifiedEngines = ["malicious", "suspicious", "harmless", "undetected"]
          .reduce((sum, category) => sum + (Number(stats[category]) || 0), 0);
        if (classifiedEngines === 0) {
          return {
            configured: true,
            available: false,
            status: "completed",
            note: "VirusTotal returned no engine classifications; no reputation signal is available."
          };
        }
        const detections = Object.entries(attrs.results || {})
          .filter(([, engine]) => ["malicious", "suspicious"].includes(engine?.category))
          .map(([engine, result]) => ({
            engine,
            category: result.category,
            result: result.result || "Detection label not provided."
          }));
        return {
          configured: true, available: true, status: "completed",
          malicious: Number(stats.malicious || 0),
          suspicious: Number(stats.suspicious || 0),
          harmless: Number(stats.harmless || 0),
          undetected: Number(stats.undetected || 0),
          timeout: Number(stats.timeout || 0),
          total: Object.values(stats).reduce((sum, n) => sum + (Number(n) || 0), 0),
          detections,
          note: "VirusTotal analysis completed."
        };
      }
    }
    return { configured: true, available: false, status: "pending", note: "VirusTotal scan was submitted; its result is still processing. Scan again later." };
  } catch (error) {
    return {
      configured: true,
      available: false,
      note: error.name === "TimeoutError" ? "VirusTotal request timed out." : "Could not connect to VirusTotal."
    };
  }
}

app.get("/api/health", (_req, res) => res.json({
  ok: true,
  service: "LinkGuard API",
  supabase: {
    configured: Boolean(getSupabaseConfig())
  }
}));

app.post("/api/auth/register", async (req, res) => {
  if (!getSupabaseConfig()) {
    return res.status(503).json({ error: accountServiceUnavailableMessage("Account creation") });
  }
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = req.body?.password;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
    return res.status(400).json({ error: "Enter a valid email address." });
  }
  if (typeof password !== "string" || password.length < 12 || password.length > 128) {
    return res.status(400).json({ error: "Password must be between 12 and 128 characters." });
  }
  try {
    const { response, payload } = await requestSupabase("/auth/v1/signup", {
      method: "POST",
      body: { email, password }
    });
    if (!response.ok) {
      const message = supabaseErrorMessage(payload, "Could not create your account.");
      if (/already registered|already exists/i.test(message)) {
        return res.status(409).json({ error: "An account with that email already exists." });
      }
      if (response.status >= 500 || response.status === 429) {
        console.error("Supabase account creation failed:", response.status);
        return res.status(response.status === 429 ? 429 : 503)
          .json({ error: "Could not create your account. Please try again." });
      }
      return res.status(400).json({ error: message });
    }

    const session = payload?.session || payload;
    const user = payload?.user || session?.user || payload;
    const hasSession = Boolean(session?.access_token && session?.refresh_token);
    if (hasSession) setSessionCookies(res, session);
    const confirmationRequired = !hasSession;
    res.status(201).json({
      user: { email: user?.email || email },
      confirmationRequired,
      ...(confirmationRequired
        ? { message: "Check your email to confirm your account, then sign in." }
        : {})
    });
  } catch (error) {
    console.error("Failed to create account through Supabase:", error.name);
    res.status(503).json({ error: "Could not create your account. Please try again." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  if (!getSupabaseConfig()) {
    return res.status(503).json({ error: accountServiceUnavailableMessage("Sign-in") });
  }
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = req.body?.password;
  if (!email || typeof password !== "string" || password.length > 128) {
    return res.status(400).json({ error: "Enter your email and password." });
  }

  try {
    const { response, payload } = await requestSupabase("/auth/v1/token?grant_type=password", {
      method: "POST",
      body: { email, password }
    });
    if (!response.ok) {
      if (isEmailConfirmationError(payload)) {
        return res.status(403).json({
          error: "Confirm your email address using the link we sent before signing in."
        });
      }
      if (response.status === 400 || response.status === 401) {
        return res.status(401).json({ error: "Email or password is incorrect." });
      }
      console.error("Supabase sign-in failed:", response.status);
      return res.status(response.status === 429 ? 429 : 503)
        .json({ error: "Could not sign in. Please try again." });
    }
    if (!payload?.user?.email || !payload?.access_token || !payload?.refresh_token) {
      console.error("Supabase sign-in returned an incomplete session.");
      return res.status(503).json({ error: "Could not start your account session." });
    }
    setSessionCookies(res, payload);
    res.json({ user: { email: payload.user.email } });
  } catch (error) {
    console.error("Failed to sign in through Supabase:", error.name);
    res.status(503).json({ error: "Could not sign in. Please try again." });
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ authenticated: true, user: { email: req.userEmail } });
});

app.post("/api/auth/logout", async (req, res) => {
  const accessToken = getCookieValue(req, accessCookieName);
  if (getSupabaseConfig() && accessToken) {
    try {
      const { response } = await requestSupabase("/auth/v1/logout", {
        method: "POST",
        accessToken
      });
      if (!response.ok && response.status !== 401) {
        console.error("Supabase sign-out failed:", response.status);
        return res.status(503).json({ error: "Could not end your account session." });
      }
    } catch (error) {
      console.error("Failed to end Supabase session:", error.name);
      return res.status(503).json({ error: "Could not end the account session." });
    }
  }
  clearSessionCookies(res);
  res.status(204).end();
});

app.post("/api/scan", requireAuth, async (req, res) => {
  try {
    const parsed = normalizeAndValidate(req.body?.url);
    const privateMode = req.body?.privateMode === true;
    const { flags, heuristicRisk } = heuristicScan(parsed);
    const [domain, vt] = privateMode
      ? [
          { ageDays: null, createdAt: null, note: "RDAP lookup skipped in private mode; no external domain request was made." },
          { configured: Boolean(process.env.VT_API_KEY), available: false, note: "VirusTotal lookup skipped in private mode; the URL was not submitted." }
        ]
      : await Promise.all([
          getDomainAge(parsed.hostname),
          scanWithVirusTotal(parsed.href)
        ]);
    if (domain.ageDays !== null && domain.ageDays < 30) flags.push(domain.note);
    if (vt.available && vt.malicious > 0) flags.push(`${vt.malicious} VirusTotal engine(s) marked this URL malicious.`);
    if (vt.available && vt.suspicious > 0) flags.push(`${vt.suspicious} VirusTotal engine(s) marked this URL suspicious.`);
    if (vt.available && vt.detections.length === 0) flags.push("VirusTotal returned no malicious or suspicious engine detections; this does not prove the URL is safe.");
    if (!vt.available && !privateMode) flags.push(vt.note);

    const score = calculateScore(heuristicRisk, domain.ageDays, vt);
    const verdict = score >= 80 ? "Lower risk indicators — still verify before opening" :
      score >= 50 ? "Some risk indicators — avoid entering personal information" : "High risk indicators — do not open";
    const report = {
      url: parsed.href, domain: parsed.hostname, protocol: parsed.protocol.replace(":", ""),
      privateMode,
      score, verdict, flags, domainAgeDays: domain.ageDays,
      domainCreatedAt: domain.createdAt, domainNote: domain.note,
      virusTotal: vt, scannedAt: new Date().toISOString(),
      disclaimer: "This score is an indicator, not a guarantee of safety. Only enter passwords or payment details on a site you independently trust."
    };
    if (privateMode) {
      report.history = { saved: false, note: "Private scan: the URL and scan result were not saved to Supabase." };
    } else {
      report.history = {
        saved: false,
        note: "Scan summary is being saved to your private Supabase history."
      };
      try {
        const { response, payload } = await requestSupabase("/rest/v1/scan_history", {
          method: "POST",
          accessToken: req.supabaseAccessToken,
          body: {
            user_id: req.userId,
            domain: report.domain,
            score,
            verdict
          },
          headers: { Prefer: "return=minimal" }
        });
        if (!response.ok) {
          throw new Error(supabaseErrorMessage(payload, "Supabase rejected scan history."));
        }
        report.history.saved = true;
        report.history.note = "Saved to your private Supabase recent-scans history.";
      } catch (error) {
        console.error("Failed to save recent scan to Supabase:", error.name);
        report.history.note = "Scan completed, but Supabase could not save it to your history.";
      }
    }
    res.json(report);
  } catch (error) {
    res.status(400).json({ error: error.message || "Unable to scan this URL." });
  }
});

app.get("/api/history", requireAuth, async (req, res) => {
  try {
    const query = new URLSearchParams({
      select: "id,domain,score,verdict,created_at",
      user_id: `eq.${req.userId}`,
      order: "created_at.desc",
      limit: "20"
    });
    const { response, payload } = await requestSupabase(
      `/rest/v1/scan_history?${query}`,
      { accessToken: req.supabaseAccessToken }
    );
    if (!response.ok) {
      console.error("Supabase recent-scan lookup failed:", response.status);
      return res.status(503).json({
        enabled: false,
        scans: [],
        note: "Supabase could not load recent scans."
      });
    }
    if (!Array.isArray(payload)) throw new Error("Supabase returned an invalid scan-history response.");
    const scans = payload.map(scan => ({
      _id: scan.id,
      domain: scan.domain,
      score: scan.score,
      verdict: scan.verdict,
      createdAt: scan.created_at
    }));
    res.json({ enabled: true, scans });
  } catch (error) {
    console.error("Failed to load recent scans from Supabase:", error.name);
    res.status(503).json({
      enabled: false,
      scans: [],
      note: "Supabase could not load recent scans."
    });
  }
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) return next();
  res.sendFile(resolve(clientDist, "index.html"), error => {
    if (error) next(error);
  });
});

const port = process.env.PORT || 5000;
app.listen(port, () => console.log(`LinkGuard API running at http://localhost:${port}`));
