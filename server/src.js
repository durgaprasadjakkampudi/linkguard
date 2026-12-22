import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import mongoose from "mongoose";
import { URL, domainToASCII, fileURLToPath } from "node:url";
import net from "node:net";
import { dirname, resolve } from "node:path";

const serverRoot = dirname(fileURLToPath(import.meta.url));
dotenv.config({ path: resolve(serverRoot, ".env") });
const app = express();
const projectRoot = resolve(serverRoot, "..");
const clientDist = resolve(projectRoot, "client", "dist");
const historyEnabled = process.env.ENABLE_SCAN_HISTORY === "true" ||
  process.env.NODE_ENV !== "production";
const clientOrigins = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  process.env.CLIENT_ORIGIN
].filter(Boolean);
app.use(cors({ origin: clientOrigins }));
app.use(express.json({ limit: "10kb" }));
app.use(express.static(clientDist));

const Scan = mongoose.model("Scan", new mongoose.Schema({
  url: String, domain: String, score: Number, verdict: String,
  flags: [String], vt: Object, domainAgeDays: Number, createdAt: { type: Date, default: Date.now }
}));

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

function heuristicScan(parsed) {
  const flags = [];
  let risk = 0;
  const host = parsed.hostname;
  const labels = host.split(".");
  if (net.isIP(host)) { flags.push("The URL uses an IP address instead of a normal domain."); risk += 25; }
  if (host.includes("xn--")) { flags.push("The domain contains punycode, which can be used in look-alike domains."); risk += 15; }
  if (host.split(".").length > 4) { flags.push("The URL contains an unusually deep subdomain structure."); risk += 8; }
  if (parsed.protocol !== "https:") { flags.push("The URL does not use HTTPS."); risk += 12; }
  if (parsed.href.length > 120) { flags.push("The URL is unusually long."); risk += 8; }
  if (/@|%40/.test(parsed.href)) { flags.push("The URL contains an @ symbol that may disguise the actual destination."); risk += 18; }
  if (/(login|verify|update|secure|account|password|wallet|bank)/i.test(parsed.href)) {
    flags.push("The URL contains words commonly used in credential-baiting links. This is a signal, not proof.");
    risk += 8;
  }
  if (/(bit\\.ly|tinyurl\\.com|t\\.co|goo\\.gl|is\\.gd)/i.test(host)) {
    flags.push("The URL uses a link-shortening service, so the final destination is not visible here.");
    risk += 10;
  }
  const riskyTlds = [".xyz", ".top", ".click", ".link", ".work", ".support"];
  if (riskyTlds.some(tld => host.endsWith(tld))) {
    flags.push("The domain uses a TLD that warrants extra caution; TLD alone does not prove maliciousness.");
    risk += 10;
  }
  const brandLike = ["google", "paypal", "microsoft", "amazon", "facebook", "instagram"];
  const firstLabel = labels[0] || "";
  const lookalike = brandLike.find(b => firstLabel.includes(b) && firstLabel !== b && !firstLabel.endsWith(b));
  if (lookalike) {
    flags.push(`The hostname may imitate the brand name "${lookalike}". Verify the exact registered domain.`);
    risk += 20;
  }
  if (flags.length === 0) flags.push("No obvious URL-pattern warning was detected by the basic heuristic checks.");
  return { flags, heuristicRisk: Math.min(65, risk) };
}

async function getDomainAge(domain) {
  if (net.isIP(domain)) return { ageDays: null, createdAt: null, note: "IP address: domain registration age is not applicable." };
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

function calculateScore(heuristicRisk, domainAgeDays, vt) {
  let risk = heuristicRisk;
  if (domainAgeDays !== null && domainAgeDays < 30) risk += 15;
  if (vt?.available && vt.status === "completed") {
    const total = vt.malicious + vt.suspicious + vt.harmless + vt.undetected;
    if (total > 0) risk += Math.min(70, (vt.malicious / total) * 100 * 0.7 + (vt.suspicious / total) * 100 * 0.3);
  }
  return Math.max(0, Math.min(100, Math.round(100 - risk)));
}

app.get("/api/health", (_req, res) => res.json({
  ok: true,
  service: "LinkGuard API",
  mongodb: {
    configured: Boolean(process.env.MONGODB_URI),
    connected: mongoose.connection.readyState === 1,
    historyEnabled
  }
}));

app.post("/api/scan", async (req, res) => {
  try {
    const parsed = normalizeAndValidate(req.body?.url);
    const { flags, heuristicRisk } = heuristicScan(parsed);
    const [domain, vt] = await Promise.all([
      getDomainAge(parsed.hostname),
      scanWithVirusTotal(parsed.href)
    ]);
    if (domain.ageDays !== null && domain.ageDays < 30) flags.push(domain.note);
    if (vt.available && vt.malicious > 0) flags.push(`${vt.malicious} VirusTotal engine(s) marked this URL malicious.`);
    if (vt.available && vt.suspicious > 0) flags.push(`${vt.suspicious} VirusTotal engine(s) marked this URL suspicious.`);
    if (vt.available && vt.detections.length === 0) flags.push("VirusTotal returned no malicious or suspicious engine detections; this does not prove the URL is safe.");
    if (!vt.available) flags.push(vt.note);

    const score = calculateScore(heuristicRisk, domain.ageDays, vt);
    const verdict = score >= 80 ? "Lower risk indicators — still verify before opening" :
      score >= 50 ? "Some risk indicators — avoid entering personal information" : "High risk indicators — do not open";
    const report = {
      url: parsed.href, domain: parsed.hostname, protocol: parsed.protocol.replace(":", ""),
      score, verdict, flags, domainAgeDays: domain.ageDays,
      domainCreatedAt: domain.createdAt, domainNote: domain.note,
      virusTotal: vt, scannedAt: new Date().toISOString(),
      disclaimer: "This score is an indicator, not a guarantee. Never enter passwords or payment details on a site you do not independently trust."
    };
    const history = {
      saved: false,
      note: !historyEnabled
        ? "Scan history is disabled for this public deployment."
        : process.env.MONGODB_URI
        ? "MongoDB is not connected; this scan was not saved."
        : "MongoDB is not configured; this scan was not saved."
    };
    if (historyEnabled && mongoose.connection.readyState === 1) {
      try {
        await Scan.create({ url: report.url, domain: report.domain, score, verdict, flags, vt, domainAgeDays: domain.ageDays });
        history.saved = true;
        history.note = process.env.NODE_ENV === "production"
          ? "Saved to shared MongoDB history, visible to all visitors."
          : "Saved to MongoDB history.";
      } catch (error) {
        console.error("Failed to save scan history:", error.name);
        history.note = "Scan completed, but MongoDB could not save it.";
      }
    }
    report.history = history;
    res.json(report);
  } catch (error) {
    res.status(400).json({ error: error.message || "Unable to scan this URL." });
  }
});

app.get("/api/history", async (_req, res) => {
  if (!historyEnabled) {
    return res.json({
      enabled: false,
      scans: [],
      note: "Scan history is disabled for this deployment."
    });
  }
  if (mongoose.connection.readyState !== 1) {
    return res.json({
      enabled: false,
      scans: [],
      note: process.env.MONGODB_URI
        ? "MongoDB is not connected; scan history is unavailable."
        : "MongoDB is not configured; scan history is unavailable."
    });
  }
  try {
    const scans = await Scan.find().sort({ createdAt: -1 }).limit(20).lean();
    res.json({ enabled: true, scans });
  } catch (error) {
    console.error("Failed to load scan history:", error.name);
    res.status(503).json({ enabled: false, scans: [], note: "MongoDB could not load scan history." });
  }
});

app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) return next();
  res.sendFile(resolve(clientDist, "index.html"), error => {
    if (error) next(error);
  });
});

const port = process.env.PORT || 5000;
if (process.env.MONGODB_URI) {
  const connectToMongo = async () => {
    try {
      await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 5000 });
      console.log("MongoDB connected");
    } catch (error) {
      console.error("MongoDB connection failed; retrying in 5 seconds:", error.name);
      setTimeout(connectToMongo, 5000).unref();
    }
  };
  connectToMongo();
}
app.listen(port, () => console.log(`LinkGuard API running at http://localhost:${port}`));
