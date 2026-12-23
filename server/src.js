import express from "express";
import cors from "cors";
import dotenv from "dotenv";
import mongoose from "mongoose";
import { createHash, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { URL, domainToASCII, fileURLToPath } from "node:url";
import net from "node:net";
import { dirname, resolve } from "node:path";
import { promisify } from "node:util";
import { calculateScore, heuristicScan } from "./analysis.js";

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

const scryptAsync = promisify(scrypt);
const sessionCookieName = "linkguard_session";
const sessionDurationMs = 7 * 24 * 60 * 60 * 1000;
const User = mongoose.model("User", new mongoose.Schema({
  email: { type: String, required: true, unique: true, trim: true, lowercase: true },
  passwordSalt: { type: String, required: true },
  passwordHash: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
}));
const Session = mongoose.model("Session", new mongoose.Schema({
  tokenHash: { type: String, required: true, unique: true },
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  expiresAt: { type: Date, required: true }
}));
Session.schema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });
const Scan = mongoose.model("Scan", new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  domain: { type: String, required: true },
  score: { type: Number, required: true },
  verdict: { type: String, required: true },
  createdAt: { type: Date, default: Date.now }
}));
Scan.schema.index({ userId: 1, createdAt: -1 });

function hashToken(token) {
  return createHash("sha256").update(token).digest("hex");
}

function getSessionToken(req) {
  const cookie = req.headers.cookie?.split(";").map(part => part.trim())
    .find(part => part.startsWith(`${sessionCookieName}=`));
  return cookie?.slice(sessionCookieName.length + 1) || "";
}

function setSessionCookie(res, token) {
  res.cookie(sessionCookieName, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/",
    maxAge: sessionDurationMs
  });
}

async function createSession(userId, res) {
  const token = randomBytes(32).toString("hex");
  await Session.create({
    tokenHash: hashToken(token),
    userId,
    expiresAt: new Date(Date.now() + sessionDurationMs)
  });
  setSessionCookie(res, token);
}

async function requireAuth(req, res, next) {
  if (mongoose.connection.readyState !== 1) {
    return res.status(503).json({ error: accountServiceUnavailableMessage() });
  }
  const token = getSessionToken(req);
  if (!/^[a-f0-9]{64}$/.test(token)) {
    return res.status(401).json({ error: "Please sign in to continue." });
  }
  try {
    const session = await Session.findOne({
      tokenHash: hashToken(token),
      expiresAt: { $gt: new Date() }
    }).populate("userId", "email").lean();
    if (!session?.userId) return res.status(401).json({ error: "Please sign in to continue." });
    req.userId = session.userId._id;
    req.userEmail = session.userId.email;
    next();
  } catch (error) {
    console.error("Failed to validate account session:", error.name);
    res.status(503).json({ error: "Could not validate your account session." });
  }
}

async function hashPassword(password, salt) {
  const hash = await scryptAsync(password, salt, 64);
  return Buffer.from(hash).toString("hex");
}

function accountServiceUnavailableMessage(action = "Account service") {
  if (!process.env.MONGODB_URI) {
    return `${action} is not configured on this website yet. Please contact the site owner.`;
  }
  if (mongoose.connection.readyState === 2) {
    return "The account service is connecting. Please try again in a few seconds.";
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
  mongodb: {
    configured: Boolean(process.env.MONGODB_URI),
    connected: mongoose.connection.readyState === 1
  }
}));

app.post("/api/auth/register", async (req, res) => {
  if (mongoose.connection.readyState !== 1) {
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
    const passwordSalt = randomBytes(16).toString("hex");
    const passwordHash = await hashPassword(password, passwordSalt);
    const user = await User.create({ email, passwordSalt, passwordHash });
    await createSession(user._id, res);
    res.status(201).json({ user: { email: user.email } });
  } catch (error) {
    if (error.code === 11000) return res.status(409).json({ error: "An account with that email already exists." });
    console.error("Failed to create account:", error.name);
    res.status(503).json({ error: "Could not create your account. Please try again." });
  }
});

app.post("/api/auth/login", async (req, res) => {
  if (mongoose.connection.readyState !== 1) {
    return res.status(503).json({ error: accountServiceUnavailableMessage("Sign-in") });
  }
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = req.body?.password;
  if (!email || typeof password !== "string" || password.length > 128) {
    return res.status(400).json({ error: "Enter your email and password." });
  }

  try {
    const user = await User.findOne({ email }).select("email passwordSalt passwordHash");
    const salt = user?.passwordSalt || "00000000000000000000000000000000";
    const candidateHash = await hashPassword(password, salt);
    const matches = user && timingSafeEqual(
      Buffer.from(candidateHash, "hex"),
      Buffer.from(user.passwordHash, "hex")
    );
    if (!matches) return res.status(401).json({ error: "Email or password is incorrect." });
    await createSession(user._id, res);
    res.json({ user: { email: user.email } });
  } catch (error) {
    console.error("Failed to sign in:", error.name);
    res.status(503).json({ error: "Could not sign in. Please try again." });
  }
});

app.get("/api/auth/me", requireAuth, (req, res) => {
  res.json({ authenticated: true, user: { email: req.userEmail } });
});

app.post("/api/auth/logout", async (req, res) => {
  const token = getSessionToken(req);
  if (mongoose.connection.readyState === 1 && /^[a-f0-9]{64}$/.test(token)) {
    try {
      await Session.deleteOne({ tokenHash: hashToken(token) });
    } catch (error) {
      console.error("Failed to remove account session:", error.name);
      return res.status(503).json({ error: "Could not end the account session." });
    }
  }
  res.clearCookie(sessionCookieName, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/"
  });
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
      report.history = { saved: false, note: "Private scan: the URL and scan result were not saved to MongoDB." };
    } else {
      report.history = {
        saved: false,
        note: "Scan summary is being saved to your private MongoDB history."
      };
      try {
        await Scan.create({
          userId: req.userId,
          domain: report.domain,
          score,
          verdict
        });
        report.history.saved = true;
        report.history.note = "Saved to your private MongoDB recent-scans history.";
      } catch (error) {
        console.error("Failed to save recent scan:", error.name);
        report.history.note = "Scan completed, but MongoDB could not save it to your history.";
      }
    }
    res.json(report);
  } catch (error) {
    res.status(400).json({ error: error.message || "Unable to scan this URL." });
  }
});

app.get("/api/history", requireAuth, async (req, res) => {
  if (mongoose.connection.readyState !== 1) {
    return res.json({
      enabled: false,
      scans: [],
      note: process.env.MONGODB_URI
        ? "MongoDB is not connected; recent scans are unavailable."
        : "MongoDB is not configured; recent scans are unavailable."
    });
  }

  try {
    const scans = await Scan.find({ userId: req.userId })
      .select("domain score verdict createdAt")
      .sort({ createdAt: -1 })
      .limit(20)
      .lean();
    res.json({ enabled: true, scans });
  } catch (error) {
    console.error("Failed to load recent scans:", error.name);
    res.status(503).json({
      enabled: false,
      scans: [],
      note: "MongoDB could not load recent scans."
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
