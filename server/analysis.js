import net from "node:net";

const linkShorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"];

export function heuristicScan(parsed) {
  const flags = [];
  let risk = 0;
  const host = parsed.hostname.toLowerCase();
  const ipHost = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  const labels = host.split(".");

  if (net.isIP(ipHost)) {
    flags.push("The URL uses an IP address instead of a hostname; some legitimate services do this too.");
    risk += 25;
  }
  if (host.includes("xn--")) {
    flags.push("The domain uses punycode, which can appear in both legitimate internationalized domains and look-alike domains.");
    risk += 15;
  }
  if (labels.length > 4) {
    flags.push("The URL contains an unusually deep subdomain structure.");
    risk += 8;
  }
  if (parsed.protocol !== "https:") {
    flags.push("The URL does not use HTTPS, so the connection is not encrypted.");
    risk += 12;
  }
  if (parsed.href.length > 120) {
    flags.push("The URL is unusually long, which can make its destination harder to inspect.");
    risk += 8;
  }
  if (linkShorteners.some(service => host === service || host.endsWith(`.${service}`))) {
    flags.push("The URL uses a link-shortening service, so its final destination is not visible in this scan.");
    risk += 10;
  }

  if (flags.length === 0) {
    flags.push("No obvious URL-pattern warning was detected by the basic heuristic checks.");
  }
  return { flags, heuristicRisk: Math.min(65, risk) };
}

export function calculateScore(heuristicRisk, domainAgeDays, vt) {
  let risk = heuristicRisk;
  if (domainAgeDays !== null && domainAgeDays < 30) risk += 15;
  if (vt?.available && vt.status === "completed") {
    const total = vt.malicious + vt.suspicious + vt.harmless + vt.undetected;
    if (total > 0) {
      risk += Math.min(70, (vt.malicious / total) * 100 * 0.7 + (vt.suspicious / total) * 100 * 0.3);
    }
  }
  return Math.max(0, Math.min(100, Math.round(100 - risk)));
}
