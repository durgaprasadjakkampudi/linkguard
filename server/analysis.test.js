import test from "node:test";
import assert from "node:assert/strict";
import { calculateScore, heuristicScan } from "./analysis.js";

test("does not mistake an at-sign in a path for URL credentials", () => {
  const result = heuristicScan(new URL("https://example.com/users/@alice"));
  assert.equal(result.flags.some(flag => flag.includes("actual destination")), false);
  assert.equal(result.heuristicRisk, 0);
});

test("does not treat a common login path as a phishing signal by itself", () => {
  const result = heuristicScan(new URL("https://example.com/login"));
  assert.equal(result.heuristicRisk, 0);
});

test("recognizes link-shortener subdomains", () => {
  const result = heuristicScan(new URL("https://links.tinyurl.com/abc"));
  assert.equal(result.flags.some(flag => flag.includes("link-shortening service")), true);
});

test("does not score a domain as risky based only on its top-level domain", () => {
  const result = heuristicScan(new URL("https://example.xyz"));
  assert.equal(result.heuristicRisk, 0);
});

test("recognizes bracketed IPv6 hosts as IP addresses", () => {
  const result = heuristicScan(new URL("http://[2001:db8::1]/"));
  assert.equal(result.flags.some(flag => flag.includes("uses an IP address")), true);
});

test("only completed VirusTotal results affect the indicator score", () => {
  const baseline = calculateScore(5, null, { available: false });
  const pending = calculateScore(5, null, { available: false, status: "pending" });
  const completed = calculateScore(5, null, {
    available: true,
    status: "completed",
    malicious: 1,
    suspicious: 0,
    harmless: 0,
    undetected: 0
  });

  assert.equal(pending, baseline);
  assert.ok(completed < baseline);
});
