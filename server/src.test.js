import assert from "node:assert/strict";
import { once } from "node:events";
import test, { after, before } from "node:test";
import app from "./src.js";

let server;
let baseUrl;

before(async () => {
  server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
});

test("scans are available without signing in and are not persisted", async () => {
  const response = await fetch(`${baseUrl}/api/scan`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url: "https://example.com", privateMode: true })
  });
  const report = await response.json();

  assert.equal(response.status, 200);
  assert.equal(report.domain, "example.com");
  assert.equal(report.privateMode, true);
  assert.equal("history" in report, false);
});

test("login and history endpoints are no longer available", async () => {
  const loginResponse = await fetch(`${baseUrl}/api/auth/login`, { method: "POST" });
  const signupResponse = await fetch(`${baseUrl}/api/auth/register`, { method: "POST" });
  const historyResponse = await fetch(`${baseUrl}/api/history`);

  assert.equal(loginResponse.status, 404);
  assert.equal(signupResponse.status, 404);
  assert.equal(historyResponse.status, 404);
});
