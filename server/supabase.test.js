import assert from "node:assert/strict";
import { test } from "node:test";
import {
  getSupabaseConfig,
  isEmailConfirmationError,
  requestSupabase,
  supabaseErrorMessage
} from "./supabase.js";

test("Supabase config requires URL and anon key", () => {
  assert.equal(getSupabaseConfig({ SUPABASE_URL: "https://example.supabase.co" }), null);
  assert.deepEqual(getSupabaseConfig({
    SUPABASE_URL: " https://example.supabase.co/ ",
    SUPABASE_ANON_KEY: " anon-key "
  }), {
    url: "https://example.supabase.co",
    anonKey: "anon-key"
  });
});

test("Supabase requests use the anon key and user token without leaking either", async () => {
  let capturedUrl;
  let capturedOptions;
  const result = await requestSupabase("/rest/v1/scan_history", {
    method: "POST",
    accessToken: "user-access-token",
    body: { domain: "example.com" },
    config: { url: "https://example.supabase.co", anonKey: "anon-key" },
    fetchImpl: async (url, options) => {
      capturedUrl = url;
      capturedOptions = options;
      return new Response("", { status: 201 });
    }
  });

  assert.equal(capturedUrl, "https://example.supabase.co/rest/v1/scan_history");
  assert.equal(capturedOptions.headers.apikey, "anon-key");
  assert.equal(capturedOptions.headers.authorization, "Bearer user-access-token");
  assert.equal(capturedOptions.body, JSON.stringify({ domain: "example.com" }));
  assert.equal(result.response.status, 201);
  assert.equal(result.payload, null);
});

test("Supabase errors expose a safe provider message when available", () => {
  assert.equal(
    supabaseErrorMessage({ msg: "User already registered" }, "Fallback"),
    "User already registered"
  );
  assert.equal(supabaseErrorMessage({}, "Fallback"), "Fallback");
});

test("Supabase identifies unconfirmed email sign-ins", () => {
  assert.equal(isEmailConfirmationError({ error_code: "email_not_confirmed" }), true);
  assert.equal(isEmailConfirmationError({ msg: "Email not confirmed" }), true);
  assert.equal(isEmailConfirmationError({ msg: "Invalid login credentials" }), false);
});
