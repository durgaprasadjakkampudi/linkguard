export function getSupabaseConfig(env = process.env) {
  const url = env.SUPABASE_URL?.trim().replace(/\/+$/, "");
  const anonKey = env.SUPABASE_ANON_KEY?.trim();
  return url && anonKey ? { url, anonKey } : null;
}

export function supabaseErrorMessage(payload, fallback) {
  for (const key of ["msg", "message", "error_description", "error"]) {
    if (typeof payload?.[key] === "string" && payload[key].trim()) {
      return payload[key].trim();
    }
  }
  return fallback;
}

export async function requestSupabase(path, {
  method = "GET",
  body,
  accessToken,
  headers = {},
  config = getSupabaseConfig(),
  fetchImpl = fetch
} = {}) {
  if (!config) throw new Error("Supabase is not configured.");

  const response = await fetchImpl(`${config.url}${path}`, {
    method,
    headers: {
      apikey: config.anonKey,
      authorization: `Bearer ${accessToken || config.anonKey}`,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...headers
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const text = await response.text();
  let payload = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      payload = { message: text };
    }
  }
  return { response, payload };
}
