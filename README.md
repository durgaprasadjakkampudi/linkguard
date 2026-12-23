# LinkGuard – URL Safety Scanner

A student-project MVP built with React + Vite, Node.js + Express, Supabase Auth and Postgres, VirusTotal API v3, and RDAP domain registration lookup.

## Requirements
- Node.js 20.19+
- VS Code
- Internet connection
- Supabase project (required for account sign-in and private scan history)
- VirusTotal Community API key (optional; without it, heuristic + RDAP checks still work)

## 1. Backend setup
```bash
cd server
npm install
```
Copy `.env.example` to `.env` and set `SUPABASE_URL` and `SUPABASE_ANON_KEY`. Users can create accounts with their own email and password through Supabase Auth. Add a VirusTotal API key if you want engine verdicts; VirusTotal is optional.
```bash
npm run dev
```
Backend runs at http://localhost:5000

Run `supabase/migrations/20261223_create_scan_history.sql` in the Supabase SQL Editor to enable private scan history. Configure the Supabase Auth Site URL to your deployed app URL. If email confirmation is enabled, users must confirm their email before signing in.

## 2. Frontend setup (open a second terminal)
```bash
cd client
npm install
npm run dev
```
Open the Vite URL shown in the terminal (normally http://localhost:5173).

For VS Code debugging, start both servers using the steps above, then select **Launch Chrome against localhost** in Run and Debug. The launch configuration targets Vite at `http://localhost:5173`; it does not start either server itself.

## 3. API connections
- React uses cookie-backed sessions for `/api/auth/register`, `/api/auth/login`, and `/api/auth/logout`; registration accepts an email and a password of at least 12 characters.
- Express proxies Supabase Auth and stores access and refresh tokens in HttpOnly cookies. The Supabase anon key stays server-side.
- Authenticated React sessions call `POST http://localhost:5000/api/scan` and `GET http://localhost:5000/api/history`.
- Express validates the URL and runs heuristic checks. Standard scans query RDAP and may submit the URL to VirusTotal; enable **Private scan** to skip both external services and avoid saving a history record.
- VirusTotal URL scan: `POST https://www.virustotal.com/api/v3/urls`; analysis status: `GET /api/v3/analyses/{id}`.
- Completed VirusTotal reports include the counts and malicious/suspicious engine labels returned for that submitted scan. Labels are scanner verdicts, not an attack timeline or proof of how a compromise happened.
- RDAP lookup: `https://rdap.org/domain/{domain}`.
- Supabase Postgres stores each scan summary against its signed-in account under row-level security. Each account sees only its own latest 20 domains, scores, verdicts, and dates. Full URLs and query strings are not stored in scan history.

## 4. Public deployment (Render)
- Push this project to a GitHub repository and create a Render Blueprint from `render.yaml`.
- Add `SUPABASE_URL` and `SUPABASE_ANON_KEY` as private Render environment variables. Add `VT_API_KEY` if VirusTotal engine verdicts are desired.
- Run the scan-history SQL migration in the matching Supabase project and set its Auth Site URL to the Render service URL.
- The Render service builds and serves both the React app and API from one public URL.
- The app URL is reachable publicly. Anyone can create an account with their own email and password; scanning and history require sign-in, and scan histories are isolated by account.
- The local frontend continues to call `http://localhost:5000` in development. Production uses same-origin API requests.

## Important safety / accuracy notes
1. Private scan mode skips RDAP, VirusTotal, and Supabase history, but the LinkGuard server still receives the URL to analyze it. Use HTTPS for sensitive URLs. Standard scans may send the URL to configured VirusTotal and the domain to RDAP; full URLs are not stored in Supabase history.
2. The app does NOT open the submitted URL. Standard scans may send it to configured reputation services; private scans use heuristic checks only.
3. Higher scores mean fewer signals were found by the available checks; scores are not probabilities or guarantees. A 100 does not prove a site is safe, and a 0 does not prove maliciousness.
4. RDAP is the modern replacement for WHOIS. Some registries redact or omit creation dates, so domain age may show as unavailable.
5. Account registration and login endpoints are reachable publicly; scanning and history require a valid account session. Keep API keys in backend environment variables, never in React.
6. The displayed indicator combines heuristics with available domain-age and completed VirusTotal data. Private scans use URL-pattern heuristics only; unavailable or pending checks are not a clean verdict.
7. This MVP does not claim to be a trained AI model. It implements explainable heuristic analysis plus external threat intelligence. You can describe it as an AI-assisted/heuristic URL scanner, not as a custom-trained ML model.

## Demo test
Use `https://example.com` as a benign format test. Do not visit suspicious links to test them. Use the VirusTotal website's documented harmless test resources if your supervisor requires a threat-positive test, and follow its current terms.

## Troubleshooting
- Sign-in is not configured: set `SUPABASE_URL` and `SUPABASE_ANON_KEY` in `server/.env` or Render, then redeploy.
- Recent scans unavailable: run `supabase/migrations/20261223_create_scan_history.sql` in the matching Supabase project.
- Email confirmation: verify the address using the confirmation message sent by Supabase before signing in.
- `VirusTotal not configured`: set `VT_API_KEY` in `server/.env`, restart backend.
- `429`: wait before retrying; respect VirusTotal's quota.
- RDAP unavailable: the report will show domain age as unknown, not assume it is new.
