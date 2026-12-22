# LinkGuard – AI Powered URL Safety Scanner

A student-project MVP built with React + Vite, Node.js + Express, VirusTotal API v3, RDAP domain registration lookup, and optional MongoDB scan history.

## Requirements
- Node.js 20.19+
- VS Code
- Internet connection
- VirusTotal Community API key (optional; without it, heuristic + RDAP checks still work)
- MongoDB local or Atlas URI (optional; without it, scans still work but are not saved)

## 1. Backend setup
```bash
cd server
npm install
```
Copy `.env.example` to `.env`. Configure your Supabase project URL, anon key, and the one allowed email. Add the VirusTotal key and MongoDB URI if those features are needed.
```bash
npm run dev
```
Backend runs at http://localhost:5000

## 2. Frontend setup (open a second terminal)
```bash
cd client
npm install
npm run dev
```
Copy `client/.env.example` to `client/.env` and set the same Supabase project URL and anon key.
Open the Vite URL shown in the terminal (normally http://localhost:5173).

For VS Code debugging, start both servers using the steps above, then select **Launch Chrome against localhost** in Run and Debug. The launch configuration targets Vite at `http://localhost:5173`; it does not start either server itself.

## 3. API connections
- React calls `POST http://localhost:5000/api/scan`.
- Express validates the URL, runs local heuristic checks, queries RDAP for registration events, and (if configured) submits the URL to VirusTotal.
- VirusTotal URL scan: `POST https://www.virustotal.com/api/v3/urls`; analysis status: `GET /api/v3/analyses/{id}`.
- Completed VirusTotal reports include the counts and malicious/suspicious engine labels returned for that submitted scan. Labels are scanner verdicts, not an attack timeline or proof of how a compromise happened.
- RDAP lookup: `https://rdap.org/domain/{domain}`.
- MongoDB stores scan result documents when `MONGODB_URI` is configured and the database is reachable. The home page shows the most recent 20 saved scans; each completed report indicates whether it was persisted.

## 4. Public deployment (Render)
- Push this project to a GitHub repository and create a Render Blueprint from `render.yaml`.
- Add `VT_API_KEY` and a MongoDB Atlas `MONGODB_URI` as private Render environment variables. Do not use the local MongoDB URI for a public deployment.
- Configure Supabase Email Auth, then set `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `VITE_SUPABASE_URL`, and `VITE_SUPABASE_ANON_KEY` in Render. The `VITE_` values are public client configuration; the server verifies each access token with Supabase.
- Enable email sign-in, email confirmation, and user signups in Supabase Auth. The app uses passwordless one-time email links. Set `https://linkguard-mfif.onrender.com` as the Site URL and allow `https://linkguard-mfif.onrender.com/login` as a redirect. Any email-confirmed Supabase user may sign in; scan history is private to that user's Supabase ID.
- The Render service builds and serves both the React app and API from one public URL.
- Scan history is scoped by the authenticated Supabase user ID and is private to that account.
- The signed-in dashboard provides interactive time-range, risk-category, date, and domain filters, with scan activity, score summaries, and VirusTotal detection counts. Insights use the latest 20 scans returned by the history API; scores are indicators, not accuracy percentages or verified attack outcomes.
- The local frontend continues to call `http://localhost:5000` in development. Production uses same-origin API requests.

## Important safety / accuracy notes
1. VirusTotal Community API has a low request quota (currently documented as at most 4 requests in any 1-minute period). Do not scan confidential, private, or personal URLs: submitted indicators can become part of VirusTotal's shared dataset.
2. The app does NOT open the submitted URL. It only sends it to the configured reputation service.
3. A score is a heuristic indicator, not a guarantee or a probability. A 100 score does not prove a website is safe; a 0 score does not prove maliciousness.
4. RDAP is the modern replacement for WHOIS. Some registries redact or omit creation dates, so domain age may show as unavailable.
5. For a real deployment, add authentication, rate limiting, audit logging, stronger abuse controls, and privacy/legal notices. Never expose API keys in React.
6. The displayed score is an indicator derived from heuristics, domain age, and VirusTotal counts; it is not a measured accuracy percentage, probability, or proof of safety.
7. This MVP does not claim to be a trained AI model. It implements explainable heuristic analysis plus external threat intelligence. You can describe it as an AI-assisted/heuristic URL scanner, not as a custom-trained ML model.

## Demo test
Use `https://example.com` as a benign format test. Do not visit suspicious links to test them. Use the VirusTotal website's documented harmless test resources if your supervisor requires a threat-positive test, and follow its current terms.

## Troubleshooting
- `VirusTotal not configured`: set `VT_API_KEY` in `server/.env`, restart backend.
- `MongoDB disconnected`: verify `MONGODB_URI`, then start the local MongoDB service (default URI uses port 27017) or restore Atlas connectivity. Scans still run, but the report will state that it was not saved.
- `429`: wait before retrying; respect VirusTotal's quota.
- RDAP unavailable: the report will show domain age as unknown, not assume it is new.
