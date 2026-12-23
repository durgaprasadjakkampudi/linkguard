# LinkGuard – URL Safety Scanner

A public URL scanner built with React + Vite, Node.js + Express, optional VirusTotal API v3 checks, and RDAP domain registration lookup. No account is required, and scan results are not saved.

## Requirements
- Node.js 20.19+
- VS Code
- Internet connection
- VirusTotal Community API key (optional; without it, heuristic + RDAP checks still work)

## 1. Backend setup
```bash
cd server
npm install
```
Copy `.env.example` to `.env`. Add a VirusTotal API key if you want engine verdicts; VirusTotal is optional.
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
Open the Vite URL shown in the terminal (normally http://localhost:5173).

For VS Code debugging, start both servers using the steps above, then select **Launch Chrome against localhost** in Run and Debug. The launch configuration targets Vite at `http://localhost:5173`; it does not start either server itself.

## 3. API connections
- `POST http://localhost:5000/api/scan` is public and does not require a login or session.
- Express validates the URL and runs heuristic checks. Standard scans query RDAP and may submit the URL to VirusTotal. Enable **Private scan** to skip both external services.
- Scan results are returned to the browser and are not persisted by the app.
- VirusTotal URL scan: `POST https://www.virustotal.com/api/v3/urls`; analysis status: `GET /api/v3/analyses/{id}`.
- Completed VirusTotal reports include the counts and malicious/suspicious engine labels returned for that submitted scan. Labels are scanner verdicts, not an attack timeline or proof of how a compromise happened.
- RDAP lookup: `https://rdap.org/domain/{domain}`.

## 4. Public deployment (Render)
- Push this project to a GitHub repository and create a Render Blueprint from `render.yaml`.
- Add `VT_API_KEY` as a private Render environment variable if VirusTotal engine verdicts are desired.
- The Render service builds and serves both the React app and API from one public URL. Production uses same-origin API requests.

## Important safety / accuracy notes
1. Private scan mode skips RDAP and VirusTotal, but the LinkGuard server still receives the URL to analyze it. Use HTTPS for sensitive URLs. Standard scans may send the URL to configured VirusTotal and the domain to RDAP.
2. The app does NOT open the submitted URL. Standard scans may send it to configured reputation services; private scans use heuristic checks only.
3. Higher scores mean fewer signals were found by the available checks; scores are not probabilities or guarantees. A 100 does not prove a site is safe, and a 0 does not prove maliciousness.
4. RDAP is the modern replacement for WHOIS. Some registries redact or omit creation dates, so domain age may show as unavailable.
5. Keep API keys in backend environment variables, never in React.
6. The displayed indicator combines heuristics with available domain-age and completed VirusTotal data. Private scans use URL-pattern heuristics only; unavailable or pending checks are not a clean verdict.
7. This MVP does not claim to be a trained AI model. It implements explainable heuristic analysis plus external threat intelligence. You can describe it as an AI-assisted/heuristic URL scanner, not as a custom-trained ML model.
8. The legacy Supabase scan-history migration is no longer used by the app. If it was previously applied, existing rows remain in Supabase and are not automatically deleted.

## Demo test
Use `https://example.com` as a benign format test. Do not visit suspicious links to test them. Use the VirusTotal website's documented harmless test resources if your supervisor requires a threat-positive test, and follow its current terms.

## Troubleshooting
- `VirusTotal not configured`: set `VT_API_KEY` in `server/.env`, restart backend.
- `429`: wait before retrying; respect VirusTotal's quota.
- RDAP unavailable: the report will show domain age as unknown, not assume it is new.
