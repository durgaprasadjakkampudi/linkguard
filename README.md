# LinkGuard – AI Powered URL Safety Scanner

A student-project MVP built with React + Vite, Node.js + Express, VirusTotal API v3, RDAP domain registration lookup, and MongoDB recent scans. Email sign-in is disabled.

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
Copy `.env.example` to `.env`. Add a MongoDB URI for shared scan history and a VirusTotal API key if you want engine verdicts. Both features are optional.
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
- React calls `POST http://localhost:5000/api/scan`.
- Express validates the URL, runs local heuristic checks, queries RDAP for registration events, and (if configured) submits the URL to VirusTotal.
- VirusTotal URL scan: `POST https://www.virustotal.com/api/v3/urls`; analysis status: `GET /api/v3/analyses/{id}`.
- Completed VirusTotal reports include the counts and malicious/suspicious engine labels returned for that submitted scan. Labels are scanner verdicts, not an attack timeline or proof of how a compromise happened.
- RDAP lookup: `https://rdap.org/domain/{domain}`.
- MongoDB stores scan results when `MONGODB_URI` is configured and reachable. The app displays the latest 20 saved scans to all visitors; full submitted URLs are stored, while the public list shows only domains, scores, and dates.

## 4. Public deployment (Render)
- Push this project to a GitHub repository and create a Render Blueprint from `render.yaml`.
- Add `VT_API_KEY` and `MONGODB_URI` as private Render environment variables for VirusTotal scans and shared scan history. Without `MONGODB_URI`, scans still work but are not saved.
- The Render service builds and serves both the React app and API from one public URL.
- The app is public and does not require email sign-in. Recent scan history is shared among visitors when MongoDB is configured.
- The local frontend continues to call `http://localhost:5000` in development. Production uses same-origin API requests.

## Important safety / accuracy notes
1. Full scanned URLs are saved in MongoDB, and submitted indicators may be shared by VirusTotal. Do not scan confidential, private, or personal URLs.
2. The app does NOT open the submitted URL. It only sends it to the configured reputation service.
3. A score is a heuristic indicator, not a guarantee or a probability. A 100 score does not prove a website is safe; a 0 score does not prove maliciousness.
4. RDAP is the modern replacement for WHOIS. Some registries redact or omit creation dates, so domain age may show as unavailable.
5. The public scan API has no authentication. Add rate limiting and abuse controls before relying on it for a high-traffic deployment. Never expose API keys in React.
6. The displayed score is an indicator derived from heuristics, domain age, and VirusTotal counts; it is not a measured accuracy percentage, probability, or proof of safety.
7. This MVP does not claim to be a trained AI model. It implements explainable heuristic analysis plus external threat intelligence. You can describe it as an AI-assisted/heuristic URL scanner, not as a custom-trained ML model.

## Demo test
Use `https://example.com` as a benign format test. Do not visit suspicious links to test them. Use the VirusTotal website's documented harmless test resources if your supervisor requires a threat-positive test, and follow its current terms.

## Troubleshooting
- `MongoDB not configured`: set `MONGODB_URI` in `server/.env` or Render. Scans still run, but are not saved.
- `VirusTotal not configured`: set `VT_API_KEY` in `server/.env`, restart backend.
- `429`: wait before retrying; respect VirusTotal's quota.
- RDAP unavailable: the report will show domain age as unknown, not assume it is new.
