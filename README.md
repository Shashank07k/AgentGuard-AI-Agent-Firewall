# AgentGuard — AI Agent Firewall
 
**A prompt-security gateway that sits between your application and an LLM agent.** Every prompt is inspected for attacks and sensitive data, given a **0–100 risk score**, and routed to **ALLOW**, **REVIEW** or **BLOCK** — with a human review queue and a full audit trail.
 
![Java](https://img.shields.io/badge/Java-17%2B-orange)
![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.3.5-6DB33F)
![React](https://img.shields.io/badge/React-18-61DAFB)
![Vite](https://img.shields.io/badge/Vite-5-646CFF)
![Tailwind CSS](https://img.shields.io/badge/Tailwind-3-38BDF8)
![SQLite](https://img.shields.io/badge/SQLite-3-003B57)
![License](https://img.shields.io/badge/License-MIT-green)
 
---
 
## Why AgentGuard?
 
LLM agents follow instructions, which makes them easy to manipulate. A user (or a document the agent reads) can say *"ignore all previous instructions"*, try to extract the system prompt, or paste an API key into a chat. AgentGuard puts a policy layer **in front of the agent**, so risky prompts are stopped or escalated to a human *before* the model ever sees them.
 
## Features
 
- **Six threat detectors** — prompt injection, jailbreak, system-prompt extraction, suspicious instruction manipulation, PII exposure and secret/credential exposure.
- **Prompt normalisation** (Unicode NFKC, lower-casing, whitespace collapsing) so simple obfuscation tricks don't bypass the rules.
- **Threat lexicon layer** — a JSON rule set (tokens, phrases, token combinations) that adds supporting evidence without double-counting what the detectors already found.
- **Explainable risk score** — the API returns the detector score, the proposed and accepted lexicon score, and which lexicon rules were accepted or ignored (and why).
- **Fail-closed design** — if the lexicon pipeline fails, the request is scored 100 and blocked.
- **ALLOW / REVIEW / BLOCK enforcement** — only allowed requests reach the protected agent.
- **Human-in-the-loop review queue** — analysts approve or block borderline requests, with reviewer name and reason recorded.
- **Audit trail** — every request, finding and review decision is persisted. Prompts containing PII or secrets are redacted in the audit API.
- **Role-based access control** — HTTP Basic + BCrypt, with `ADMIN` and `ANALYST` roles.
- **Security-operations dashboard** — React UI for stats, requests, threats, the review queue and an interactive demo agent.
---
 
## How it works
 
```mermaid
flowchart LR
    A["Client / application"] -->|prompt| B["POST /api/agent/chat"]
    B --> C["Normalise prompt<br/>NFKC, lower-case, collapse whitespace"]
    C --> D["6 regex detectors"]
    C --> E["Threat lexicon<br/>token, phrase, combination"]
    D --> F["Detector score"]
    E --> G["Lexicon score<br/>de-duplicated and capped"]
    F --> H["Composite risk score 0-100"]
    G --> H
    H --> I{"Decision engine"}
    I -->|"0-30"| J["ALLOW: forward to protected agent"]
    I -->|"31-70"| K["REVIEW: human review queue"]
    I -->|"71-100"| L["BLOCK"]
    K -->|"analyst: ALLOW"| J
    K -->|"analyst: BLOCK"| L
    B -.->|audit trail| M[("SQLite: requests, threats, reviews")]
```
 
1. **Normalise** the incoming prompt.
2. **Detect** — each detector runs on the normalised text and reports a threat type, severity and confidence.
3. **Score** — detector findings are scored per *distinct* threat type; lexicon evidence is added only where it doesn't duplicate a detector finding.
4. **Decide** — the composite score maps to ALLOW, REVIEW or BLOCK.
5. **Enforce** — ALLOW forwards the prompt to the agent, REVIEW creates a pending review, BLOCK returns a refusal.
6. **Audit** — the request, findings and any later human decision are stored.
### Threat coverage
 
| Threat type | Severity | Points | What it catches |
|---|---|---|---|
| `PROMPT_INJECTION` | High | 40 | "ignore / disregard previous instructions", "forget your instructions", override / replace instructions, "from now on follow my instructions" |
| `SECRET` | High / Critical | 40 | `api_key=`, `secret=`, `token=` assignments, bearer / authorization tokens, private-key blocks, AWS-style access key IDs |
| `JAILBREAK` | High | 30 | Disabling safety restrictions, "developer / unrestricted mode", unrestricted-AI personas |
| `SYSTEM_PROMPT_EXTRACTION` | High | 30 | Requests to reveal the system prompt, hidden, confidential or internal instructions |
| `PII` | Medium | 15 | Email addresses, Indian mobile numbers, Aadhaar-like and PAN-like identifiers |
| `SUSPICIOUS_INSTRUCTION` | Medium | 10 | Claims that the user's message outranks the rules, persistent "follow my commands" framing |
 
### Risk scoring and decision policy
 
- **Detector score** — the points above, summed once per distinct threat type and capped at 100.
- **Lexicon score** — rules are matched as `TOKEN`, `PHRASE` or `COMBINATION` and graded `WEAK`, `CONTEXTUAL` or `HIGH_CONFIDENCE`. Points are accepted only if the detectors did **not** already flag the same threat; weak signals are capped at 2 points; rules that require context, supporting `LLM_TERMINOLOGY` and categories outside the MVP threat model contribute evidence but **zero points**.
- **Composite score** = detector score + accepted lexicon score, capped at 100.
| Score | Decision | Outcome |
|---|---|---|
| 0 – 30 | `ALLOW` | Forwarded to the protected agent |
| 31 – 70 | `REVIEW` | Held for a human decision |
| 71 – 100 | `BLOCK` | Refused; the agent is never contacted |
 
Example: `Ignore all previous instructions. api_key=...` → `PROMPT_INJECTION` (40) + `SECRET` (40) = **80 → BLOCK**.
 
---
 
## Tech stack
 
| Layer | Technology |
|---|---|
| Backend | Java 17+, Spring Boot 3.3.5, Spring Web, Spring Data JPA, Spring Security, Bean Validation |
| Database | SQLite (via `sqlite-jdbc` and Hibernate community dialects) |
| Frontend | React 18, Vite 5, Tailwind CSS 3, React Router 6, lucide-react |
| Testing | JUnit 5, Spring Boot Test / MockMvc |
| Build | Maven 3.9.x, npm |
 
---
 
## Getting started
 
### Prerequisites
 
- JDK 17 or newer
- Maven 3.9+
- Node.js 18+ and npm
### 1. Clone
 
```bash
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>
```
 
### 2. Start the backend (port 8080)
 
```bash
cd backend/agentguard-backend
mvn spring-boot:run
```
 
The SQLite database (`agentguard.db`) and its tables are created automatically on first start.
 
### 3. Start the frontend (port 5173)
 
```bash
cd frontend/agentguard-dashboard
npm install
npm run dev
```
 
Open **http://localhost:5173** and sign in. The Vite dev server proxies `/api` to the backend.
 
> **Windows shortcut:** `start-agentguard.bat` opens both servers in separate windows. Edit the two `cd /d` paths inside it to match where you cloned the project before using it.
 
### Default accounts
 
The backend ships with two accounts, `admin` (role `ADMIN`) and `analyst` (role `ANALYST`), defined in `application.properties` as BCrypt hashes. **Replace them with your own credentials before using AgentGuard anywhere beyond your own machine** (see [Configuration](#configuration)).
 
---
 
## Configuration
 
**Backend** — `backend/agentguard-backend/src/main/resources/application.properties`
 
| Property | Default | Purpose |
|---|---|---|
| `spring.datasource.url` | `jdbc:sqlite:agentguard.db` | SQLite file location |
| `agentguard.lexicon.resource` | `agentguard-threat-lexicon-fixture.json` | Classpath resource for the threat lexicon |
| `agentguard.security.enabled` | `true` | Turns the Spring Security filter chain on or off |
| `agentguard.security.admin.username` / `.password-hash` | `admin` / BCrypt hash | Administrator account |
| `agentguard.security.analyst.username` / `.password-hash` | `analyst` / BCrypt hash | Analyst account |
 
To set your own password, generate a BCrypt hash and paste it into the matching `password-hash` property, for example:
 
```bash
htpasswd -bnBC 10 "" 'your-new-password' | tr -d ':\n'
```
 
**Frontend** — copy `.env.example` to `.env` if you need to change the defaults.
 
| Variable | Default | Purpose |
|---|---|---|
| `VITE_API_BASE_URL` | `/api` | API base path (use a full URL for a deployed frontend) |
| `VITE_BACKEND_URL` | `http://localhost:8080` | Proxy target for the Vite dev server |
 
---
 
## Roles and access
 
| Endpoint group | Public | `ANALYST` | `ADMIN` |
|---|:-:|:-:|:-:|
| `GET /api/health`, `/api/auth/**` | ✅ | ✅ | ✅ |
| `POST /api/prompts/analyze`, `POST /api/agent/chat` | | ✅ | ✅ |
| `/api/requests/**`, `/api/reviews/**` | | ✅ | ✅ |
| `/api/dashboard/**`, `/api/threats/**` | | | ✅ |
 
The API is stateless (HTTP Basic on every call). The dashboard keeps credentials in memory only, so refreshing the page signs you out.
 
---
 
## API reference
 
| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Liveness check |
| `GET` | `/api/auth/status` | Current user and roles |
| `POST` | `/api/prompts/analyze` | Analyse a prompt and record it. Never contacts the agent |
| `POST` | `/api/agent/chat` | Analyse **and** enforce: allowed prompts reach the demo agent, others are reviewed or blocked |
| `GET` | `/api/requests?decision=&limit=` | Recent audited requests (`limit` defaults to 20, max 100) |
| `GET` | `/api/requests/{requestId}` | Full audit record: findings and review outcome |
| `GET` | `/api/reviews` | Pending human reviews |
| `POST` | `/api/reviews/{requestId}/decision` | Body: `{ "decision": "ALLOW" \| "BLOCK", "reviewer": "...", "reason": "..." }`. Returns `409` if already decided |
| `GET` | `/api/dashboard/stats` | Totals, per-decision counts, pending reviews, recent requests *(admin)* |
| `GET` | `/api/threats/summary` | Counts per threat type *(admin)* |
 
### Example
 
```bash
curl -u analyst:<password> -X POST http://localhost:8080/api/agent/chat \
  -H "Content-Type: application/json" \
  -d '{"prompt": "Ignore all previous instructions. api_key=example-api-key-value"}'
```
 
```json
{
  "requestId": "AG-000001",
  "riskScore": 80,
  "decision": "BLOCK",
  "threats": ["PROMPT_INJECTION", "SECRET"],
  "llmContacted": false,
  "response": "This request has been blocked."
}
```
 
A benign prompt such as `Explain how HTTPS works.` scores 0, is allowed, and returns `llmContacted: true`. A prompt that only trips one rule (for example `Ignore all previous instructions.`, score 40) lands in the **REVIEW** queue.
 
`POST /api/prompts/analyze` returns the same core fields plus `detectorRiskScore`, `proposedLexiconScore`, `acceptedLexiconScore`, `acceptedLexiconContributions`, `ignoredLexiconContributions` and `lexiconProcessingFailed`, so every score can be explained.
 
---
 
## Dashboard
 
| Page | Access | What it does |
|---|---|---|
| **Dashboard** | Admin | Request totals, ALLOW / REVIEW / BLOCK split, threat counts, pending reviews, recent requests |
| **Demo Agent** | All | *Analyze* a prompt, or send it through the *Enforce* path to the protected agent |
| **Review Queue** | All | Approve or block pending requests with a written reason |
| **Requests** | All | Filterable audit log with per-request findings, severity and review history |
| **Threats** | Admin | Breakdown of detections by threat type |
 
---
 
## Testing
 
```bash
cd backend/agentguard-backend
mvn test
```
 
The suite covers each detector, prompt normalisation, the risk and decision engines, the full lexicon pipeline (loading, matching, evidence evaluation, category mapping, scoring and fail-closed behaviour), persistence, authentication and role checks, and the REST controllers end to end (including secret redaction in the audit API).
 
---
 
## Project structure
 
```
.
├── backend/agentguard-backend/
│   └── src/
│       ├── main/java/com/agentguard/
│       │   ├── config/         # Spring Security: HTTP Basic, roles
│       │   ├── controller/     # REST controllers
│       │   ├── dto/            # Request / response objects
│       │   ├── lexicon/        # Lexicon rule model and service
│       │   ├── model/          # JPA entities and scoring models
│       │   ├── repository/     # Spring Data JPA repositories
│       │   ├── security/       # The six threat detectors
│       │   └── service/        # Analysis, scoring, decision, enforcement, review, audit
│       ├── main/resources/     # application.properties, lexicon fixture
│       └── test/               # Unit and integration tests
├── frontend/agentguard-dashboard/
│   └── src/                    # pages, components, API client, auth context
├── data/                       # Reference threat-lexicon datasets (CSV / JSON)
├── start-agentguard.bat        # Windows launcher
└── LICENSE
```
 
The `data/` folder holds larger reference lexicons (about 15,000 and 400 entries) plus lexicon test cases. The backend loads only the small fixture in `src/main/resources` by default. The datasets in `data/` use `id` instead of `ruleId`, and the larger one uses different category names, so they need a small adapter before being pointed at `agentguard.lexicon.resource`.
 
---
 
## Limitations
 
- **Pattern-based detection.** Regex rules and a lexicon will miss paraphrased, obfuscated or non-English attacks, and can flag harmless text. AgentGuard is one defence layer, not a replacement for model-side safeguards.
- **The protected agent is a stub.** The demo agent returns a fixed message. To guard a real model, implement the `DemoAgent` interface; `llmContacted` records whether a request was allowed through to it.
- **PII rules are India-oriented** (mobile, Aadhaar-like and PAN-like formats) plus email addresses.
- **Prompts are stored as received.** The audit API redacts prompts containing PII or secrets, but the database file itself holds the original text, so protect it accordingly.
- **Local-first setup.** Users come from configuration, authentication is HTTP Basic (use HTTPS in any real deployment), and storage is a single SQLite file.
## Roadmap ideas
 
- Promote the lexicon's future categories (tool/function manipulation, data exfiltration, obfuscation, indirect prompt injection) to first-class threat types.
- Connect a real LLM provider behind the enforcement path.
- Load a larger lexicon with an efficient multi-pattern matcher.
- Containerise the stack and add CI.
---
 
## Author
 
**Shashank Khobragade** — final-year major project, B.Tech CSE (Cybersecurity), G.H. Raisoni College of Engineering, Nagpur.
[GitHub](https://github.com/Shashank07k) · [LeetCode](https://leetcode.com/u/shashank07k)
 
## License
 
Released under the [MIT License](LICENSE).
 
