# 👁️ Tri-Netra — Advanced OSINT Intelligence Platform

**Tri-Netra** is a next-generation OSINT (Open Source Intelligence) platform that unifies multi-format target investigation, live intelligence streaming, entity relationship graphing, and profile image analysis into a single, self-contained system.

---

## 📌 Quick Access

Run the platform locally and open:

| Interface | URL |
|---|---|
| **Web Dashboard** | [http://127.0.0.1:5000](http://127.0.0.1:5000) |
| **Cases** | [http://127.0.0.1:5000/cases](http://127.0.0.1:5000/cases) |
| **Module Registry** | [http://127.0.0.1:5000/modules](http://127.0.0.1:5000/modules) |
| **REST API Health** | [http://127.0.0.1:5000/api/v1/health](http://127.0.0.1:5000/api/v1/health) |

---

## ⚡ Features

- **Multi-Format Input Support:** Auto-classifies email, username, domain, IP (v4/v6), URL, .onion, crypto wallets (BTC/ETH/SOL), MD5/SHA256 hash, phone number.
- **Parallel Module Execution:** All compatible OSINT modules run concurrently via async/await.
- **Live SSE Streaming:** Real-time progress updates via Server-Sent Events while investigation runs.
- **Image Intelligence Pipeline:** Downloads social profile avatars, extracts EXIF metadata, computes perceptual hashes (pHash) for cross-platform identity fingerprinting, and generates reverse image search links.
- **Dark Web Reconnaissance:** Ahmia.fi search for .onion mentions of the target.
- **Entity Relationship Graph:** Interactive Cytoscape.js visualization of discovered entities and their relationships.
- **Case Management:** Group multiple investigations under named cases.
- **Risk Scoring:** Composite risk score (0–100) calculated from finding severity and source confidence.

---

## 🛠️ Technology Stack

| Layer | Technology |
|---|---|
| **Backend / API** | Python 3.10+, Flask 3.x, Flask-CORS |
| **Async Engine** | asyncio, aiohttp, threading |
| **Database** | SQLite via SQLAlchemy 2.x |
| **Frontend** | HTML5, Vanilla CSS, JavaScript, Cytoscape.js |
| **Image Analysis** | Pillow, imagehash |
| **CLI** | Click, Rich |

---

## 🏗️ Architecture

```text
Browser / CLI
      │
      ▼
Flask REST API  (:5000)
      │
      ├── POST /api/v1/investigations  ──► IntelligenceEngine
      │                                         │
      │                                    asyncio.gather()
      │                                    ┌────┴────────────────────────────────┐
      │                                    ▼                                     ▼
      │                              Stage 1: Compatible modules           Stage 2: ImageIntel
      │                              (DNS, WHOIS, Social, Breach,          (pHash, EXIF on
      │                               Threat, Crypto, Darkweb, EXIF)       avatar URLs found
      │                                         │                           in Stage 1)
      │                                         ▼
      │                                  SQLite Database
      │                          (investigations, findings, entities,
      │                           entity_relationships, cases, cache)
      │
      ├── GET /api/v1/investigations/<id>/stream  ──► SSE Live Updates
      └── GET /api/v1/investigations/<id>/graph   ──► Cytoscape.js
```

---

## 📦 OSINT Modules

| Module | ID | Supported Inputs | Sources |
|---|---|---|---|
| Passive DNS & Subdomain | `dns_subdomain` | domain, url | Cloudflare DoH, crt.sh |
| WHOIS & IP Intelligence | `whois_ip` | domain, ipv4, ipv6, url | RDAP, ip-api, Shodan (API key optional) |
| Social Footprint | `social_footprint` | username, email | 100+ platforms (GitHub, Reddit, HN, Chess.com, Lichess, Keybase, …) |
| Data Breach Intelligence | `breach_intel` | email, username, domain | HaveIBeenPwned (API key optional), DeHashed (API key optional) |
| Threat Intelligence | `threat_intel` | domain, ipv4, url, md5_hash, sha256_hash | VirusTotal (API key optional), AbuseIPDB (API key optional) |
| Crypto Tracer | `crypto_tracer` | crypto_btc, crypto_eth, crypto_sol | Blockchain.info, Etherscan (API key optional), Solana Beach |
| Dark Web Recon | `darkweb_search` | username, domain, email, onion_url | Ahmia.fi |
| GEOINT & EXIF | `geoint_exif` | url | Pillow EXIF extraction |
| Profile Image Intel | `image_intel` | username, email | Injected avatar URLs from social_footprint (pHash, EXIF, reverse search links) |

---

## 🚀 Installation & Setup

### Prerequisites
- **Python:** 3.10 or newer
- **pip** and **venv**

### 1. Create Virtual Environment

**Windows PowerShell:**
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Configure API Keys (Optional)

Create a `.env` file in the project root (never commit to version control):

```env
# Optional — enhances specific modules
SHODAN_API_KEY=your-shodan-key
VIRUSTOTAL_API_KEY=your-vt-key
HIBP_API_KEY=your-hibp-key
DEHASHED_EMAIL=your-dehashed-email
DEHASHED_API_KEY=your-dehashed-key
ABUSEIPDB_API_KEY=your-abuseipdb-key
CENSYS_API_ID=your-censys-id
CENSYS_API_SECRET=your-censys-secret
ETHERSCAN_API_KEY=your-etherscan-key

# Optional — Tor proxy for .onion resolution
TOR_PROXY=socks5://127.0.0.1:9050

# Security
SECRET_KEY=replace-with-a-random-secret
```

---

## 💻 Running Tri-Netra

### Web Dashboard
```bash
python app.py
# Open http://127.0.0.1:5000
```

### Command Line
```bash
# Scan a target
python cli.py scan --target john@example.com

# List available modules
python cli.py modules
```

---

## 📁 Project Structure

```text
advanced/
├── app.py                  # Flask web application & REST API
├── cli.py                  # Click-based terminal interface
├── requirements.txt        # Python dependencies
├── core/
│   ├── config.py           # Unified configuration (env vars + dataclasses)
│   ├── database.py         # SQLAlchemy ORM models
│   ├── engine.py           # Async intelligence engine & orchestration
│   ├── input_classifier.py # Regex-based input type detection
│   ├── risk_engine.py      # Severity-weighted risk scoring
│   └── graph_engine.py     # Cytoscape graph element builder
├── modules/
│   ├── base_module.py      # Abstract BaseModule class
│   ├── dns_subdomain.py    # Passive DNS & crt.sh
│   ├── whois_ip.py         # WHOIS, RDAP, IP geo & reputation
│   ├── social_footprint.py # 100+ platform username/email checks
│   ├── breach_intel.py     # HIBP & DeHashed breach lookup
│   ├── threat_intel.py     # VirusTotal & AbuseIPDB
│   ├── crypto_tracer.py    # Bitcoin, Ethereum, Solana tracing
│   ├── darkweb_search.py   # Ahmia .onion search
│   ├── geoint_exif.py      # Image URL EXIF extraction
│   └── image_intel.py      # Avatar pHash & reverse image search
├── templates/
│   ├── index.html          # Main dashboard
│   ├── cases.html          # Case management
│   ├── modules.html        # Module registry
│   └── graph.html          # Cytoscape entity graph
├── static/
│   ├── css/style.css       # Dark glassmorphism UI
│   └── js/
│       ├── app.js          # Dashboard logic + SSE consumer
│       └── graph.js        # Cytoscape graph renderer
├── data/                   # SQLite database (auto-created)
├── reports/                # Generated reports directory
└── uploads/                # Uploaded files directory
```

---

## 🌐 REST API Reference

### Health Check
```
GET /api/v1/health
```

### Investigations

#### Create Investigation
```
POST /api/v1/investigations
Content-Type: application/json

{
  "target": "john@example.com",
  "case_id": "optional-case-uuid",
  "modules": ["social_footprint", "breach_intel"],
  "tags": ["phishing", "urgent"]
}

Response 201:
{
  "status": "success",
  "investigation_id": "uuid-here",
  "message": "Investigation launched for john@example.com"
}
```

#### List Investigations
```
GET /api/v1/investigations

Response:
{
  "status": "success",
  "total": 5,
  "data": [
    {
      "id": "uuid",
      "target": "john@example.com",
      "input_type": "email",
      "status": "completed",
      "progress": 100,
      "risk_score": 45.5,
      "created_at": "2026-08-28T10:00:00"
    }
  ]
}
```

#### Live Progress Stream (SSE)
```
GET /api/v1/investigations/<investigation_id>/stream
Accept: text/event-stream

Events: progress | completed | error
```

#### Entity Graph
```
GET /api/v1/investigations/<investigation_id>/graph

Response:
{
  "status": "success",
  "graph": {
    "nodes": [...],
    "edges": [...]
  }
}
```

### Modules
```
GET /api/v1/modules
```

### Cases
```
GET  /api/v1/cases
POST /api/v1/cases   { "name": "Case Name", "description": "..." }
```

---

## 📊 Supported Input Types

| Type | Example |
|---|---|
| Email | `john@example.com` |
| Username | `johndoe` |
| Domain | `example.com` |
| IPv4 | `192.168.1.1` |
| IPv6 | `2001:db8::1` |
| URL | `https://example.com` |
| Onion URL | `http://abc123.onion` |
| BTC Wallet | `1A1z7a...` |
| ETH Wallet | `0x742d35...` |
| SOL Wallet | `7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV` |
| MD5 Hash | `5f4dcc3b5aa765d61d8327de...` |
| SHA256 Hash | `ef92b778bafe771e89245b89...` |
| Phone | `+15551234567` |

---

## 🔒 Security & Privacy

- Store all API keys in `.env` — never commit secrets to version control.
- The platform runs locally; do not expose port 5000 directly to the internet.
- All OSINT queries target only public data sources or APIs with valid keys.
- Respect rate limits of upstream APIs; use API keys to increase allowances.

---

## 📄 License

**Tri-Netra** is distributed under the MIT License.
