<div align="center">

  <img src="static/tri_netra_logo.png" alt="Tri-Netra Logo" width="160" />

  # 👁️ Tri-Netra OSINT
  ### *Advanced Open-Source Intelligence & Threat Investigation Platform*

  [![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
  [![Flask Framework](https://img.shields.io/badge/Flask-3.x-000000.svg?style=for-the-badge&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
  [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg?style=for-the-badge)](LICENSE)
  [![Platform: Cross-Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-orange.svg?style=for-the-badge)](https://github.com/sariftachamo-9/Tri-Netra-OSINT)
  [![Intelligence Modules](https://img.shields.io/badge/Modules-9%20Active-00f2fe.svg?style=for-the-badge)](#-osint-modules)

  <p align="center">
    <b>Tri-Netra</b> is a unified OSINT platform combining multi-format target recon, live SSE streaming, entity relationship graphs, and automated cross-platform image fingerprinting into a single interface.
  </p>

  [Explore Web App](#-quick-access) • [Features](#-features) • [Installation](#-installation-guide) • [API Docs](#-rest-api-reference) • [Roadmap](#-roadmap)

</div>

---

## 📌 Quick Access

When running locally, open the following endpoints in your browser:

| Interface | URL | Description |
|---|---|---|
| **🌐 Web Dashboard** | [http://127.0.0.1:5000](http://127.0.0.1:5000) | Primary recon launchpad & live stream monitor |
| **📁 Case Locker** | [http://127.0.0.1:5000/cases](http://127.0.0.1:5000/cases) | Investigation grouping & tag management |
| **🧩 Module Registry** | [http://127.0.0.1:5000/modules](http://127.0.0.1:5000/modules) | Active intelligence modules & supported target types |
| **🩺 Health API** | [http://127.0.0.1:5000/api/v1/health](http://127.0.0.1:5000/api/v1/health) | REST API health & telemetry endpoint |

---

## 📸 Screenshots

<div align="center">
  <table>
    <tr>
      <td width="50%">
        <h4 align="center">Command Dashboard</h4>
        <img src="static/tri%20netra%20dashboard.png" alt="Dashboard" width="100%" />
      </td>
      <td width="50%">
        <h4 align="center">Module Registry & Intelligence</h4>
        <img src="static/tri%20netra%20modules.png" alt="Module Registry" width="100%" />
      </td>
    </tr>
  </table>
</div>

---

## ⚡ Features

- 🎯 **Multi-Format Input Classification:** Auto-detects emails, usernames, domains, IPv4/IPv6, onion URLs, Bitcoin/Ethereum/Solana addresses, hashes (MD5/SHA256), and phone numbers.
- ⚡ **Concurrent Intelligence Pipeline:** Asynchronous parallel execution of all compatible modules via `asyncio.gather()`.
- 📡 **Real-Time SSE Streaming:** Live progress updates and finding feeds streamed directly to your browser via Server-Sent Events.
- 🖼️ **Image Intelligence & Perceptual Hashing:** Downloads avatars discovered across 100+ social platforms, computes perceptual hashes (`pHash`) to correlate reused profiles, extracts EXIF metadata, and builds reverse image search queries.
- 🧅 **Dark Web Intelligence:** Scours Tor hidden services via the Ahmia engine for mention traces and `.onion` links.
- 🕸️ **Interactive Entity Link Graphs:** Dynamic node and edge relationship rendering powered by Cytoscape.js.
- 📊 **Dynamic Risk Scoring:** Composite risk rating (0–100) calculated from finding severities, source weights, and confidence levels.
- 📋 **Comprehensive Reporting:** Instant one-click exports in **HTML** (dark-themed printable document), **JSON** (full structured schema), and **CSV** (spreadsheet-ready).

---

## 🏗️ Architecture

```text
                                 User Interface
                    (Web Dashboard / Click CLI / REST API)
                                       │
                                       ▼
                   ┌────────────────────────────────────────┐
                   │       Flask Application (:5000)        │
                   │    Routing, SSE Streaming, REST API    │
                   └───────────────────┬────────────────────┘
                                       │
                                       ▼
                   ┌────────────────────────────────────────┐
                   │           IntelligenceEngine           │
                   │    Input Classifier & Orchestrator     │
                   └───────────────────┬────────────────────┘
                                       │
                ┌──────────────────────┴──────────────────────┐
                ▼                                             ▼
    ┌─────────────────────────┐                   ┌─────────────────────────┐
    │     Stage 1 Modules     │                   │     Stage 2 Modules     │
    │  (Concurrent asyncio)   │                   │    (Cross-Correlated)   │
    ├─────────────────────────┤                   ├─────────────────────────┤
    │ • DNS & Subdomains      │                   │ • Image Intelligence    │
    │ • WHOIS & IP Geo        │                   │ • EXIF Metadata Engine  │
    │ • Social Footprint      │─────────┐         │ • pHash Identity Match  │
    │ • Breach Data (HIBP)    │         │avatars  │ • Reverse Search Engine │
    │ • Threat Intel (VT)     │         └────────►│                         │
    │ • Crypto Tracer         │                   └─────────────────────────┘
    │ • Dark Web Recon        │                                │
    └───────────┬─────────────┘                                │
                │                                              │
                └──────────────────────┬───────────────────────┘
                                       │
                                       ▼
                   ┌────────────────────────────────────────┐
                   │            SQLite Database             │
                   │  (Investigations, Findings, Entities,  │
                   │    Relationships, Cases, DB Cache)     │
                   └───────────────────┬────────────────────┘
                                       │
                         ┌─────────────┴─────────────┐
                         ▼                           ▼
            ┌─────────────────────────┐ ┌─────────────────────────┐
            │  Cytoscape Link Graph   │ │   Report Generator      │
            │  Interactive Web Nodes  │ │   HTML / JSON / CSV     │
            └─────────────────────────┘ └─────────────────────────┘
```

---

## 📦 OSINT Modules

| Module | Identifier | Supported Targets | Primary Sources |
|---|---|---|---|
| **Passive DNS & Subdomains** | `dns_subdomain` | Domain, URL | Cloudflare DNS over HTTPS (DoH), crt.sh Logs |
| **WHOIS & IP Intelligence** | `whois_ip` | Domain, IPv4, IPv6, URL | RDAP, ip-api, Shodan (Optional API Key) |
| **Social Footprint** | `social_footprint` | Username, Email | 100+ platforms (GitHub, Reddit, Keybase, Chess.com, HackerNews, …) |
| **Data Breach Recon** | `breach_intel` | Email, Username, Domain | HaveIBeenPwned & DeHashed databases |
| **Threat Intelligence** | `threat_intel` | Domain, IPv4, URL, Hashes | VirusTotal & AbuseIPDB APIs |
| **Cryptocurrency Tracer** | `crypto_tracer` | BTC, ETH, SOL Wallets | Blockchain.info, Etherscan, Solana Beach |
| **Dark Web & Onion Recon** | `darkweb_search` | Username, Domain, Email, Onion | Ahmia Tor Search Engine |
| **GEOINT & Metadata** | `geoint_exif` | Image URL | Pillow EXIF Parser & GPS extraction |
| **Profile Image Intelligence** | `image_intel` | Username, Email | Perceptual hashing (`pHash`), Google Lens, Yandex, TinEye |

---

## 🛠️ Technology Stack

| Component | Technologies |
|---|---|
| **Backend Framework** | Python 3.10+, Flask 3.x, Flask-CORS |
| **Asynchronous Engine** | `asyncio`, `aiohttp`, Python Multi-Threading |
| **Database & ORM** | SQLite, SQLAlchemy 2.0+ (Thread-safe Scoped Sessions) |
| **Frontend Dashboard** | Modern Vanilla HTML5, CSS3 Glassmorphism, ES6 JavaScript |
| **Graph Visualization** | Cytoscape.js (CoSE physics engine) |
| **Image & EXIF Processing** | Pillow, OpenCV, ImageHash |
| **Terminal CLI** | Click, Rich Console & Progress Tables |

---

## 🚀 Installation Guide

### Prerequisites
- Python **3.10** or higher
- Git
- `pip` & `venv`

### 1. Clone Repository
```bash
git clone https://github.com/sariftachamo-9/Tri-Netra-OSINT.git
cd Tri-Netra-OSINT
```

### 2. Set Up Virtual Environment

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

### 3. Install Dependencies
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Initialize Database
```bash
python cli.py init-db
```

### 5. Environment Configuration (Optional)
Create a `.env` file in the root directory to enable external API modules:

```env
# OSINT Provider API Keys
SHODAN_API_KEY=your-shodan-key
VIRUSTOTAL_API_KEY=your-virustotal-key
HIBP_API_KEY=your-haveibeenpwned-key
DEHASHED_EMAIL=your-dehashed-email
DEHASHED_API_KEY=your-dehashed-api-key
ABUSEIPDB_API_KEY=your-abuseipdb-key
ETHERSCAN_API_KEY=your-etherscan-key
CENSYS_API_ID=your-censys-id
CENSYS_API_SECRET=your-censys-secret

# Tor Proxy (Optional)
TOR_PROXY=socks5://127.0.0.1:9050

# Platform Secrets
SECRET_KEY=super-secret-tri-netra-key
```

---

## 💻 Usage Instructions

### Running the Web Platform
```bash
python app.py
```
Open [http://127.0.0.1:5000](http://127.0.0.1:5000) in your web browser.

---

### Command-Line Interface (CLI)

#### 1. Scan a Target and Wait for Results
```bash
python cli.py scan --target user@domain.com
```

#### 2. Launch Investigation with Custom Modules & Export
```bash
python cli.py investigate start target_username --modules social_footprint --modules image_intel --wait --report html -o report.html
```

#### 3. Check Investigation Status
```bash
python cli.py investigate status <investigation-uuid>
```

#### 4. List All Investigations
```bash
python cli.py investigate list --limit 10
```

#### 5. Generate Reports on Past Scans
```bash
# Export as HTML
python cli.py investigate report <investigation-uuid> --format html -o analysis.html

# Export as JSON
python cli.py investigate report <investigation-uuid> --format json -o data.json

# Export as CSV
python cli.py investigate report <investigation-uuid> --format csv -o table.csv
```

#### 6. Manage Cases
```bash
# Create a new case
python cli.py cases create --name "Operation Phoenix" --description "Domain tracking"

# List cases
python cli.py cases list
```

---

## 🌐 REST API Reference

| Method | Route | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Service health status & app metadata |
| `GET` | `/api/v1/investigations` | List investigations (supports `?status=`, `?limit=`, `?offset=`) |
| `POST` | `/api/v1/investigations` | Start a new scan (`{"target": "...", "modules": [...]}`) |
| `GET` | `/api/v1/investigations/<id>` | Full detailed findings and entity links |
| `GET` | `/api/v1/investigations/<id>/status` | Quick progress percentage and count poll |
| `GET` | `/api/v1/investigations/<id>/stream` | Server-Sent Events (SSE) live progress stream |
| `GET` | `/api/v1/investigations/<id>/graph` | Cytoscape graph nodes and relationship edges |
| `GET` | `/api/v1/investigations/<id>/report` | Download report (`?format=html\|json\|csv`) |
| `GET` | `/api/v1/modules` | List all registered OSINT modules |
| `GET` | `/api/v1/cases` | List all investigation cases |
| `POST` | `/api/v1/cases` | Create a new investigation case |

---

## 📁 Project Structure

```text
Tri-Netra-OSINT/
├── app.py                     # Flask web server, API routing & SSE streaming
├── cli.py                     # Rich-powered terminal command-line interface
├── requirements.txt           # Python dependency requirements
├── core/
│   ├── config.py              # Centralized environment configuration
│   ├── database.py            # SQLAlchemy database models (Cases, Findings, Entities)
│   ├── engine.py              # Multi-stage asynchronous intelligence engine
│   ├── graph_engine.py        # Cytoscape graph serialization builder
│   ├── input_classifier.py    # Target classification engine (Regex & Heuristics)
│   ├── reporter.py            # Multi-format report builder (HTML, JSON, CSV)
│   └── risk_engine.py         # Severity-weighted threat risk scoring
├── modules/
│   ├── base_module.py         # Abstract base class for intelligence modules
│   ├── breach_intel.py        # HaveIBeenPwned & DeHashed credential leaks
│   ├── crypto_tracer.py       # BTC, ETH, and SOL blockchain transactions
│   ├── darkweb_search.py      # Ahmia Tor search engine crawler
│   ├── dns_subdomain.py       # Cloudflare DoH & crt.sh Certificate Logs
│   ├── geoint_exif.py         # Image URL EXIF extraction & geolocation
│   ├── image_intel.py         # Perceptual hash (pHash) & avatar correlator
│   ├── social_footprint.py    # 100+ platform username / profile reconnaissance
│   ├── threat_intel.py        # VirusTotal & AbuseIPDB malicious IP/domain scorer
│   └── whois_ip.py            # RDAP, WHOIS & Geolocation intelligence
├── templates/
│   ├── index.html             # Command dashboard template
│   ├── cases.html             # Case locker template
│   ├── graph.html             # Cytoscape entity link graph template
│   └── modules.html           # Registered modules inspector template
├── static/
│   ├── tri_netra_logo.png     # Transparent platform brand logo & favicon
│   ├── css/
│   │   └── style.css          # Glassmorphism dark-mode UI stylesheet
│   └── js/
│       ├── app.js             # Client dashboard logic, SSE handler & modals
│       └── graph.js           # Cytoscape entity graph renderer
├── data/                      # Local SQLite database directory
├── reports/                   # Exported investigation reports
└── uploads/                   # Staged upload cache
```

---

## 🔒 Security Information

- **API Keys & Privacy:** Never commit your `.env` file to version control. All external requests use safe, non-invasive OSINT sources.
- **Local Isolation:** The web server runs on local loopback (`127.0.0.1:5000`) by default. Do not expose unauthenticated instances to public networks.
- **Rate Limits & API Quotas:** Several modules query public endpoints with built-in rate-limiting. Supplying custom API keys enhances throughput and quota thresholds.

---

## ⚠️ Limitations

- **Tor Connectivity:** Dark web lookups depend on the Ahmia public indexer; active SOCKS5 proxying requires a locally running Tor daemon (`127.0.0.1:9050`).
- **Image Intelligence:** EXIF GPS coordinates are extracted when present; most major social networks strip EXIF upon upload. Perceptual hashing (`pHash`) is used for platform correlation.
- **Upstream Web Changes:** Third-party platform profile endpoints may alter response schemas over time.

---

## 🗺️ Roadmap

- [ ] **AI-Powered Entity Inference:** Automatic entity linking using local LLM inference.
- [ ] **Neo4j Graph Database Backend:** Optional export to enterprise graph databases.
- [ ] **Automated Recon Scheduling:** Cron-like periodic monitoring for target credential leaks.
- [ ] **Custom Plugin Builder:** Dynamic hot-loading of third-party Python OSINT scripts.
- [ ] **Export to PDF:** Native PDF rendering engine for generated threat reports.

---

## 🤝 Contributing

Contributions, issues, and feature requests are welcome!

1. Fork the Project (`git checkout -b feature/AmazingFeature`)
2. Commit your Changes (`git commit -m 'feat: Add some AmazingFeature'`)
3. Push to the Branch (`git push origin feature/AmazingFeature`)
4. Open a Pull Request

---

## 📄 License

Distributed under the **MIT License**. See `LICENSE` for more information.

---

## 📬 Author & Contact

**Sarif Tachamo**
- **GitHub:** [@sariftachamo-9](https://github.com/sariftachamo-9)
- **Repository:** [https://github.com/sariftachamo-9/Tri-Netra-OSINT](https://github.com/sariftachamo-9/Tri-Netra-OSINT)
