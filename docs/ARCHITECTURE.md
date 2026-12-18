# GhostCrawl
### Cyber Threat Intelligence & Public-Source Monitoring Platform

**Discover. Analyse. Monitor. Protect.**

GhostCrawl is a modular cybersecurity intelligence platform designed to collect, analyse, and organise information from approved, publicly accessible sources.

The platform aims to help cybersecurity researchers and security analysts monitor cyber threats, identify malicious infrastructure, detect potential data breaches, analyse threat indicators, and generate structured intelligence reports.

GhostCrawl combines automated web scraping, OSINT (Open-Source Intelligence), threat intelligence analysis, and a web-based monitoring dashboard.

**Project Version:** 0.1.0  
**Project Status:** Frontend Prototype / Backend Under Development  
**Primary Language:** Python  
**Frontend:** HTML5, CSS3, JavaScript  
**Backend Framework:** FastAPI  
**Database:** SQLite (initial), PostgreSQL (planned)

---

# 1. Project Overview

Cyber threats are increasingly discussed and documented across public websites, security communities, threat intelligence platforms, and online forums.

Manually monitoring these sources is time-consuming.

GhostCrawl aims to automate this process by collecting relevant information, extracting useful indicators, analysing potential threats, and presenting findings through a centralised cybersecurity dashboard.

The system is intended to monitor:

- Public cybersecurity forums and discussions.
- Publicly reported data breaches.
- Ransomware-related announcements.
- Phishing campaigns.
- Malware-related information.
- Malicious domains and URLs.
- Publicly disclosed IP indicators.
- Cybersecurity advisories.
- Threat intelligence databases.

GhostCrawl is designed as an independent intelligence collection and analysis platform.

It does not automatically establish the identity or guilt of individuals mentioned in collected material.

# 2. Project Objectives

The primary objectives are:

1. Automate the collection of cybersecurity-related information.
2. Monitor approved public threat intelligence sources.
3. Extract technical indicators from collected information.
4. Identify suspicious domains, URLs, IP addresses, and file hashes.
5. Categorise potential cybersecurity threats.
6. Store collected intelligence in a structured database.
7. Provide a centralised dashboard for monitoring findings.
8. Generate evidence-based investigation reports.
9. Support authorised cybersecurity research and threat analysis.

# 3. Core Capabilities

The following capabilities are planned for the complete system.

| Module | Description |
|---|---|
| Web Scraping Engine | Collects information from approved public websites and feeds. |
| Source Monitoring | Monitors configured cybersecurity information sources. |
| OSINT Collection | Organises relevant publicly available information. |
| Indicator Extraction | Identifies domains, URLs, IP addresses and file hashes. |
| Threat Classification | Categorises collected findings by threat type. |
| Threat Analysis | Analyses patterns and relationships between indicators. |
| Findings Management | Stores, searches and organises intelligence records. |
| Evidence Management | Preserves source URLs, timestamps and evidence hashes. |
| Reporting Engine | Generates structured cybersecurity investigation reports. |
| Dashboard | Displays findings, statistics, collection activity and alerts. |

**Note:** These are intended capabilities. The current frontend is a prototype using simulated information. The backend and live collection functionality are not yet implemented.

# 4. Technology Stack

GhostCrawl uses a modular technology stack.

## 4.1 Programming Languages

**Python 3**

Python is the primary backend programming language.

It handles:

- Web scraping.
- HTTP requests.
- Data extraction.
- Threat intelligence processing.
- Indicator identification.
- Database operations.
- API development.
- Automated collection tasks.

**HTML5**

Used to structure the web dashboard.

**CSS3**

Used for dashboard styling, responsive layouts, and the blue terminal-inspired appearance.

**JavaScript**

Used for frontend interactions, filtering, navigation, API communication, and dynamic dashboard updates.

## 4.2 Backend Framework

**FastAPI**

FastAPI will serve as the primary backend framework.

It will handle communication between the frontend and Python intelligence modules.

Main responsibilities:

- REST API development.
- Request and response validation.
- Collection job management.
- Findings management.
- Database communication.
- Backend authentication.
- API documentation.

FastAPI also provides automatically generated API documentation.

## 4.3 Web Scraping Frameworks

**Scrapy**

Used for structured crawling and collection workflows.

**BeautifulSoup**

Used for extracting information from HTML documents.

**Requests / HTTPX**

Used for retrieving website content and communicating with external APIs.

**Feedparser**

Used for collecting information from RSS and Atom feeds.

## 4.4 Data Processing

**Python Regular Expressions (Regex)**

Used to identify patterns such as:

- IP addresses.
- Domain names.
- URLs.
- File hashes.
- Threat-related keywords.

**Pydantic**

Used for validating and structuring information exchanged through the backend API.

## 4.5 Database

**SQLite**

The initial database for local development.

**PostgreSQL**

The planned production database for larger deployments and multiple users.

**SQLAlchemy**

Used to manage database models and queries.

**Alembic**

Used for database schema migrations.

## 4.6 Task Scheduling

**APScheduler**

Will manage scheduled collection tasks.

For example, GhostCrawl could periodically retrieve information from configured public threat intelligence feeds.

## 4.7 Testing

**Pytest**

Used to test the backend, scraping modules, API endpoints, and intelligence processing functions.

---

# 5. System Architecture

GhostCrawl follows a frontend-backend architecture.

The frontend provides the interface, while the Python backend performs the actual collection and analysis.

### System workflow

1. The user accesses the GhostCrawl dashboard.
2. The dashboard communicates with the FastAPI backend.
3. The backend manages collection requests.
4. Python collectors retrieve information from approved sources.
5. Parsers extract relevant information.
6. The intelligence engine analyses the collected information.
7. Results are stored in the database.
8. The API returns findings to the dashboard.
9. The user reviews findings and generates reports.

### Architecture diagram

```text
                 GHOSTCRAWL FRONTEND
                  HTML / CSS / JS
                         |
                         |
                    REST API
                         |
                         |
                  FASTAPI BACKEND
                         |
          +--------------+--------------+
          |              |              |
          v              v              v
      COLLECTOR       ANALYSIS       DATABASE
       ENGINE          ENGINE        MANAGER
          |              |              |
          v              v              |
      SCRAPING       INDICATOR           |
       MODULE        EXTRACTION          |
          |          CLASSIFICATION      |
          |          CORRELATION         |
          |              |               |
          +--------------+---------------+
                         |
                         v
                 THREAT INTELLIGENCE
                    DASHBOARD
                         |
                         v
                 REPORT GENERATION
```

# 6. Backend Structure

The backend will be divided into independent modules.

### 6.1 API Module

Responsible for communication between the frontend and backend.

Proposed endpoints:

| Endpoint | Function |
|---|---|
| GET /api/health | Check backend availability |
| GET /api/sources | Retrieve monitored sources |
| POST /api/scans | Start a collection job |
| GET /api/scans | Retrieve collection jobs |
| GET /api/findings | Retrieve intelligence findings |
| GET /api/findings/{id} | Retrieve a specific finding |
| POST /api/findings/{id}/review | Record analyst review |
| GET /api/reports | Retrieve investigation reports |
| POST /api/reports | Generate a report draft |

These endpoints are planned and must be implemented.

### 6.2 Collector Module

Responsible for retrieving information from approved public sources.

Its responsibilities include:

- Sending HTTP requests.
- Reading public feeds.
- Retrieving permitted webpage content.
- Handling collection errors.
- Respecting source rate limits.
- Recording source information and timestamps.

### 6.3 Parsing Module

Responsible for processing collected content.

It will:

- Extract relevant text.
- Identify useful fields.
- Normalise collected records.
- Remove duplicate records.
- Prepare information for analysis.

### 6.4 Intelligence Module

Responsible for analysing collected information.

It will:

- Extract technical indicators.
- Identify threat-related keywords.
- Categorise findings.
- Identify duplicate indicators.
- Correlate related threat information.
- Assign provisional review priorities.

### 6.5 Database Module

Responsible for storing:

- Sources.
- Collection jobs.
- Findings.
- Indicators.
- Evidence references.
- Analyst reviews.
- Reports.
- Audit records.

### 6.6 Reporting Module

Responsible for generating structured reports containing:

- Incident descriptions.
- Source URLs.
- Collection timestamps.
- Extracted indicators.
- Evidence references.
- Verification status.
- Analyst observations.

Reports must distinguish between verified information and unconfirmed claims.

---

# 7. Planned Project Folder Structure

```text
GhostCrawl/
│
├── frontend/
│   ├── index.html
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── app.js
│
├── backend/
│   ├── main.py
│   ├── requirements.txt
│   │
│   ├── api/
│   │   ├── health.py
│   │   ├── sources.py
│   │   ├── scans.py
│   │   ├── findings.py
│   │   └── reports.py
│   │
│   ├── collectors/
│   │   ├── base.py
│   │   ├── urlhaus.py
│   │   ├── threatfox.py
│   │   ├── rss_collector.py
│   │   └── public_page_collector.py
│   │
│   ├── parsers/
│   │   ├── html_parser.py
│   │   ├── feed_parser.py
│   │   └── normalizer.py
│   │
│   ├── intelligence/
│   │   ├── indicators.py
│   │   ├── keywords.py
│   │   ├── classifier.py
│   │   └── correlation.py
│   │
│   ├── database/
│   │   ├── connection.py
│   │   ├── models.py
│   │   └── repositories.py
│   │
│   ├── services/
│   │   ├── collection_service.py
│   │   ├── findings_service.py
│   │   └── reporting_service.py
│   │
│   └── tests/
│       ├── test_parsers.py
│       ├── test_indicators.py
│       └── test_api.py
│
├── data/
├── reports/
│
├── .env.example
├── .gitignore
├── README.md
└── LICENSE
```

This represents the planned architecture. Individual files will be added as development progresses.

# 8. Potential Intelligence Sources

GhostCrawl will prioritise legitimate and documented public intelligence sources.

| Source | Purpose |
|---|---|
| URLhaus | Malicious URL intelligence |
| ThreatFox | Indicators of compromise |
| VirusTotal | Domain, URL and file reputation intelligence |
| MISP | Threat intelligence sharing |
| CISA | Cybersecurity advisories |
| CERT Kenya | National cybersecurity information |

Additional publicly accessible cybersecurity research sources may be integrated where permitted.

# 9. Database Design

The initial database will use SQLite.

The following tables are proposed:

| Table | Purpose |
|---|---|
| users | Application users |
| sources | Configured intelligence sources |
| scans | Collection job records |
| findings | Collected threat-related findings |
| indicators | Extracted technical indicators |
| evidence | Evidence references and integrity information |
| reviews | Analyst verification and review history |
| reports | Generated investigation reports |
| audit_logs | Application activity history |

The database will preserve source provenance and collection timestamps.

Sensitive information should be minimised, protected, and retained only as justified by the project's lawful purpose.

# 10. Security and Responsible Use

GhostCrawl is designed for defensive cybersecurity research and authorised intelligence collection.

The platform should:

- Collect information only from sources it is authorised to access.
- Respect website terms, access restrictions and rate limits.
- Avoid unauthorised access to private accounts or communications.
- Avoid attempts to obtain private IP logs or restricted personal information.
- Preserve evidence provenance.
- Distinguish allegations from verified findings.
- Require human review before external reporting.
- Apply appropriate data protection and retention controls.

Publicly visible information is not automatically free of privacy and data-protection obligations.

The project should comply with applicable laws, including Kenya's Data Protection Act, 2019 where relevant.

# 11. Current Frontend Prototype

The initial GhostCrawl frontend contains:

- Blue terminal-inspired interface.
- Threat intelligence overview.
- Collection activity terminal.
- Recent findings.
- Severity indicators.
- Findings search and filtering.
- Monitored source registry.
- Terminal preview.
- Reports section.
- System settings.
- Responsive desktop and mobile layout.

The current frontend uses simulated information.

It does not yet connect to a Python backend, scrape websites, or retrieve live threat intelligence.

# 12. Development Roadmap

Development will proceed incrementally.

| Phase | Development objective |
|---|---|
| Phase 1 | Project setup and backend environment |
| Phase 2 | FastAPI application and health endpoint |
| Phase 3 | Connect frontend to backend |
| Phase 4 | Database setup and models |
| Phase 5 | First public-source collector |
| Phase 6 | Parsing and indicator extraction |
| Phase 7 | Threat classification and analysis |
| Phase 8 | Findings dashboard integration |
| Phase 9 | Scheduled collection |
| Phase 10 | Evidence management and reports |
| Phase 11 | Authentication and security controls |
| Phase 12 | Testing and deployment |

Each module should be implemented and tested independently before integration.

# 13. Installation and Local Development

GhostCrawl is intended to run locally during development.

### Requirements

- Python 3.10 or newer.
- Git.
- VS Code or another code editor.
- Linux, Windows or macOS.
- Internet access for approved public intelligence sources.

### Step 1: Clone the repository

```bash
git clone <YOUR_GHOSTCRAWL_REPOSITORY_URL>

cd GhostCrawl
```

Replace the placeholder with the actual repository URL.

### Step 2: Create a virtual environment

Linux / Ubuntu:

```bash
python3 -m venv .venv

source .venv/bin/activate
```

Windows:

```powershell
python -m venv .venv

.venv\Scripts\activate
```

### Step 3: Install dependencies

After creating `backend/requirements.txt`:

```bash
pip install -r backend/requirements.txt
```

Proposed initial dependencies:

```text
fastapi
uvicorn[standard]
pydantic
python-dotenv
sqlalchemy
alembic
httpx
requests
beautifulsoup4
scrapy
feedparser
apscheduler
pytest
```

Dependency versions should be tested and pinned before deployment.

### Step 4: Start the backend

Once `backend/main.py` has been implemented:

```bash
uvicorn backend.main:app --reload
```

Access the application:

```text
Dashboard:
http://127.0.0.1:8000/

API documentation:
http://127.0.0.1:8000/docs

Health endpoint:
http://127.0.0.1:8000/api/health
```

The dashboard URL will work after static frontend serving is configured. The API routes will work after their implementation.

### Step 5: Run tests

```bash
pytest
```

# 14. Configuration

GhostCrawl will use environment variables for application configuration.

Example `.env.example`:

```dotenv
APP_NAME=GhostCrawl

APP_ENV=development

APP_HOST=127.0.0.1

APP_PORT=8000

DATABASE_URL=sqlite:///./data/ghostcrawl.db

# Add credentials only for services you are authorised to use.
# THREAT_INTEL_API_KEY=
```

Never upload real API keys, passwords, or tokens to GitHub.

The actual `.env` file should be excluded through `.gitignore`.

# 15. Future Improvements

Potential future features include:

- More public threat intelligence integrations.
- Advanced indicator correlation.
- Automated threat trend analysis.
- Configurable collection schedules.
- Email notifications for verified high-priority findings.
- User accounts and role-based access.
- Multi-user analyst workspaces.
- Exportable PDF investigation reports.
- Historical threat intelligence analysis.
- Secure deployment for authorised security teams.

# 16. Disclaimer

GhostCrawl is intended for defensive cybersecurity research, threat intelligence monitoring, and authorised analysis of publicly accessible information.

Users are responsible for ensuring that their collection methods, data processing, storage, and reporting comply with applicable laws, privacy requirements, and source terms.

Automated findings are investigative leads, not proof of criminal activity.

GhostCrawl must not be used for harassment, doxxing, unauthorised access, credential theft, or attempts to expose private individuals.

---

**GhostCrawl**

*Discover. Analyse. Monitor. Protect.*