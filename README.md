# AI-Based Network Attack Forecasting from Network Traffic Data

An intelligent cybersecurity system designed to detect, classify, and forecast network intrusions from statistical network flow data using decoupled machine learning engines:

- **Flow Attack Detection:** A 70-feature multi-class classifier evaluating retrospective flow records across 15 network traffic categories (Benign + 14 attack signatures from the CICIDS2017 benchmark).
- **Attack Forecasting:** A 29-feature temporal lookahead classifier evaluating consecutive 60-second aggregated windows to forecast impending attack activity in the next chronological window ($W_{t+1}$) using a frozen decision threshold $\theta = 0.12$.

---

## ðŸ› ï¸ Technology Stack

- **Backend & API:** Python 3.10+, Flask
- **Machine Learning:** Scikit-learn (Random Forest Classifier deployed for both Detection and Forecasting; XGBoost benchmarked during model selection), Joblib
- **Data Engineering:** Pandas, NumPy, PyArrow (Parquet)
- **Database:** SQLite3 (Write-Ahead Logging [WAL] mode, 5000 ms busy timeout, `PRAGMA foreign_keys = ON`, trigger-backed cascades)
- **Frontend & Visualization:** HTML5, CSS3, JavaScript (ES6+), Chart.js
- **Automated Testing:** Python Unittest (221 tests), Node.js Built-in Test Runner (131 tests, Node.js 18+)

---

## ðŸ“‚ Project Structure & Component Descriptions

```text
AI_Network_Attack_Forecasting/
â”œâ”€â”€ data/                               # Dataset storage and processed artifacts
â”‚   â”œâ”€â”€ processed/                      # Partitioned training/testing parquet datasets
â”‚   â”‚   â”œâ”€â”€ detection/                  # Class distribution & metadata
â”‚   â”‚   â””â”€â”€ forecasting/                # Temporal window datasets & lag audits
â”‚   â”œâ”€â”€ raw/                            # Ingestion folder for raw traffic data
â”‚   â”œâ”€â”€ test_samples/                   # Isolated test CSV samples (e.g. forecasting_ddos_test.csv)
â”‚   â””â”€â”€ README.md                       # Data acquisition instructions and column manifests
â”‚
â”œâ”€â”€ docs/                               # Engineering documentation, phase audits, and reports
â”‚   â”œâ”€â”€ API_DOCUMENTATION.md            # Backend REST API specification
â”‚   â”œâ”€â”€ PHASE_8_1_FINAL_AUDIT_REPORT.md # Comprehensive architecture and security audit
â”‚   â”œâ”€â”€ PHASE_8_2_4_DEF04_CLEANUP_REPORT.md # DEF-04 scaffold cleanup report
â”‚   â”œâ”€â”€ PHASE_8_2_5_DEF05_READ_ONLY_INVESTIGATION.md # DEF-05 documentation audit report
â”‚   â””â”€â”€ ...                             # Phase 6, 7, and 8 verification reports
â”‚
â”œâ”€â”€ frontend/                           # Client-side presentation layer
â”‚   â”œâ”€â”€ static/                         # Assets directly served by Flask
â”‚   â”‚   â”œâ”€â”€ css/
â”‚   â”‚   â”‚   â””â”€â”€ style.css               # Cyber-defense dashboard stylesheet
â”‚   â”‚   â”œâ”€â”€ js/
â”‚   â”‚   â”‚   â”œâ”€â”€ alerts.js               # Alerts triage, filtering, read/unread, and deletion
â”‚   â”‚   â”‚   â”œâ”€â”€ dashboard.js            # Live dashboard Chart.js metrics and KPI polling
â”‚   â”‚   â”‚   â”œâ”€â”€ detection.js            # Flow detection manual input and CSV inspection
â”‚   â”‚   â”‚   â”œâ”€â”€ forecasting.js          # 60s temporal window forecasting and 128 MiB upload
â”‚   â”‚   â”‚   â”œâ”€â”€ history.js              # Audit history pagination, timeline, and detail modal
â”‚   â”‚   â”‚   â””â”€â”€ main.js                 # Global utilities, theme toggles, and modal handlers
â”‚   â”‚   â””â”€â”€ images/                     # Visual assets and branding
â”‚   â””â”€â”€ templates/                      # Jinja2 HTML templates
â”‚       â”œâ”€â”€ about.html                  # Project architecture, dataset details, and disclaimers
â”‚       â”œâ”€â”€ alerts.html                 # Security alerts and incident notifications view
â”‚       â”œâ”€â”€ base.html                   # Master layout with navigation header and footer
â”‚       â”œâ”€â”€ detection.html              # 70-feature flow attack detection view
â”‚       â”œâ”€â”€ history.html                # Historic attack and forecasting audit log view
â”‚       â”œâ”€â”€ index.html                  # Main operational security overview dashboard
â”‚       â””â”€â”€ predict.html                # 29-feature temporal lookahead forecasting view
â”‚
â”œâ”€â”€ models/                             # ML Model serialization directory
â”‚   â”œâ”€â”€ saved_models/                   # Exported model weights and pipeline artifacts (.joblib)
â”‚   â”‚   â”œâ”€â”€ detection/                  # 70-feature Random Forest, Imputer, LabelEncoder
â”‚   â”‚   â””â”€â”€ forecasting/                # 29-feature Random Forest, Scaler, Metadata
â”‚   â””â”€â”€ README.md                       # Model documentation, benchmark metrics, and versioning
â”‚
â”œâ”€â”€ src/                                # Core backend Python package
â”‚   â”œâ”€â”€ __init__.py                     # Package root
â”‚   â”œâ”€â”€ config.py                       # Configuration classes (Production, Development, Testing)
â”‚   â”‚
â”‚   â”œâ”€â”€ app/                            # Flask web application layer
â”‚   â”‚   â”œâ”€â”€ __init__.py                 # Application factory (create_app) and error handlers
â”‚   â”‚   â”œâ”€â”€ alert_service.py            # Alert evaluation, deduplication, and severity heuristics
â”‚   â”‚   â”œâ”€â”€ routes.py                   # HTTP routing for web views and REST API endpoints
â”‚   â”‚   â””â”€â”€ services.py                 # Service singletons (DetectionService, ForecastingService)
â”‚   â”‚
â”‚   â”œâ”€â”€ data/                           # Active data processing pipelines
â”‚   â”‚   â”œâ”€â”€ __init__.py                 # Exports ForecastingAggregator
â”‚   â”‚   â”œâ”€â”€ detection_preprocessor.py   # 70-feature flow cleaning, imputation, and encoding
â”‚   â”‚   â”œâ”€â”€ forecasting_aggregator.py   # 60-second window aggregation and temporal feature engineering
â”‚   â”‚   â”œâ”€â”€ forecasting_preprocessor.py # Training-time sequence dataset builder
â”‚   â”‚   â””â”€â”€ inspect_dataset.py          # Dataset inspection and diagnostic utility
â”‚   â”‚
â”‚   â”œâ”€â”€ database/                       # Database persistence layer
â”‚   â”‚   â”œâ”€â”€ __init__.py
â”‚   â”‚   â”œâ”€â”€ db.py                       # SQLite connection helpers, WAL mode, triggers, repositories
â”‚   â”‚   â””â”€â”€ network_forecasting.db      # Persistent SQLite application database
â”‚   â”‚
â”‚   â”œâ”€â”€ features/                       # Feature namespace
â”‚   â”‚   â””â”€â”€ __init__.py                 # Preserved package namespace
â”‚   â”‚
â”‚   â”œâ”€â”€ forecasting/                    # Dedicated forecasting package
â”‚   â”‚   â”œâ”€â”€ __init__.py
â”‚   â”‚   â”œâ”€â”€ evaluate.py                 # Temporal forecasting metrics evaluation
â”‚   â”‚   â”œâ”€â”€ predict.py                  # ForecastingPredictor inference engine
â”‚   â”‚   â””â”€â”€ train.py                    # Temporal model training routines
â”‚   â”‚
â”‚   â””â”€â”€ models/                         # Detection model package
â”‚       â”œâ”€â”€ __init__.py
â”‚       â”œâ”€â”€ evaluate.py                 # Multi-class detection metrics evaluation
â”‚       â”œâ”€â”€ predict.py                  # DetectionPredictor inference engine
â”‚       â””â”€â”€ train.py                    # Multi-class Random Forest training routines
â”‚
â”œâ”€â”€ tests/                              # Automated test suites
â”‚   â”œâ”€â”€ fixtures/                       # Test data fixtures
â”‚   â”‚   â”œâ”€â”€ README.md
â”‚   â”‚   â””â”€â”€ synthetic_sample_cicids.csv # Synthetic CICIDS2017 validation flow
â”‚   â”œâ”€â”€ check_all_hashes.py             # Hash verification helper
â”‚   â”œâ”€â”€ test_alerts_integration_verification.py # Alerts API-to-database integration tests
â”‚   â”œâ”€â”€ test_alerts_system.py           # Alerts unit, deduplication, and API tests
â”‚   â”œâ”€â”€ test_alerts_ui.test.js          # Alerts frontend unit tests
â”‚   â”œâ”€â”€ test_alerts_ui_edge_cases.test.js # Alerts frontend edge-case tests
â”‚   â”œâ”€â”€ test_alert_cascade_triggers.py  # SQLite AFTER DELETE trigger cascade tests
â”‚   â”œâ”€â”€ test_dashboard_js.test.js       # Dashboard visualization tests
â”‚   â”œâ”€â”€ test_data.py                    # Data placeholder tests
â”‚   â”œâ”€â”€ test_database.py                # Database foundation and repository tests
â”‚   â”œâ”€â”€ test_database_resilience.py     # SQLite busy timeout, WAL mode, and concurrency tests
â”‚   â”œâ”€â”€ test_detection_preprocessor.py  # Flow preprocessing tests
â”‚   â”œâ”€â”€ test_detection_ui.test.js       # Detection frontend unit tests
â”‚   â”œâ”€â”€ test_forecasting_aggregator.py  # 60-second aggregation and CSV parsing tests
â”‚   â”œâ”€â”€ test_forecasting_models.py      # Forecasting model unit tests
â”‚   â”œâ”€â”€ test_forecasting_pipeline.py    # Forecasting training pipeline tests
â”‚   â”œâ”€â”€ test_forecasting_ui.test.js     # Forecasting frontend unit tests
â”‚   â”œâ”€â”€ test_history_api.py             # History REST API and cascading deletion tests
â”‚   â”œâ”€â”€ test_history_ui.test.js         # History frontend unit tests
â”‚   â”œâ”€â”€ test_inspect_dataset.py         # Dataset inspection tests
â”‚   â”œâ”€â”€ test_models.py                  # Detection model inference tests
â”‚   â”œâ”€â”€ test_routes.py                  # Flask routes and web view tests
â”‚   â”œâ”€â”€ test_secret_key_config.py       # SECRET_KEY security and environment tests
â”‚   â”œâ”€â”€ verify_frozen_hashes.py         # Authoritative 20-artifact SHA-256 verifier
â”‚   â””â”€â”€ __init__.py
â”‚
â”œâ”€â”€ .gitignore                          # Excludes venv, datasets, caches, sidecars
â”œâ”€â”€ requirements.txt                    # Project Python dependencies
â”œâ”€â”€ run.py                              # Server entry point
â””â”€â”€ README.md                           # Project documentation
```

---

## ðŸŒ Web Dashboard Navigation Routes

The web interface provides six dedicated cybersecurity operations views:

1. **Overview Dashboard (`GET /`):** Operational KPI cards, aggregated threat detection doughnut chart, forecasting activity timeline, and system health status.
2. **Attack Detection (`GET /detection`):** Interactive flow inspector allowing manual entry of 70 flow metrics or batch processing with retrospective 15-class classification.
3. **Attack Forecasting (`GET /predict`):** 1-minute lookahead temporal forecasting form (29 lag/delta features) and 128 MiB CSV batch file upload with automatic 60-second window aggregation.
4. **Audit History (`GET /history`):** Searchable, paginated audit logs for detection sessions and forecasting runs, with detailed modal inspection and trigger-backed cascading deletion.
5. **Security Alerts (`GET /alerts`):** Security alert management console with multi-dimensional filtering by status (unread/read/unresolved), severity (critical/warning/info), and subsystem.
6. **About & Architecture (`GET /about`):** Detailed architectural overview, model threshold specifications ($\theta = 0.12$), and academic research disclaimers.

---

## ðŸš€ Setup & Execution Guide

### 1. Environment Setup

```bash
# Clone the repository and navigate to the project root
cd AI_Network_Attack_Forecasting

# Create a virtual environment
python -m venv venv

# Activate the virtual environment
# Windows (PowerShell):
venv\Scripts\Activate.ps1
# Windows (CMD):
venv\Scripts\activate.bat
# Linux / macOS:
source venv/bin/activate

# Install Python dependencies
pip install -r requirements.txt
```

### 2. Configuration & Secret Key Management

The application enforces environment-aware security settings via [`src/config.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/config.py):

- **Local Development Mode (Default):**
  When running locally with `DevelopmentConfig`, a safe development fallback secret is used automatically. No environment variables are required.
- **Production Mode:**
  When deploying in production (`FLASK_ENV=production` or `ENV_NAME=production`), a secure, unique `SECRET_KEY` **must** be provided in the environment. Startup will fail with a fatal `ConfigurationError` if the secret key is missing, empty, or set to an insecure development placeholder.

```bash
# Production environment configuration example
# Linux / macOS:
export FLASK_ENV=production
export SECRET_KEY="your-strong-cryptographically-random-secret-key"

# Windows (PowerShell):
$env:FLASK_ENV="production"
$env:SECRET_KEY="your-strong-cryptographically-random-secret-key"
```

### 3. Run Application Server

```bash
python run.py
```

Upon boot, the server:
1. Connects to SQLite and enforces `PRAGMA busy_timeout = 5000;`, `PRAGMA foreign_keys = ON;`, and Write-Ahead Logging (`WAL`).
2. Idempotently installs cascading alert deletion triggers (`trg_cascade_delete_detection_alerts`, `trg_cascade_delete_forecasting_alerts`).
3. Loads the frozen 70-feature Detection model and 29-feature Forecasting model singletons into memory.
4. Binds the server to `http://127.0.0.1:5000`.

---

## ðŸ§ª Testing Guide

The system includes automated backend and frontend test suites covering unit logic, concurrency, database resilience, API contracts, XSS prevention, and frozen model hash integrity.

### 1. Complete Python Backend Test Suite (221 Tests)
```bash
python -m unittest discover tests
```
*Covers database resilience, WAL mode, cascading triggers, REST APIs, detection/forecasting inference, alert deduplication, and secret key resolution.*

### 2. Frontend JavaScript Unit Test Suite (131 Tests)
```bash
node --test tests/*.test.js
```
*Uses Node.js 18+ built-in test runner (zero external npm dependencies required). Covers alert filtering, DOM rendering, pagination math, XSS sanitization, and Chart.js dataset preparation.*

### 3. Frozen Model Artifact Hash Verification (20 Artifacts)
```bash
python tests/verify_frozen_hashes.py
```
*Verifies that all 20 canonical model weights, scalers, encoders, and parquet datasets match their frozen SHA-256 digests 100% byte-for-byte.*

---

## ðŸ—ºï¸ Development Roadmap

- [x] **Phase 1: Project Setup & Modular Architecture** (Completed)
- [x] **Phase 2: Dataset Acquisition & Data Preprocessing Pipeline** (Completed)
- [x] **Phase 3: Machine Learning Model Benchmarking (Random Forest vs. XGBoost)** (Completed)
- [x] **Phase 4: Temporal Window Aggregation & Attack Forecasting Pipeline ($\theta = 0.12$)** (Completed)
- [x] **Phase 5: SQLite Database Persistence & Concurrency Foundation** (Completed)
- [x] **Phase 6: Frozen Model Serialization, Hash Manifests & Upload Scaling (128 MiB)** (Completed)
- [x] **Phase 7: Full-Stack Web Dashboards, History Audit & Alert System (Phases 7.1 â€“ 7.5)** (Completed)
- [x] **Phase 8: Comprehensive Audit, Security Hardening & Documentation Synchronization** (Phases 8.1 â€“ 8.2 Completed)

---

## âš ï¸ Operational Constraints & Disclaimers

1. **Tabular Flow Input Only:** The system processes pre-extracted statistical network flow records (CICIDS2017 tabular format). It **does not perform live promiscuous packet capture, raw PCAP sniffing, or socket-level interception**.
2. **Privacy Guarantee:** The database stores zero raw network payloads, MAC addresses, or raw packet contents. Source and destination IP addresses are utilized strictly for entropy metrics and are not retained in model features.
3. **Supervised Classification Scope:** Models are trained on known historical traffic signatures. They **do not guarantee zero-day attack detection or protection against unseen protocols**.
4. **Uncalibrated Model Decision Scores:** Forecasting outputs represent empirical Random Forest tree-vote fractions ($\frac{1}{B} \sum_{b=1}^B I(T_b(x) = 1)$), not Bayesian posterior probabilities calibrated by Platt scaling or isotonic regression.
5. **Academic Research Demonstration:** This software is an experimental prototype evaluated on benchmark datasets (achieving 57.35% test recall at $\theta = 0.12$). It is **not designed or certified as an automated security appliance** and must not be connected directly to automated firewall drop rules without human operator triage.
