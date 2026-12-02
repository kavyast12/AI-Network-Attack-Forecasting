# Phase 8.2.5 â€” DEF-05: Read-Only Documentation Synchronization Investigation Report

**Date:** 2026-11-25
**Investigation Target:** DEF-05 from [`docs/PHASE_8_1_FINAL_AUDIT_REPORT.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_8_1_FINAL_AUDIT_REPORT.md#L351)
**Status:** Read-Only Investigation Complete (No code or documentation modified)

---

## 1. Executive Summary

This investigation conducted a line-by-line audit comparing the project's existing documentation files ([`README.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/README.md) and [`docs/API_DOCUMENTATION.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/API_DOCUMENTATION.md)) against the actual codebase implementation across configuration, REST endpoints, database resilience, model specifications, and the post-DEF-04 filesystem structure.

### High-Level Audit Findings:
1. **`README.md` is frozen in Phase 1 scaffolding:** The root README lists removed Phase 1 scaffold files (`loader.py`, `preprocessor.py`, `build_features.py`), omits active modules (`src/forecasting/`, `src/app/alert_service.py`, `src/data/detection_preprocessor.py`, etc.), lists all development roadmap phases beyond Phase 1 as incomplete, omits test execution commands (`node --test`, `discover tests`), fails to document `SECRET_KEY` requirements, and contains no operational disclaimers.
2. **`docs/API_DOCUMENTATION.md` omits 10 REST endpoints:** While Sections 1â€“6 document the detection and forecasting endpoints accurately, the entire History subsystem (7 endpoints) and Alerts subsystem (5 endpoints) introduced in Phase 7 are **100% missing** from the API documentation.
3. **Missing Production Security Guidance:** Neither document mentions the Phase 8.2.1 `SECRET_KEY` enforcement, where running in production without an environment variable raises a fatal `ConfigurationError`.
4. **Missing Concurrency & Resilience Architecture:** Neither document records the SQLite WAL mode, 5000 ms busy timeout, or database triggers established in Phase 8.2.2 and 8.2.3.

---

## 2. Documentation Files Inspected

1. [`README.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/README.md) (120 lines): Root project overview, technology stack, directory tree, setup guide, and development roadmap.
2. [`docs/API_DOCUMENTATION.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/API_DOCUMENTATION.md) (454 lines): Backend REST API reference covering `/api/health`, `/api/detect`, `/api/forecast`, and `/api/forecast/upload`.
3. [`docs/PHASE_8_1_FINAL_AUDIT_REPORT.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_8_1_FINAL_AUDIT_REPORT.md) (lines 351, 373â€“378): Prioritized audit recommendations for DEF-05.
4. [`docs/PHASE_8_2_4_DEF04_CLEANUP_REPORT.md`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_8_2_4_DEF04_CLEANUP_REPORT.md): Baseline record of removed Phase 1 scaffold files.

---

## 3. Verified Implementation Sources

The documentation was compared directly against the following verified source implementations:

- **Application Factory & Error Handlers:** [`src/app/__init__.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/__init__.py)
- **REST Endpoints & Views:** [`src/app/routes.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/routes.py)
- **Security & Configuration:** [`src/config.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/config.py)
- **Database Schema, WAL Mode & Cascades:** [`src/database/db.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/database/db.py)
- **Alert Service:** [`src/app/alert_service.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/alert_service.py)
- **Detection & Forecasting Services:** [`src/app/services.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/services.py)
- **Data Preprocessing & Window Aggregation:** [`src/data/detection_preprocessor.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/data/detection_preprocessor.py), [`src/data/forecasting_aggregator.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/data/forecasting_aggregator.py)
- **Frontend Architecture:** [`frontend/templates/`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/) and [`frontend/static/js/`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/)
- **Automated Test Runners:** `python -m unittest discover tests` (221 tests) and `node --test tests/*.test.js` (131 tests)

---

## 4. Discrepancy Table

| Documentation File | Section | Current Documentation | Actual Implementation | Required Correction | Priority |
| :--- | :--- | :--- | :--- | :--- | :---: |
| `README.md` | Setup & Execution Guide | Documents simple `python run.py` without environment variables. | Phase 8.2.1 enforces that `ProductionConfig` (`FLASK_ENV=production`) requires `SECRET_KEY` in `os.environ`; missing or insecure fallback keys raise fatal `ConfigurationError`. `DevelopmentConfig` permits local execution with dev defaults. | Document `SECRET_KEY` requirements, development vs. production modes, and safe production deployment practices. | **Critical** |
| `docs/API_DOCUMENTATION.md` | Section 2 (Server Startup) | Startup instructions omit secret key configuration and production mode requirements. | `src/config.py` raises `ConfigurationError` in production if `SECRET_KEY` is unset or insecure. | Add security and environment configuration instructions (including `SECRET_KEY` setup). | **Critical** |
| `docs/API_DOCUMENTATION.md` | New Section Needed | **Entirely missing:** No documentation for History API endpoints. | `src/app/routes.py` implements 7 History endpoints: `GET /api/history/summary`, `GET /api/history/detection`, `GET /api/history/detection/<id>`, `DELETE /api/history/detection/<id>`, `GET /api/history/forecasting`, `GET /api/history/forecasting/<id>`, `DELETE /api/history/forecasting/<id>`. | Add full specification for all 7 History endpoints, query params (`page`, `limit`, `search`, `status`), cascading deletions, and JSON schemas. | **High** |
| `docs/API_DOCUMENTATION.md` | New Section Needed | **Entirely missing:** No documentation for Alerts API endpoints. | `src/app/routes.py` implements 5 Alert endpoints: `GET /api/alerts`, `GET /api/alerts/unread-count`, `PATCH /api/alerts/<id>/read`, `POST /api/alerts/mark-all-read`, `DELETE /api/alerts/<id>`. | Add full specification for all 5 Alert endpoints, query filters (`page`, `limit`, `status`, `severity`, `subsystem`), payload formats, and status codes. | **High** |
| `docs/API_DOCUMENTATION.md` | Sections 4 & 5 | Does not document the `save_history` opt-in flag for `POST /api/detect` and `POST /api/forecast`. | Both endpoints validate optional `save_history` (query param or JSON body); when `true`, saves master/detail audit sessions and evaluates alerts. Defaults to `false` (ephemeral). | Document `save_history` parameter, type validation, and database audit persistence behavior. | **High** |
| `docs/API_DOCUMENTATION.md` | Section 3 | Documents only `GET /api/health`. | `src/app/routes.py` implements `GET /api/status` (legacy status) and `GET /api/metrics` (dashboard Chart.js stats). | Add endpoint documentation for `GET /api/status` and `GET /api/metrics`. | **High** |
| `README.md` | Project Structure | Lists removed files (`loader.py`, `preprocessor.py`, `build_features.py`); omits `src/forecasting/`, `src/app/alert_service.py`, `src/data/detection_preprocessor.py`, `src/data/forecasting_aggregator.py`, `src/data/forecasting_preprocessor.py`, 4 templates, 4 JS files, and 16 test files. | Actual filesystem reflects Phase 7/8 modular architecture with clean separation of detection, forecasting, history, and alerts. | Replace outdated directory tree with exact, verified filesystem structure reflecting post-DEF-04 state. | **High** |
| `README.md` | Technology Stack | Lists `XGBoost` as active production ML technology. | XGBoost was benchmarked in Phase 3/4 research, but frozen Random Forest models are the sole active production inference engines. | Clarify that Random Forest is the deployed model architecture, with XGBoost benchmarked during model selection. | **Medium** |
| `README.md` | Development Roadmap | Only Phase 1 is marked completed; Phases 2â€“6 marked pending; Phases 7 & 8 not listed. | Project is in Phase 8 (Audit & Hardening); Phases 1 through 7.5.4 are 100% completed and verified. | Update roadmap checkboxes to reflect completed status through Phase 8.2. | **Medium** |
| `README.md` | Testing Guide | Only mentions `Unittest, Pytest` in tech stack; provides no execution commands. | Project contains 221 Python tests (`python -m unittest discover tests`) and 131 Node.js frontend tests (`node --test tests/*.test.js`). | Add explicit test execution instructions for both test suites. | **Medium** |
| `docs/API_DOCUMENTATION.md` | Section 5 (Forecasting) | Response examples display only `attack_probability`. | Actual responses provide both `model_decision_score` (uncalibrated tree-vote score) and `attack_probability` (legacy alias), prioritizing `model_decision_score` for scientific candor. | Update response JSON schemas and descriptions to feature `model_decision_score`. | **Medium** |
| `README.md` | Operational Disclaimers | **Entirely missing:** Contains zero statements regarding system boundaries or operational limitations. | Project has strict boundaries: no live packet capture/PCAP sniffing, no payload storage, tabular CSV input only, no zero-day detection, uncalibrated tree-vote scores, and experimental lookahead recall (57.35%). | Add comprehensive Operational Constraints & Disclaimers section matching `API_DOCUMENTATION.md`. | **Medium** |
| `docs/API_DOCUMENTATION.md` | Section 6 (Upload Endpoint) | Upload size limit correctly stated as 128 MiB (`134,217,728` bytes). | Matches implementation, but does not document that `session_id` and audit persistence trigger alert evaluation. | Clarify upload persistence, generated session ID format (`fc_<stem>_<uuid>`), and alert creation. | **Low** |
| `README.md` | Web Navigation Routes | Documents only `/`, `/predict`, `/history`. | Application defines `/`, `/predict` (forecasting), `/detection`, `/history`, `/alerts`, `/about`. | List all 6 user-facing web dashboard routes. | **Low** |

---

## 5. Post-DEF-04 Verified Directory Structure

The following tree represents the exact, verified filesystem structure of the active application following the DEF-04 cleanup:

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

## 6. Recommended Corrections in Priority Order

### Priority 1: Critical Security & Configuration Updates
1. **Document `SECRET_KEY` Environment Variable Requirement:**
   - Update `README.md` and `docs/API_DOCUMENTATION.md` to explain how `Config` resolves `SECRET_KEY`.
   - Provide explicit instructions: in production, set `SECRET_KEY` in environment (`export SECRET_KEY="..."` or `$env:SECRET_KEY="..."`).
   - Clarify that local development defaults to `DevelopmentConfig` with safe non-production fallback.

### Priority 2: High API Completeness Updates
2. **Add History Subsystem Specification to `docs/API_DOCUMENTATION.md`:**
   - Document `GET /api/history/summary`.
   - Document `GET /api/history/detection` and `GET /api/history/forecasting` with query parameters (`page`, `limit`, `search`, `status`).
   - Document `GET /api/history/detection/<id>` and `GET /api/history/forecasting/<id>`.
   - Document `DELETE /api/history/detection/<id>` and `DELETE /api/history/forecasting/<id>` including automatic trigger-backed cascade deletion of associated alerts.
3. **Add Alerts Subsystem Specification to `docs/API_DOCUMENTATION.md`:**
   - Document `GET /api/alerts` with filtering by `status`, `severity`, and `subsystem`.
   - Document `GET /api/alerts/unread-count`.
   - Document `PATCH /api/alerts/<id>/read`, `POST /api/alerts/mark-all-read`, and `DELETE /api/alerts/<id>`.
4. **Document `save_history` Parameter:**
   - Document `save_history` in `POST /api/detect` and `POST /api/forecast`.
5. **Update Directory Structure in `README.md`:**
   - Replace Phase 1 skeleton tree with the verified post-DEF-04 tree.

### Priority 3: Medium Architecture, Testing & Disclaimer Updates
6. **Update Development Roadmap in `README.md`:**
   - Mark Phases 1 through 7 completed, and Phase 8 in progress.
7. **Document Automated Testing Commands in `README.md`:**
   - Document Python test suite command: `python -m unittest discover tests` (221 tests).
   - Document JavaScript test suite command: `node --test tests/*.test.js` (131 tests, Node.js 18+).
8. **Clarify Machine Learning Model Architecture:**
   - Clarify that Random Forest is the single frozen production model (70 features for detection, 29 features for forecasting with $\theta = 0.12$). Remove implications that XGBoost is active in production inference.
9. **Synchronize Scientific Candor & Uncalibrated Scores:**
   - Ensure forecasting documentation explains `model_decision_score` as empirical tree-vote fraction $\frac{1}{B}\sum I(T_b(x)=1)$.
10. **Add Operational Constraints & Disclaimers to `README.md`:**
    - Document that system processes tabular statistical CSVs; does not perform live packet capture; stores no raw payloads; does not detect zero-day attacks; and provides experimental forecasting alerts as decision support only.

---

## 7. Exact Documentation Sections Requiring Modification

| Target Document | Target Section | Description of Required Modification |
| :--- | :--- | :--- |
| `README.md` | Tech Stack (lines 7â€“15) | Clarify Random Forest deployment; add Node.js test runner mention. |
| `README.md` | Project Structure (lines 18â€“84) | Replace Phase 1 tree with verified post-DEF-04 directory tree. |
| `README.md` | Setup & Execution Guide (lines 88â€“110) | Add `SECRET_KEY` instructions, production vs development modes, and testing commands (`python -m unittest discover tests`, `node --test tests/*.test.js`). |
| `README.md` | Development Roadmap (lines 112â€“120) | Update phase status to reflect completion through Phase 8.2. |
| `README.md` | New Section: Web Interfaces & Views | List all 6 dashboard views (`/`, `/predict`, `/detection`, `/history`, `/alerts`, `/about`). |
| `README.md` | New Section: Operational Limitations & Disclaimers | Add full disclaimers on tabular input, no live capture, no payload retention, and experimental forecasting. |
| `docs/API_DOCUMENTATION.md` | Section 2: Installation & Server Startup | Add `SECRET_KEY` security configuration documentation. |
| `docs/API_DOCUMENTATION.md` | Section 3: Health & Readiness Endpoint | Add `GET /api/status` and `GET /api/metrics`. |
| `docs/API_DOCUMENTATION.md` | Section 4: Flow Detection Endpoint | Document `save_history` opt-in, session ID generation, and alert persistence. |
| `docs/API_DOCUMENTATION.md` | Section 5: Attack Forecasting Endpoint | Document `save_history` opt-in, `model_decision_score` field, and threshold semantics. |
| `docs/API_DOCUMENTATION.md` | Section 6: CSV Upload Endpoint | Document generated `session_id` format and alert generation. |
| `docs/API_DOCUMENTATION.md` | New Section: History Subsystem Endpoints | Add complete specification for all 7 History endpoints. |
| `docs/API_DOCUMENTATION.md` | New Section: Alerts Subsystem Endpoints | Add complete specification for all 5 Alerts endpoints. |

---

## 8. Information That Could Not Be Verified

- **Production Multi-Node WSGI Deployments:** Application configuration supports WSGI servers (e.g. Gunicorn, Waitress), but performance and concurrency under multi-node distributed clusters were not evaluated, as SQLite is an embedded single-node database.
- **Full Retraining Pipelines:** While inference pipelines and evaluation metrics are thoroughly tested, full dataset retraining scripts on the entire 50+ GB raw CICIDS2017 corpus were not executed, in accordance with the mandate to preserve frozen model weights.
