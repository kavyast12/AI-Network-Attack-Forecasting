# Diagram 1: Overall System Architecture

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Document:** `docs/diagrams/01_system_architecture.md`  
**Phase:** 8.4.2 — Academic Architecture and Workflow Diagrams  

---

## 1. System Architecture Diagram

```mermaid
flowchart TD
    %% Presentation Tier
    subgraph Client["1. Client / Browser Tier (Presentation)"]
        User(["Security Analyst / Administrator"])
        subgraph Views["Single-Page Application & Multi-View Interface"]
            V_Dash["Overview Dashboard\n(GET /)"]
            V_Det["Attack Detection View\n(GET /detection)"]
            V_Fore["Attack Forecasting View\n(GET /predict)"]
            V_Hist["Audit History View\n(GET /history)"]
            V_Alert["Security Alerts Console\n(GET /alerts)"]
            V_About["Architecture & About View\n(GET /about)"]
        end
        UI_Assets["HTML5 / CSS3 Dark Theme / Vanilla ES6 JavaScript\nChart.js v4.4 Telemetry Visualizations"]
    end

    %% Web Application & API Gateway Tier
    subgraph WebTier["2. Application & API Routing Tier (Flask v3.1)"]
        AppFactory["Application Factory Pattern\ncreate_app() in src/app/__init__.py"]
        Config["Security & Configuration Layer\nConfigMeta (Production ConfigurationError)"]
        ErrHandlers["Centralized Error Interceptors\n(400, 404, 405, 413, 500, 503 JSON envelopes)"]
        
        subgraph Blueprints["Modular Route Handlers"]
            BP_Main["main_bp (HTML Template Engine)\n6 Web Navigation Routes"]
            BP_API["api_bp (RESTful JSON API Engine)\n18 Validated HTTP Endpoints (/api/*)"]
        end
    end

    %% Service Tier
    subgraph ServiceTier["3. Business Logic & Service Tier"]
        SVC_Det["DetectionService Singleton\n(In-Memory Cache, Thread-Safe Ingestion)"]
        SVC_Fore["ForecastingService Singleton\n(Vector Validation, Threshold Application)"]
        SVC_Agg["ForecastingAggregator\n(60s Window Parser, 13 Base Cols -> 29 Features)"]
        SVC_Alert["AlertService\n(Burst Heuristics, Sustained Episode Consolidation)"]
    end

    %% Machine Learning & Preprocessing Tier
    subgraph MLTier["4. Machine Learning & Preprocessing Tier (Scikit-Learn v1.9)"]
        subgraph Preproc["Preprocessing Transformers"]
            IMP_Det["Detection Median Imputer\n(detection_imputer.pkl)"]
            ENC_Det["Detection Label Encoder\n(15 Classes, detection_label_encoder.pkl)"]
            SCAL_Fore["Forecasting Scaler & Imputer\n(forecasting_imputer.pkl)"]
        end
        
        subgraph Models["Frozen Model Estimators"]
            MDL_Det["Attack Detection Classifier\nRandom Forest (100 Trees, 70 Features, max_depth=25)\nModels: models/detection_rf_model.pkl"]
            MDL_Fore["Attack Forecasting Classifier\nBalanced Random Forest (100 Trees, 29 Features)\nFrozen Decision Boundary: θ = 0.12\nModels: models/forecasting_rf_model.pkl"]
        end
    end

    %% Persistence Tier
    subgraph DataTier["5. Resilient Persistence Tier (Embedded SQLite v3.50)"]
        DB_Engine[("SQLite Database File\ndata/network_forecasting.db")]
        DB_Pragma["Concurrency & Resilience Pragmas:\nPRAGMA journal_mode = WAL;\nPRAGMA busy_timeout = 5000;\nPRAGMA foreign_keys = ON;"]
        
        subgraph Tables["Relational Schema & Cascade Triggers"]
            T_DetHist["detection_history (Master Sessions)"]
            T_DetThreat["detection_threat_records (Child Threats)\nON DELETE CASCADE"]
            T_ForeHist["forecasting_history (Master Sessions)"]
            T_ForeWin["forecasting_window_records (Child Windows)\nON DELETE CASCADE"]
            T_Alerts["system_alerts (Centralized Threat Alerts)"]
            
            TRG_Det["Trigger: trg_cascade_delete_detection_alerts\n(AFTER DELETE ON detection_history)"]
            TRG_Fore["Trigger: trg_cascade_delete_forecasting_alerts\n(AFTER DELETE ON forecasting_history)"]
        end
    end

    %% Reporting Tier
    subgraph ReportsTier["6. Static Evaluation & Audit Reports"]
        REP_Det["reports/detection_evaluation_report.json\n(99.79% Acc, 0.8886 Macro-F1, 504k Test Samples)"]
        REP_Fore["reports/forecasting_evaluation_report.json\n(57.35% Recall, 52.16% Prec, 475 Friday Windows)"]
        REP_Meta["models/model_metadata.json\n(Training Timestamps, Hashes, Hyperparameters)"]
    end

    %% Connections and Data Flow
    User <-->|Browser Interaction| Views
    Views --- UI_Assets
    Views <-->|HTTP GET / POST / PATCH / DELETE| WebTier
    
    AppFactory --> Blueprints
    Config --> AppFactory
    ErrHandlers --> Blueprints
    
    BP_Main -->|Jinja2 SSR| Views
    BP_API <-->|JSON Serialization| ServiceTier
    
    SVC_Det <--> IMP_Det & ENC_Det
    SVC_Det <--> MDL_Det
    SVC_Fore <--> SCAL_Fore
    SVC_Fore <--> MDL_Fore
    SVC_Fore <--> SVC_Agg
    
    SVC_Det -.->|Dispatches Detected Threats| SVC_Alert
    SVC_Fore -.->|Dispatches Positive Windows| SVC_Alert
    
    SVC_Det -->|Persists Sessions & Threats| T_DetHist
    SVC_Fore -->|Persists Windows & Runs| T_ForeHist
    SVC_Alert -->|Persists Deduplicated Alerts| T_Alerts
    
    T_DetHist --> T_DetThreat
    T_ForeHist --> T_ForeWin
    T_DetHist -.->|Fires on Deletion| TRG_Det
    T_ForeHist -.->|Fires on Deletion| TRG_Fore
    TRG_Det -->|Cascades Delete| T_Alerts
    TRG_Fore -->|Cascades Delete| T_Alerts
    
    DB_Pragma --- DB_Engine
    Tables --- DB_Engine
    
    MLTier -.->|Evaluated Offline to Produce| ReportsTier
```

---

## 2. High-Level Architectural Description

The system follows an enterprise-grade **multi-tier, decoupled architecture** separating presentation, routing, application business logic, machine learning pipelines, and relational persistence.

### Tier 1: Client / Presentation Tier
- Security analysts interact through standard modern browsers (Chrome, Edge, Firefox).
- Built with responsive HTML5, dark-themed cybersecurity CSS, and modular ES6 JavaScript.
- Dynamic visualizations (traffic distributions, forecasting timelines, and live gauges) are rendered client-side using **Chart.js v4.4**.
- Employs client-side data sanitization (`escapeHTML`) on all dynamic responses to prevent Cross-Site Scripting (XSS).

### Tier 2: Application & API Routing Tier (Flask)
- Constructed using the Flask **Application Factory pattern** (`create_app()`) located in [`src/app/__init__.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/__init__.py).
- Route handling is cleanly split across two blueprints:
  - `main_bp`: Handles server-side rendering for the **6 web views** (`/`, `/detection`, `/predict`, `/history`, `/alerts`, `/about`).
  - `api_bp`: Exposes **18 validated REST API route rules** handling JSON payloads and multipart file uploads up to 128 MiB.
- Centralized error handlers intercept standard HTTP error codes (400, 404, 405, 413, 500, 503) and emit sanitized JSON envelopes without leaking backend stack traces.
- Configuration security is governed by a custom metaclass `ConfigMeta` in [`src/config.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/config.py), halting application boot with a fatal `ConfigurationError` if `SECRET_KEY` is missing in production.

### Tier 3: Business Logic & Service Tier
- Encapsulates domain logic into thread-safe singleton services in [`src/app/services.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/services.py):
  - `DetectionService`: Validates 70 flow attributes, coordinates imputation, and executes multi-class detection.
  - `ForecastingService`: Validates temporal arrays, checks numerical boundaries, and executes 1-minute lookahead forecasting.
  - `ForecastingAggregator`: Ingests 13 raw flow columns from batch CSV uploads, enforces 60-second temporal epoch grouping, and engineers 29 sequential lag features.
  - `AlertService`: Evaluates detection bursts and forecasting window sequences, consolidates consecutive threat windows into sustained episodes, and prevents duplicate alerts via SHA-256 fingerprinting.

### Tier 4: Machine Learning & Preprocessing Tier (Scikit-Learn)
- Two completely decoupled machine learning engines:
  1. **Flow Attack Detection Classifier:** 100-tree Random Forest (`class_weight='balanced'`) operating on 70 flow features to classify traffic across 15 distinct categories (Benign + 14 attacks).
  2. **Temporal Attack Forecasting Classifier:** 100-tree Balanced Random Forest operating on 29 temporal features with threshold selection on validation data ($\theta = 0.12$, an uncalibrated tree-vote score) to forecast attack activity 60 seconds into the future.
- Preprocessing artifacts (median imputers, label encoders, and feature scalers) are frozen as joblib serialization binaries in `models/`.

### Tier 5: Resilient Persistence Tier (Embedded SQLite)
- All audit history, threat records, and system alerts are stored in an embedded SQLite database (`data/network_forecasting.db`).
- Hardened for concurrency using:
  - `PRAGMA journal_mode = WAL;` (Write-Ahead Logging allows readers to proceed without blocking writers).
  - `PRAGMA busy_timeout = 5000;` (Transactions wait up to 5000 ms before aborting).
  - `PRAGMA foreign_keys = ON;` (Guarantees referential integrity for child records).
- Dual `AFTER DELETE` triggers guarantee that deleting history sessions cascades to delete associated alerts without leaving orphaned records.

### Tier 6: Reporting & Static Evaluation
- Preserves immutable model evaluation reports (`reports/detection_evaluation_report.json` and `reports/forecasting_evaluation_report.json`) and metadata tracking training provenance, SHA-256 hashes, and offline benchmark comparisons.

---

## 3. Engineering Viva Preparation & Terminology Guide

During an academic project defense or engineering viva, examiners frequently ask about architectural decisions. Here is how to explain key technical terms:

1. **Decoupled Architecture:**  
   *Explanation:* The Detection and Forecasting systems are kept completely independent. Flow detection looks backward at completed flow summaries (70 features) to identify specific attack types. Attack forecasting looks forward by grouping traffic into 60-second time blocks (29 features) to predict whether an attack will happen next minute. If one model is upgraded or replaced, the other is completely unaffected.
2. **Application Factory Pattern:**  
   *Explanation:* Instead of creating a single global Flask application instance, `create_app()` dynamically constructs and configures the Flask application on demand. This allows different configurations (such as `TestingConfig` with isolated in-memory databases vs. `ProductionConfig` with strict key validation) to be initialized cleanly without cross-test state leakage.
3. **Singleton Service Pattern:**  
   *Explanation:* Heavy machine learning models (such as the 75 MB Random Forest estimator) are loaded from disk into RAM exactly once when the server boots. All subsequent HTTP requests reuse the existing in-memory singleton instance, keeping inference latency under 10 milliseconds instead of re-reading files on every request.
4. **Write-Ahead Logging (WAL):**  
   *Explanation:* In standard SQLite rollback journal mode, writing locks the entire database file from readers. Under WAL mode, changes are appended to a separate log file (`.db-wal`). Readers continue reading unmodified data while writers append, enabling high-concurrency performance without database locking errors.
5. **Tree-Vote Fractions vs. Calibrated Probabilities:**  
   *Explanation:* Standard Random Forest models output the proportion of trees in the ensemble voting for a class (e.g., 12 out of 100 trees = 0.12). For both Detection multi-class classification and Forecasting lookahead scoring, these outputs represent empirical, uncalibrated tree-vote fractions rather than calibrated posterior probabilities. Acknowledging this distinction shows rigorous scientific candor and avoids claiming calibrated confidence.
