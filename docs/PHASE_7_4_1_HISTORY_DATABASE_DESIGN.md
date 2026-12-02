# Phase 7.4.1 â€” History and Results Management: Database and Workflow Inspection Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data
**Phase:** 7.4.1 â€” History and Results Management: Database and Workflow Inspection
**Date:** 2026-11-23
**Status:** Inspection & Design Complete (Implementation Pending Approval)
**Deliverable:** System Architecture & Database Design Specification

---

## 1. Executive Summary

Phase 7.4.1 conducts a comprehensive architectural inspection of the existing database layer, storage capabilities, API routes, and frontend views, and establishes the formal design for **Phase 7.4: History and Results Management**.

### Key Inspection Findings:
1. **SQLite Database Initialization:** The database file exists on disk at `src/database/network_forecasting.db`. Schema initialization is defined in `src/database/db.py:init_db()` and invoked during boot in `run.py:14`.
2. **Current Storage Utilization:** The database currently contains two legacy tables (`attack_predictions` and `system_alerts`), both containing **0 rows**.
3. **No Automatic Persistence:** Neither the Attack Detection subsystem (`POST /api/detect`) nor the Attack Forecasting subsystem (`POST /api/forecast`, `POST /api/forecast/upload`) currently writes inference results to SQLite. All predictions are returned in HTTP responses and discarded from memory.
4. **No Raw Capture Storage:** Uploaded CSV files in `POST /api/forecast/upload` are processed via temporary files (`tempfile.NamedTemporaryFile`) and deterministically deleted upon request completion. No raw traffic captures or full feature matrices are stored on disk or in the database.
5. **Placeholder UI:** The history view at `/history` renders a 32-line static table placeholder (`frontend/templates/history.html`) with no dynamic JavaScript controller (`history.js` does not exist), no search/filter controls, and no pagination.
6. **No History API Routes:** There are currently no REST API endpoints under `/api/history` in `src/app/routes.py`.

This report provides the full architectural blueprint for Phase 7.4, establishing two strictly separated audit categories (Detection History vs Forecasting History), a relational SQLite schema, transactional safeguards, privacy-by-design data minimization, clean RESTful API contracts, and an interactive UI workflow.

---

## 2. Existing Storage Capabilities & Gap Analysis

| Capability | Current State | Verification Evidence | Architectural Gap |
|---|---|---|---|
| **SQLite DB File** | Initialized | File exists at `src/database/network_forecasting.db` | Operational, but lacks history schemas |
| **Existing Tables** | `attack_predictions`, `system_alerts` | Checked via `sqlite_master` in `scratch/inspect_db.py`; 0 rows | Legacy table structure from early prototyping; lacks forecasting fields |
| **Detection Result Logging** | **Not Implemented** | `routes.py:100-131` returns JSON; no database calls | Batch and chunked detection runs are completely ephemeral |
| **Forecasting Result Logging** | **Not Implemented** | `routes.py:181-258` returns JSON; no database calls | Chronological 60s window forecasts are ephemeral |
| **Upload Capture Retention** | **Not Retained** | `tempfile` deleted in `routes.py:274-278` | Raw CSV files are discarded (appropriate for server disk safety) |
| **History Web View** | Static Placeholder | `GET /history` returns 200, renders 32-line placeholder table | Lacks controller, dynamic loading, and interactive tabs |
| **History API Endpoints** | **None** | Inspected `routes.py`; no `/api/history` routes exist | Frontend cannot query or delete audit logs |
| **Search / Filter / Pagination** | **None** | `history.html` has no inputs or pagination buttons | Users cannot navigate large historical audit logs |
| **Restart Persistence** | Verified Capable | SQLite file persists on disk; in-memory used in testing | Tables survive restarts once populated |

---

## 3. History System Design: Two Separated Subsystem Categories

Detection and Forecasting address fundamentally different dimensions of network security:
- **Detection** is *categorical and discrete*: it classifies an already-observed flow into one of 15 multi-class attack categories (`BENIGN`, `DDoS`, `PortScan`, `Bot`, etc.).
- **Forecasting** is *temporal and continuous*: it aggregates 60-second windows and predicts binary threat likelihood for the *next* chronological window ($W_{t+1}$) using frozen threshold $\theta = 0.12$.

Attempting to conflate both into a single polymorphic table would lead to sparse columns, nullable foreign keys, and confusing queries. We design two dedicated, cleanly partitioned audit categories:

```
                                  â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                                  â”‚      HISTORICAL DATABASE      â”‚
                                  â”‚    (network_forecasting.db)   â”‚
                                  â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¬â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
                                                  â”‚
                 â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
                 â”‚                                                                 â”‚
                 â–¼                                                                 â–¼
â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”                             â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
â”‚     CATEGORY A: DETECTION       â”‚                             â”‚     CATEGORY B: FORECASTING     â”‚
â”‚       (Flow Classification)     â”‚                             â”‚       (Temporal Lookahead)      â”‚
â”œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¤                             â”œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”¤
â”‚ â€¢ Session ID / Timestamp        â”‚                             â”‚ â€¢ Session ID / Timestamp        â”‚
â”‚ â€¢ Uploaded Filename             â”‚                             â”‚ â€¢ Uploaded Netflow Filename     â”‚
â”‚ â€¢ Number of Flows Analyzed      â”‚                             â”‚ â€¢ Number of Ingested Flows      â”‚
â”‚ â€¢ Benign & Malicious Counts     â”‚                             â”‚ â€¢ Number of Aggregated Windows  â”‚
â”‚ â€¢ Attack Rate (%)               â”‚                             â”‚ â€¢ Valid Forecasting Samples     â”‚
â”‚ â€¢ Multi-Class Distribution JSON â”‚                             â”‚ â€¢ Forecasted Attack Windows     â”‚
â”‚ â€¢ Primary Detected Threat       â”‚                             â”‚ â€¢ Latest Input Window (W_t)     â”‚
â”‚ â€¢ Model Identification          â”‚                             â”‚ â€¢ Target Lookahead Window (W_t+1â”‚
â”‚ â€¢ Analysis Status               â”‚                             â”‚ â€¢ Model Decision Score (Votes)  â”‚
â”‚                                 â”‚                             â”‚ â€¢ Operating Threshold (0.12)    â”‚
â”‚ [Child: detection_threat_records]                             â”‚ â€¢ Latest Threat Classification  â”‚
â”‚ â€¢ Flagged Attack Flows Only     â”‚                             â”‚ â€¢ Diagnostics Metadata JSON     â”‚
â”‚ â€¢ Capped at max 1,000 per run   â”‚                             â”‚                                 â”‚
â”‚                                 â”‚                             â”‚ [Child: forecasting_windows]    â”‚
â”‚                                 â”‚                             â”‚ â€¢ Granular 60s Window Timeline  â”‚
â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜                             â””â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”˜
```

### 3.1 Category A: Detection History
Captures forensic auditing metadata from flow classification runs:
- **Upload / Analysis Date:** UTC timestamp of inspection.
- **Filename:** Name of processed CSV capture.
- **Flows Analyzed:** Total flow records evaluated.
- **Benign & Malicious Counts:** Direct tally of `BENIGN` vs attack categories.
- **Attack-Class Distribution:** Complete JSON map of class frequencies (e.g. `{"BENIGN": 14200, "DDoS": 120, "PortScan": 45}`).
- **Primary Attack Detected:** Top non-benign category by volume (or `"NONE"`).
- **Model Identification:** `"Random Forest Classifier (100 Trees, 70 Features)"`.
- **Analysis Status:** `COMPLETED`, `PARTIAL`, or `FAILED`.

### 3.2 Category B: Forecasting History
Captures temporal window lookahead assessments:
- **Upload / Analysis Date:** UTC timestamp of forecast execution.
- **Filename:** Name of netflow CSV file.
- **Input Flows:** Raw netflow records floored into windows.
- **Aggregated Windows:** Total chronological 60-second windows floored.
- **Valid Forecasting Samples:** Evaluated windows with sufficient prior lag context ($\ge 2$ prior windows).
- **Forecasted Attack Windows:** Count of windows with decision score $\ge 0.12$.
- **Latest Input Window ($W_t$):** Formatted time span $[T_s, T_s + 60\text{s})$.
- **Latest Target Window ($W_{t+1}$):** Formatted upcoming lookahead span $[T_s + 60\text{s}, T_s + 120\text{s})$.
- **Model Decision Score (Tree Votes):** Empirical ensemble vote fraction for latest window.
- **Operating Threshold:** Fixed at $\theta = 0.12$.
- **Model Identification:** `"Random Forest Balanced (100 Trees, 29 Temporal Features)"`.
- **Analysis Status:** `COMPLETED`, `PARTIAL`, or `FAILED`.

---

## 4. SQLite Database Schema Design

### 4.1 Schema Definition (`src/database/schema.sql`)

```sql
-- Enforce Foreign Key Cascading
PRAGMA foreign_keys = ON;

-- ============================================================================
-- 1. DETECTION AUDIT SESSIONS (Master Table)
-- ============================================================================
CREATE TABLE IF NOT EXISTS detection_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT UNIQUE NOT NULL,
    filename TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    total_flows INTEGER NOT NULL,
    benign_count INTEGER NOT NULL,
    malicious_count INTEGER NOT NULL,
    attack_rate REAL NOT NULL,
    class_distribution TEXT NOT NULL,       -- JSON: {"BENIGN": 950, "DDoS": 50}
    top_attack_type TEXT DEFAULT 'NONE',
    model_identification TEXT NOT NULL,
    analysis_status TEXT NOT NULL CHECK(analysis_status IN ('COMPLETED', 'PARTIAL', 'FAILED')),
    notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_detection_history_timestamp ON detection_history (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_detection_history_session_id ON detection_history (session_id);
CREATE INDEX IF NOT EXISTS idx_detection_history_status ON detection_history (analysis_status);

-- ============================================================================
-- 2. DETECTION FLAGGED THREAT RECORDS (Child Table)
-- Stores ONLY non-benign flows to avoid database bloat (capped at 1,000 per run)
-- ============================================================================
CREATE TABLE IF NOT EXISTS detection_threat_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    flow_index INTEGER NOT NULL,
    predicted_label TEXT NOT NULL,
    confidence REAL NOT NULL,
    top_alternatives TEXT,                  -- JSON: [{"class": "DoS Hulk", "prob": 0.04}]
    FOREIGN KEY (session_id) REFERENCES detection_history (session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_detection_threats_session ON detection_threat_records (session_id);

-- ============================================================================
-- 3. FORECASTING AUDIT SESSIONS (Master Table)
-- ============================================================================
CREATE TABLE IF NOT EXISTS forecasting_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT UNIQUE NOT NULL,
    filename TEXT NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    input_flows INTEGER NOT NULL,
    windows_aggregated INTEGER NOT NULL,
    valid_samples INTEGER NOT NULL,
    attack_windows INTEGER NOT NULL,
    attack_window_rate REAL NOT NULL,
    latest_input_start TEXT NOT NULL,
    latest_input_end TEXT NOT NULL,
    latest_target_start TEXT NOT NULL,
    latest_target_end TEXT NOT NULL,
    latest_decision_score REAL NOT NULL,
    applied_threshold REAL NOT NULL DEFAULT 0.12,
    latest_forecast_status TEXT NOT NULL,   -- "ATTACK FORECAST" or "NORMAL TRAFFIC"
    model_identification TEXT NOT NULL,
    analysis_status TEXT NOT NULL CHECK(analysis_status IN ('COMPLETED', 'PARTIAL', 'FAILED')),
    diagnostics_json TEXT                   -- JSON: raw diagnostics snapshot
);

CREATE INDEX IF NOT EXISTS idx_forecasting_history_timestamp ON forecasting_history (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_forecasting_history_session_id ON forecasting_history (session_id);
CREATE INDEX IF NOT EXISTS idx_forecasting_history_status ON forecasting_history (analysis_status);

-- ============================================================================
-- 4. FORECASTING GRANULAR WINDOW RECORDS (Child Table)
-- Stores individual 60-second window predictions for historical timeline rendering
-- ============================================================================
CREATE TABLE IF NOT EXISTS forecasting_window_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    window_index INTEGER NOT NULL,
    window_timestamp TEXT NOT NULL,
    target_window_start TEXT NOT NULL,
    target_window_end TEXT NOT NULL,
    attack_probability REAL NOT NULL,
    applied_threshold REAL NOT NULL DEFAULT 0.12,
    attack_forecast INTEGER NOT NULL,       -- 1 = Attack, 0 = Normal
    predicted_label INTEGER NOT NULL,       -- 1 or 0
    FOREIGN KEY (session_id) REFERENCES forecasting_history (session_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_forecasting_windows_session ON forecasting_window_records (session_id);
CREATE INDEX IF NOT EXISTS idx_forecasting_windows_timestamp ON forecasting_window_records (window_timestamp);
```

### 4.2 Data Minimization & Privacy Strategy
1. **Raw IP Address Exclusion:** In accordance with the prompt's directive (*"Avoid storing unnecessary sensitive network information such as raw IP addresses unless strictly required"*), raw IP addresses are **excluded** from all history tables.
2. **Detection Bloat Prevention:** In production, a single netflow capture can contain $> 500,000$ benign flows. Storing 500,000 benign records per run would balloon SQLite files by hundreds of megabytes and cause database locking contention. The master `detection_history` stores the mathematical aggregate distribution (`{"BENIGN": 498000, "DDoS": 2000}`), while `detection_threat_records` stores only the flagged threat records (capped at max 1,000 entries).
3. **Forecasting Timeline Efficiency:** Because temporal aggregation reduces thousands of flows to one 60-second record, 24 hours of traffic produces only 1,440 window rows. Storing all window records in `forecasting_window_records` is lightweight and enables full historical timeline chart re-rendering.

### 4.3 Transaction Safety & Cascading Deletions
1. **Atomic Ingestion:** Insertion of master and child records is wrapped in a single database transaction (`with conn:`). If any error occurs during ingestion, the transaction rolls back cleanly.
2. **Cascading Deletions:** Both child tables specify `ON DELETE CASCADE`. When an analyst deletes a session, SQLite automatically removes all associated threat or window records.
3. **Database Concurrency:** Enable SQLite Write-Ahead Logging (`PRAGMA journal_mode=WAL;`) during `init_db()` to allow concurrent reads while writes are committed.

---

## 5. UI and API Architecture

### 5.1 Proposed REST API Endpoints

All history operations will be exposed under a dedicated blueprint prefix: `/api/history/`.

#### Summary & Global KPIs
- `GET /api/history/summary`
  Returns aggregate counts across all historical detection and forecasting runs:
  ```json
  {
    "status": "success",
    "summary": {
      "total_sessions": 24,
      "total_flows_analyzed": 1420500,
      "total_detection_attacks": 420,
      "total_forecasting_attack_windows": 18,
      "last_analysis_timestamp": "2017-07-07 14:30:00"
    }
  }
  ```

#### Category A: Detection History Endpoints
- `GET /api/history/detection?page=1&limit=20&search=...&status=ALL`
  Returns paginated list of detection audit sessions with search (filename/session_id) and filter (`ALL`, `THREATS_ONLY`, `CLEAN_ONLY`).
- `GET /api/history/detection/<session_id>`
  Returns detailed session record, full multi-class JSON distribution, and flagged threat flow records.
- `DELETE /api/history/detection/<session_id>`
  Deletes the detection audit session and cascades to all child threat records.

#### Category B: Forecasting History Endpoints
- `GET /api/history/forecasting?page=1&limit=20&search=...&status=ALL`
  Returns paginated list of forecasting audit sessions.
- `GET /api/history/forecasting/<session_id>`
  Returns complete forecasting session, diagnostics snapshot, latest lookahead, and all 60s window records for timeline charting.
- `DELETE /api/history/forecasting/<session_id>`
  Deletes the forecasting audit session and cascades to child window records.

### 5.2 User Interface Workflow (`frontend/templates/history.html`)

```
+---------------------------------------------------------------------------------------+
|  Historical Threat & Forecasting Audit Log                                            |
|  Comprehensive repository of inspected network flow captures and temporal forecasts.  |
+---------------------------------------------------------------------------------------+
|  [ Total Sessions: 24 ]  [ Ingested Flows: 1.42M ]  [ Attacks: 420 ]  [ Alert Windows: 18 ] |
+---------------------------------------------------------------------------------------+
|  [ ðŸ” Detection History ]   [ â±ï¸ Forecasting History ]                                |
+---------------------------------------------------------------------------------------+
|  Search: [ Thursday...          ]  Filter: [ All Statuses v ]  Sort: [ Newest First v ]|
+---------------------------------------------------------------------------------------+
|  Date/Time    | Filename      | Flows  | Benign  | Attacks | Status   | Actions       |
|  2017-07-06   | WebAttacks.csv| 170k   | 168k    | 2,180   | THREATS  | [View] [ðŸ“¥] [ðŸ—‘ï¸] |
|  2017-07-05   | Morning.csv   | 85k    | 85k     | 0       | CLEAN    | [View] [ðŸ“¥] [ðŸ—‘ï¸] |
+---------------------------------------------------------------------------------------+
|  Showing 1-10 of 24 sessions                                  [ < Prev ] [ Next > ]   |
+---------------------------------------------------------------------------------------+
```

#### Interactive UI Features:
1. **Category Navigation Tabs:** Seamless switching between Detection History and Forecasting History without full page reloads.
2. **Responsive Data Table:** Clean cyber-theme styling with color-coded status badges (`badge-attack` for detected threats, `badge-benign` for clean captures).
3. **Detailed Inspection Modal:**
   - For Detection: Renders Chart.js doughnut chart of attack categories and table of flagged threats.
   - For Forecasting: Re-renders the chronological 60-second threat forecast timeline chart using stored window records.
4. **Audit Report Export:** One-click download of the complete session audit as JSON or CSV.
5. **Deletion Protection:** Confirmation modal before executing `DELETE` requests.

---

## 6. Integrity and Non-Functional Safeguards

1. **Model & Metadata Preservation:** Models (`detection_random_forest.joblib`, `random_forest_balanced.joblib`), metadata, encoders, and imputers remain completely frozen and untouched.
2. **Threshold Immutability:** Operating decision threshold remains strictly $\theta = 0.12$.
3. **No Inference Pipeline Side-Effects:** Logging is decoupled from model inference. An error in history logging must never crash or prevent an inference response from returning to the user.
4. **No PCAP Sniffing or Real-Time Claims:** All history records reflect discrete, auditable batch analysis files.

---

## 7. Baseline Verification Status

The current application codebase was verified prior to concluding Phase 7.4.1:
- **Python Unit & Regression Suite:** **122/122 passed** in 3.99s.
- **JavaScript Unit Suite:** **59/59 passed** (Dashboard: 9, Detection: 29, Forecasting: 21) in 408 ms.
- **20 Frozen Model and Dataset Artifact Hashes:** **100% verified and identical** to approved SHA-256 baselines.

---

## 8. Proposed Implementation Sequence (Phase 7.4.2)

Upon user approval, implementation should proceed in the following ordered steps:
1. **Step 1: Database Migration:** Update `src/database/db.py` to create the four new tables (`detection_history`, `detection_threat_records`, `forecasting_history`, `forecasting_window_records`) and implement query helper functions (`log_detection_session`, `log_forecasting_session`, `get_history_paginated`, `delete_session`).
2. **Step 2: Service Layer Integration:** Add logging hooks in `DetectionService` and `ForecastingService` to persist audit records upon successful inference.
3. **Step 3: History REST API Routes:** Implement `/api/history/summary`, `/api/history/detection`, and `/api/history/forecasting` in `src/app/routes.py`.
4. **Step 4: Frontend Template & Controller:** Overhaul `frontend/templates/history.html` and implement `frontend/static/js/history.js` with category tabs, search, filtering, pagination, and inspection modals.
5. **Step 5: Automated Testing:** Author comprehensive unit and integration tests (`tests/test_history.py` and `tests/test_history_ui.test.js`).
6. **Step 6: Regression Verification:** Re-execute full regression suites and 20 frozen artifact hash checks.

---

## 9. Conclusion

Phase 7.4.1 inspection and design is **COMPLETE**. The storage gaps have been identified, the schema is designed for performance and privacy, and the UI/API workflows are fully specified.

**Awaiting user approval before proceeding to Phase 7.4.2 implementation.**
