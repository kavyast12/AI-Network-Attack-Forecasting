# Diagram 5: Database Architecture, History Cascade, and Alert Lifecycle

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Document:** `docs/diagrams/05_database_history_alert_workflow.md`  
**Phase:** 8.4.2 — Academic Architecture and Workflow Diagrams  

---

## 1. Database Architecture and Alert Lifecycle Diagram

```mermaid
flowchart TD
    %% Database Engine & Concurrency Configuration
    subgraph DBEngine["1. Embedded SQLite Storage Engine (network_forecasting.db)"]
        PragmaConfig["SQLite Concurrency & Integrity Pragmas:\n- PRAGMA journal_mode = WAL; (Non-blocking concurrent readers)\n- PRAGMA busy_timeout = 5000; (5-second lock queue timeout)\n- PRAGMA foreign_keys = ON; (Enforce relational foreign key constraints)"]
    end

    %% Relational Schema Tables
    subgraph Schema["2. Relational Schema & Parent-Child Relationships"]
        subgraph DetectionTables["Flow Detection Domain"]
            T_DetHist[("detection_history (Master Table)\nid (PK), session_id (UK), filename,\ncreated_at, total_flows, malicious_count,\nanalysis_status")]
            T_DetThreat[("detection_threat_records (Child Table)\nid (PK), session_id (FK), flow_index,\npredicted_label, confidence\nConstraint: ON DELETE CASCADE")]
        end

        subgraph ForecastingTables["Temporal Forecasting Domain"]
            T_ForeHist[("forecasting_history (Master Table)\nid (PK), session_id (UK), filename,\ncreated_at, input_flows, windows_aggregated,\nattack_windows, analysis_status")]
            T_ForeWin[("forecasting_window_records (Child Table)\nid (PK), session_id (FK), window_index,\nwindow_timestamp, model_decision_score,\nattack_forecast\nConstraint: ON DELETE CASCADE")]
        end

        subgraph AlertsTable["Unified Security Alerts Domain"]
            T_Alerts[("system_alerts (Centralized Alerts)\nid (PK), alert_id (UK), session_id,\nsource_subsystem ('DETECTION'|'FORECASTING'),\nseverity ('CRITICAL'|'WARNING'|'INFO'),\ntitle, description, is_read (0|1), resolved (0|1)")]
        end
    end

    T_DetHist -->|1-to-Many FK Cascade| T_DetThreat
    T_ForeHist -->|1-to-Many FK Cascade| T_ForeWin

    %% Alert Generation & Deduplication Pipeline
    subgraph AlertPipeline["3. Alert Ingestion & Deduplication Pipeline (AlertService)"]
        DetSource["Detection Engine Output\n(Malicious Burst Heuristics)"]
        ForeSource["Forecasting Engine Output\n(Sustained Episode Consolidation)"]
        
        DedupEngine["SHA-256 Fingerprint Generator\nCompute: SHA256(subsystem + session_id + metrics)\nCheck: Prevent duplicate alerts on session replay"]
        
        InsertAlert["Batch Insert into system_alerts\nInitial State: is_read = 0, resolved = 0"]
    end

    DetSource & ForeSource --> DedupEngine --> InsertAlert --> T_Alerts

    %% Alert Lifecycle & Management APIs
    subgraph AlertLifecycle["4. Alert Lifecycle Management & REST APIs"]
        API_List["GET /api/alerts\nFilter by status, severity, subsystem\nPaginated JSON Envelope"]
        API_Count["GET /api/alerts/unread-count\nReturn unread summary badges:\ncritical_unread, warning_unread, info_unread"]
        API_PatchRead["PATCH /api/alerts/<id>/read\nUpdate is_read = 1 (Single Acknowledge)"]
        API_PostAllRead["POST /api/alerts/mark-all-read\nUpdate is_read = 1 for all unread rows"]
        API_DeleteAlert["DELETE /api/alerts/<id>\nRemove individual dismissed alert row"]
    end

    T_Alerts <--> API_List & API_Count
    API_PatchRead & API_PostAllRead & API_DeleteAlert -->|Update / Delete| T_Alerts

    %% History Deletion & Dual SQLite Triggers
    subgraph CascadeDeletion["5. Cascading Session Deletion & Dual SQLite Triggers"]
        ReqDelDet["User Request:\nDELETE /api/history/detection/<session_id>"]
        ReqDelFore["User Request:\nDELETE /api/history/forecasting/<session_id>"]
        
        DelMasterDet["Execute: DELETE FROM detection_history WHERE session_id = ?"]
        DelMasterFore["Execute: DELETE FROM forecasting_history WHERE session_id = ?"]
        
        FK_CascadeDet["SQLite Engine Automatically Cascades:\nDELETE FROM detection_threat_records\nWHERE session_id = OLD.session_id"]
        FK_CascadeFore["SQLite Engine Automatically Cascades:\nDELETE FROM forecasting_window_records\nWHERE session_id = OLD.session_id"]
        
        TRG_Det["Dual Trigger A:\ntrg_cascade_delete_detection_alerts\nAFTER DELETE ON detection_history\nDELETE FROM system_alerts\nWHERE session_id = OLD.session_id\n  AND source_subsystem = 'DETECTION'"]
        
        TRG_Fore["Dual Trigger B:\ntrg_cascade_delete_forecasting_alerts\nAFTER DELETE ON forecasting_history\nDELETE FROM system_alerts\nWHERE session_id = OLD.session_id\n  AND source_subsystem = 'FORECASTING'"]
        
        ZeroOrphan["ZERO ORPHANED RECORDS REMAINING\nMaster history, child details, and alerts\ncleaned up atomically within single transaction"]
    end

    ReqDelDet --> DelMasterDet --> T_DetHist
    ReqDelFore --> DelMasterFore --> T_ForeHist
    
    DelMasterDet --> FK_CascadeDet --> T_DetThreat
    DelMasterFore --> FK_CascadeFore --> T_ForeWin
    
    T_DetHist -.->|Fires Automatically| TRG_Det -->|Deletes Matching Rows| T_Alerts
    T_ForeHist -.->|Fires Automatically| TRG_Fore -->|Deletes Matching Rows| T_Alerts
    
    TRG_Det & TRG_Fore & FK_CascadeDet & FK_CascadeFore --> ZeroOrphan

    %% Presentation Tier Views
    subgraph FrontendViews["6. User Interface Presentation Tier"]
        UI_Dash["Dashboard (/)\nUnread counters & recent activity feeds"]
        UI_History["History Console (/history)\nDetection/Forecasting tabs, drill-down modals, session deletion"]
        UI_Alerts["Alerts Console (/alerts)\nMulti-filter table, read status badges, mark-all-read action"]
    end

    API_List & API_Count & ReqDelDet & ReqDelFore <--> UI_History & UI_Alerts & UI_Dash
```

---

## 2. Detailed Technical Walkthrough

### 2.1 Concurrency Hardening (WAL Mode & Busy Timeout)
Standard SQLite deployments frequently encounter `sqlite3.OperationalError: database is locked` when web applications attempt simultaneous reads and writes. To prevent this, three critical pragmas are enforced on every database connection in [`src/database/db.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/database/db.py):
1. `PRAGMA journal_mode = WAL;` (Write-Ahead Logging): Instead of writing directly to the database file, new transactions append to a write-ahead log (`.db-wal`). Multiple readers can read concurrent snapshots of the database without blocking writers.
2. `PRAGMA busy_timeout = 5000;`: If a table is momentarily locked during a commit, incoming queries automatically wait up to 5,000 milliseconds for the lock to clear rather than failing immediately.
3. `PRAGMA foreign_keys = ON;`: Enables relational constraint enforcement, ensuring child records cannot exist without a valid parent session.

---

### 2.2 Relational Integrity & The Foreign Key Cascade
The database cleanly decouples parent audit sessions from high-volume child telemetry:
- `detection_history` stores session metadata (e.g., total flows, malicious ratio, analysis status).
- `detection_threat_records` stores individual malicious flow entries referencing `detection_history(session_id)` (recording flow index, predicted label, and model decision score under the schema's 'confidence' column as an uncalibrated vote fraction).
- `forecasting_history` stores 60-second aggregation run summaries.
- `forecasting_window_records` stores per-minute decision scores and target prediction bounds referencing `forecasting_history(session_id)`.

Both child tables enforce **`ON DELETE CASCADE`**. Whenever a parent session is removed, SQLite automatically purges all associated child records at the C-engine level, preventing child table bloat.

---

### 2.3 The Dual SQLite Trigger Architecture (DEF-03 Resolution)
A unique architectural challenge arises with `system_alerts`: alerts can originate from **either** the Detection subsystem **or** the Forecasting subsystem. A conventional foreign key constraint cannot link one table to two mutually exclusive parent tables without nullable foreign key ambiguities.

To solve this cleanly, the database implements **two dedicated SQLite `AFTER DELETE` triggers**:
1. **Detection Trigger (`trg_cascade_delete_detection_alerts`):**
   ```sql
   CREATE TRIGGER IF NOT EXISTS trg_cascade_delete_detection_alerts
   AFTER DELETE ON detection_history
   FOR EACH ROW
   BEGIN
       DELETE FROM system_alerts
       WHERE session_id = OLD.session_id
         AND source_subsystem = 'DETECTION';
   END;
   ```
2. **Forecasting Trigger (`trg_cascade_delete_forecasting_alerts`):**
   ```sql
   CREATE TRIGGER IF NOT EXISTS trg_cascade_delete_forecasting_alerts
   AFTER DELETE ON forecasting_history
   FOR EACH ROW
   BEGIN
       DELETE FROM system_alerts
       WHERE session_id = OLD.session_id
         AND source_subsystem = 'FORECASTING';
   END;
   ```

**Operational Impact:** When a user deletes an audit session via `DELETE /api/history/detection/<session_id>`:
- The master record in `detection_history` is deleted.
- SQLite foreign keys cascade to delete all child rows in `detection_threat_records`.
- Trigger `trg_cascade_delete_detection_alerts` fires instantly to delete all matching alert rows in `system_alerts`.
- Any alerts created by forecasting runs remain completely untouched.
- **Result:** Complete data integrity with zero orphaned alert records.

---

### 2.4 Alert Lifecycle & Deduplication
- **Collision-Proof Deduplication:** During inference, `AlertService` computes a deterministic SHA-256 fingerprint from the session metrics. If an identical file or batch is triaged again, duplicate alerts are discarded.
- **Read State Transitions:**
  - New alerts enter the database with `is_read = 0` (Unread).
  - An analyst can mark an individual alert as read via `PATCH /api/alerts/<alert_id>/read` (`is_read = 1`).
  - An analyst can mark all current alerts as read in one click via `POST /api/alerts/mark-all-read`.
  - Individual dismissed alerts can be purged via `DELETE /api/alerts/<alert_id>`.
  - The frontend navigation pill polls `GET /api/alerts/unread-count` to display real-time counters categorized into `critical_unread`, `warning_unread`, and `info_unread`.

---

## 3. Engineering Viva Preparation: Key Concepts

1. **Why not just add a standard FOREIGN KEY to `system_alerts`?**  
   *Answer:* `system_alerts` holds alerts generated from two distinct master tables (`detection_history` and `forecasting_history`). In relational database design, a single column cannot reference two different parent tables simultaneously. By using **dual `AFTER DELETE` SQLite triggers**, each trigger specifically filters by both `session_id` and `source_subsystem`, guaranteeing safe, isolated cascade deletions without foreign key conflicts.
2. **What does `PRAGMA busy_timeout = 5000` accomplish?**  
   *Answer:* In multi-threaded environments (like a web server handling multiple users), two requests might attempt to write to SQLite at the exact same millisecond. Without `busy_timeout`, SQLite immediately throws an exception (`database is locked`). With `busy_timeout = 5000`, the connection automatically pauses and retries for up to 5 seconds until the first write finishes, ensuring smooth, error-free concurrent operations.
3. **What is an "orphaned record"?**  
   *Answer:* An orphaned record is a child database row whose parent has been deleted, leaving it disconnected and un-navigable in the system. Our database prevents orphans completely through SQLite foreign key cascades on threat/window tables and dual database triggers on the alerts table.
4. **Does the `confidence` column in `detection_threat_records` represent a calibrated probability?**  
   *Answer:* No. The `confidence` column stores the Random Forest model's uncalibrated tree-vote fraction for the winning class. It is a raw ensemble vote count and has not necessarily been calibrated as a true probability.
