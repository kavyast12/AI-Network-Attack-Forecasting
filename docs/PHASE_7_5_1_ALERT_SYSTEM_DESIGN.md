# Phase 7.5.1 â€” Alert System Design and Backend Audit Specification (Revised)

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data
**Phase:** 7.5.1 â€” Alert System Design and Backend Audit
**Status:** DESIGN REFINED & AUDITED (INSPECTION ONLY â€” IMPLEMENTATION PENDING APPROVAL)
**Date:** 2026-11-24
**Author:** AI Security Engineering Agent

---

## 1. Executive Summary

Phase 7.5.1 establishes the revised technical blueprint for the **Alert and Notification System** of the AI-Based Network Attack Forecasting platform.

The alert system translates raw inferences from the **Attack Detection Subsystem** (retrospective multi-class flow classification) and the **Attack Forecasting Subsystem** (prospective 1-minute temporal window lookahead) into actionable operational alerts for security operators.

### Core Architecture & Governance Directives:
1. **Strict Semantic Separation:** The system strictly separates **observed retrospective detections** from **predicted prospective forecasts**. A forecast is never presented as an attack that has already occurred.
2. **Scientific Candor & Policy Transparency:** Model decision scores represent uncalibrated Random Forest tree-vote fractions ($\frac{1}{N}\sum I(\text{Tree}_i(x)=1)$), not calibrated Bayesian posterior probabilities. The operating decision boundary remains frozen at $\theta = 0.12$. Any additional severity classifications (e.g., $0.35$, flow counts, attack rates) are explicitly documented as **Policy-Defined Operational Triage Heuristics (P-OTH)**, not experimentally validated model thresholds.
3. **Anti-Flooding by Design:** Alerts are generated for meaningful malicious activity and positive forecasts only. Clean-session informational notifications are disabled by default. Consecutive positive forecast windows are grouped into coherent **Forecast Alert Episodes** to prevent operator fatigue.
4. **Collision-Proof Deduplication:** Deterministic SHA-256 fingerprints ensure repeated processing of the same session cannot create duplicate alerts, while guaranteeing that distinct sessions never suppress one another.
5. **Zero Raw Network Data Retention:** No raw IP addresses, MAC addresses, or packet payload bytes are stored in alert records.
6. **Non-Blocking Persistence:** Alert creation runs in an isolated fault domain. Any failure during alert evaluation or database persistence is logged and reported via a non-blocking diagnostic warning, without interrupting or degrading model inference or HTTP responses.
7. **Safe SQLite Schema Migration:** Reuses and evolves the existing `system_alerts` table using a transactional table migration pattern that preserves legacy columns, constraints, and backwards compatibility with existing test suites.

---

## 2. Existing Architecture & Database Inspection Findings

### 2.1 Physical Database Inspection (`src/database/network_forecasting.db`)
An inspection was executed on the live SQLite database at `c:\Users\LENOVO\Documents\AI_Network_Attack_Forecasting\src\database\network_forecasting.db`:

```python
Tables found: ['attack_predictions', 'sqlite_sequence', 'system_alerts', 'detection_history', 'detection_threat_records', 'forecasting_history', 'forecasting_window_records']
```

| Table Name | Row Count | Role & Subsystem |
| :--- | :--- | :--- |
| `attack_predictions` | 0 | Legacy table from initial prototyping. |
| `system_alerts` | **0** | **Legacy alerts table defined in `src/database/db.py:80`. Currently holds 0 rows.** |
| `detection_history` | 8 | Production detection master audit sessions (Phase 7.4.2). |
| `detection_threat_records` | 0 | Production detection capped detailed threats (max 1,000/session). |
| `forecasting_history` | 2 | Production forecasting master audit sessions (Phase 7.4.2). |
| `forecasting_window_records` | 2 | Production forecasting 60-second temporal window records. |

### 2.2 Direct Inspection of `system_alerts` Schema
Inspection via `PRAGMA table_info(system_alerts)` and `PRAGMA index_list(system_alerts)` reveals:

```sql
CREATE TABLE system_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    alert_level TEXT,
    attack_type TEXT,
    description TEXT,
    resolved INTEGER DEFAULT 0
);
```

- **Current Columns:** `id` (INTEGER, PK), `timestamp` (DATETIME), `alert_level` (TEXT), `attack_type` (TEXT), `description` (TEXT), `resolved` (INTEGER).
- **Current Constraints:** Only primary key on `id`. Zero check constraints.
- **Current Indexes:** Exactly 0 indexes (`PRAGMA index_list` returns `[]`).
- **Codebase References:**
  - `src/database/db.py:80` (created in `init_db()`)
  - `tests/test_database.py:72` (`test_init_db_creates_all_tables_and_preserves_legacy()` asserts `self.assertIn("system_alerts", tables)`).

### 2.3 SQLite Migration Strategy & Compatibility
SQLite does not support altering existing columns, adding non-constant defaults, or adding `UNIQUE` constraints to existing tables via simple `ALTER TABLE ADD COLUMN`.

To guarantee backward compatibility with `tests/test_database.py` while ensuring schema integrity, we define a transactional migration procedure within `init_db()`:
1. Inspect `PRAGMA table_info(system_alerts)`.
2. If `system_alerts` exists and lacks the column `alert_id`:
   - Execute a 12-step transactional table migration (`system_alerts_v2`):
     ```sql
     PRAGMA foreign_keys = OFF;
     BEGIN TRANSACTION;
     CREATE TABLE system_alerts_v2 (
         id INTEGER PRIMARY KEY AUTOINCREMENT,
         alert_id TEXT UNIQUE NOT NULL,
         timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
         source_subsystem TEXT NOT NULL CHECK(source_subsystem IN ('DETECTION', 'FORECASTING', 'SYSTEM')),
         alert_type TEXT NOT NULL,
         severity TEXT NOT NULL CHECK(severity IN ('INFO', 'WARNING', 'CRITICAL')),
         alert_level TEXT NOT NULL, -- Legacy alias mirroring severity
         title TEXT NOT NULL,
         description TEXT NOT NULL,
         attack_type TEXT DEFAULT 'NONE',
         session_id TEXT,
         model_decision_score REAL,
         threshold REAL,
         is_read INTEGER DEFAULT 0 CHECK(is_read IN (0, 1)),
         resolved INTEGER DEFAULT 0 CHECK(resolved IN (0, 1)),
         dedup_fingerprint TEXT UNIQUE NOT NULL
     );
     -- Copy any existing legacy records safely:
     INSERT INTO system_alerts_v2 (
         id, alert_id, timestamp, source_subsystem, alert_type, severity, alert_level,
         title, description, attack_type, is_read, resolved, dedup_fingerprint
     )
     SELECT
         id,
         'legacy_' || id,
         timestamp,
         'SYSTEM',
         'LEGACY_ALERT',
         COALESCE(alert_level, 'INFO'),
         COALESCE(alert_level, 'INFO'),
         'Legacy System Alert #' || id,
         description,
         attack_type,
         resolved,
         resolved,
         'legacy_fp_' || id
     FROM system_alerts;
     DROP TABLE system_alerts;
     ALTER TABLE system_alerts_v2 RENAME TO system_alerts;
     COMMIT;
     PRAGMA foreign_keys = ON;
     ```
3. Re-create all required indexes.
4. If `system_alerts` does not exist, directly execute the comprehensive `CREATE TABLE IF NOT EXISTS system_alerts` with all 16 columns and 5 indexes.

This preserves 100% of legacy column names (`id`, `timestamp`, `alert_level`, `attack_type`, `description`, `resolved`), satisfies all unit tests checking table names, and adds the modern relational schema with complete transactional safety.

---

## 3. Severity Policy: Model Decisions vs. Operational Heuristics

To maintain strict scientific candor, the system explicitly separates what the machine learning models compute from what security operations heuristics define.

```mermaid
graph TD
    subgraph ModelLayer["Machine Learning Model Layer (Validated Artifacts)"]
        DET_MODEL["Detection Model: Argmax Class Probability & Binary is_attack Flag"]
        FC_MODEL["Forecasting Model: Frozen Decision Boundary (Î¸ = 0.12)"]
    end

    subgraph HeuristicLayer["Operational Triage Heuristics (Policy Assumptions)"]
        P_SEV["Triage Categorization: CRITICAL vs WARNING vs INFO"]
        P_BURST["Burst Threshold: â‰¥5 malicious flows or >5% attack rate"]
        P_HIGH["Elevated Forecast Threshold: Score â‰¥ 0.35"]
        P_IMPACT["Threat Impact Ranking: DDoS / Bot / Infiltration Priority"]
    end

    DET_MODEL --> P_BURST
    DET_MODEL --> P_IMPACT
    FC_MODEL --> P_SEV
    FC_MODEL --> P_HIGH
```

### 3.1 Model-Derived Evidence
1. **Detection Model:** Computes argmax flow classification across 15 trained categories. If `predicted_label != 'BENIGN'`, the flow is classified as an observed attack flow (`is_attack = True`).
2. **Forecasting Model:** Computes an ensemble tree-vote fraction:
   $$\text{Score}(x) = \frac{1}{100} \sum_{i=1}^{100} I\left(\text{Tree}_i(x) = 1\right)$$
   Compares this score against the **frozen operating threshold $\theta = 0.12$**. If $\text{Score} \ge 0.12$, the window is predicted as an attack forecast. This threshold was experimentally selected during offline validation to maximize recall on rare attack windows. It is immutable.

### 3.2 Policy-Defined Operational Triage Heuristics (P-OTH)
The following operational thresholds are **heuristics established by security operations policy**, not intrinsic mathematical limits or experimentally calibrated model boundaries:
- **Heuristic 1 (Score $\ge 0.35$ for Critical Forecast):** The model boundary is $0.12$. Scores between $0.12$ and $0.3499$ trigger a `WARNING` alert. The policy defines scores $\ge 0.35$ as `CRITICAL` triage priority because over one-third of ensemble trees voted for attack, indicating elevated operational concern. This $0.35$ cut-off is a triage policy, not an experimentally validated probability.
- **Heuristic 2 (Burst Cut-off: $\ge 5$ flows or $> 5\%$ attack rate):** Individual isolated attacks are categorized as `WARNING`. When a session contains $\ge 5$ attack flows or exceeds a $5\%$ attack rate, operations policy upgrades the event to `CRITICAL` under the assumption that multi-flow attacks represent coordinated campaigns or volumetric disruption.
- **Heuristic 3 (Attack Category Prioritization):** Designating `DDoS`, `Bot`, or `Infiltration` as inherently `CRITICAL` is an operational risk management choice based on potential enterprise impact:
  - `DDoS`: High impact on service availability; risks overwhelming perimeter bandwidth.
  - `Bot`: Indicates an established command-and-control (C2) channel and endpoint compromise.
  - `Infiltration`: Implies post-exploitation penetration and lateral movement.
  - *Policy Note:* This classification reflects organizational consequence, **not** higher model certainty. The model's classification confidence is reported separately.

### 3.3 Severity Taxonomy

| Severity | Color Token | Detection Conditions (Observed) | Forecasting Conditions (Lookahead) | Policy Assumption & Action |
| :--- | :--- | :--- | :--- | :--- |
| **`CRITICAL`** | Red (`#ef4444`) | â€¢ High-impact attack class (`DDoS`, `Bot`, `Infiltration`).<br>â€¢ Attack burst ($\ge 5$ flows or $> 5\%$ attack rate). | â€¢ Elevated decision score ($\text{Score} \ge 0.35$).<br>â€¢ Sustained forecast episode ($\ge 2$ consecutive windows $\ge 0.12$). | High operational risk: immediate operator investigation and edge triage. |
| **`WARNING`** | Amber (`#f59e0b`) | â€¢ Isolated threat (1â€“4 flows of non-critical class, e.g. `PortScan`, `Web Attack`). | â€¢ Standard positive forecast ($0.12 \le \text{Score} < 0.35$) in an isolated window. | Moderate risk: monitor upcoming windows; review destination ports. |
| **`INFO`** | Cyan (`#06b6d4`) | â€¢ Clean session (0 threats detected). **[Disabled by default]** | â€¢ Baseline normal sequence (all windows $< 0.12$). **[Disabled by default]** | Operational log only; disabled by default to eliminate alert fatigue. |

---

## 4. Anti-Flooding & Grouping Architecture

To eliminate alert fatigue, the alert engine enforces strict anti-flooding controls:

```
[ Ingest Flow Batch or Temporal CSV ]
                 â”‚
                 â–¼
      [ Actionable Threats? ]
      â”œâ”€â”€ No  â”€â”€â–º [ Do NOT Generate Alert ] (Default: INFO alerts suppressed)
      â””â”€â”€ Yes â”€â”€â–º [ Generate Actionable Alert ]
                        â”‚
       â”Œâ”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”
       â–¼                                 â–¼
[ Detection Alert ]              [ Forecasting Alert ]
  â€¢ Single Flow Threat             â€¢ Isolated Positive Window (Score â‰¥ 0.12)
  â€¢ Burst Threat Alert             â€¢ Grouped Consecutive Episode (â‰¥ 2 adjacent windows)
```

### 4.1 Threat-Only Alerting (Clean Sessions Suppressed)
- Clean detection runs ($100\%$ Benign) and normal forecasting runs (all window scores $< 0.12$) **do not generate alerts** by default.
- Complete execution metadata is already retained in `detection_history` and `forecasting_history`. Generating an `INFO` alert for every clean file or normal probe causes alert console clutter.
- An application configuration flag `ENABLE_INFO_ALERTS = False` enforces this behavior.

### 4.2 Grouping Consecutive Positive Forecast Windows (Forecast Alert Episodes)

Instead of creating a standalone alert for every individual 60-second window during an extended attack periodâ€”or generating conflicting duplicate alertsâ€”the engine enforces strict consolidation rules:

#### 1. Single Positive Forecasting Window (`FORECAST_SINGLE_WINDOW`):
- **Trigger Condition:** An isolated window where $\text{model\_decision\_score} \ge 0.12$ (the frozen threshold $\theta = 0.12$) that has no adjacent positive window.
- **Alert Output:** Generates **exactly ONE WARNING alert**.
- **Semantic Mandate:** It must be explicitly described as a statistical forecast for the **upcoming lookahead window $W(t+1)$** ($[T+60\text{s}, T+120\text{s}]$), **never as an observed attack**.
- **Severity:** `WARNING` (operational triage heuristic for isolated positive forecasts).

#### 2. Sustained Forecast Episode (`FORECAST_SUSTAINED_EPISODE`):
- **Trigger Condition:** Two or more adjacent, continuous positive windows ($\ge 2$ windows each having $\text{Score} \ge 0.12$).
- **Strict Temporal Continuity Requirement:**
  - Adjacent sequential index: $\text{window\_index}_{i+1} == \text{window\_index}_i + 1$.
  - Exact 60-second temporal step: $\Delta t = \text{timestamp}_{i+1} - \text{timestamp}_i == 60\text{ seconds}$ when timestamps are aligned to the 60-second aggregation windows.
- **Episode Disruption (Gap Rules):** If any window is missing, invalid, non-consecutive ($\text{index}_{i+1} \ne \text{index}_i + 1$), separated by a temporal gap ($\Delta t \ne 60\text{s}$), or has a sub-threshold score ($\text{Score} < 0.12$), the episode is **immediately broken**. A subsequent positive window after the gap starts a new, distinct evaluation.
- **No Duplicate Component Alerts:** When an episode is consolidated, the individual constituent windows **do NOT emit individual `FORECAST_SINGLE_WINDOW` alerts**. Exactly **ONE** consolidated alert is emitted for the entire multi-window episode.
- **Alert Output:**
  - **Title:** `Critical Alert: Sustained Multi-Window Attack Forecast ({N} Windows)`
  - **Description:** Reports start time of initial window, end time of final lookahead horizon, total duration ($N \times 60$ seconds), and the peak decision score observed during the episode.
  - **Severity:** `CRITICAL` (operational triage heuristic for sustained lookahead disruption).

#### 3. Concrete Sequence Example:

Consider a traffic sequence evaluated across 7 chronological intervals:

| Window | Timestamp | Decision Score | Status vs $\theta = 0.12$ | Continuity / Condition | Alert Emitted |
| :---: | :---: | :---: | :---: | :---: | :--- |
| **$W_0$** | `10:00:00` | 0.05 | Negative ($< 0.12$) | Normal baseline | **No Alert** (clean windows suppressed) |
| **$W_1$** | `10:01:00` | 0.18 | **Positive** ($\ge 0.12$) | **Isolated window** ($W_0$ normal, $W_2$ normal) | **Alert 1: `FORECAST_SINGLE_WINDOW` (WARNING)**<br>Forecasts upcoming window `[10:02:00, 10:03:00]`. Not an observed attack. |
| **$W_2$** | `10:02:00` | 0.04 | Negative ($< 0.12$) | Normal interval | **No Alert** |
| **$W_3$** | `10:03:00` | 0.22 | **Positive** ($\ge 0.12$) | Starts potential episode ($\text{index}=3$) | *Held for episode consolidation...* |
| **$W_4$** | `10:04:00` | 0.28 | **Positive** ($\ge 0.12$) | **Consecutive** ($\Delta t = 60\text{s}$, $\text{index}=4$) | **Alert 2: `FORECAST_SUSTAINED_EPISODE` (CRITICAL)**<br>Consolidates $W_3$ and $W_4$ into ONE alert covering horizon `[10:04:00, 10:06:00]`. Peak score: 28.00%. **No individual alerts emitted for $W_3$ or $W_4$.** |
| â€” | `10:05:00` | â€” | **Missing Window** | **Data gap / packet drop** | **Episode Broken.** Gap at `10:05:00` prevents $W_4$ from linking to $W_6$. |
| **$W_6$** | `10:06:00` | 0.19 | **Positive** ($\ge 0.12$) | **Isolated post-gap window** ($W_5$ missing, $W_7$ normal) | **Alert 3: `FORECAST_SINGLE_WINDOW` (WARNING)**<br>Forecasts upcoming window `[10:07:00, 10:08:00]`. Not an observed attack. |
| **$W_7$** | `10:07:00` | 0.03 | Negative ($< 0.12$) | Normal baseline | **No Alert** |

**Outcome:** Over this sequence, exactly **3 alerts** are generated (2 isolated WARNING alerts and 1 consolidated CRITICAL episode alert). No duplicate alerts are emitted for windows $W_3$ or $W_4$, and the missing-window gap safely halts episode continuation.

---

## 5. Collision-Proof Deduplication

### 5.1 Deterministic Fingerprint Formula
To ensure identical sessions replayed or re-ingested do not produce duplicate alertsâ€”while guaranteeing different sessions never suppress one anotherâ€”every alert calculates a SHA-256 fingerprint anchored to its specific scope:

1. **Detection Burst Alert:**
   $$\text{FP} = \text{SHA256}\left(\text{"DET_BURST:"} \parallel \text{session\_id} \parallel \text{top\_attack\_type} \parallel \text{str(malicious\_count)}\right)$$
2. **Detection Single-Flow Threat:**
   $$\text{FP} = \text{SHA256}\left(\text{"DET_FLOW:"} \parallel \text{session\_id} \parallel \text{str(flow\_index)} \parallel \text{predicted\_label}\right)$$
3. **Forecasting Isolated Window:**
   $$\text{FP} = \text{SHA256}\left(\text{"FC_WIN:"} \parallel \text{session\_id} \parallel \text{str(window\_index)} \parallel \text{target\_window\_start}\right)$$
4. **Forecasting Sustained Episode:**
   $$\text{FP} = \text{SHA256}\left(\text{"FC_EPISODE:"} \parallel \text{session\_id} \parallel \text{str(start\_idx)} \parallel \text{str(end\_idx)} \parallel \text{str(window\_count)}\right)$$

### 5.2 Conflict Resolution & Collision Safety
- **Cross-Session Independence:** Because `session_id` is a primary term in every formula, two sessions analyzing identical traffic at different times will generate completely distinct fingerprints. No genuine alert is ever suppressed by an earlier session.
- **Same-Session Replay:** If a user re-submits a batch or recalculates a session with identical IDs, the exact same fingerprint is generated.
- **Database Conflict Handling:** The database table defines `dedup_fingerprint TEXT UNIQUE NOT NULL`. Inserts use:
  ```sql
  INSERT OR IGNORE INTO system_alerts (...) VALUES (...);
  ```
  If a duplicate fingerprint is submitted, SQLite drops the insert cleanly without throwing an exception, without rolling back the transaction, and without corrupting existing records.

---

## 6. Evolved Database Schema

```sql
CREATE TABLE IF NOT EXISTS system_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT UNIQUE NOT NULL,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    source_subsystem TEXT NOT NULL CHECK(source_subsystem IN ('DETECTION', 'FORECASTING', 'SYSTEM')),
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('INFO', 'WARNING', 'CRITICAL')),
    alert_level TEXT NOT NULL, -- Legacy alias mirroring severity
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    attack_type TEXT DEFAULT 'NONE',
    session_id TEXT,
    model_decision_score REAL,
    threshold REAL,
    is_read INTEGER DEFAULT 0 CHECK(is_read IN (0, 1)),
    resolved INTEGER DEFAULT 0 CHECK(resolved IN (0, 1)),
    dedup_fingerprint TEXT UNIQUE NOT NULL
);

-- Performance Indexes
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON system_alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_unread ON system_alerts (is_read, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_subsystem ON system_alerts (source_subsystem);
CREATE INDEX IF NOT EXISTS idx_alerts_session_id ON system_alerts (session_id);
CREATE INDEX IF NOT EXISTS idx_alerts_fingerprint ON system_alerts (dedup_fingerprint);
```

---

## 7. REST API Endpoints Specification & Strict Validation

All endpoints operate under `/api/alerts` using strictly parameterized queries and bounded parameters.

### 7.1 Parameter Validation Policy

| Parameter | Type & Constraint | Behavior on Violation |
| :--- | :--- | :--- |
| `alert_id` | Text matching `^alt_(det|fc|sys)_[a-fA-F0-9]{8,16}$` | HTTP 400 `ValidationError: Invalid alert identifier format.` |
| `page` | Integer $\ge 1$ | HTTP 400 `ValidationError: 'page' must be a positive integer.` |
| `limit` | Integer between 1 and 100 | HTTP 400 `ValidationError: 'limit' must be an integer between 1 and 100.` |
| `status` | Must be one of `ALL`, `UNREAD_ONLY`, `READ_ONLY`, `UNRESOLVED_ONLY` | HTTP 400 `ValidationError: Invalid status filter '{val}'.` |
| `severity` | Must be one of `ALL`, `CRITICAL`, `WARNING`, `INFO` | HTTP 400 `ValidationError: Invalid severity filter '{val}'.` |
| `subsystem`| Must be one of `ALL`, `DETECTION`, `FORECASTING`, `SYSTEM` | HTTP 400 `ValidationError: Invalid subsystem filter '{val}'.` |

### 7.2 Endpoint Contracts

#### 1. `GET /api/alerts`
- **Purpose:** Paginated list of alerts matching filters.
- **Success (200 OK):**
  ```json
  {
    "status": "success",
    "page": 1,
    "page_size": 20,
    "total_records": 5,
    "total_pages": 1,
    "unread_count": 2,
    "records": [
      {
        "alert_id": "alt_fc_8b21c4e91024",
        "timestamp": "2026-11-24 14:30:00",
        "source_subsystem": "FORECASTING",
        "alert_type": "FORECAST_SUSTAINED_EPISODE",
        "severity": "CRITICAL",
        "title": "Critical Alert: Sustained Multi-Window Attack Forecast (3 Windows)",
        "description": "Continuous temporal sequence assessment in session fc_upload_4a12 forecasts persistent malicious traffic across 3 consecutive 60-second windows (14:31:00 to 14:34:00). Peak decision score: 42.00% (Threshold Î¸ = 0.12).",
        "attack_type": "FORECAST_ATTACK",
        "session_id": "fc_upload_4a12",
        "model_decision_score": 0.42,
        "threshold": 0.12,
        "is_read": 0,
        "resolved": 0
      }
    ]
  }
  ```

#### 2. `GET /api/alerts/unread-count`
- **Purpose:** Fast polling endpoint for navbar badge counts.
- **Success (200 OK):**
  ```json
  {
    "status": "success",
    "unread_count": 2,
    "critical_unread": 1,
    "warning_unread": 1,
    "info_unread": 0
  }
  ```

#### 3. `PATCH /api/alerts/<alert_id>/read`
- **Purpose:** Marks a single alert as read.
- **Idempotency:** Succeeds whether `is_read` was 0 or 1.
- **Success (200 OK):**
  ```json
  {
    "status": "success",
    "message": "Alert marked as read.",
    "alert_id": "alt_fc_8b21c4e91024",
    "is_read": 1
  }
  ```
- **Not Found (404 Not Found):** If valid format but ID does not exist in SQLite.

#### 4. `POST /api/alerts/mark-all-read`
- **Purpose:** Marks all matching unread alerts as read.
- **Optional Body:** `{"subsystem": "FORECASTING"}`.
- **Idempotency:** Always returns 200 OK with `updated_count: N` (returns 0 if none were unread).

#### 5. `DELETE /api/alerts/<alert_id>`
- **Purpose:** Deletes an alert from SQLite.
- **Success (200 OK):**
  ```json
  {
    "status": "success",
    "message": "Alert 'alt_fc_8b21c4e91024' was deleted successfully.",
    "alert_id": "alt_fc_8b21c4e91024"
  }
  ```
- **Not Found (404 Not Found):** If ID does not exist.

---

## 8. Failure Handling & Non-Blocking Resilience

Alert generation and persistence operate in an isolated fault domain. Under no circumstances may a failure in alert evaluation or database writing cause model inference to fail or delay:

```
[ Model Inference Succeeded ]
             â”‚
             â”œâ”€â”€â–º [ Step 1: Return HTTP 200 Predictions to Client ] (Primary Goal)
             â”‚
             â””â”€â”€â–º [ Step 2: Trigger Async/Non-Blocking Alert Worker ]
                        â”‚
                  â”Œâ”€â”€â”€â”€â”€â”´â”€â”€â”€â”€â”€â”
                  â–¼           â–¼
             [ Success ]  [ Failure (e.g. SQLite locked) ]
                  â”‚           â”‚
                  â–¼           â”œâ”€â”€â–º logger.warning("Alert creation failed: ...", exc_info=True)
             [ Alerts Saved ] â”œâ”€â”€â–º Attach response flag: alert_warning = "..."
                              â””â”€â”€â–º Do NOT raise exception; inference preserved intact
```

### Diagnostic Logging & Traceability
If alert generation or insertion fails:
1. **Log Output:** Written at `WARNING` level with complete exception traceback and session context:
   ```
   WARNING [src.app.services] Detection alert persistence failed for session 'det_3f89a1': database is locked
   Traceback (most recent call last):
     File "src/app/services.py", line 285, in persist_session
     ...
   ```
2. **API Diagnostic Warning Flag:** The session response includes an informative warning without altering status code 200:
   ```json
   {
     "status": "success",
     "session_id": "det_3f89a1",
     "history_saved": true,
     "alerts_generated": 0,
     "alert_warning": "Inference and history saved, but alerts could not be generated: database is locked"
   }
   ```

---

## 9. Privacy, Data Minimization, and XSS Protection

1. **Zero Raw Network Data:**
   - The alert table schema and description templates store no raw IP addresses, MAC addresses, or packet payload byte strings.
   - Flow identifiers rely exclusively on abstract logical indices (`flow_index`, `window_index`), destination port numbers (`80`, `443`, `8080`), and standard protocol names (`TCP`, `UDP`).
2. **XSS Protection:**
   - All string outputs (`title`, `description`, `attack_type`) are escaped via `escapeHTML()` on the frontend before being injected into the DOM.
3. **Parameterized SQL:**
   - All database reads and writes use strictly parameterized placeholders (`?`), precluding SQL injection.

---

## 10. Summary of Architectural Decisions

| Decision Area | Approved Approach | Scientific / Engineering Justification |
| :--- | :--- | :--- |
| **Existing Table** | Evolve `system_alerts` via transactional migration | Preserves legacy columns and backwards compatibility with test suites. |
| **Model Threshold** | Frozen at $\theta = 0.12$ | Immutable experimentally validated boundary for forecasting attack likelihood. |
| **Severity Logic** | Documented as Policy Heuristics (P-OTH) | Differentiates operational triage rules from intrinsic model physics. |
| **Anti-Flooding** | Threat-only alerts + episode grouping | Eliminates alert console flooding from clean runs and long attack bursts. |
| **Deduplication** | SHA-256 fingerprint + `INSERT OR IGNORE` | Prevents duplicate alerts on session replay without cross-session collision. |
| **Fault Domain** | Non-blocking alert persistence | Guarantees that alert system failures never block live network inference. |

---

*Phase 7.5.1 revision complete. No application code has been modified. Standing by for review before Phase 7.5.2.*
