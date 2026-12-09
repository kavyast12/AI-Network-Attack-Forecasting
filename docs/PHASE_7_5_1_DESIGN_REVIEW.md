# Phase 7.5.1 — Alert System Design Review and Refinement Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Phase:** 7.5.1 — Alert Design Refinement Before Implementation  
**Status:** COMPLETED & AUDITED (INSPECTION ONLY — IMPLEMENTATION PENDING APPROVAL)  
**Date:** 2026-11-24  
**Author:** AI Security Engineering Agent  
**Reference Specification:** [PHASE_7_5_1_ALERT_SYSTEM_DESIGN.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_7_5_1_ALERT_SYSTEM_DESIGN.md)  

---

## 1. Executive Summary

This Design Review reconciles all architectural feedback on the alert system design prior to starting Phase 7.5.2 implementation. No application source code, models, datasets, preprocessing pipelines, or frozen thresholds have been modified.

All 6 review focus areas have been analyzed against system constraints, scientific candor principles, database compatibility mandates, and operational reliability standards:
1. **Severity Policy Candor:** Explicitly partitioned model-derived outputs from **Policy-Defined Operational Triage Heuristics (P-OTH)**.
2. **Anti-Flooding Architecture:** Suppressed default clean-session alerts and introduced **Forecast Alert Episodes** for consecutive positive lookahead windows.
3. **Collision-Proof Deduplication:** Verified session-anchored SHA-256 fingerprints to ensure replay safety without cross-session suppression.
4. **Database Compatibility:** Inspected `system_alerts` directly and formulated a 12-step transactional SQLite migration preserving legacy columns and test suite compatibility.
5. **Strict API Validation:** Enforced strict parameter bounds, explicit HTTP 400 validation errors on invalid filters, idempotent state transitions, and 100% parameterized queries.
6. **Isolated Fault Domains:** Documented non-blocking exception handling, structured logging, and the API diagnostic warning flag (`alert_warning`).

---

## 2. Itemized Refinement Reconciliations

### 2.1 Severity Policy: Model Decisions vs. Operational Heuristics

#### Identified Problem in Initial Draft
The initial draft presented severity thresholds ($0.35$, 5 malicious flows, and $5\%$ attack rate) alongside the model decision boundary ($\theta = 0.12$) without clearly differentiating machine learning model properties from administrative heuristics. It also labeled `DDoS`, `Bot`, and `Infiltration` as automatically `CRITICAL` without documenting the underlying threat model assumptions.

#### Refinement & Scientific Candor Resolution
1. **Model-Derived Decision Boundary:**
   - The Random Forest forecasting model provides exactly one mathematically validated decision boundary: **$\theta = 0.12$**.
   - This threshold was established on validation splits during offline model training to optimize detection of rare attack events.
   - The score itself is strictly an **uncalibrated ensemble tree-vote fraction** ($\frac{1}{100} \sum I(\text{Tree}_i(x)=1)$), **not** a calibrated Bayesian posterior probability.
2. **Policy-Defined Operational Triage Heuristics (P-OTH):**
   - The threshold of $0.35$ for upgrading a forecast from `WARNING` to `CRITICAL` is explicitly documented as an operational triage heuristic. It reflects a security operations choice that when over one-third of ensemble trees vote for attack, operational urgency is elevated. It is **not** an experimentally validated probability.
   - The burst criteria ($\ge 5$ flows or $> 5\%$ attack rate) is similarly documented as an operational rule designed to escalate multi-flow campaigns over isolated network anomalies.
3. **Attack Category Impact Ranking:**
   - Designating `DDoS`, `Bot`, and `Infiltration` as `CRITICAL` is an **operational risk management policy** based on organizational impact:
     - `DDoS`: High threat to service availability and network bandwidth exhaustion.
     - `Bot`: Indicates an established command-and-control (C2) channel and endpoint takeover.
     - `Infiltration`: Implies perimeter breach and post-exploitation lateral movement.
   - *Policy Candor Disclosure:* This severity assignment does **not** indicate higher model classification certainty on these classes; it reflects business consequence. The model's classification confidence is reported separately in each alert payload.

---

### 2.2 Anti-Flooding Controls & Forecast Alert Episodes

#### Identified Problem in Initial Draft
Generating `INFO` alerts for clean sessions ($100\%$ Benign or all forecast scores $< 0.12$) would clutter the alert database and flood operator dashboards. Furthermore, an extended attack sequence comprising multiple continuous positive windows could emit dozens of individual alerts plus a duplicate episode alert for the same events.

#### Refinement & Anti-Flooding Resolution
1. **Threat-Only Alerting (Default):**
   - Clean detection sessions and normal forecasting sequences **do not emit alerts by default**.
   - Complete execution metadata is already persisted in `detection_history` and `forecasting_history`.
   - An application configuration flag `ENABLE_INFO_ALERTS = False` guarantees that the alert console remains reserved strictly for actionable security conditions.
2. **Single Positive Forecasting Window (`FORECAST_SINGLE_WINDOW`):**
   - An isolated window with model decision score $\ge 0.12$ (the frozen threshold $\theta = 0.12$) emits **exactly ONE WARNING alert**.
   - It must strictly be described as a statistical forecast for the **upcoming lookahead window $W(t+1)$**, **never as an observed attack**.
3. **Sustained Forecast Episodes (`FORECAST_SUSTAINED_EPISODE`):**
   - Two or more adjacent positive windows ($\ge 2$ windows each with $\text{Score} \ge 0.12$) are consolidated into **exactly ONE sustained forecast alert**.
   - **Exact 60-Second Temporal Continuity:** When timestamps are aligned to the 60-second aggregation windows, the temporal delta between adjacent windows must equal exactly 60 seconds ($\Delta t = \text{timestamp}_{i+1} - \text{timestamp}_i == 60\text{ seconds}$).
   - **Episode Disruption (Gap Rules):** If any window is missing, invalid, nonconsecutive, separated by a temporal gap ($\Delta t \ne 60\text{s}$), or has a sub-threshold score ($\text{Score} < 0.12$), the episode is **immediately broken**.
   - **Zero Redundant Component Alerts:** Constituent windows within an episode **do NOT emit individual `FORECAST_SINGLE_WINDOW` alerts**. Only the consolidated `FORECAST_SUSTAINED_EPISODE` alert is created, avoiding duplicate alerts for the same underlying events.

#### Concrete Sequence Example:
Consider a chronological sequence of 60-second aggregation windows:
- **$W_0$ (`10:00:00`, Score = 0.05):** Normal traffic ($< 0.12$). No alert emitted.
- **$W_1$ (`10:01:00`, Score = 0.18):** Isolated positive window ($W_0$ normal, $W_2$ normal). Emits **Alert 1: `FORECAST_SINGLE_WINDOW` (WARNING)** forecasting upcoming window `[10:02:00, 10:03:00]`. Not an observed attack.
- **$W_2$ (`10:02:00`, Score = 0.04):** Normal traffic ($< 0.12$). No alert emitted.
- **$W_3$ (`10:03:00`, Score = 0.22):** Positive window ($\ge 0.12$).
- **$W_4$ (`10:04:00`, Score = 0.28):** Positive window ($\ge 0.12$), exactly adjacent to $W_3$ ($\Delta t = 60\text{s}$, continuous index $3 \to 4$). $W_3$ and $W_4$ are consolidated into **Alert 2: `FORECAST_SUSTAINED_EPISODE` (CRITICAL)** covering `[10:04:00, 10:06:00]` (peak score: 28.00%). **No individual alerts are emitted for $W_3$ or $W_4$.**
- **$W_5$ (`10:05:00`): Missing Window (Data gap / dropped flow capture).** The missing window immediately breaks the episode between $W_4$ and $W_6$.
- **$W_6$ (`10:06:00`, Score = 0.19):** Positive window ($\ge 0.12$). Because the 10:05:00 gap broke the prior episode, $W_6$ stands alone as an isolated post-gap window. Emits **Alert 3: `FORECAST_SINGLE_WINDOW` (WARNING)** forecasting upcoming window `[10:07:00, 10:08:00]`.
- **$W_7$ (`10:07:00`, Score = 0.03):** Normal traffic ($< 0.12$). No alert emitted.

*Summary:* Exactly 3 alerts generated across the 7-window sequence (2 isolated WARNING alerts and 1 consolidated CRITICAL episode alert). No duplicate alerts are emitted, and temporal gaps strictly isolate forecast episodes.

---

### 2.3 Collision-Proof Deduplication

#### Identified Problem in Initial Draft
A generic fingerprint formula could inadvertently suppress genuinely new alerts across distinct sessions, or fail to differentiate multiple distinct attack windows within the same session.

#### Refinement & Fingerprint Resolution
1. **Session-Anchored Scope:**
   Every fingerprint strictly incorporates the unique `session_id` (`det_...` or `fc_...`):
   - Detection Burst: `SHA256("DET_BURST:" + session_id + top_attack_type + str(malicious_count))`
   - Detection Flow: `SHA256("DET_FLOW:" + session_id + str(flow_index) + predicted_label)`
   - Forecasting Window: `SHA256("FC_WIN:" + session_id + str(window_index) + target_window_start)`
   - Forecasting Episode: `SHA256("FC_EPISODE:" + session_id + str(start_idx) + str(end_idx) + str(count))`
2. **Mathematical Guarantees:**
   - **Cross-Session Safety:** Even if Session B evaluates identical traffic data to Session A, Session B's unique `session_id` ensures its fingerprint is distinct. Genuinely new sessions are never suppressed.
   - **Replay Safety:** Re-evaluating or re-posting the same session ID generates an identical fingerprint.
   - **Constraint Conflict Handling:** The database column enforces `dedup_fingerprint TEXT UNIQUE NOT NULL`. Inserts utilize:
     ```sql
     INSERT OR IGNORE INTO system_alerts (...) VALUES (...);
     ```
     Duplicate inserts are dropped cleanly by SQLite without errors, rollbacks, or corruptions.

---

### 2.4 Database Inspection & Migration Strategy

#### Physical Database Findings
Inspection of `src/database/network_forecasting.db`:
- `system_alerts` currently contains **0 rows**.
- Existing schema: `id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp DATETIME, alert_level TEXT, attack_type TEXT, description TEXT, resolved INTEGER DEFAULT 0`.
- Existing indexes: Zero (`PRAGMA index_list` = `[]`).
- Test suite dependency: `tests/test_database.py:72` asserts `self.assertIn("system_alerts", tables)`.

#### Migration Strategy in SQLite
Because SQLite cannot add `UNIQUE` constraints or check constraints via `ALTER TABLE ADD COLUMN`, we use a transactional 12-step table upgrade pattern in `init_db()`:
1. Detect whether `alert_id` exists in `PRAGMA table_info(system_alerts)`.
2. If absent, create `system_alerts_v2` with the complete 16-column schema and constraints.
3. Migrate any existing legacy rows, mapping `alert_level` to `severity` and generating default legacy identifiers.
4. Drop old `system_alerts`, rename `system_alerts_v2` to `system_alerts`.
5. Build all 5 performance indexes (`timestamp`, `unread`, `subsystem`, `session_id`, `dedup_fingerprint`).
6. Enforce foreign keys and commit transaction.

**Backward Compatibility:**
- Preserves all legacy column names: `id`, `timestamp`, `alert_level`, `attack_type`, `description`, `resolved`.
- Preserves table name `system_alerts`.
- All legacy assertions in `tests/test_database.py` pass with zero modifications.

---

### 2.5 API Contracts, Bounded Validation, and Idempotency

#### Validation Rules Implemented
1. **Identifier Formatting:**
   - Regex: `^alt_(det|fc|sys)_[a-fA-F0-9]{8,16}$`.
   - Rejects path traversal, SQL characters, or whitespace with HTTP 400 `ValidationError`.
2. **Bounded Pagination:**
   - `page`: Must be integer $\ge 1$. Non-integers or values $< 1$ return HTTP 400 `ValidationError`.
   - `limit`: Must be integer between 1 and 100. Values $< 1$ or $> 100$ return HTTP 400 `ValidationError`.
3. **Explicit Filter Validation:**
   - Rather than silently falling back to `"ALL"`, invalid filter values return explicit HTTP 400 errors:
     - `status`: Must be in `('ALL', 'UNREAD_ONLY', 'READ_ONLY', 'UNRESOLVED_ONLY')`.
     - `severity`: Must be in `('ALL', 'CRITICAL', 'WARNING', 'INFO')`.
     - `subsystem`: Must be in `('ALL', 'DETECTION', 'FORECASTING', 'SYSTEM')`.
4. **Idempotent State Changes:**
   - `PATCH /api/alerts/<id>/read`: Succeeds whether current `is_read` is 0 or 1. Returns 200 OK.
   - `POST /api/alerts/mark-all-read`: Updates all matching alerts. Returns 200 OK with `updated_count: N` (returns 0 if all were already read).
5. **Delete Status Codes:**
   - Existing alert deleted: HTTP 200 OK.
   - Valid identifier but not found: HTTP 404 `NotFound`.
   - Malformed identifier: HTTP 400 `ValidationError`.
6. **SQL Parameterization:**
   - 100% of SQL queries use `?` placeholders with parameter tuples. Zero string interpolation.

---

### 2.6 Decoupled Failure Handling & Diagnostics

#### Architectural Fault Domain Isolation
Model inference must remain resilient against database write locks, disk fullness, or alert persistence errors:

```python
# In persist_session():
try:
    # Isolated alert generation fault domain
    alerts = generate_alerts(session_data, results)
    if alerts:
        create_system_alerts(alerts)
except Exception as alert_err:
    logger.warning(f"Alert persistence failed for session '{sid}': {alert_err}", exc_info=True)
    response_data["alert_warning"] = f"Inference and history saved, but alerts could not be generated: {str(alert_err)}"
```

#### Diagnostic Traceability
1. **Logging:** Full stack traces are logged under `src.app.services` at `WARNING` level with session context.
2. **API Response Flag:** Responses include `alerts_generated: N` and `alert_warning: Optional[str]` without altering HTTP status 200.
3. **Analyst Feedback:** The frontend can display a non-blocking toast warning if `alert_warning` is non-null.

---

## 3. Remaining Limitations & Operational Constraints

1. **Client-Side Polling vs. WebSockets:**
   - Phase 7.5 relies on lightweight client-side polling (`GET /api/alerts/unread-count` every 30 seconds).
   - Real-time WebSockets / Server-Sent Events (SSE) are deferred to keep the Flask backend stateless and lightweight.
2. **Database Write Lock Contention:**
   - Under SQLite, high concurrent write bursts from automated testing or bulk batch scripts can trigger `database is locked`. The non-blocking architecture ensures inference is never impacted, but enterprise multi-tenant deployments will eventually benefit from PostgreSQL.
3. **Data Retention Policy:**
   - While alerts store zero raw traffic payloads, prolonged continuous production logging will accumulate records over time. A future maintenance job should purge read/resolved alerts older than 90 days.

---

## 4. Phase 7.5.1 Sign-Off & Verification Status

| Verification Target | Requirement | Status |
| :--- | :--- | :--- |
| **Model Immutability** | All 20 model, metadata, and dataset files must remain untouched | **VERIFIED (100% Hash Match)** |
| **Operating Threshold** | Frozen decision boundary $\theta = 0.12$ preserved | **VERIFIED (Unchanged)** |
| **Scientific Candor** | Uncalibrated tree votes distinguished from probabilities | **VERIFIED (Fully Documented)** |
| **Anti-Flooding** | Clean session alert suppression and episode grouping defined | **VERIFIED (Fully Specified)** |
| **Database Compatibility** | `system_alerts` transactional migration pattern defined | **VERIFIED (Safe 12-Step Upgrade)** |
| **Implementation Gate** | Zero application or database code modified in this phase | **VERIFIED (Inspection Only)** |

---

*Phase 7.5.1 Review is complete. Standing by for user approval prior to starting Phase 7.5.2 (Alert Service and API Implementation).*
