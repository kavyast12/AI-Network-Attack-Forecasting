# Dashboard Metric Semantics Audit Report (Read-Only)

**Audited Project Copy:** `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting`
**Audit Date:** November 30, 2026
**Mode:** Strictly Read-Only Audit (zero changes to source files, database records, models, or frontend assets)

---

## 1. Executive Summary

Yes â€” your suspicion is **confirmed**. The non-zero values displayed on the Overview dashboard immediately after application startup are **all-time historical aggregates** queried from `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting\src\database\network_forecasting.db`, spanning persisted sessions from `2026-11-23` through `2026-11-30`.

The dashboard does **not** track or isolate current-process / current-browser-session activity, and several UI labels (notably `"Session Telemetry Summary"`, `"Recent Inspection Events"`, `"Events Logged"`, and `"Baseline security status"`) imply current-session or live-stream scope even though the underlying SQL queries aggregate lifetime persisted history.

---

## 2. Question-by-Question Verification

### Q1. Which database tables and columns supply each dashboard metric?

Data flows from [src/database/db.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/db.py#L939-L1165) (`get_dashboard_telemetry_metrics()`) &rarr; [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L187-L205) (`GET /api/metrics`) &rarr; [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js#L213-L280), while the navigation alert badges are supplied by `get_unread_alert_counts()` (`GET /api/alerts/unread-count`) &rarr; [frontend/static/js/main.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/main.js#L91-L128):

| Dashboard UI Element | API Field | Source Table(s) & Columns | SQL Filter / Aggregation | Observed Value (Current DB) |
|---|---|---|---|---|
| **Total Flows Analyzed** (`#kpi-total-flows`) | `total_flows_inspected` | `detection_history.total_flows` | `COALESCE(SUM(total_flows), 0)` where `analysis_status = 'COMPLETED'` | `565,460` |
| **Attacks Detected** (`#kpi-attacks-detected`) | `attacks_detected` | `detection_history.malicious_count` | `COALESCE(SUM(malicious_count), 0)` where `analysis_status = 'COMPLETED'` | `12,121` |
| *(API only; no dedicated KPI card)* | `normal_flows` | `detection_history.benign_count` | `COALESCE(SUM(benign_count), 0)` where `analysis_status = 'COMPLETED'` | `553,339` |
| **Detected Attack Distribution** (`#attackTypeChart`) | `attack_distribution` | `detection_history.class_distribution` | JSON parsed across all `COMPLETED` rows; sums every key except `"BENIGN"` | 10 categories summing to `12,121` (`DDoS`: 11,109, `Bot`: 701, etc.) |
| **Forecasted Attack Windows** (`#kpi-forecasted-windows`) | `forecasted_attack_windows` | `forecasting_history.attack_windows` | `COALESCE(SUM(attack_windows), 0)` where `analysis_status = 'COMPLETED'` | `45` |
| **System Threat Level** (`#kpi-risk-level`) | `risk_level` | `system_alerts.is_read`, `system_alerts.severity`, `detection_history.malicious_count`, `forecasting_history.attack_windows` | `"CRITICAL"` if unread CRITICAL alerts > 0; else `"ELEVATED"` if `attacks_detected > 0` or `forecasted_attack_windows > 0` or unread WARNING alerts > 0; else `"NOMINAL"` | `"ELEVATED"` *(0 unread CRITICAL, but lifetime `attacks_detected > 0` & `forecasted_attack_windows > 0`)* |
| **Temporal Window Threat Probability Trend** (`#trafficTrendChart`) | `temporal_trend` | `forecasting_history` (`session_id`, `timestamp`, `latest_decision_score`, `applied_threshold`, `latest_forecast_status`, `windows_aggregated`, `attack_windows`) | `WHERE analysis_status = 'COMPLETED' ORDER BY id ASC LIMIT 20` | 4 session points |
| **Recent Inspection Events badge** (`#activity-count-badge`) | `total_flows_inspected` | `detection_history.total_flows` | Formatted as `` `${total.toLocaleString()} Events Logged` `` | `"565,460 Events Logged"` |
| **Recent Inspection Events feed** (`#activity-container`) | `recent_activity` | `system_alerts` (`alert_id`, `timestamp`, `source_subsystem`, `alert_type`, `severity`, `title`, `attack_type`, `model_decision_score`, `is_read`) | `ORDER BY id DESC LIMIT 5` (no `is_read` filter) | Latest 5 alerts (`2026-11-30 10:55:29`â€“`10:55:30` UTC) |
| **Alerts & Threats badges** (`#alerts-nav-badge`, `#top-bar-alert-badge`) | `unread_count`, `critical_unread` | `system_alerts` (`is_read`, `severity`) via `/api/alerts/unread-count` | `COUNT(*)` where `is_read = 0` | `0` unread (badges hidden) |
| *(API only; unused by `dashboard.js`)* | `telemetry_metadata` | `detection_history`, `forecasting_history`, `system_alerts` | Session counts (`1,173` det, `4` fc), `forecasting_input_flows` (`234,751`), `forecasting_windows_aggregated` (`112`), unread alert counts (`0`) | Present in JSON |

---

### Q2. Are the displayed values all-time historical aggregates, latest-session metrics, or current-process metrics?

- **All-Time Historical Aggregates:**
  - `Total Flows Analyzed` (`565,460`), `Attacks Detected` (`12,121`), `Forecasted Attack Windows` (`45`), `Detected Attack Distribution`, and `#activity-count-badge` (`565,460 Events Logged`) are **all-time historical aggregates** over every `COMPLETED` row in `detection_history` and `forecasting_history` since `2026-11-23`.
- **Latest-N Persisted Records / Session-Level Historical Series:**
  - `Recent Inspection Events` (`#activity-container`) displays the **latest 5 rows** from `system_alerts` (`ORDER BY id DESC LIMIT 5`) across all time (including alerts already marked read).
  - `Temporal Window Threat Probability Trend` (`#trafficTrendChart`) plots per-session `latest_decision_score` from the **first 20** (`ORDER BY id ASC LIMIT 20`) `COMPLETED` sessions in `forecasting_history`.
- **Hybrid (Unread Alert State + All-Time History):**
  - `System Threat Level` (`risk_level`) checks current unread critical/warning alerts (`is_read = 0`), **but falls back to `"ELEVATED"` whenever all-time `attacks_detected > 0` or `forecasted_attack_windows > 0`**.
- **Current-Process Metrics:**
  - **None.** No metric on the Overview dashboard is scoped to the current Flask process lifetime.

---

### Q3. Does the dashboard distinguish historical results from activity in the current application session?

**No.** There is no process start timestamp, current-session tracking, time-window filter (`Last 24h` / `This Run`), or visual badge differentiating persisted historical records from operations executed after the most recent server startup.

---

### Q4. Are forecasting metrics based only on persisted forecasting sessions?

**Yes.**
- `forecasted_attack_windows`, `temporal_trend`, and `telemetry_metadata.forecasting_*` query `forecasting_history WHERE analysis_status = 'COMPLETED'` only.
- Unpersisted in-memory predictions â€” such as Mode 2 single-window forecasts from `/predict` (`POST /api/forecast` without `save_history: true`) and any `PARTIAL` or `FAILED` runs â€” are excluded.
- *(Note: The Forecasting Engine readiness card `#fc-feature-count` and `#fc-threshold` comes from `GET /api/health` and reflects the loaded model metadata rather than database history.)*

---

### Q5. Can the latest detection and forecasting session timestamps be retrieved?

- **From SQLite and existing History APIs: Yes.**
  Both `detection_history` and `forecasting_history` store UTC `timestamp` columns indexed by `idx_detection_history_timestamp` and `idx_forecasting_history_timestamp`:
  - **Latest detection session (DB read-only check):** `id=1173`, `session_id='det_e32b1ade03ae'`, `filename='batch_detection.json'`, `timestamp='2026-11-30 10:55:30'` UTC (`500` flows, `5` attacks, `COMPLETED`). Also retrievable via `GET /api/history/detection?page=1&limit=1`.
  - **Latest forecasting session (DB read-only check):** `id=4`, `session_id='forecasting_ddos_test'`, `filename='forecasting_ddos_test.csv'`, `timestamp='2026-11-25 09:18:06'` UTC (`9,000` input flows, `13` windows, `3` attack windows, `COMPLETED`). Also retrievable via `GET /api/history/forecasting?page=1&limit=1`.
- **From `GET /api/metrics`: Only partially/indirectly.**
  `/api/metrics` does **not** return dedicated `latest_detection_timestamp` or `latest_forecasting_timestamp` fields. Forecasting timestamps appear in `temporal_trend[].timestamp` (subject to `ORDER BY id ASC LIMIT 20`), and alert timestamps appear in `recent_activity[].timestamp` (only for sessions that triggered an alert).

---

### Q6. Are any values hardcoded or misleadingly labelled as live/current?

- **Hardcoded metric values:** **None** in `GET /api/metrics` (queries SQLite directly; returns zeros/empty lists only when the DB is empty or uninitialized).
  - In [frontend/templates/index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L38-L74), initial template placeholders (`15 Flow Classes`, `70 Features`, `29 Features (Base + Lags)`, `Î¸ = 0.12`) are overwritten dynamically by `applyHealthData()` from `/api/health`. Static labels (`Multi-Class Argmax`, `1-Minute Ahead`, `15 Trained Categories`) describe fixed model capabilities.
- **Misleading / ambiguous labels in [frontend/templates/index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html) and [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js):**
  1. **`"Session Telemetry Summary"`** ([index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L81)): Suggests current-session telemetry, whereas the KPIs underneath display **all-time historical totals** across `1,173` detection sessions and `4` forecasting sessions.
  2. **`"No attack records in this session yet."`** ([index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L117)): Uses `"this session"` phrasing even though the chart renders all-time persisted attack categories.
  3. **`"Baseline security status"` (`System Threat Level`)** ([index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L101)): Because `risk_level` stays `"ELEVATED"` whenever historical `attacks_detected > 0` or `forecasted_attack_windows > 0`, the threat level remains `"ELEVATED"` permanently after any past attack even when all alerts are resolved/read (`unread_alerts_total = 0`).
  4. **`"Recent Inspection Events"` & `"565,460 Events Logged"`** ([index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L144-L145), [dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js#L264)):
     - The `#activity-count-badge` count (`565,460`) is actually **`total_flows_inspected`** (individual network flows), not inspection sessions (`1,173`) or alert events (`484`).
     - The `#activity-container` list renders **alerts from `system_alerts`** (latest 5), meaning clean detection/forecasting runs (which do not generate alerts by default) never appear under `"Recent Inspection Events"`.
  5. **`"Temporal Window Threat Probability Trend"`** ([index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L126), [dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js#L470-L505)):
     - Queries `forecasting_history` (session-level `latest_decision_score`, ordered `id ASC LIMIT 20` â€” earliest 20 sessions rather than most recent 20) rather than granular 60-second windows from `forecasting_window_records`.
     - Labels the plotted metric `"Decision Score"` on a `0`â€“`1.0` scale, while the card header says `"Probability Trend"` (though the underlying model output is an uncalibrated Random Forest tree-vote fraction).

---

### Q7. Does the dashboard correctly show zero or an appropriate empty state when the database has no history?

- **Yes, when all history tables are empty (or uninitialized):**
  - Verified directly by calling `get_dashboard_telemetry_metrics(db_path=":memory:")`: returns `total_flows_inspected: 0`, `attacks_detected: 0`, `normal_flows: 0`, `attack_distribution: {}`, `forecasted_attack_windows: 0`, `risk_level: "NOMINAL"`, `temporal_trend: []`, `recent_activity: []`.
  - In `dashboard.js`, `applyMetricsData()` renders `"0"`, `"0"`, `"0"`, `"NOMINAL"` (green), `"0 Events Logged"`, displays both chart empty overlays (`#attack-chart-empty`, `#trend-chart-empty`), and renders the `"No Network Activity Logged Yet"` empty box in `#activity-container`.
- **Two edge-case exceptions when partial history exists:**
  1. **100% Benign Detection History (`total_flows_inspected > 0`, `attack_distribution: {}`):** `applyMetricsData()` checks `total === 0 || Object.keys(breakdown).length === 0`, so both chart overlays remain visible (even if `temporal_trend` has forecasting sessions).
  2. **Forecasting-Only History (`total_flows_inspected === 0`, `temporal_trend.length > 0`):** Because `total === 0`, `renderEmptyCharts()` is called and `#trafficTrendChart` remains hidden behind `#trend-chart-empty`.
