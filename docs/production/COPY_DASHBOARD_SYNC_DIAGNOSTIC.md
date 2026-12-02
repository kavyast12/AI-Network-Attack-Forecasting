# Copy Dashboard Synchronization Diagnostic Report (Read-Only)

**Project Copy Path:** `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting`
**Audit Date:** November 30, 2026
**Mode:** Strictly Read-Only Diagnosis (zero source, database, model, configuration, or dependency modifications)

---

## 1. Executive Summary & Exact Root Cause

### Exact Root Cause
The copied project is missing the backend dashboard-synchronization implementation. Specifically:

1. **Primary Root Cause â€” Hardcoded `/api/metrics` Stub & Missing `get_dashboard_telemetry_metrics()`:**
   In [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L185-L194), `GET /api/metrics` does **not** query the SQLite database at all. It returns a hardcoded Phase 6.1 cold-start JSON stub:
   ```python
   return jsonify({
       "total_flows_inspected": 0,
       "attacks_detected": 0,
       "normal_flows": 0,
       "attack_distribution": {},
       "risk_level": "NOMINAL"
   })
   ```
   Furthermore, `get_dashboard_telemetry_metrics()` **does not exist** anywhere in [src/database/db.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/db.py) or elsewhere in this repository copy.

2. **Why `Forecasted Attack Windows` Displays `N/A`:**
   Because `GET /api/metrics` omits both `forecasted_attack_windows` and `forecasted_windows_count`, [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js#L221-L247) deliberately resolves `windowsVal = null` and renders `"N/A"` on `#kpi-forecasted-windows` (implementing the Phase 7.1.2.1 missing-value safeguard).

3. **Why `Alerts & Threats` Badge Differs from the Overview KPIs:**
   The sidebar and top-bar `Alerts & Threats` badges (`#alerts-nav-badge`, `#top-bar-alert-badge`) are populated by [frontend/static/js/main.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/main.js#L91-L128) via `GET /api/alerts/unread-count`, which **does** query SQLite (`system_alerts WHERE is_read = 0`) and returns **`49` unread alerts** (`46` CRITICAL, `3` WARNING). Thus, the badge count is consistent with the database and `/api/history/summary`, while the Overview dashboard metrics appear stuck at `0` / `N/A` solely because `/api/metrics` is still stubbed.

4. **Secondary Frontend Gaps in This Copy:**
   Even if `/api/metrics` returned live database counts, [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js) and [frontend/templates/index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html) in this copy have three additional synchronization/rendering limitations:
   - `initDashboard()` (`dashboard.js` line 36) only auto-polls `fetchHealthStatus` every 30s (`setInterval(fetchHealthStatus, 30000)`), not `fetchMetricsTelemetry`.
   - `applyMetricsData()` updates `#activity-count-badge` (`"<total_flows_inspected> Events Logged"`) but **never updates `#activity-container`**, leaving the static `"No Network Activity Logged Yet"` empty-state HTML in place.
   - `renderActiveCharts()` (`dashboard.js` lines 344-388) instantiates `#attackTypeChart` (`attackTypeChartInstance`) but **never instantiates `#trafficTrendChart`** (`trafficTrendChartInstance`), even when hiding `#trend-chart-empty`.

---

## 2. Project Version & Synchronization Diff Analysis

### 2.1 Presence of Dashboard Synchronization Changes
This copy **does not contain** the dashboard synchronization changes. Inspection of file modification timestamps and source code shows this copy matches the pre-sync Phase 7.1.2.1 / Phase 8.3â€“8.4.1 codebase:
- [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js) (last modified `2026-11-23`)
- [frontend/templates/index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html) (last modified `2026-11-23`)
- [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py) (last modified `2026-11-24`)
- [src/database/db.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/db.py) (last modified `2026-11-25`)
- [src/database/network_forecasting.db](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/network_forecasting.db) (last modified `2026-11-30 15:24`)

*(Note: This workspace is not a Git repository, and any external original project directory outside `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting` was not accessed in accordance with read-only workspace boundaries.)*

### 2.2 Comparison of `/api/metrics` and `get_dashboard_telemetry_metrics()`
| Component | Expected Synchronized Behavior | Actual Code in This Copy |
|---|---|---|
| `src/database/db.py` | Provides `get_dashboard_telemetry_metrics()` aggregating detection, forecasting, class distribution, trend, and recent events | **Missing.** Only `get_history_summary_metrics()` (lines 874-936), `get_detection_history()`, `get_forecasting_history()`, and `get_unread_alert_counts()` exist. |
| `src/app/routes.py` (`GET /api/metrics`) | Queries database metrics via `get_dashboard_telemetry_metrics()` and returns live totals + `forecasted_attack_windows` | Lines 185-194 return hardcoded zeros (`0`, `{}`, `"NOMINAL"`) and omit `forecasted_attack_windows`. |
| `src/app/services.py` (`ForecastingService`) | N/A or DB-backed summary | Lines 624-630 (`fetch_dashboard_summary`, `fetch_recent_logs`) are also unused stubs returning `{"total_forecasts": 0, "attack_forecasts": 0}` and `[]`. |
| `tests/test_routes.py` | Tests live/DB-backed `/api/metrics` | Lines 201-223 (`test_metrics_endpoint_flat_schema`, `test_metrics_endpoint_cold_start_values`) explicitly assert `/api/metrics` returns `0`s. |

### 2.3 Frontend `dashboard.js` Endpoints & Response Fields
- **Endpoints called by `dashboard.js`:**
  - `GET /api/health` (`fetchHealthStatus()`, line 187) â€” matches flat schema in `routes.py` lines 90-119 (`status`, `detection_model_loaded`, `expected_feature_count`, `supported_class_count`, `forecasting_model_loaded`, `forecasting_expected_feature_count`, `forecasting_threshold`). Both ML engines correctly render `"Ready (Online)"`.
  - `GET /api/metrics` (`fetchMetricsTelemetry()`, line 303) â€” expects flat fields:
    - `total_flows_inspected` &rarr; `#kpi-total-flows` and `#activity-count-badge`
    - `attacks_detected` &rarr; `#kpi-attacks-detected`
    - `forecasted_attack_windows` or `forecasted_windows_count` &rarr; `#kpi-forecasted-windows` (renders `"N/A"` if missing)
    - `attack_distribution` &rarr; `#attackTypeChart`
    - `risk_level` &rarr; `#kpi-risk-level`
- **Endpoints NOT called by `dashboard.js`:** `/api/history/summary`, `/api/history/detection`, `/api/history/forecasting`.

---

## 3. Database Connection Verification

### 3.1 Exact SQLite Path Used by This Copy
Defined in [src/config.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/config.py#L10-L15) and [src/config.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/config.py#L68):
- `BASE_DIR`: `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting`
- `DATABASE_PATH` / `Config.DATABASE`:
  `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting\src\database\network_forecasting.db`

In [src/database/db.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/db.py#L107-L128), `get_db_connection()` resolves `current_app.config["DATABASE"]` (or falls back to `Config.DATABASE`). Source scan across `src/`, `frontend/`, and `run.py` confirmed **zero** hardcoded references to any external/original directory path.

### 3.2 Read-Only Database State Inspection
Inspected `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting\src\database\network_forecasting.db` (`2,519,040` bytes, `PRAGMA journal_mode = wal`) via SQLite read-only URI (`?mode=ro`):

| Table | Row Count | Notes |
|---|---:|---|
| `detection_history` | 1,154 | All `COMPLETED`; includes **54 sessions** written on `2026-11-30 09:54:47`â€“`09:54:51` UTC (`15:24:47`â€“`15:24:51` IST) totaling **27,000 flows** and **8,835 attacks** |
| `detection_threat_records` | 9,626 | Detailed flagged threat records across detection sessions |
| `forecasting_history` | 4 | All `COMPLETED`; `234,751` input flows, `112` windows aggregated, `104` valid samples, `45` attack windows (latest on `2026-11-25 09:18:06` UTC) |
| `forecasting_window_records` | 104 | Granular 60s window records |
| `system_alerts` | 467 | **49 unread** (`46 CRITICAL`, `3 WARNING`, `0 INFO`), all generated on `2026-11-30` |
| `attack_predictions` | 0 | Legacy table (unused) |

**Lifetime Aggregates in SQLite (`COMPLETED` sessions):**
- Detection: `1,154` sessions, `556,958` total flows, `9,626` malicious flows (`547,332` `BENIGN` + `9,626` across 10 attack categories: `DDoS`: 8,672, `Bot`: 651, `DoS Hulk`: 267, `Web Attack - XSS`: 18, `DoS slowloris`: 8, `DoS GoldenEye`: 4, `Web Attack - Brute Force`: 2, `FTP-Patator`: 2, `DoS Slowhttptest`: 1, `Web Attack - SQL Injection`: 1).
- Forecasting: `4` sessions, `234,751` input flows, `112` windows aggregated, `104` valid samples, `45` attack windows.

### 3.3 Does `/api/metrics` Read from the Same Database?
**No.** `/api/metrics` reads from **no database at all**. By contrast, `/api/history/summary` (`get_history_summary_metrics()`) and `/api/alerts/unread-count` (`get_unread_alert_counts()`) both read directly from `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting\src\database\network_forecasting.db`.

---

## 4. Inspected API Responses & Alerts Badge Consistency

Captured directly via Flask `create_app(Config).test_client()` against this copy (read-only `GET` requests):

### 4.1 `GET /api/health` &rarr; `HTTP 200`
```json
{
  "application": "AI-Based Network Attack Forecasting System",
  "detection_model_loaded": true,
  "expected_feature_count": 70,
  "forecasting_expected_feature_count": 29,
  "forecasting_model_loaded": true,
  "forecasting_threshold": 0.12,
  "status": "healthy",
  "supported_class_count": 15
}
```
- **Assessment:** Healthy, no errors. Explains why both engine cards show `"Ready (Online)"`.

### 4.2 `GET /api/metrics` &rarr; `HTTP 200`
```json
{
  "attack_distribution": {},
  "attacks_detected": 0,
  "normal_flows": 0,
  "risk_level": "NOMINAL",
  "total_flows_inspected": 0
}
```
- **Assessment:** Returns hardcoded cold-start zeros despite `556,958` detection flows (`9,626` attacks) and `45` forecasted attack windows in SQLite. Also **missing** `forecasted_attack_windows` (causing `"N/A"` in the UI), recent events list, and temporal trend window points.

### 4.3 `GET /api/history/summary` &rarr; `HTTP 200`
```json
{
  "status": "success",
  "summary": {
    "detection": {
      "total_attacks": 9626,
      "total_flows": 556958,
      "total_sessions": 1154
    },
    "forecasting": {
      "attack_windows": 45,
      "total_flows": 234751,
      "total_sessions": 4,
      "total_windows": 112,
      "valid_samples": 104
    },
    "overall": {
      "total_audit_sessions": 1158,
      "total_flows_inspected": 791709,
      "total_threats_identified": 9671
    }
  }
}
```
- **Assessment:** Accurate and directly reflects SQLite persistence.

### 4.4 `GET /api/alerts/unread-count` &rarr; `HTTP 200`
```json
{
  "critical_unread": 46,
  "info_unread": 0,
  "status": "success",
  "unread_count": 49,
  "warning_unread": 3
}
```
- **Alerts & Threats Badge Consistency:**
  - Consistent with SQLite `system_alerts` (`49` unread alerts out of `467` total alerts; `46` CRITICAL + `3` WARNING, all created by the `2026-11-30` detection batches).
  - Semantically represents **unread alert notifications** (`is_read = 0`), not raw flow/attack totals (`9,626`), and does **not** include older already-read forecasting/detection alerts (`418` alerts have `is_read = 1`).
  - Only appears contradictory to the Overview page because `/api/metrics` is hardcoded to zeros while `/api/alerts/unread-count` queries SQLite.

---

## 5. Frontend Synchronization Inspection

1. **Initialization & Polling ([frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js#L19-L37)):**
   - On `DOMContentLoaded`, `initDashboard()` executes `fetchHealthStatus()` and `fetchMetricsTelemetry()` once, binds `#refresh-dashboard-btn`, and registers `setInterval(fetchHealthStatus, 30000)`.
   - `fetchMetricsTelemetry()` is **not** included in the 30-second interval timer.
2. **Rendering & Unit Tests:**
   - `node --test tests/test_dashboard_js.test.js` executed cleanly (**9/9 tests passed**), confirming `applyMetricsData()` correctly parses flat `/api/metrics` responses when provided and falls back to `"0"` / `"N/A"` / `"0 Events Logged"` when `/api/metrics` returns zeros without `forecasted_attack_windows`.
   - `dashboard.js` **never populates `#activity-container`** (the `"Recent Inspection Events"` card body remains the static empty-state HTML from `index.html` lines 149-157) and **never creates a Chart.js instance for `#trafficTrendChart`**.
3. **Live Browser Console / Network State:**
   - No live Flask server was listening on `127.0.0.1:5000` during this read-only inspection (`Get-NetTCPConnection -LocalPort 5000` returned empty), so live browser DevTools console/network logs were not captured. However, `app.test_client()` confirmed HTTP 200 responses with no server errors, and `dashboard.js` source confirms the displayed `0` / `N/A` / `0 Events Logged` values come directly from `/api/metrics`'s HTTP 200 JSON response rather than client-side caching or failed fetches (failed fetches would display `"Unavailable"` on `#kpi-forecasted-windows`).

---

## 6. Detection and Forecasting Persistence Trace

### 6.1 Detection Request Trace (`POST /api/detect`)
1. **Frontend:** [frontend/static/js/detection.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/detection.js#L759-L763) (500-flow CSV chunks) and line 1183 (single-flow demo) send `POST /api/detect`.
2. **Route & Service:** `detect()` in [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L122-L182) calls `service.detect_flows(payload)`. On HTTP 200, it unconditionally calls `service.persist_session(...)`.
3. **Persistence:** `DetectionService.persist_session()` in [src/app/services.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/services.py#L190-L293) calls `create_detection_session()` (writing to `detection_history` with `analysis_status='COMPLETED'` and `detection_threat_records` capped at 1,000) and `AlertService.process_detection_session()` (writing `CRITICAL`/`WARNING` alerts to `system_alerts` when `malicious_count > 0`).
4. **Result:** **Persisted reliably** to `src/database/network_forecasting.db` (evidenced by 54 new sessions on `2026-11-30`). Included in `/api/history/summary` and `/api/alerts/unread-count`, **excluded** from `/api/metrics` because `/api/metrics` is a hardcoded stub.

### 6.2 Forecasting Request Trace (`POST /api/forecast/upload` vs `POST /api/forecast`)
1. **Batch CSV Upload (`POST /api/forecast/upload`):**
   - Frontend [frontend/static/js/forecasting.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/forecasting.js#L662-L712) uploads `.csv` via `XMLHttpRequest`.
   - `forecast_upload()` in [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L320-L415) aggregates 60s windows (`ForecastingAggregator.process_csv`), runs `service.forecast_windows()`, and **unconditionally** calls `service.persist_session(...)` -> `create_forecasting_session()` (`forecasting_history`, `forecasting_window_records`) + `AlertService.process_forecasting_session()`.
   - **Result:** **Persisted reliably** (4 sessions, 104 windows in DB). Included in `/api/history/summary`, **excluded** from `/api/metrics`.
2. **Single-Window Vector Testbed (`POST /api/forecast`):**
   - Frontend [frontend/static/js/forecasting.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/forecasting.js#L1131-L1135) sends `{ windows: [featureVector] }` **without** `save_history: true`.
   - `forecast_attack()` in [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L251-L317) defaults `save_history` to `False` (`_parse_save_history_opt_in()`, line 248).
   - **Result:** Single-window UI testbed predictions run **in-memory only** and are **not persisted** unless `save_history=true` is explicitly supplied. (By design per `API_DOCUMENTATION.md`.)

---

## 7. Recommended Minimal Fix (Awaiting Approval)

1. **Add `get_dashboard_telemetry_metrics()` in [src/database/db.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/db.py):**
   Query `detection_history` (`analysis_status = 'COMPLETED'`) and `forecasting_history` / `forecasting_window_records` from the same `get_db_connection()` path to return:
   - `total_flows_inspected` (from `detection_history.total_flows`, or combined per intended dashboard contract)
   - `attacks_detected` (`SUM(malicious_count)`)
   - `normal_flows` (`SUM(benign_count)`)
   - `attack_distribution` (aggregated non-BENIGN / class counts from `class_distribution` JSON)
   - `forecasted_attack_windows` (`SUM(attack_windows)` from `forecasting_history` where `analysis_status = 'COMPLETED'`)
   - `risk_level` (`"ELEVATED"` when `attacks_detected > 0` or `forecasted_attack_windows > 0`, else `"NOMINAL"`)
   - *(Optional for full Overview sync)* recent sessions (`recent_events`) and latest forecasting window scores (`trend_windows`).
2. **Wire `GET /api/metrics` in [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L185-L194):**
   Replace the hardcoded zero dictionary with a call to `get_dashboard_telemetry_metrics()` (keeping cold-start zero values when the DB tables are empty so `test_metrics_endpoint_cold_start_values` remains satisfied on a fresh `:memory:` / empty test DB).
3. **Update [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js) (if full live Overview synchronization is desired):**
   - Include `fetchMetricsTelemetry()` (and `window.fetchGlobalUnreadAlertsCount?.()`) in the 30s polling interval alongside `fetchHealthStatus()`.
   - Render recent session items into `#activity-container` (replacing the static empty box when sessions exist) and populate `#trafficTrendChart` if `trend_windows` is supplied.
4. **Update/Add Tests:**
   Ensure [tests/test_routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/tests/test_routes.py), [tests/test_database.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/tests/test_database.py), and [tests/test_dashboard_js.test.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/tests/test_dashboard_js.test.js) verify both empty cold-start DB responses and populated DB aggregation without modifying frozen model artifacts.
