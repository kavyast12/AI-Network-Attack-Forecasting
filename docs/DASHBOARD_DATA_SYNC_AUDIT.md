# Technical Investigation & Audit Report: Dashboard Data Synchronization

**Project:** AI-Based Network Attack Forecasting System  
**Document ID:** AUDIT-DASH-SYNC-01  
**Date:** November 26, 2026  
**Status:** COMPLETE (READ-ONLY INVESTIGATION)  
**Target Issue:** Discrepancy between Overview Dashboard (`/`) and Prediction History (`/history`) Metrics  

---

## 1. Executive Summary

A comprehensive investigation into the data synchronization mismatch between the **Overview Dashboard** (`/`) and the **Prediction History** page (`/history`) was conducted. 

### The Observed Problem
1. **Prediction History Page (`/history`)** accurately reflects persistent database records:
   - **Detection Sessions:** 1,138 completed runs (547,961 flows, 6,681 detected threats)
   - **Forecasting Sessions:** 4 completed runs (234,751 flows, 45 forecasted threat windows)
   - **Total Inspected Flows:** 782,711 lifetime flows
   - **Total Identified Threats:** 6,726 combined threats (6,681 flow threats + 45 alert windows)
2. **Top Navigation Alert Badge** displays:
   - **Unread Alerts Badge:** `18` (17 CRITICAL, 1 WARNING)
3. **Overview Dashboard (`/`)** displays complete baseline zeros:
   - **Total Flows Analyzed:** `0`
   - **Attacks Detected:** `0`
   - **Forecasted Attack Windows:** `N/A`
   - **System Threat Level:** `NOMINAL`
   - **Detected Attack Distribution:** Empty state overlay (*"No attack records in this session yet."*)
   - **Temporal Threat Trend:** Empty state overlay (*"No temporal traffic windows logged yet."*)
   - **Latest Security Activity:** Empty box (*"No Network Activity Logged Yet"*, badge: `0 Events Logged`)

### Primary Root Cause
The root cause is a **hardcoded backend stub** in `src/app/routes.py` lines 185–194:
```python
@api_bp.route("/metrics", methods=["GET"])
def get_metrics():
    """Provide real-time metrics for Chart.js dashboard components."""
    return jsonify({
        "total_flows_inspected": 0,
        "attacks_detected": 0,
        "normal_flows": 0,
        "attack_distribution": {},
        "risk_level": "NOMINAL"
    })
```
While the Prediction History page calls `/api/history/summary` (which queries the SQLite database directly) and the Alert badge calls `/api/alerts/unread-count` (which reads live rows from `system_alerts`), the Overview Dashboard exclusively queries `/api/metrics`. Because `get_metrics()` was left as a static stub returning literal zeros, the dashboard never queries the database or any in-memory telemetry, rendering static zeros regardless of how many detection or forecasting sessions have completed.

Furthermore, `/api/metrics` does not supply the key `forecasted_attack_windows`, causing the dashboard JavaScript to fall back to displaying `"N/A"`.

---

## 2. End-to-End Tracing Comparison

```
+----------------------------------------------------------------------------------------------------+
|                                    DATA FLOW COMPARISON                                            |
+----------------------------------------------------------------------------------------------------+

[ OVERVIEW DASHBOARD: / ]
   │
   ├──> JS: dashboard.js -> fetchMetricsTelemetry()
   │      │
   │      └──> HTTP GET /api/metrics
   │             │
   │             └──> routes.py: get_metrics() [LINES 185-194]
   │                    │
   │                    └──> HARDCODED RETURN: { total_flows_inspected: 0, attacks_detected: 0 ... }
   │                         (Zero DB queries, zero session queries)
   │
   └──> DOM: Displays 0 flows, 0 attacks, N/A windows, NOMINAL risk, Empty Charts.


[ PREDICTION HISTORY: /history ]
   │
   ├──> JS: history.js -> fetchHistorySummary()
   │      │
   │      └──> HTTP GET /api/history/summary
   │             │
   │             └──> routes.py: get_history_summary() [LINES 441-458]
   │                    │
   │                    └──> db.py: get_history_summary_metrics() [LINES 874-937]
   │                           │
   │                           ├──> SELECT SUM(total_flows), SUM(malicious_count) FROM detection_history
   │                           └──> SELECT SUM(input_flows), SUM(attack_windows) FROM forecasting_history
   │
   └──> DOM: Displays 1,138 sessions, 782,711 flows, 45 windows, 6,726 threats.


[ GLOBAL NAVBAR ALERT BADGE ]
   │
   ├──> JS: main.js -> fetchGlobalUnreadAlertsCount()
   │      │
   │      └──> HTTP GET /api/alerts/unread-count
   │             │
   │             └──> routes.py: get_unread_alerts_count() [LINES 770-790]
   │                    │
   │                    └──> db.py: get_unread_alerts_count() [LINES 1039-1065]
   │                           │
   │                           └──> SELECT COUNT(*) FROM system_alerts WHERE is_read = 0
   │
   └──> DOM: Displays badge "18" (17 Critical, 1 Warning).
+----------------------------------------------------------------------------------------------------+
```

---

## 3. Detailed Answers to Investigation Questions

### Question 1: How does the Prediction History page retrieve its statistics and session records?
- **Client Controller:** `frontend/static/js/history.js`
- **Initial Request:** On DOM load, `initHistoryPage()` triggers `fetchHistorySummary()`.
- **API Endpoint:** `GET /api/history/summary`
- **Backend Route Handler:** `src/app/routes.py:get_history_summary()`
- **Database Query Function:** `src/database/db.py:get_history_summary_metrics()`
- **SQL Aggregations Executed:**
  ```sql
  -- Detection Summary
  SELECT
      COUNT(*) AS total_sessions,
      COALESCE(SUM(total_flows), 0) AS total_flows,
      COALESCE(SUM(malicious_count), 0) AS total_attacks
  FROM detection_history
  WHERE analysis_status = 'COMPLETED';

  -- Forecasting Summary
  SELECT
      COUNT(*) AS total_sessions,
      COALESCE(SUM(input_flows), 0) AS total_flows,
      COALESCE(SUM(windows_aggregated), 0) AS total_windows,
      COALESCE(SUM(valid_samples), 0) AS total_samples,
      COALESCE(SUM(attack_windows), 0) AS total_attack_windows
  FROM forecasting_history
  WHERE analysis_status = 'COMPLETED';
  ```
- **Aggregation Logic:** Combines detection flows (`547,961`) and forecasting input flows (`234,751`) into `overall.total_flows_inspected` (`782,712`). Combines detection attacks (`6,681`) and forecasting alert windows (`45`) into `overall.total_threats_identified` (`6,726`).
- **Table Pagination:** `fetchDetectionHistory()` and `fetchForecastingHistory()` query `GET /api/history/detection` and `GET /api/history/forecasting` respectively, returning paginated rows ordered by `id DESC`.

---

### Question 2: How does the Overview dashboard retrieve its summary cards, attack distribution, temporal trend, and latest security activity?
- **Client Controller:** `frontend/static/js/dashboard.js`
- **Initialization:** On DOM load, `initDashboard()` invokes `fetchHealthStatus()` and `fetchMetricsTelemetry()`.
- **API Endpoint:** `GET /api/metrics`
- **KPI Summary Cards (`applyMetricsData(data)`):**
  - `kpi-total-flows`: Populated from `data.total_flows_inspected` (received `0`, formatted as `"0"`).
  - `kpi-attacks-detected`: Populated from `data.attacks_detected` (received `0`, formatted as `"0"`).
  - `kpi-forecasted-windows`: Checks `data.forecasted_attack_windows` or `data.forecasted_windows_count`. If `undefined`, falls back to `"N/A"`.
  - `kpi-risk-level`: Populated from `data.risk_level` (received `"NOMINAL"`).
- **Detected Attack Distribution Chart:**
  - `<canvas id="attackTypeChart"></canvas>`
  - Evaluates `total === 0 || Object.keys(breakdown).length === 0`.
  - Because `total == 0` and `attack_distribution` is `{}`, it invokes `renderEmptyCharts()`, which reveals `#attack-chart-empty` (*"No attack records in this session yet."*) and destroys any active Chart.js doughnut.
- **Temporal Threat Trend Chart:**
  - `<canvas id="trafficTrendChart"></canvas>`
  - In `renderEmptyCharts()`, it displays `#trend-chart-empty` (*"No temporal traffic windows logged yet."*).
  - *Code Defect:* `dashboard.js` line 11 defines `let trafficTrendChartInstance = null;` and destroys it in `renderEmptyCharts()`, but `renderActiveCharts(breakdown)` **never initializes or draws** a trend chart instance on the canvas.
- **Latest Security Activity:**
  - In `frontend/templates/index.html`: Contains static HTML `<div class="empty-activity-box">` (*"No Network Activity Logged Yet"*).
  - `dashboard.js` updates `activityBadge.textContent = "${total.toLocaleString()} Events Logged"` (which renders `"0 Events Logged"`).
  - *Code Defect:* `dashboard.js` contains no logic to populate or update the inner HTML of `#activity-container`.

---

### Question 3: Complete Technical Inventory of Endpoints, Database Queries, Service Functions, and Frontend JavaScript

| Component | Overview Dashboard (`/`) | Prediction History (`/history`) | Global Navbar Alert Badge |
| :--- | :--- | :--- | :--- |
| **Page Route** | `GET /` (`views.py:index`) | `GET /history` (`views.py:history_view`) | Loaded in `base.html` on all pages |
| **Data API Endpoint** | `GET /api/metrics` | `GET /api/history/summary`<br>`GET /api/history/detection`<br>`GET /api/history/forecasting` | `GET /api/alerts/unread-count` |
| **Backend Route Handler** | `routes.py:get_metrics()` (lines 185–194) | `routes.py:get_history_summary()` (lines 441–458) | `routes.py:get_unread_alerts_count()` (lines 770–790) |
| **Service Layer** | *None (Bypassed)* | Calls `db.get_history_summary_metrics()` | Calls `db.get_unread_alerts_count()` |
| **Database Queries** | **None (Hardcoded stub returning zeros)** | `SELECT COUNT(*), SUM(total_flows), SUM(malicious_count) FROM detection_history`<br>`SELECT COUNT(*), SUM(input_flows), SUM(attack_windows) FROM forecasting_history` | `SELECT COUNT(*) FROM system_alerts WHERE is_read = 0` |
| **Database Tables** | *None* | `detection_history`, `forecasting_history` | `system_alerts` |
| **Client JavaScript** | `frontend/static/js/dashboard.js` | `frontend/static/js/history.js` | `frontend/static/js/main.js` |
| **Refresh Trigger** | Manual button `#refresh-dashboard-btn`<br>*(No auto-polling of metrics; only health polls every 30s)* | Manual button `#btn-refresh-history`<br>*(No auto-polling)* | Polled on page load via `fetchGlobalUnreadAlertsCount()` |

---

### Question 4: Does the Overview dashboard use current-session data while History uses lifetime persisted data?
**Yes, in design intent; No, in implementation.**
- **Design Intent:** The dashboard was originally structured around "Session Telemetry Summary" (as shown in `index.html` line 81: *"Session Telemetry Summary"* and `dashboard.js` line 117: *"No attack records in this session yet."*). It was envisioned to display telemetry from the active session or cold-start state.
- **Implementation Reality:** `get_metrics()` in `routes.py` was never connected to an in-memory session cache **nor** the SQLite database. It returns hardcoded literal zeros on every call. Even when a user runs batch detections or uploads continuous CSVs within the current session, `/api/metrics` does not register them.
- **Prediction History Contrast:** Prediction History explicitly connects to the SQLite database via `get_history_summary_metrics()`, computing lifetime cumulative aggregates.

---

### Question 5: Are detection results being saved but not included in dashboard aggregation queries?
**Yes.**
- High-volume detection runs are successfully executing and persisting to `src/database/network_forecasting.db`.
- Active database records verified:
  - `detection_history` contains **1,139 completed sessions** representing **547,961 total flows** and **6,681 malicious flows**.
  - `forecasting_history` contains **4 completed sessions** representing **234,751 input flows** and **45 attack windows**.
- When `DetectionService.persist_session()` or `ForecastingService.persist_session()` runs, records are properly inserted into SQLite.
- However, `get_metrics()` in `routes.py` makes **zero database queries**, completely omitting all persisted detection and forecasting records.

---

### Question 6: Does the dashboard API response contain correct values with frontend rendering failing?
**No. Frontend rendering is functioning as designed; the backend response is defective.**
- The unit test suite `tests/test_dashboard_js.test.js` proves that `dashboard.js` correctly renders data when provided valid payloads (e.g., Test 5 renders `1,250` flows, `42` attacks, hides empty overlays, and displays doughnut charts).
- In production, when `dashboard.js` calls `/api/metrics`, the server responds with:
  ```json
  {
    "total_flows_inspected": 0,
    "attacks_detected": 0,
    "normal_flows": 0,
    "attack_distribution": {},
    "risk_level": "NOMINAL"
  }
  ```
- `dashboard.js` faithfully parses this response, setting text to `0`, leaving `windowsVal` as `null` (rendering `"N/A"`), and activating the empty-state overlays.

---

### Question 7: Does the dashboard need a refresh or auto-updates?
- In `dashboard.js`:
  ```javascript
  // Line 36: Only health status is polled periodically
  setInterval(fetchHealthStatus, 30000);
  ```
  `fetchMetricsTelemetry()` is **not** included in the `setInterval`. It is only called once on initial page load or when the user clicks the `#refresh-dashboard-btn` button.
- However, clicking `#refresh-dashboard-btn` merely re-queries `/api/metrics`, which returns the exact same hardcoded zero payload.
- Refreshing the browser or clicking the button has zero effect because the backend route is static.

---

### Question 8: Why does the alert badge display 18 while detection counters are zero?
- **Alert Badge Data Path:**
  - `frontend/static/js/main.js` (line 11) calls `fetchGlobalUnreadAlertsCount()`.
  - Endpoint `GET /api/alerts/unread-count` executes `db.get_unread_alerts_count()`.
  - SQL query: `SELECT COUNT(*) FROM system_alerts WHERE is_read = 0`.
  - The SQLite database currently has **18 unread alerts** (17 CRITICAL, 1 WARNING).
  - The navbar badge accurately reads the database and displays `18`.
- **Dashboard Counters Data Path:**
  - The dashboard KPI cards call `/api/metrics`.
  - `/api/metrics` returns hardcoded zeros without consulting the database.
- **The Result:** The user sees a prominent badge with 18 unread security alerts in the top bar, but the dashboard immediately below it reports "Total Flows Analyzed: 0", "Attacks Detected: 0", and "System Threat Level: NOMINAL".

---

## 4. Counting Scope & Double-Counting Prevention

A critical architectural consideration in network security analytics is distinguishing between **flow-level classifications** and **temporal aggregation windows**.

### Breakdown of Persisted Telemetry in SQLite

| Metric Category | Source Table | Database Value | Definition |
| :--- | :--- | :--- | :--- |
| **Detection Completed Sessions** | `detection_history` | `1,139` | Discrete flow batch analyses |
| **Detection Flows Inspected** | `detection_history` | `547,961` | Discrete network packet flows evaluated |
| **Detection Malicious Flows** | `detection_history` | `6,681` | Flows classified as non-BENIGN (DDoS, Bot, Hulk, etc.) |
| **Detection Benign Flows** | `detection_history` | `541,280` | Flows classified as BENIGN |
| **Forecasting Completed Sessions** | `forecasting_history` | `4` | Temporal lookahead CSV evaluation runs |
| **Forecasting Input Flows** | `forecasting_history` | `234,751` | Network flows ingested into 60-second time windows |
| **Forecasting Aggregated Windows** | `forecasting_history` | `112` | Total 60-second temporal windows generated |
| **Forecasting Valid Windows** | `forecasting_history` | `104` | Windows with sufficient lag history ($W_t, W_{t-1}, W_{t-2}$) |
| **Forecasting Attack Windows** | `forecasting_history` | `45` | Windows with lookahead probability score $P \ge 0.12$ |
| **Unread System Alerts** | `system_alerts` | `18` | Active unacknowledged security alerts (17 Critical, 1 Warning) |

### Preventing Double-Counting Across Dashboard Cards
On the Overview Dashboard (`frontend/templates/index.html` lines 82–103), the four KPI cards have distinct semantic definitions:
1. **Total Flows Analyzed (`#kpi-total-flows`):**
   - Subtitle: *"Retrospective flow triage count"*
   - Scope: Should represent discrete detection flows (`547,961`) or total unique flows evaluated across the platform (`782,711`).
2. **Attacks Detected (`#kpi-attacks-detected`):**
   - Subtitle: *"Non-BENIGN classified flows"*
   - Scope: Strictly flow-level detections from `detection_history.malicious_count` (`6,681`). 
   - **Crucial Rule:** Must NOT sum temporal attack windows (`45`) into this card, because a 60-second window contains hundreds or thousands of flows. Mixing windows and flows creates dimensional inconsistency.
3. **Forecasted Attack Windows (`#kpi-forecasted-windows`):**
   - Subtitle: *"Windows with P(attack) >= 0.12"*
   - Scope: Strictly temporal windows from `forecasting_history.attack_windows` (`45`).
   - By supplying `forecasted_attack_windows: 45` in `/api/metrics`, this card displays `45` instead of `"N/A"`.
4. **System Threat Level (`#kpi-risk-level`):**
   - Subtitle: *"Baseline security status"*
   - Logic: If unread critical alerts $> 0$ or recent attack rate is elevated, status is `"CRITICAL"` or `"ELEVATED"`, otherwise `"NOMINAL"`. Given 18 unread alerts and 6,681 detected attacks, the system threat level is `"ELEVATED"`.

### Attack Class Distribution Aggregation
When aggregated across all 1,139 completed detection sessions in `detection_history`, the distribution of detected attacks is:
- **DDoS:** 5,785
- **Bot:** 601
- **DoS Hulk:** 262
- **Web Attack - XSS:** 15
- **DoS slowloris:** 8
- **DoS GoldenEye:** 4
- **Web Attack - Brute Force:** 2
- **FTP-Patator:** 2
- **DoS Slowhttptest:** 1
- **Web Attack - SQL Injection:** 1
- *(BENIGN flows: 541,280)*

Passing this dictionary in `attack_distribution` enables `dashboard.js:renderActiveCharts()` to render the multi-class doughnut visualization dynamically.

---

## 5. Technical Root Cause Breakdown

### Root Cause 1: Stub Implementation in `src/app/routes.py`
In `src/app/routes.py:185-194`, `get_metrics()` is a placeholder that was never replaced with a database-backed or session-backed repository query:
```python
# CURRENT IMPLEMENTATION (DEFECTIVE):
@api_bp.route("/metrics", methods=["GET"])
def get_metrics():
    """Provide real-time metrics for Chart.js dashboard components."""
    return jsonify({
        "total_flows_inspected": 0,
        "attacks_detected": 0,
        "normal_flows": 0,
        "attack_distribution": {},
        "risk_level": "NOMINAL"
    })
```

### Root Cause 2: Missing Schema Key for Forecasted Windows
In `dashboard.js` lines 223–226:
```javascript
const rawWindows = data.forecasted_attack_windows !== undefined
    ? data.forecasted_attack_windows
    : data.forecasted_windows_count;
```
Because `/api/metrics` omits both `forecasted_attack_windows` and `forecasted_windows_count`, `windowsVal` is set to `null`, resulting in the `"N/A"` display on line 247.

### Root Cause 3: Incomplete Visualizations in `frontend/static/js/dashboard.js`
1. **Temporal Trend Chart (`#trafficTrendChart`):** `dashboard.js` declares `trafficTrendChartInstance`, destroys it on reset, and hides the empty overlay when total flows $> 0$, but never calls `new Chart(trendCtx, ...)` to render a line chart.
2. **Latest Security Activity Container (`#activity-container`):** `dashboard.js` updates `activityBadge.textContent`, but does not generate or inject HTML activity items for recent events or alerts into `#activity-container`.

---

## 6. Recommended Minimal Fix Architecture

To resolve the synchronization issue cleanly without breaking existing tests (221 Python + 131 JS) and with zero database mutations:

### Step 1: Add a Dashboard Aggregation Function in `src/database/db.py`
Add `get_dashboard_telemetry_metrics(db_path: Optional[str] = None) -> Dict[str, Any]` to `src/database/db.py`:
- Aggregates `detection_history` (`total_flows`, `malicious_count`, `benign_count`, and deserializes/merges `class_distribution`).
- Aggregates `forecasting_history` (`attack_windows`).
- Queries `system_alerts` unread count to compute `risk_level` (`"CRITICAL"` if critical unread $> 0$, `"ELEVATED"` if attacks $> 0$, else `"NOMINAL"`).
- Handles cold start / empty database gracefully: if tables are empty, returns exact zeros, empty `{}` distribution, and `"NOMINAL"`.

### Step 2: Wire `GET /api/metrics` in `src/app/routes.py`
Update `get_metrics()` in `src/app/routes.py`:
- Determine active database path from `current_app.config["DATABASE"]`.
- Call `get_dashboard_telemetry_metrics(db_path=db_path)`.
- Return the flat JSON schema required by `dashboard.js`:
  ```json
  {
    "total_flows_inspected": 547961,
    "attacks_detected": 6681,
    "normal_flows": 541280,
    "attack_distribution": {
      "DDoS": 5785,
      "Bot": 601,
      "DoS Hulk": 262,
      "Web Attack - XSS": 15,
      "DoS slowloris": 8,
      "DoS GoldenEye": 4,
      "Web Attack - Brute Force": 2,
      "FTP-Patator": 2,
      "DoS Slowhttptest": 1,
      "Web Attack - SQL Injection": 1
    },
    "forecasted_attack_windows": 45,
    "risk_level": "ELEVATED"
  }
  ```

### Step 3: Backward & Test Compatibility
- In `tests/test_routes.py`, `test_metrics_endpoint_cold_start_values` runs against `TestingConfig` (`DATABASE = ":memory:"`).
- When the database is in-memory and empty, `get_dashboard_telemetry_metrics()` returns:
  `total_flows_inspected: 0`, `attacks_detected: 0`, `normal_flows: 0`, `attack_distribution: {}`, `risk_level: "NOMINAL"`.
- This ensures `tests/test_routes.py` passes 100% without modification.

---

## 7. Status & Next Steps

This investigation is **complete and read-only**. No code or database records have been modified.

**Awaiting user approval before implementing changes.**
