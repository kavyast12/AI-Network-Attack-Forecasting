# Copy Dashboard Metric Scope & Clarity Fix Report

**Modified Project Copy:** `D:\AI_Network_Attack_Forecasting 1\AI_Network_Attack_Forecasting`
**Date:** November 30, 2026
**Status:** **COMPLETE & VERIFIED**

---

## 1. Objective & Scope Separation

Updated the copied project's Overview dashboard and `/api/metrics` telemetry contract so three distinct metric scopes are explicitly separated in both the API payload and the UI:

1. **Current Application Process Activity (In-Memory â€” Resets on Restart):** Thread-safe counters initialized to `0` on Flask app startup, incremented only on successful (`HTTP 200`) detection and forecasting inference calls.
2. **All-Time Historical Statistics (Persisted SQLite):** Lifetime aggregates across all `COMPLETED` detection and forecasting sessions in `src/database/network_forecasting.db`, clearly labelled as all-time historical metrics.
3. **Latest Completed Persisted Sessions (SQLite):** Real timestamps, flow/attack counts, evaluated/attack windows, and latest window decision status for the most recent completed detection and forecasting rows in SQLite.

---

## 2. Exact Changes Implemented

| File | Changes Made |
|---|---|
| [src/database/db.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/database/db.py#L939-L1200) | Extended `get_dashboard_telemetry_metrics()` to return `latest_detection_session` and `latest_forecasting_session` (from `detection_history` / `forecasting_history WHERE analysis_status = 'COMPLETED' ORDER BY timestamp DESC, id DESC LIMIT 1`, or `None` when absent), added `total_alerts_count` to `telemetry_metadata`, and updated `temporal_trend` to retrieve the latest 20 completed forecasting sessions chronologically (`ORDER BY id DESC LIMIT 20` reversed). Zero schema changes. |
| [src/app/__init__.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/__init__.py#L14-L90) | Added thread-safe `CurrentProcessTelemetry` (`threading.Lock()`) with `record_detection_success()`, `record_forecasting_success()`, and `snapshot()`, attached as `app.process_telemetry` inside `create_app()`. |
| [src/app/routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/src/app/routes.py#L153-L435) | Updated `detect()`, `forecast_attack()`, and `forecast_upload()` to increment `app.process_telemetry` only after `HTTP 200` inference success (never on `400`, `503`, `500`, or `/api/health`); updated `get_metrics()` (`/api/metrics`) to include `current_process` and `metrics_scope`. |
| [frontend/templates/index.html](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/templates/index.html#L80-L249) | Added the `Current Application Process Activity (In-Memory â€” Resets on Restart)` KPI grid (`#proc-detection-runs`, `#proc-attacks-detected`, `#proc-forecast-runs`, `#proc-forecast-attacks`) and `Latest Completed Persisted Sessions (SQLite)` cards (`#latest-detection-card`, `#latest-forecasting-card`); renamed `"Session Telemetry Summary"` to `"All-Time Historical Statistics (Persisted SQLite)"`, updated chart headers to `"All-Time Detected Attack Distribution"` and `"Historical Forecasting Score Trend"`, renamed `"Recent Inspection Events"` to `"Recent Security Activity"` under `"Persisted Alert History (SQLite)"`, and fixed the `"Events Logged"` badge to `"0 Historical Alerts"` while preserving existing layout and CSS classes. |
| [frontend/static/js/dashboard.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js#L207-L610) | Added `applyProcessMetrics()` and `applyLatestSessions()`; updated `#activity-count-badge` to display `Showing X of Y Historical Alerts` (using `telemetry_metadata.total_alerts_count`); tagged alert rows in `renderRecentActivity()` as `Historical (Read)` / `Historical (Unread)`; decoupled `#attackTypeChart` and `#trafficTrendChart` empty-state rendering so **BENIGN-only** detection histories show `"All N persisted flows are BENIGN (0 attacks)."` and **forecasting-only** histories still render `#trafficTrendChart`. |
| [tests/test_database.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/tests/test_database.py#L529-L699) | Updated `test_get_dashboard_telemetry_metrics_empty_and_populated` for `latest_detection_session`, `latest_forecasting_session`, and `total_alerts_count`; added `test_get_dashboard_telemetry_metrics_benign_only_and_forecasting_only`. |
| [tests/test_routes.py](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/tests/test_routes.py#L225-L421) | Extended `test_metrics_endpoint_populated_database` for latest session metadata and zeroed startup `current_process` counters; added `test_current_process_telemetry_lifecycle_and_restart` covering startup zeros, health-check isolation, `400`/`503` failure isolation, `200` increments, simulated restart (`create_app()`), and 8-thread concurrent `CurrentProcessTelemetry` updates. |
| [tests/test_dashboard_js.test.js](file:///d:/AI_Network_Attack_Forecasting%201/AI_Network_Attack_Forecasting/tests/test_dashboard_js.test.js#L46-L437) | Updated mock DOM IDs and historical alert badge assertions; added Tests 14â€“15 verifying BENIGN-only detection empty state and forecasting-only trend chart activation alongside process counter and latest session rendering in Test 13. |

---

## 3. Verification Results

### 3.1 Full Test Suites & Artifact Integrity
| Suite / Check | Command | Outcome |
|---|---|---|
| **Full Python Regression Suite** | `python -m unittest discover -s tests -v` | **225 passed / 0 failed / 0 errors** (54.774s) |
| **Full JavaScript Regression Suite** | `node --test tests/*.test.js` | **137 passed / 0 failed** (39 suites) |
| **Frozen Artifact Hash Verification** | `python tests/verify_frozen_hashes.py` | **20/20 PASS** (100% byte-identical) |

### 3.2 Verified Live `/api/metrics` Output Against Copy DB (`HTTP 200`)
Probed via `create_app(Config).test_client().get("/api/metrics")` immediately after app startup:
- **Current-Process Scope (`current_process`):** `detection_runs: 0`, `detection_flows_analyzed: 0`, `detection_attacks_detected: 0`, `forecasting_runs: 0`, `forecasting_windows_evaluated: 0`, `forecasting_attack_windows: 0`, `persists_across_restarts: false`, `started_at: "2026-11-30 11:12:56 UTC"`.
- **All-Time Historical Scope:** `total_flows_inspected: 565462`, `attacks_detected: 12121`, `normal_flows: 553341`, `forecasted_attack_windows: 45`, `risk_level: "ELEVATED"`, `telemetry_metadata.detection_sessions: 1175`, `telemetry_metadata.forecasting_sessions: 4`, `telemetry_metadata.total_alerts_count: 484`, `telemetry_metadata.unread_alerts_total: 0`.
- **Latest Completed Persisted Sessions:**
  - `latest_detection_session`: `session_id: "det_f6c48d37c981"`, `timestamp: "2026-11-30 11:11:46"`, `total_flows: 1`, `malicious_count: 0`, `top_attack_type: "NONE"`.
  - `latest_forecasting_session`: `session_id: "forecasting_ddos_test"`, `timestamp: "2026-11-25 09:18:06"`, `valid_samples: 11`, `attack_windows: 3`, `latest_decision_score: 0.3371`, `latest_forecast_status: "ATTACK FORECAST"`.

---

## 4. Limitations & Operational Notes

1. **Multi-Worker / Flask Reloader Behavior:** `CurrentProcessTelemetry` lives in memory inside each Flask `app` instance (`app.process_telemetry`). Under single-process `run.py` execution or a single WSGI worker, counters reflect that worker's process lifetime and reset to `0` on restart; if deployed behind multiple OS worker processes, each worker maintains independent in-memory counters.
2. **Mode 2 Single-Window Forecasting:** Interactive single-window forecasts from `/predict` (`POST /api/forecast` without `save_history: true`) increment `current_process.forecasting_*` counters on `HTTP 200`, while intentionally remaining excluded from SQLite `forecasting_history` and all-time historical metrics.
3. **Browser Visual Inspection:** All DOM updates, empty-state transitions, and labels were verified via `node --test` (`137/137`) and Flask HTTP integration tests (`225/225`); live Chart.js canvas painting was not visually inspected in an open browser window.
4. **Full Suite DB Side Effect:** Existing `TestFlaskProductionModelIntegration.test_live_detect_endpoint` in `tests/test_routes.py` executes `POST /api/detect` against `Config`, persisting 1 benign test flow per full suite run (yielding `1,175` total detection sessions in the copy DB).
