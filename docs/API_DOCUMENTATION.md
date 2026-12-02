# Backend REST API Documentation: Detection, Forecasting, History & Alerts

This document provides the authoritative REST API specification for the **AI-Based Network Attack Forecasting from Network Traffic Data** system.

---

## 1. Architectural Distinction: Detection vs. Forecasting

The backend cleanly decouples retrospective flow triage from prospective lookahead forecasting into two dedicated service singletons:

| Dimension | Flow Attack Detection (`POST /api/detect`) | Temporal Attack Forecasting (`POST /api/forecast`) |
|---|---|---|
| **Objective** | Classify an already-observed network flow record | Forecast whether an attack will occur in the **next** window |
| **Prediction Target** | Flow attack category ($Y_t \in \{0, \dots, 14\}$) | Next 60-second window attack status ($Y_{t+1} \in \{0, 1\}$) |
| **Input Feature Level** | Single statistical flow summary | Pre-aggregated 60-second temporal window with lag history |
| **Feature Count** | Exactly 70 numerical flow statistics | Exactly 29 temporal, lag, and delta statistics |
| **Decision Rule** | Multi-class argmax + 15-class probability vector | Binary thresholding at frozen decision threshold $\theta = 0.12$ |
| **Model Artifact** | `models/saved_models/detection/` (75.3 MB) | `models/saved_models/forecasting/` (2.1 MB) |
| **Inference Input** | Extracted flow features (tabular CICIDS2017) | Pre-aggregated temporal features or 128 MiB CSV stream |
| **Auditing Subsystem** | `detection_history` & `detection_threat_records` | `forecasting_history` & `forecasting_window_records` |

> [!IMPORTANT]
> **Pre-Aggregated Temporal Input Requirement:** The `/api/forecast` endpoint operates strictly on pre-computed temporal window features derived from continuous network traffic blocks (including current window $W_t$, lag window $W_{t-1}$, lag window $W_{t-2}$, and deltas $\Delta_1$). It does not perform live packet sniffing, PCAP parsing, or feature extraction from raw traffic streams. For raw tabular flow files, use `POST /api/forecast/upload`.

---

## 2. Installation & Server Startup

### Prerequisites
- Python 3.10+ (tested on Python 3.13)
- Node.js 18+ (for frontend unit test execution; no npm dependencies required)
- Virtual environment (recommended)

### Install Dependencies
```bash
pip install -r requirements.txt
```

### Environment Configuration & Secret Key Security

The application uses environment-aware configuration defined in `src/config.py`:

- **Development Mode (Default):**
  When running locally, `DevelopmentConfig` activates automatically with a safe local development key. No environment variables are required.
- **Production Mode:**
  When deploying in production (`FLASK_ENV=production` or `ENV_NAME=production`), a secure, cryptographically random `SECRET_KEY` **must** be set in the environment. If missing, empty, or set to an insecure development fallback, the server will refuse to start and raise a fatal `ConfigurationError`.

```bash
# Production configuration example
# Linux / macOS:
export FLASK_ENV=production
export SECRET_KEY="your-cryptographically-random-production-secret-key"

# Windows (PowerShell):
$env:FLASK_ENV="production"
$env:SECRET_KEY="your-cryptographically-random-production-secret-key"
```

### Start the Application Server
```bash
python run.py
```
Upon startup, `run.py`:
1. Connects to the SQLite database with `PRAGMA busy_timeout = 5000;`, `PRAGMA foreign_keys = ON;`, and Write-Ahead Logging (`WAL`).
2. Ensures idempotent installation of cascading alert cleanup triggers (`trg_cascade_delete_detection_alerts`, `trg_cascade_delete_forecasting_alerts`).
3. Deserializes the frozen 70-feature Detection model and imputer into `DetectionService`.
4. Deserializes the frozen 29-feature Forecasting model and metadata into `ForecastingService`.
5. Starts the HTTP server on `http://127.0.0.1:5000`.

---

## 3. Health & Status Endpoints

### `GET /api/status`

Legacy health check reporting service availability.

#### Response (200 OK):
```json
{
  "status": "online",
  "service": "AI Network Attack Forecasting Engine",
  "version": "0.1.0"
}
```

---

### `GET /api/health`

Reports real-time operational readiness, loaded model status, expected feature dimensions, and operational thresholds for both detection and forecasting engines.

#### Response (200 OK â€” Both Models Healthy):
```json
{
  "application": "AI-Based Network Attack Forecasting System",
  "status": "healthy",
  "detection_model_loaded": true,
  "expected_feature_count": 70,
  "supported_class_count": 15,
  "forecasting_model_loaded": true,
  "forecasting_expected_feature_count": 29,
  "forecasting_threshold": 0.12
}
```

#### Response (503 Service Unavailable â€” Degraded State):
If either service is unready or fails to load, `status` returns `"degraded"` with HTTP status 503:
```json
{
  "application": "AI-Based Network Attack Forecasting System",
  "status": "degraded",
  "detection_model_loaded": true,
  "expected_feature_count": 70,
  "supported_class_count": 15,
  "forecasting_model_loaded": false,
  "forecasting_expected_feature_count": 0,
  "forecasting_threshold": null
}
```

---

### `GET /api/metrics`

Returns live telemetry metrics for Chart.js dashboard components.

#### Response (200 OK):
```json
{
  "total_flows_inspected": 0,
  "attacks_detected": 0,
  "normal_flows": 0,
  "attack_distribution": {},
  "risk_level": "NOMINAL"
}
```

---

## 4. Flow Detection Endpoint: `POST /api/detect`

Performs 15-class statistical triage on network flow records using the frozen 70-feature Random Forest classifier.

- **Method:** `POST`
- **Headers:** `Content-Type: application/json`
- **Supported Payload Shapes:**
  - Wrapped single flow: `{"flow": { ... 70 features ... }}`
  - Wrapped batch of flows: `{"flows": [ { ... 70 features ... }, ... ]}`
  - Direct single flow: `{ "Destination Port": 80.0, ... 70 features ... }`
  - Direct array of flows: `[ { ... }, { ... } ]`
- **Optional Metadata Parameters (in JSON body or query parameters):**
  - `filename`: String. Originating file identifier (e.g., `"Traffic_Sample.csv"`).
  - `session_id`: String. Optional custom session identifier (auto-generated if omitted).
  - `notes`: String. Optional user notes attached to audit record.
  *(Note: Unlike the forecasting endpoint which requires opt-in via `save_history=true`, the detection endpoint automatically persists audit history and evaluates alerts for all successful 200 inference requests if the database is accessible).*

#### Example Request:
```bash
curl -X POST "http://127.0.0.1:5000/api/detect?save_history=true" \
  -H "Content-Type: application/json" \
  -d '{
    "flow": {
      "Destination Port": 80.0,
      "Flow Duration": 50000.0,
      "Total Fwd Packets": 2.0,
      "Total Backward Packets": 1.0,
      "Total Length of Fwd Packets": 12.0,
      "Total Length of Bwd Packets": 0.0,
      ... (all 70 features) ...
    }
  }'
```

#### Example Response (200 OK):
```json
{
  "status": "success",
  "count": 1,
  "session_id": "det_3343371385af",
  "history_saved": true,
  "alerts_generated": 1,
  "predictions": [
    {
      "index": 0,
      "predicted_label": "PortScan",
      "predicted_class_index": 10,
      "is_attack": true,
      "confidence": 0.9520,
      "class_probabilities": {
        "BENIGN": 0.0250,
        "Bot": 0.0050,
        "DDoS": 0.0080,
        "PortScan": 0.9520,
        ...
      }
    }
  ]
}
```

---

## 5. Lookahead Attack Forecasting Endpoint: `POST /api/forecast`

Forecasts whether network intrusion activity will occur in the **next chronological 60-second window ($W_{t+1}$)** using statistical temporal features from current window $W_t$, Lag-1 window $W_{t-1}$, Lag-2 window $W_{t-2}$, and deltas $\Delta_1$.

- **Method:** `POST`
- **Headers:** `Content-Type: application/json`
- **Supported Payload Shapes:**
  1. Wrapped single window: `{"window": { ... 29 features ... }}`
  2. Wrapped batch of windows: `{"windows": [ { ... }, { ... } ]}`
  3. Direct single window: `{ "flow_count": 25.0, ... 29 features ... }`
  4. Direct array of windows: `[ { ... }, { ... } ]`
- **Optional Metadata Parameters (in JSON body or query parameters):**
  - `save_history`: Boolean (`true` / `false`). Defaults to `false`. When `true`, persists master summary to `forecasting_history` and window details to `forecasting_window_records`, and evaluates alert thresholds via `AlertService`.
  - `filename`: String. Originating file identifier.
  - `session_id`: String. Optional custom session identifier.

### Required 29 Feature Manifest

#### Current Window Statistics ($W_t$):
1. `flow_count`
2. `total_fwd_bytes`
3. `total_bwd_bytes`
4. `total_fwd_packets`
5. `total_bwd_packets`
6. `mean_flow_duration`
7. `max_flow_duration`
8. `mean_packet_rate`
9. `syn_flag_count`
10. `rst_flag_count`
11. `psh_flag_count`
12. `unique_dest_ports`
13. `unique_src_ips`
14. `unique_dest_ips`

#### Lag-1 Window Statistics ($W_{t-1}$, 60 seconds prior):
15. `flow_count_lag1`
16. `total_fwd_bytes_lag1`
17. `total_bwd_bytes_lag1`
18. `mean_packet_rate_lag1`
19. `syn_flag_count_lag1`
20. `rst_flag_count_lag1`
21. `unique_dest_ports_lag1`
22. `unique_src_ips_lag1`

#### Lag-2 Window Statistics ($W_{t-2}$, 120 seconds prior):
23. `flow_count_lag2`
24. `mean_packet_rate_lag2`
25. `syn_flag_count_lag2`
26. `unique_dest_ports_lag2`

#### First-Order Differences ($\Delta_1 = W_t - W_{t-1}$):
27. `flow_count_delta_1`
28. `packet_rate_delta_1`
29. `unique_ports_delta_1`

### Decision Threshold Explanation ($\theta = 0.12$)

Due to class imbalance in temporal lookahead prediction, the standard 0.50 threshold produced severe false negatives. Operating threshold $\theta = 0.12$ was empirically selected on validation data:
- Achieved **80.21% validation recall** and **57.35% test recall** on untouched test data.
- Binary decision rule:
  $$\hat{Y}_{t+1} = \begin{cases} 1 & \text{if } S(X_t) \ge 0.12 \\ 0 & \text{otherwise} \end{cases}$$
  where $S(X_t) = \frac{1}{B} \sum_{b=1}^B I(T_b(X_t) = 1)$ is the uncalibrated Random Forest tree-vote fraction (`model_decision_score`).

### Response Fields & Semantics

| Field | Type | Description |
|---|---|---|
| `index` | Integer | Zero-based index preserving input record ordering |
| `attack_forecast` | Boolean | `true` if an attack is predicted in $W_{t+1}$; `false` otherwise |
| `predicted_label` | Integer | `1` for attack forecast, `0` for benign forecast |
| `model_decision_score` | Float | Uncalibrated Random Forest tree-vote fraction $[0.0, 1.0]$ |
| `attack_probability` | Float | Legacy alias of `model_decision_score` provided for backward compatibility |
| `applied_threshold` | Float | Frozen decision threshold (`0.12`) |
| `forecast_target_window` | String | Fixed label `"next_chronological_60s_window"` clarifying the lookahead horizon |

#### Example Request:
```bash
curl -X POST "http://127.0.0.1:5000/api/forecast?save_history=true" \
  -H "Content-Type: application/json" \
  -d '{
    "window": {
      "flow_count": 45.0,
      "total_fwd_bytes": 12850.0,
      "total_bwd_bytes": 45600.0,
      "total_fwd_packets": 210.0,
      "total_bwd_packets": 185.0,
      "mean_flow_duration": 45200.0,
      "max_flow_duration": 112000.0,
      "mean_packet_rate": 85.4,
      "syn_flag_count": 8.0,
      "rst_flag_count": 0.0,
      "psh_flag_count": 14.0,
      "unique_dest_ports": 5.0,
      "unique_src_ips": 3.0,
      "unique_dest_ips": 4.0,
      "flow_count_lag1": 40.0,
      "total_fwd_bytes_lag1": 11200.0,
      "total_bwd_bytes_lag1": 42100.0,
      "mean_packet_rate_lag1": 78.2,
      "syn_flag_count_lag1": 6.0,
      "rst_flag_count_lag1": 0.0,
      "unique_dest_ports_lag1": 5.0,
      "unique_src_ips_lag1": 3.0,
      "flow_count_lag2": 38.0,
      "mean_packet_rate_lag2": 72.1,
      "syn_flag_count_lag2": 5.0,
      "unique_dest_ports_lag2": 4.0,
      "flow_count_delta_1": 5.0,
      "packet_rate_delta_1": 7.2,
      "unique_ports_delta_1": 0.0
    }
  }'
```

#### Example Response (200 OK â€” Attack Forecasted):
```json
{
  "status": "success",
  "count": 1,
  "session_id": "fc_upload_28a1c9df",
  "history_saved": true,
  "applied_threshold": 0.12,
  "predictions": [
    {
      "index": 0,
      "attack_forecast": true,
      "predicted_label": 1,
      "model_decision_score": 0.2854,
      "attack_probability": 0.2854,
      "applied_threshold": 0.12,
      "forecast_target_window": "next_chronological_60s_window"
    }
  ]
}
```

---

## 6. Batch CSV Upload Forecasting Endpoint: `POST /api/forecast/upload`

Converts uploaded raw network-flow CSV files into the exact 29-feature chronological representation required by the frozen forecasting model, executing inference across all valid 60-second temporal windows.

- **Method:** `POST`
- **Content-Type:** `multipart/form-data`
- **Parameter:** `file` (a valid `.csv` file containing network flows)
- **Maximum Upload Size:** 128 MiB (`134,217,728` bytes). Requests exceeding this limit return HTTP 413 `PayloadTooLarge`.

### Pipeline Stages Executed:
1. **Header Validation & Normalization:** Strips whitespace, maps supported aliases to canonical CICIDS2017 names, and rejects single-word ambiguous aliases (e.g., `Duration`, `Time`, `Packets`).
2. **Metric Cleaning & Imputation:** Replaces $\pm\infty$ in `Flow Packets/s` with NaN and imputes using the file median of finite values (fallback to 0.0 if all invalid).
3. **Chronological 60-Second Window Flooring:** Parses timestamps with `dayfirst=True` and `format="mixed"`; converts timezone-aware timestamps to UTC naive; floors to discrete 60-second windows.
4. **Window Aggregation:** Computes 14 base volume, flag, and entropy metrics per window.
5. **Lookahead Formulation:** Requires at least 3 continuous 60-second windows without gaps ($W_{t-2}$, $W_{t-1}$, $W_t$); constructs 8 Lag-1, 4 Lag-2, and 3 Delta features.
6. **Frozen Model Inference:** Evaluates each valid 29-feature sample using the frozen Random Forest model and decision threshold $\theta = 0.12$.
7. **Persistence & Alert Triggering:** Automatically persists the run to `forecasting_history` and `forecasting_window_records`, and triggers `AlertService.process_forecasting_session`.

### Mandatory Source Columns (13 Columns):
| # | Canonical Name | Description | Example Safe Aliases |
|---|---|---|---|
| 1 | `Timestamp` | Flow start timestamp | `timestamp`, `time_stamp`, `datetime` |
| 2 | `Flow Duration` | Duration of flow in microseconds | `flow_duration` |
| 3 | `Total Fwd Packets` | Total packets in forward direction | `tot_fwd_pkts`, `total_fwd_packets` |
| 4 | `Total Backward Packets` | Total packets in backward direction | `tot_bwd_pkts`, `total_bwd_packets` |
| 5 | `Total Length of Fwd Packets` | Total payload bytes in forward direction | `totlen_fwd_pkts`, `total_fwd_bytes` |
| 6 | `Total Length of Bwd Packets` | Total payload bytes in backward direction | `totlen_bwd_pkts`, `total_bwd_bytes` |
| 7 | `Flow Packets/s` | Flow packet rate (median imputed) | `flow_packets_s`, `flow_packets/s` |
| 8 | `SYN Flag Count` | Cumulative count of SYN flags | `syn_flags`, `syn_flag_count` |
| 9 | `RST Flag Count` | Cumulative count of RST flags | `rst_flags`, `rst_flag_count` |
| 10 | `PSH Flag Count` | Cumulative count of PSH flags | `psh_flags`, `psh_flag_count` |
| 11 | `Destination Port` | Destination port identifier | `destination_port`, `dest_port` |
| 12 | `Source IP` | Source IP address (entropy only) | `source_ip`, `src_ip` |
| 13 | `Destination IP` | Destination IP address (entropy only) | `destination_ip`, `dest_ip` |

#### Example Upload Request:
```bash
curl -X POST http://127.0.0.1:5000/api/forecast/upload \
  -F "file=@traffic_sample.csv"
```

#### Example Successful Response (200 OK):
```json
{
  "status": "success",
  "filename": "traffic_sample.csv",
  "session_id": "fc_traffic_sample_a1b2c3d4",
  "applied_threshold": 0.12,
  "count": 1,
  "diagnostics": {
    "session_id": "fc_traffic_sample_a1b2c3d4",
    "raw_rows": 1250,
    "valid_rows": 1250,
    "imputed_packet_rate_median": 164.2500,
    "windows_aggregated": 3,
    "valid_samples": 1,
    "gaps_detected": 0,
    "sample_timestamps": ["2017-07-07 09:02:00"],
    "latest_window_timestamp": "2017-07-07 09:02:00"
  },
  "latest_forecast": {
    "index": 0,
    "window_timestamp": "2017-07-07 09:02:00",
    "attack_forecast": true,
    "predicted_label": 1,
    "model_decision_score": 0.2854,
    "attack_probability": 0.2854,
    "applied_threshold": 0.12,
    "forecast_target_window": "next_chronological_60s_window"
  },
  "predictions": [
    {
      "index": 0,
      "window_timestamp": "2017-07-07 09:02:00",
      "attack_forecast": true,
      "predicted_label": 1,
      "model_decision_score": 0.2854,
      "attack_probability": 0.2854,
      "applied_threshold": 0.12,
      "forecast_target_window": "next_chronological_60s_window"
    }
  ]
}
```

---

## 7. History Subsystem REST Endpoints

The History subsystem manages immutable audit logs for Detection and Forecasting sessions, child threat/window records, and lifetime KPI aggregates.

### 7.1 `GET /api/history/summary`

Retrieves aggregated lifetime KPIs across Detection and Forecasting audit histories.

#### Response (200 OK):
```json
{
  "status": "success",
  "summary": {
    "detection": {
      "total_sessions": 1094,
      "total_flows": 250000,
      "total_attacks": 3500
    },
    "forecasting": {
      "total_sessions": 4,
      "total_flows": 12000,
      "total_windows": 104,
      "valid_samples": 92,
      "attack_windows": 18
    },
    "overall": {
      "total_audit_sessions": 1098,
      "total_flows_inspected": 262000,
      "total_threats_identified": 3518
    }
  }
}
```

---

### 7.2 `GET /api/history/detection`

Retrieves paginated detection audit logs with optional search and status filtering.

- **Query Parameters:**
  - `page`: Integer $\ge 1$ (default: `1`)
  - `limit` or `page_size`: Integer between 1 and 100 (default: `20`)
  - `search`: String (max 100 chars). Filters by `filename` or `session_id`.
  - `status`: String filter. Supported: `ALL`, `THREATS_ONLY`, `CLEAN_ONLY`, `COMPLETED`, `PARTIAL`, `FAILED`. Default: `ALL`.

#### Example Response (200 OK):
```json
{
  "status": "success",
  "page": 1,
  "page_size": 20,
  "total_records": 1094,
  "total_pages": 55,
  "records": [
    {
      "id": 1094,
      "session_id": "det_3343371385af",
      "filename": "Traffic_Scan.csv",
      "timestamp": "2026-11-25 12:00:00",
      "total_flows": 500,
      "benign_count": 450,
      "malicious_count": 50,
      "attack_rate": 10.0,
      "class_distribution": {
        "BENIGN": 450,
        "PortScan": 50
      },
      "top_attack_type": "PortScan",
      "model_identification": "Random Forest Classifier (100 Trees, 70 Features)",
      "analysis_status": "COMPLETED",
      "notes": null
    }
  ]
}
```

---

### 7.3 `GET /api/history/detection/<session_id>`

Retrieves complete detail for a single Detection session, including up to 1,000 flagged threat records.

#### Example Response (200 OK):
```json
{
  "status": "success",
  "session": {
    "session_id": "det_3343371385af",
    "filename": "Traffic_Scan.csv",
    "timestamp": "2026-11-25 12:00:00",
    "total_flows": 500,
    "benign_count": 450,
    "malicious_count": 50,
    "attack_rate": 10.0,
    "class_distribution": {
      "BENIGN": 450,
      "PortScan": 50
    },
    "top_attack_type": "PortScan",
    "model_identification": "Random Forest Classifier (100 Trees, 70 Features)",
    "analysis_status": "COMPLETED",
    "threat_records": [
      {
        "flow_index": 12,
        "predicted_label": "PortScan",
        "confidence": 0.9520,
        "top_alternatives": [
          {"label": "DDoS", "prob": 0.025},
          {"label": "Bot", "prob": 0.015}
        ]
      }
    ],
    "threats_capped": false,
    "threat_records_limit": 1000
  }
}
```

---

### 7.4 `DELETE /api/history/detection/<session_id>`

Deletes a detection audit session. Automatically cascades to delete child threat records (via database Foreign Key) and associated `DETECTION` alerts (via SQLite trigger `trg_cascade_delete_detection_alerts`).

#### Example Response (200 OK):
```json
{
  "status": "success",
  "message": "Detection session 'det_3343371385af' and all associated threat records were deleted successfully.",
  "session_id": "det_3343371385af"
}
```

---

### 7.5 `GET /api/history/forecasting`

Retrieves paginated forecasting audit logs with optional search and status filtering.

- **Query Parameters:**
  - `page`: Integer $\ge 1$ (default: `1`)
  - `limit` or `page_size`: Integer between 1 and 100 (default: `20`)
  - `search`: String (max 100 chars). Filters by `filename` or `session_id`.
  - `status`: String filter (`ALL`, `THREATS_ONLY`, `CLEAN_ONLY`, `COMPLETED`, `PARTIAL`, `FAILED`). Default: `ALL`.

#### Example Response (200 OK):
```json
{
  "status": "success",
  "page": 1,
  "page_size": 20,
  "total_records": 4,
  "total_pages": 1,
  "records": [
    {
      "id": 4,
      "session_id": "fc_upload_28a1c9df",
      "filename": "DDoS_Traffic.csv",
      "timestamp": "2026-11-25 14:00:00",
      "input_flows": 1250,
      "windows_aggregated": 10,
      "valid_samples": 8,
      "attack_windows": 3,
      "attack_window_rate": 37.5,
      "latest_input_start": "2017-07-07 10:00:00",
      "latest_input_end": "2017-07-07 10:09:00",
      "latest_target_start": "2017-07-07 10:09:00",
      "latest_target_end": "2017-07-07 10:10:00",
      "latest_decision_score": 0.3840,
      "applied_threshold": 0.12,
      "latest_forecast_status": "ATTACK FORECAST",
      "model_identification": "Random Forest Balanced (100 Trees, 29 Temporal Features)",
      "analysis_status": "COMPLETED",
      "diagnostics_json": {}
    }
  ]
}
```

---

### 7.6 `GET /api/history/forecasting/<session_id>`

Retrieves complete detail for a single Forecasting session, including all constituent 60-second window records and diagnostics.

#### Example Response (200 OK):
```json
{
  "status": "success",
  "session": {
    "session_id": "fc_upload_28a1c9df",
    "filename": "DDoS_Traffic.csv",
    "input_flows": 1250,
    "windows_aggregated": 10,
    "valid_samples": 8,
    "attack_windows": 3,
    "window_records": [
      {
        "window_index": 0,
        "window_timestamp": "2017-07-07 10:02:00",
        "target_window_start": "2017-07-07 10:03:00",
        "target_window_end": "2017-07-07 10:04:00",
        "model_decision_score": 0.3840,
        "attack_probability": 0.3840,
        "applied_threshold": 0.12,
        "attack_forecast": 1,
        "predicted_label": 1
      }
    ]
  }
}
```

---

### 7.7 `DELETE /api/history/forecasting/<session_id>`

Deletes a forecasting audit session. Automatically cascades to delete child window records (via database Foreign Key) and associated `FORECASTING` alerts (via SQLite trigger `trg_cascade_delete_forecasting_alerts`).

#### Example Response (200 OK):
```json
{
  "status": "success",
  "message": "Forecasting session 'fc_upload_28a1c9df' and all associated window records were deleted successfully.",
  "session_id": "fc_upload_28a1c9df"
}
```

---

## 8. Alerts Subsystem REST Endpoints

The Alerts subsystem provides security incident notifications, severity-based triage, read/unread tracking, and permanent deletion.

### 8.1 `GET /api/alerts`

Retrieves paginated system alerts with strict multi-dimensional filter validation.

- **Query Parameters:**
  - `page`: Integer $\ge 1$ (default: `1`)
  - `limit`: Integer between 1 and 100 (default: `20`)
  - `status`: String (`ALL`, `UNREAD_ONLY`, `READ_ONLY`, `UNRESOLVED_ONLY`). Default: `ALL`.
  - `severity`: String (`ALL`, `CRITICAL`, `WARNING`, `INFO`). Default: `ALL`.
  - `subsystem`: String (`ALL`, `DETECTION`, `FORECASTING`, `SYSTEM`). Default: `ALL`.

#### Example Response (200 OK):
```json
{
  "status": "success",
  "page": 1,
  "page_size": 20,
  "total_records": 415,
  "total_pages": 21,
  "unread_count": 390,
  "records": [
    {
      "id": 415,
      "alert_id": "alt_det_2bb6521df70d",
      "timestamp": "2026-11-25 15:00:00",
      "source_subsystem": "DETECTION",
      "alert_type": "DETECTION_BURST_ATTACK",
      "severity": "CRITICAL",
      "alert_level": "CRITICAL",
      "title": "Security Alert: Multi-Flow Attack Burst (50 Threats)",
      "description": "Retrospective detection session identified 50 malicious flow(s)...",
      "attack_type": "PortScan",
      "session_id": "det_3343371385af",
      "model_decision_score": null,
      "threshold": null,
      "is_read": 0,
      "resolved": 0
    }
  ]
}
```

---

### 8.2 `GET /api/alerts/unread-count`

Retrieves real-time counts of unread alerts broken down by severity for navigation badges.

#### Example Response (200 OK):
```json
{
  "status": "success",
  "unread_count": 390,
  "critical_unread": 210,
  "warning_unread": 170,
  "info_unread": 10
}
```

---

### 8.3 `PATCH /api/alerts/<alert_id>/read`

Idempotently marks a single alert as read (`is_read = 1`).

- **Parameter:** `alert_id` (must match standard format `alt_(det|fc|sys)_[a-fA-F0-9]{8,16}` or `legacy_\d+`)

#### Example Response (200 OK):
```json
{
  "status": "success",
  "message": "Alert 'alt_det_2bb6521df70d' marked as read.",
  "alert_id": "alt_det_2bb6521df70d",
  "is_read": 1
}
```

---

### 8.4 `POST /api/alerts/mark-all-read`

Marks all matching unread alerts as read in a single atomic transaction.

- **Method:** `POST`
- **Optional JSON Body:**
  ```json
  {
    "subsystem": "DETECTION"
  }
  ```
  *(Supported values: `"ALL"`, `"DETECTION"`, `"FORECASTING"`, `"SYSTEM"`)*

#### Example Response (200 OK):
```json
{
  "status": "success",
  "message": "All matching alerts marked as read.",
  "updated_count": 210
}
```

---

### 8.5 `DELETE /api/alerts/<alert_id>`

Permanently deletes an individual alert from the database.

- **Method:** `DELETE`
- **Parameter:** `alert_id`

#### Example Response (200 OK):
```json
{
  "status": "success",
  "message": "Alert 'alt_det_2bb6521df70d' deleted successfully.",
  "alert_id": "alt_det_2bb6521df70d"
}
```

---

## 9. Error Responses

All endpoints return structured JSON errors and suppress internal Python tracebacks:

### 400 Bad Request (Validation Error):
```json
{
  "status": "error",
  "error_type": "ValidationError",
  "message": "Validation error: Input missing 28 required features: ['total_fwd_bytes', 'total_bwd_bytes', ...]..."
}
```

### 400 Bad Request (Invalid Content-Type):
```json
{
  "status": "error",
  "error_type": "InvalidContentType",
  "message": "Invalid request format: Content-Type must be application/json."
}
```

### 400 Bad Request (Malformed JSON):
```json
{
  "status": "error",
  "error_type": "InvalidJSON",
  "message": "Malformed JSON in request body: Unable to parse payload."
}
```

### 404 Not Found:
```json
{
  "status": "error",
  "error_type": "NotFound",
  "message": "Detection session 'det_invalid_id' was not found."
}
```

### 405 Method Not Allowed:
```json
{
  "status": "error",
  "error_type": "MethodNotAllowed",
  "message": "Method GET is not allowed for the requested URL."
}
```

### 413 Payload Too Large:
Emitted when an uploaded file or request body exceeds 128 MiB (`134,217,728` bytes):
```json
{
  "status": "error",
  "error_type": "PayloadTooLarge",
  "message": "Uploaded file exceeds the maximum allowed size (128 MiB)."
}
```

### 500 Internal Server Error:
```json
{
  "status": "error",
  "error_type": "InternalServerError",
  "message": "An unexpected internal server error occurred."
}
```

### 503 Service Unavailable (Model Unloaded):
```json
{
  "status": "error",
  "error_type": "ServiceUnavailable",
  "message": "Forecasting model service is currently unavailable."
}
```

---

## 10. Operational Constraints & Disclaimers

1. **Pre-Extracted Tabular Flow Input Only:** The system processes pre-extracted statistical network flow records (CICIDS2017 format). It **does not perform live promiscuous packet capture, raw PCAP sniffing, or socket-level interception**.
2. **Privacy Guarantee:** The database stores zero raw network payloads, MAC addresses, or raw packet contents. Source and destination IP addresses are utilized strictly for entropy calculations and are not retained in model features.
3. **Supervised Classification Scope:** Models are trained on known historical traffic signatures. They **do not guarantee zero-day attack detection or protection against unseen protocols**.
4. **Uncalibrated Model Decision Scores:** Forecasting outputs represent empirical Random Forest tree-vote fractions ($\frac{1}{B} \sum_{b=1}^B I(T_b(x) = 1)$), not Bayesian posterior probabilities calibrated by Platt scaling or isotonic regression.
5. **Academic Research Demonstration:** This software is an experimental prototype evaluated on benchmark datasets (achieving 57.35% test recall at $\theta = 0.12$). It is **not designed or certified as an automated security appliance** and must not be connected directly to automated firewall drop rules without human operator triage.
