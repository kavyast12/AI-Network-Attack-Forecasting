# Phase 7.3.1 â€” Attack Forecasting Interface: API and Workflow Inspection Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data
**Phase:** 7.3.1 â€” Attack Forecasting Interface: API and Workflow Inspection
**Date:** 2026-11-23
**Status:** Inspection & Design Approved for Phase 7.3.2

---

## 1. Executive Summary & Purpose

Phase 7.3.1 performs a comprehensive architectural inspection of the existing attack forecasting subsystem and defines the specification and UI/UX design for the **Attack Forecasting Interface** (`/predict`).

The goal is to build an intuitive, cybersecurity-grade interface connecting network operators, security analysts, and researchers to the trained, frozen 1-minute lookahead Random Forest forecasting model and its batch CSV temporal ingestion pipeline without modifying frozen model artifacts, backend contracts, or the decision threshold ($\theta = 0.12$).

---

## 2. Fundamental Architectural Distinction: Detection vs. Forecasting

To avoid confusion among operators, the interface must strictly distinguish the two machine learning capabilities of the system:

| Dimension | Attack Detection (`/detection`) | Attack Forecasting (`/predict`) |
|---|---|---|
| **Core Objective** | Classify already-observed individual network flows | Forecast whether an attack will occur in the **next** chronological window |
| **Prediction Target** | Current flow category ($Y_t \in \{0, \dots, 14\}$ multi-class) | Next 60-second window attack status ($Y_{t+1} \in \{0, 1\}$ binary) |
| **Lookahead Horizon** | None (instantaneous post-facto classification) | **$t + 60\text{ seconds}$** (predicts macro window $W_{t+1}$) |
| **Granularity** | Single network flow record | Aggregated 60-second macro temporal window with history |
| **Input Schema** | Exactly 70 numeric flow statistics | Exactly 29 temporal features (14 base + 8 lag-1 + 4 lag-2 + 3 delta) |
| **Data Requirements** | Independent flow statistics (`MachineLearningCVE`) | Chronological traffic with valid timestamps & IPs (`TrafficLabelling`) |
| **Decision Rule** | Multi-class ensemble vote argmax | Binary decision threshold at frozen $\theta = 0.12$ |
| **Model Size** | 71.8 MB (`models/saved_models/detection/`) | 1.5 MB (`models/saved_models/forecasting/`) |
| **What It Does NOT Do** | Does not predict future traffic | **Does NOT predict exact packet arrival or millisecond start times** |

> [!IMPORTANT]
> **Lookahead Horizon Clarification:** The forecasting model predicts whether malicious activity will be present during the **next discrete 60-second chronological window** ($W_{t+1}$). It forecasts threat presence over the upcoming 1-minute period; it does **not** predict an exact sub-second attack initiation time or packet sequence.

---

## 3. Existing Backend REST API Contracts

The backend already exposes two fully operational endpoints for attack forecasting in `src/app/routes.py` and `src/app/services.py`:

### 3.1. Batch CSV Upload Pipeline: `POST /api/forecast/upload`
Used for full-file netflow ingestion, automated temporal aggregation, and chronological sequence forecasting.

- **Method:** `POST`
- **Content-Type:** `multipart/form-data`
- **Field Name:** `file` (a valid `.csv` file containing netflow records)
- **Request Size Limit:** 64 MiB (`MAX_CONTENT_LENGTH = 64 * 1024 * 1024` bytes). Exceeding uploads are rejected with HTTP 413 `PayloadTooLarge`.
- **Response Structure (200 OK):**
```json
{
  "status": "success",
  "filename": "traffic_sample.csv",
  "session_id": "traffic_sample",
  "applied_threshold": 0.12,
  "count": 12,
  "diagnostics": {
    "session_id": "traffic_sample",
    "raw_rows": 12500,
    "valid_rows": 12500,
    "imputed_packet_rate_median": 164.25,
    "windows_aggregated": 14,
    "valid_samples": 12,
    "gaps_detected": 0,
    "sample_timestamps": [
      "2017-07-07 09:02:00",
      "2017-07-07 09:03:00"
    ],
    "latest_window_timestamp": "2017-07-07 09:13:00"
  },
  "latest_forecast": {
    "index": 11,
    "window_timestamp": "2017-07-07 09:13:00",
    "attack_forecast": true,
    "predicted_label": 1,
    "attack_probability": 0.2854,
    "applied_threshold": 0.12,
    "forecast_target_window": "next_chronological_60s_window"
  },
  "predictions": [
    {
      "index": 0,
      "window_timestamp": "2017-07-07 09:02:00",
      "attack_forecast": false,
      "predicted_label": 0,
      "attack_probability": 0.0450,
      "applied_threshold": 0.12,
      "forecast_target_window": "next_chronological_60s_window"
    }
  ]
}
```

### 3.2. Direct Feature Vector Endpoint: `POST /api/forecast`
Used for manual parameter testing, single-window inspection, and pre-computed vector evaluation.

- **Method:** `POST`
- **Content-Type:** `application/json`
- **Supported Request Shapes:**
  - `{"window": { ... 29 features ... }}`
  - `{"windows": [ { ... 29 features ... }, ... ]}`
- **Response Structure (200 OK):**
```json
{
  "status": "success",
  "count": 1,
  "applied_threshold": 0.12,
  "predictions": [
    {
      "index": 0,
      "attack_forecast": true,
      "predicted_label": 1,
      "attack_probability": 0.1850,
      "applied_threshold": 0.12,
      "forecast_target_window": "next_chronological_60s_window"
    }
  ]
}
```

---

## 4. Exact 29-Feature Model Schema

The frozen model (`models/saved_models/forecasting/random_forest_balanced.joblib`) expects **exactly 29 numeric features** in strict mathematical order:

```
[Current Window W_t: 14 Features]
 1. flow_count              - Number of flows observed in current 60s window
 2. total_fwd_bytes         - Total forward payload bytes in window
 3. total_bwd_bytes         - Total backward payload bytes in window
 4. total_fwd_packets       - Cumulative forward packet count
 5. total_bwd_packets       - Cumulative backward packet count
 6. mean_flow_duration      - Mean flow duration (microseconds)
 7. max_flow_duration       - Maximum flow duration (microseconds)
 8. mean_packet_rate        - Mean Flow Packets/s across window flows
 9. syn_flag_count          - Total SYN flags observed
10. rst_flag_count          - Total RST flags observed
11. psh_flag_count          - Total PSH flags observed
12. unique_dest_ports       - Count of unique destination ports targeted
13. unique_src_ips          - Count of unique source IP addresses
14. unique_dest_ips         - Count of unique destination IP addresses

[Lag-1 Window W_(t-1) (60s prior): 8 Features]
15. flow_count_lag1
16. total_fwd_bytes_lag1
17. total_bwd_bytes_lag1
18. mean_packet_rate_lag1
19. syn_flag_count_lag1
20. rst_flag_count_lag1
21. unique_dest_ports_lag1
22. unique_src_ips_lag1

[Lag-2 Window W_(t-2) (120s prior): 4 Features]
23. flow_count_lag2
24. mean_packet_rate_lag2
25. syn_flag_count_lag2
26. unique_dest_ports_lag2

[First-Order Differences / Rate of Change (Î”_1 = W_t - W_(t-1)): 3 Features]
27. flow_count_delta_1      = flow_count - flow_count_lag1
28. packet_rate_delta_1     = mean_packet_rate - mean_packet_rate_lag1
29. unique_ports_delta_1    = unique_dest_ports - unique_dest_ports_lag1
```

---

## 5. CSV Source Data & Ingestion Requirements

The backend `ForecastingAggregator` ingests raw network flow CSV files (such as those in `data/raw/GeneratedLabelledFlows/TrafficLabelling/`) and derives the 29 features.

### 5.1. Mandatory 13 Source Columns
| # | Canonical Header | Description | Supported Safe Aliases |
|---|---|---|---|
| 1 | `Timestamp` | Flow start time | `timestamp`, `time_stamp`, `datetime` |
| 2 | `Flow Duration` | Duration in $\mu\text{s}$ | `flow_duration` |
| 3 | `Total Fwd Packets` | Forward packet volume | `tot_fwd_pkts`, `total_fwd_packets` |
| 4 | `Total Backward Packets` | Backward packet volume | `tot_bwd_pkts`, `total_bwd_packets`, `total_backward_packets` |
| 5 | `Total Length of Fwd Packets` | Forward byte volume | `totlen_fwd_pkts`, `total_fwd_bytes`, `total_length_of_fwd_packets` |
| 6 | `Total Length of Bwd Packets` | Backward byte volume | `totlen_bwd_pkts`, `total_bwd_bytes`, `total_length_of_bwd_packets` |
| 7 | `Flow Packets/s` | Flow packet rate | `flow_packets_s`, `flow_packets/s`, `flow_pkts_s` |
| 8 | `SYN Flag Count` | Cumulative SYN flags | `syn_flags`, `syn_flag_count` |
| 9 | `RST Flag Count` | Cumulative RST flags | `rst_flags`, `rst_flag_count` |
| 10 | `PSH Flag Count` | Cumulative PSH flags | `psh_flags`, `psh_flag_count` |
| 11 | `Destination Port` | Destination port | `destination_port`, `dest_port`, `dst_port`, `dstport` |
| 12 | `Source IP` | Source IP (entropy only) | `source_ip`, `src_ip`, `srcip` |
| 13 | `Destination IP` | Destination IP (entropy only)| `destination_ip`, `dest_ip`, `dst_ip`, `dstip` |

### 5.2. Strict Anti-Ambiguity Restrictions
Single-word or vague column names are strictly rejected:
`Duration`, `Time`, `Bytes`, `Packets`, `Port`, `IP`, `Rate`, `Flags`, `Count`, `Len`, `Fwd`, `Bwd`.

### 5.3. Timestamp & Temporal Aggregation Rules
- **Floor Windowing:** All timestamps are floored into discrete 60-second boundaries (`Timestamp.dt.floor("60s")`).
- **Parsing Strategy:** Parsed with `dayfirst=True` and `format="mixed"`. Timezone-aware timestamps are normalized to UTC and converted to naive datetime.
- **Minimum Window Requirement:** Because the model requires $W_{t-2}$, $W_{t-1}$, and $W_t$, a valid forecasting run requires **at least 3 contiguous 60-second windows** ($N \ge 3$). If a CSV spans fewer than 3 minutes, an informative error is returned.
- **Temporal Gaps:** A gap ($\Delta t > 60\text{s}$) resets history; no synthetic traffic or windows are fabricated.

---

## 6. Decision Threshold & Score Explanation

### 6.1. Frozen Decision Threshold ($\theta = 0.12$)
- Standard default thresholding ($\theta = 0.50$) in highly imbalanced network forecasting leads to catastrophic false negative rates ($>94\%$ missed attacks).
- The validated threshold $\theta = 0.12$ achieves optimal sensitivity:
  $$\text{Forecast} = \begin{cases} \text{ATTACK FORECAST} & \text{if } P(\text{attack}) \ge 0.12 \\ \text{NORMAL TRAFFIC} & \text{if } P(\text{attack}) < 0.12 \end{cases}$$

### 6.2. Honest Presentation of Model Scores
- The raw score represents the **Random Forest Ensemble Tree-Vote Fraction** ($[0.0, 1.0]$) predicting malicious traffic in $W_{t+1}$.
- It is **not** a calibrated Bayesian posterior probability.
- In the UI, the score must be labeled:
  $$\text{"Model Decision Score (Tree Votes)"}$$
- Threat levels are categorized transparently against $\theta = 0.12$:
  - $\text{Score} \ge 0.12$: **ELEVATED ATTACK RISK** (Red/Amber status)
  - $\text{Score} < 0.12$: **NOMINAL TRAFFIC** (Green status)

---

## 7. End-to-End User Workflow

```
[User Navigates to /predict]
       â”‚
       â–¼
 [Mode Selection]
 â”œâ”€â”€â–º Mode 1: Batch CSV Traffic Upload (Primary Production Workflow)
 â””â”€â”€â–º Mode 2: Interactive Window Parameter Testbed (Demonstration Mode)
       â”‚
       â–¼ (Mode 1 Selected)
[CSV File Selection / Dropzone]
       â”‚  - User selects .csv traffic export
       â”‚  - Client pre-flight checks file extension & size (<= 64 MiB)
       â”‚  - Client reads header row; checks for 13 mandatory columns
       â–¼
[Upload to POST /api/forecast/upload]
       â”‚  - Animated progress bar during transmission
       â–¼
[Backend Aggregation & Inference]
       â”‚  - Column alias resolution & validation
       â”‚  - 60-second window aggregation
       â”‚  - Lag & delta feature construction
       â”‚  - Vectorized Random Forest inference with theta = 0.12
       â–¼
[Receive JSON Response]
       â”‚  - Parse diagnostics, latest_forecast, and predictions array
       â–¼
[Render Dashboard Components]
 â”œâ”€â”€â–º Summary KPIs (Total Flows, Windows, Attack Windows, Max Score, Threshold)
 â”œâ”€â”€â–º Latest Forecast Highlight Card (Status, Window Time, Score %, Risk Badge)
 â”œâ”€â”€â–º Chronological Forecast Timeline Chart (Chart.js timeline with theta = 0.12 line)
 â”œâ”€â”€â–º Paginated Windows Results Table (Searchable by time/status, score meters)
 â””â”€â”€â–º Enriched Forecast CSV Export (Original window metrics + prediction columns)
```

---

## 8. Proposed UI Components for `predict.html`

### Component 1: Engine Specification Header
- Display active forecasting engine specifications:
  - Model: Random Forest Balanced Classifier (100 Trees)
  - Input Features: 29 Temporal Window Statistics (14 Base + 8 Lag-1 + 4 Lag-2 + 3 Delta)
  - Lookahead Window: Next 60-Second Chronological Window ($W_{t+1}$)
  - Operating Decision Threshold: $\theta = 0.12$ (Fixed)

### Component 2: Mode Navigation Tabs
- **Batch CSV Traffic Forecasting (Default):** Upload network-flow captures to forecast attack probability across sequential 60-second time windows.
- **Single-Window Parameter Testbed:** Test individual 29-feature temporal vectors using pre-configured scenario presets.

### Component 3: CSV Upload Dropzone & Diagnostics
- `#forecast-dropzone`: Drag-and-drop zone with browse button and clear action.
- `#forecast-file-info`: Displays filename, size, and upload progress.
- `#forecast-validation-box`: Displays pre-flight validation status, column checks, and diagnostic messages.

### Component 4: Forecast Summary KPIs
- **Total Flows Processed:** Number of raw netflow records.
- **60s Windows Aggregated:** Total 1-minute discrete windows formed.
- **Forecast Samples Generated:** Number of windows with sufficient lag history ($T \ge 3$).
- **Attack Windows Forecasted:** Count and percentage of windows with Score $\ge 0.12$.
- **Max Model Score:** Highest tree-vote percentage observed across all windows.
- **Operating Threshold:** Displays $\theta = 0.12$ badge.

### Component 5: Latest Window Forecast Highlight Card
Prominently displays the most recent window forecast:
- Lookahead Target: $W_{t+1}$
- Window Timestamp: Formatted local/UTC time
- Threat Assessment: `ELEVATED ATTACK RISK` (Score $\ge 0.12$) vs. `NOMINAL TRAFFIC` (Score $< 0.12$)
- Model Decision Score with visual progress bar and distance to threshold.

### Component 6: Chronological Forecast Timeline Chart
- Interactive Chart.js time-series line chart.
- X-axis: Window timestamp.
- Y-axis: Model Decision Score ($0.0 - 1.0$).
- Red horizontal dashed line indicating the frozen decision threshold ($\theta = 0.12$).
- Color-coded points: Red for forecasted attack windows ($\ge 0.12$), Green/Cyan for nominal windows.

### Component 7: Paginated Windows Results Table
- Columns: Window #, Timestamp Range, Flows in Window, Packet Rate, SYN Flags, Unique Ports, Model Score (Tree Votes), Status Badge.
- Search box for filtering by timestamp or status.
- Dropdown to filter "All Windows", "Attack Forecasts Only", or "Nominal Only".
- Client-side pagination (25 / 50 / 100 rows per page).

### Component 8: Enriched Forecast CSV Export
- Button: "Export Forecast Audit CSV".
- Downloads a CSV containing all window statistics, lag features, predicted attack boolean, model tree-vote score, applied threshold ($0.12$), and target window designation.

### Component 9: Single-Window Demonstration Testbed
- Form containing 12 key window parameters + defaults for remaining 17 features.
- 4 Curated Presets:
  1. `nominal_baseline`: Quiet traffic (Score $\approx 0.02 - 0.05 < 0.12$).
  2. `pre_ddos_surge`: Rapidly rising packet rates and byte volume (Score $\ge 0.12$).
  3. `portscan_reconnaissance`: Spike in unique destination ports (Score $\ge 0.12$).
  4. `syn_flood_buildup`: High SYN flag counts with zero RST flags (Score $\ge 0.12$).
- Submits directly to `POST /api/forecast`.

---

## 9. Error-Handling & Resilience Strategy

| Failure Mode | Trigger Condition | System Response / User Feedback |
|---|---|---|
| **Oversized File** | File size exceeds 64 MiB | HTTP 413 `PayloadTooLarge`. UI displays: *"Uploaded file exceeds the maximum allowed size (64 MiB)."* |
| **Missing Mandatory Columns** | CSV lacks one of the 13 required metrics | HTTP 400 `ValidationError`. UI lists exact missing canonical columns in red pills. |
| **Ambiguous Column Names** | Headers contain single-word terms like `Time`, `Port` | HTTP 400 `ValidationError`. UI prompts user to use canonical names like `Timestamp` or `Destination Port`. |
| **Insufficient Duration** | Traffic spans fewer than 3 contiguous windows | HTTP 400 `ValidationError`. UI informs analyst: *"File contains fewer than 3 continuous 60-second windows. At least 3 minutes of contiguous traffic are required to generate lag features."* |
| **Non-CSV File** | User selects `.pcap` or `.exe` | Client validation immediately prevents upload with alert: *"Only .csv files are supported."* |
| **Backend Unready** | Forecasting model unready | HTTP 503 `ServiceUnavailable`. UI alerts: *"Forecasting engine is offline or initializing."* |

---

## 10. Performance, Memory & File Size Limitations

1. **64 MiB Payload Ceiling:** Enforced by Flask configuration (`MAX_CONTENT_LENGTH = 64 * 1024 * 1024`).
2. **Server-Side Aggregation Architecture:** Unlike the detection interface which chunks client-side, the forecasting workflow uploads the raw CSV to `POST /api/forecast/upload` because temporal window aggregation and lag calculations require global chronological sorting across the entire file.
3. **Contiguous Window Constraint:** Gaps ($\Delta t \ne 60\text{s}$) cleanly reset lag state without inventing synthetic records.

---

## 11. Proposed Deliverables for Phase 7.3.2

In Phase 7.3.2 (Implementation), the following files will be created or updated:
1. `frontend/templates/predict.html`: Full rewrite with dual-mode UI, dropzone, KPI cards, timeline chart canvas, results table, and demonstration testbed.
2. `frontend/static/css/style.css`: Add styles for `.forecasting-container`, timeline chart, threshold markers, and forecast status badges.
3. `frontend/static/js/forecasting.js`: New client controller handling CSV upload to `POST /api/forecast/upload`, single-vector submission to `POST /api/forecast`, Chart.js timeline rendering, table pagination/filtering, preset loading, and CSV export.
4. `tests/test_forecasting_ui.test.js`: Comprehensive Node.js unit tests for client-side pre-flight validation, preset schemas, KPI calculations, and export formatting.
5. `docs/PHASE_7_3_2_FORECASTING_INTERFACE_IMPLEMENTATION.md`: Implementation report.

---

## 12. Conclusion

Phase 7.3.1 inspection and design is complete. The proposed Attack Forecasting interface strictly adheres to the frozen 29-feature model schema, preserves the 0.12 decision threshold, transparently explains model decision scores, and cleanly decouples 1-minute temporal forecasting from instantaneous flow detection.

Awaiting review and approval before beginning Phase 7.3.2.
