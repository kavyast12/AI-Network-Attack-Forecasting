# Phase 7.3.2 — Attack Forecasting Interface Implementation Report

**Status:** Complete  
**Date:** 2026-11-23  
**Target:** Attack Forecasting User Interface (`/predict`)  
**Design Reference:** [docs/PHASE_7_3_1_FORECASTING_INTERFACE_DESIGN.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/PHASE_7_3_1_FORECASTING_INTERFACE_DESIGN.md)

---

## 1. Executive Summary

Phase 7.3.2 implements the comprehensive user interface and client controller for the **1-Minute Network Attack Forecasting Engine** at `/predict`. The implementation adheres strictly to the approved Phase 7.3.1 design specification, preserving all frozen model contracts, backend routing paradigms, and baseline performance thresholds without modification.

The forecasting interface provides two operational workflows:
1. **Mode 1: Batch CSV Traffic Forecasting (Primary Production Workflow)**  
   Allows security analysts to upload network flow captures (.csv format, up to 64 MiB). Uploaded captures are streamed directly to `POST /api/forecast/upload`, where server-side chronological aggregation floors timestamps into 60-second windows, computes 14 base metrics, constructs 15 lag and delta features (totaling 29 temporal features), and evaluates the frozen Random Forest classifier ($\theta = 0.12$).
2. **Mode 2: Single Window Vector Testbed (Interactive Demonstration Workflow)**  
   Provides an interactive sensitivity exploration panel where analysts can evaluate custom or preset 29-feature vectors directly against `POST /api/forecast`. Includes four demonstration presets (`nominal_baseline`, `pre_ddos_surge`, `portscan_reconnaissance`, `syn_flood_buildup`) with explicit non-production demonstration disclaimers.

All verification criteria, unit test suites (59/59 JavaScript tests, 122/122 Python tests), and all 20 frozen model and dataset SHA-256 hashes passed with zero regressions.

---

## 2. Core Architecture & Design Decisions

### 2.1 Server-Side Aggregation vs Client Simplicity
Unlike the Attack Detection page (`/detection`), which slices independent 500-flow chunks in the browser, temporal attack forecasting relies upon:
- Chronological sorting across the entire packet/flow capture.
- Time-based window flooring into continuous 60-second intervals.
- Gap detection (breaking lag continuity when gaps $> 60\text{s}$ occur).
- Lag-1 ($W_{t-1}$), Lag-2 ($W_{t-2}$), and Delta-1 ($W_t - W_{t-1}$) feature construction.

Reimplementing this aggregation pipeline in JavaScript would introduce code divergence and potential numerical discrepancies with the scikit-learn/pandas training pipeline. Accordingly, Mode 1 uploads the CSV directly to `POST /api/forecast/upload` via `FormData`, preserving single-source-of-truth aggregation on the server.

### 2.2 Chronological Lookahead Semantics ($W_t \to W_{t+1}$)
The user interface explicitly communicates the 1-minute lookahead horizon:
- **Input Window ($W_t$):** Observed flow activity spanning $[T_s, T_s + 60\text{s})$.
- **Target Forecast Horizon ($W_{t+1}$):** Immediate upcoming window spanning $[T_s + 60\text{s}, T_s + 120\text{s})$.
- **Prediction Meaning:** Forecasts the likelihood of malicious attack traffic being present during $W_{t+1}$. The system does not predict an exact arrival second or sub-second timestamp.

### 2.3 Strict Operating Decision Threshold ($\theta = 0.12$)
In accordance with the frozen model evaluation and Phase 4/5 deliverables, the operating decision threshold is fixed at $\theta = 0.12$:
- $\text{Score} \ge 0.12 \implies \textbf{ATTACK FORECAST}$ (High threat alert, highlighted in red/amber).
- $\text{Score} < 0.12 \implies \textbf{NORMAL TRAFFIC}$ (Nominal state, displayed in green/cyan).

### 2.4 Score Candor & Model Presentation
The interface explicitly avoids claiming Bayesian calibrated probabilities. Across the entire page (KPIs, highlight card, timeline chart tooltips, and data table), the metric is unambiguously labeled:
$$\textbf{"Model Decision Score (Tree Votes)"}$$
This clarifies that the score represents the empirical fraction of decision trees voting for attack in the balanced Random Forest ensemble.

---

## 3. Implemented Components

### 3.1 Template: `frontend/templates/predict.html`
- **Engine Specification Grid:** Displays model architecture (`Random Forest Balanced (100 Trees)`), representation (`29 Temporal Features`), horizon (`Next Window (W_t+1)`), and decision threshold (`θ = 0.12`).
- **Mode Navigation Tabs:** Two accessible mode toggle tabs (`#tab-fc-batch-mode` and `#tab-fc-single-mode`).
- **Mode 1 Components:**
  - Drag-and-drop CSV upload dropzone (`#forecast-dropzone`, `#forecast-file-input`, `#forecast-browse-btn`).
  - Upload limit badges (64 MiB file size limit, requirement of $\ge 3$ contiguous 60s windows).
  - 13 canonical source column tags grid informing users of required input fields.
  - Selected file metadata bar (`#forecast-file-info-bar`) with file name, formatted size, upload trigger, and remove action.
  - Upload & inference progress tracker (`#forecast-processing-section`) with animated progress bar and descriptive stage labels.
  - Dismissible error banner (`#forecast-error-banner`).
  - 6 summary KPI cards: Flows Ingested, 60s Windows Aggregated, Valid Forecast Samples, Attack Windows Forecasted, Peak Decision Score, and Operating Threshold.
  - Latest Window Forecast Highlight Card (`#latest-forecast-card`): Highlights the immediate upcoming lookahead horizon $W_{t+1}$, formatted time ranges, decision score, threat assessment, and visual score meter with fixed 12.00% threshold marker line.
  - Chronological Forecast Timeline Chart (`#forecastTimelineChart`): Full-width interactive Chart.js line canvas.
  - Granular Results Table (`#forecast-results-table`): Paginated table with text search, status dropdown (All / Attack Only / Normal Only), page size selector (25 / 50 / 100), Prev/Next controls, and Enriched CSV Export.
- **Mode 2 Components:**
  - Interactive testbed with 4 demonstration preset buttons (`nominal_baseline`, `pre_ddos_surge`, `portscan_reconnaissance`, `syn_flood_buildup`).
  - Illustrative demonstration disclaimer notice.
  - 29-feature input form (`#single-forecast-form`) organized into Current Window Metrics ($W_t$) and Lag-1 Metrics ($W_{t-1}$).
  - Live prediction result card (`#single-forecast-result`) communicating tree-vote score, threshold, and classification.

### 3.2 Stylesheet: `frontend/static/css/style.css`
Appended scoped styles for the forecasting interface:
- `.forecasting-mode-panel` toggling and layout.
- `.upload-limits-badge` and `.mandatory-columns-box` pill layout.
- `.latest-forecast-card` gradient border accents, responsive grid, and `.threat-attack` styling.
- `.score-meter-container`, `.score-meter-track`, `.score-meter-fill`, and `.score-meter-threshold-line` with glow effect.
- `.timeline-chart-wrapper` fixed 320px responsive container with empty state fallback.
- `.disclaimer-note` callout container with border styling.
- `.presets-bar`, `.preset-btn`, and `.form-grid-4` responsive form grid.
- `.single-result-card` and table pagination styling.

### 3.3 Controller: `frontend/static/js/forecasting.js`
Modular controller supporting browser runtime and headless CommonJS unit testing:
- **Constants:** `FROZEN_THRESHOLD = 0.12`, `MAX_FILE_SIZE_BYTES = 67,108,864`, `MANDATORY_13_COLUMNS`, `EXPECTED_29_FEATURES`, `DEMO_PRESETS`.
- **Pure Helpers:**
  - `validateCSVFile(file)`: Validates file presence, `.csv` extension, and $\le 64\text{ MiB}$ limit.
  - `formatWindowRange(timestampStr)`: Calculates input window $[T_s, T_s + 60\text{s})$ and target lookahead $[T_s + 60\text{s}, T_s + 120\text{s})$.
  - `evaluateDecision(score, threshold)`: Evaluates tree-vote score against threshold, producing status, badge classes, and explicit labels.
  - `calculateForecastingKPIs(diagnostics, predictions, threshold)`: Computes summary KPI metrics from backend payloads.
  - `prepareTimelineChartData(predictions, threshold)`: Transforms window predictions into Chart.js series, colors, and threshold lines.
  - `generateEnrichedForecastCSV(diagnostics, predictions, threshold)`: RFC 4180 compliant CSV generator with escaped fields and headers.
- **DOM Event Handlers:**
  - Mode switching between Batch and Single-Window.
  - Drag-and-drop and file input handling with client-side pre-flight checks.
  - AJAX upload via `XMLHttpRequest` to track upload progress (0-45%) and transition to server processing (45-100%).
  - KPI rendering, latest forecast card rendering, and Chart.js timeline rendering.
  - Client-side table search, status filtering, and pagination.
  - Enriched CSV download trigger.
  - Demonstration preset loading and form submission to `POST /api/forecast`.
  - Initial `/api/health` polling to display model readiness.

### 3.4 Unit Tests: `tests/test_forecasting_ui.test.js`
21 automated unit tests using Node.js native test runner (`node:test`):
- Threshold verification ($\theta = 0.12$).
- File limit enforcement (64 MiB exact boundary, rejection of 64 MiB + 1 B).
- 13 canonical columns checklist completeness.
- 29 feature ordering and uniqueness matching model metadata.
- Pre-flight file validation (null, bad extension, case-insensitivity).
- Window math (+60s and +120s window bounds, ISO strings).
- Decision boundary precision ($0.1199 \to \text{Normal}$, $0.12 \to \text{Attack}$, $0.50 \to \text{Attack}$).
- Score candor label verification (`"Model Decision Score (Tree Votes)"`).
- KPI calculation and empty state handling.
- Timeline chart dataset structure, colors, and threshold markers.
- Enriched CSV export generation, headers, and quote escaping.
- Preset completeness (all 29 features finite and numeric) and behavioral distinctions.

---

## 4. Verification and Audit Results

### 4.1 JavaScript Unit Tests
Executed complete frontend test suite across Dashboard, Detection, and Forecasting:
```bash
node --test tests/test_dashboard_js.test.js tests/test_detection_ui.test.js tests/test_forecasting_ui.test.js
```
**Results:**
- Tests: **59 total** (9 Dashboard, 29 Detection, 21 Forecasting)
- Suites: **11**
- Passed: **59**
- Failed: **0**
- Duration: 775 ms

### 4.2 Python Regression Tests
Executed complete project regression test suite:
```bash
python -m unittest discover -s tests -v
```
**Results:**
- Tests: **122 total**
- Passed: **122**
- Failed: **0**
- Duration: 3.98 s

### 4.3 20 Frozen Artifact Hash Checks
Executed `scratch/check_all_hashes.py` across all 20 saved models, scalers, imputers, and datasets:
```
PASS: Detection Model (Size: 75,306,145 B, Hash: 6dc0c53c6d76d84d...)
PASS: Detection Manifest (Size: 2,016 B, Hash: d05f4af4bd26f720...)
PASS: Detection Label Encoder (Size: 699 B, Hash: 32a03f904a625ba0...)
PASS: Detection Imputer (Canonical) (Size: 2,615 B, Hash: 1c16ac3437d1526f...)
PASS: Detection Imputer (Root Copy) (Size: 2,615 B, Hash: 1c16ac3437d1526f...)
PASS: Detection Metadata (Size: 24,175 B, Hash: 044ed80a98a1b85b...)
PASS: Forecasting Model (Size: 1,599,673 B, Hash: 8132cc0b3ed4c7dc...)
PASS: Forecasting Best Model Copy (Size: 1,599,673 B, Hash: 8132cc0b3ed4c7dc...)
PASS: Forecasting Metadata (Size: 4,389 B, Hash: 8a83f7405e5c85cb...)
PASS: Forecasting Test Evaluation (Size: 5,919 B, Hash: 4ab87e03ea9c0b2d...)
PASS: Forecasting X_train (Size: 368,839 B, Hash: d0dc869fae2e9998...)
PASS: Forecasting y_train (Size: 15,858 B, Hash: 1210493a2c8697ff...)
PASS: Forecasting X_validation (Size: 120,333 B, Hash: 8eeb90b62893dc23...)
PASS: Forecasting y_validation (Size: 6,072 B, Hash: 7c97026537f95af8...)
PASS: Forecasting X_test (Size: 118,827 B, Hash: 213914ec75a10516...)
PASS: Forecasting y_test (Size: 4,315 B, Hash: ac2353b6ff6645fc...)
PASS: Detection X_train (Size: 844,825,239 B, Hash: 2f2870191f0fe31c...)
PASS: Detection y_train (Size: 20,648,621 B, Hash: 76ed16f004a6873d...)
PASS: Detection X_test (Size: 211,332,388 B, Hash: 17191971df7fba09...)
PASS: Detection y_test (Size: 5,162,173 B, Hash: 5b9c269201e28169...)

ALL 20 ARTIFACTS VERIFIED AND 100% UNTOUCHED.
```

### 4.4 End-to-End Runtime Smoke Check
Verified complete integration against the live Flask application:
- `GET /predict`: Returns HTTP 200, renders HTML, links `forecasting.js`.
- `GET /api/health`: Reports `forecasting_model_loaded: true`, `forecasting_threshold: 0.12`.
- `POST /api/forecast`: Successfully returns 1 prediction with `applied_threshold: 0.12`.
- `POST /api/forecast/upload`: Uploaded 3 contiguous 60s windows via multipart form-data. Server-side pipeline aggregated windows, constructed 29 features, and returned prediction with `applied_threshold: 0.12` and status 200 OK.

---

## 5. Scope Boundary Compliance

1. **No Backend or Model Modification:** All models, pipelines, feature extractors, and routes remained completely untouched.
2. **Fixed Threshold:** Operating threshold strictly maintained at $\theta = 0.12$.
3. **No Synthetic Traffic or Metric Fabrication:** No artificial network traffic was simulated or pushed to persistent metrics. All presets are clearly tagged as illustrative demonstrations.
4. **No Real-Time or PCAP Capture Claims:** The interface clearly discloses that traffic is processed from Netflow CSV files.
5. **No Proceeding to Phase 7.3.3:** Execution halts at the completion of Phase 7.3.2 pending user review and approval.

---

## 6. Conclusion and Next Steps

Phase 7.3.2 is **COMPLETE** and verified. The Attack Forecasting user interface at `/predict` is fully functional and integrated with the backend API.

Awaiting user approval before proceeding to any subsequent verification or audit phases.
