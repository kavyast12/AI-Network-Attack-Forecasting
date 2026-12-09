# Phase 7.1 — Frontend Dashboard Design & Layout Report

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Component:** Modern Cybersecurity Frontend Dashboard Foundation  
**Date:** November 23, 2026  
**Status:** **COMPLETE & VERIFIED**

---

## 1. Executive Summary

Phase 7.1 established the frontend dashboard foundation for the AI-Based Network Attack Forecasting platform. The implementation delivers a modern, responsive cybersecurity dashboard layout adhering to a dark cyber-defense aesthetic, provides a decoupled presentation of retrospective flow detection and lookahead attack forecasting, dynamically queries backend service health, and enforces honest empty-state UX without simulated or fabricated telemetry.

All 5 core navigation targets (`/`, `/detection`, `/predict`, `/history`, `/about`) are operational, responsive across desktop and mobile devices, verified by 5 new automated end-to-end HTML rendering tests, and fully integrated with existing backend REST APIs. All 120 test cases in the test suite pass cleanly, and all 20 model and dataset SHA-256 hashes remain 100% frozen.

---

## 2. Implemented Architecture & UI Components

### 2.1 Navigation Architecture (Sidebar & Mobile Drawer)

The application layout is structured as a responsive dual-pane interface:

1. **Fixed Sidebar on Desktop ($\ge 992\text{px}$):**
   - 260px wide, high-contrast dark navy (`#0f172a`) background with subtle `#334155` border.
   - Brand lockup featuring cybersecurity iconography and engine descriptor.
   - 5 primary navigation links with SVG/emoji iconography and active-route highlighting:
     * **Overview (`/`):** Security Operations and Lookahead Threat dashboard.
     * **Attack Detection (`/detection`):** Multi-class flow triage specifications and API preview.
     * **Attack Forecasting (`/predict`):** Temporal window intrusion forecasting interface.
     * **Prediction History (`/history`):** Historical flow audit log table.
     * **About Project (`/about`):** Architecture breakdown, CICIDS2017 details, and academic disclaimers.
   - System Status Box in sidebar footer displaying real-time engine connectivity queried from `/api/health`.

2. **Mobile / Tablet Responsive Drawer ($< 992\text{px}$):**
   - Collapsible slide-out drawer (`transform: translateX(-100%)` $\to$ `translateX(0)`).
   - Backdrop overlay (`#sidebar-backdrop`) with Gaussian blur (`backdrop-filter: blur(4px)`).
   - Hamburger toggle button in sticky top-bar.
   - Auto-closes on outside click, navigation link selection, or Escape key press.

```mermaid
flowchart TD
    subgraph UI_Shell [Frontend Application Layout]
        TopBar["Top App Bar (Hamburger + Health Pill)"]
        Sidebar["Sidebar Navigation (5 Primary Links + Status Indicator)"]
        Viewport["Page Viewport (Container: max-width 1440px)"]
        Footer["App Footer (CICIDS2017 Baseline Notice)"]
    end

    subgraph Pages [Page Templates]
        P1["Overview ('/')"]
        P2["Attack Detection ('/detection')"]
        P3["Attack Forecasting ('/predict')"]
        P4["Prediction History ('/history')"]
        P5["About Project ('/about')"]
    end

    TopBar --> Viewport
    Sidebar --> P1
    Sidebar --> P2
    Sidebar --> P3
    Sidebar --> P4
    Sidebar --> P5
    Viewport --> Footer
```

---

### 2.2 Overview Page (`/`) Components

The main dashboard view ([frontend/templates/index.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/index.html)) provides unified oversight of the decoupled detection and forecasting engines:

1. **Model Service Engine Readiness Cards:**
   - **Flow Detection Engine:** Random Forest (100 Trees), multi-class argmax mode, 15 flow classes, 70 standardized numerical features. Dynamic status badge (`Ready (Online)` vs. `Unavailable`).
   - **Attack Forecasting Engine:** Balanced Random Forest, 1-minute lookahead horizon ($W_{t+1}$), 29 temporal features (14 base + 8 lag-1 + 4 lag-2 + 3 deltas), decision threshold $\theta = 0.12$. Dynamic status badge.
2. **Session Key Performance Indicators (KPIs):**
   - **Total Flows Analyzed:** Count of retrospective flow records triaged in this session (starts at 0).
   - **Attacks Detected:** Non-BENIGN classifications identified (starts at 0).
   - **Forecasted Attack Windows:** Temporal windows with $P(\text{attack}) \ge 0.12$ (starts at 0).
   - **System Threat Level:** Real-time threat classification badge (`NOMINAL` in emerald green when zero attacks detected; `ELEVATED` in crimson when attacks are detected).
3. **Analytics Visualizations (Chart.js):**
   - **Detected Attack Distribution:** Doughnut chart representing class breakdown across the 15 trained categories.
   - **Temporal Threat Trend:** Line chart depicting consecutive 60-second window attack probabilities against the $\theta = 0.12$ decision threshold.
   - **Honest Empty-State Overlays:** In cold-start sessions with 0 flows, honest frosted glass empty-state overlays are displayed over the chart canvases with informative messaging rather than fabricated dummy statistics or fake waveforms.
4. **Latest Security Activity Feed:**
   - Empty state box instructing operators on how to ingest flow records or upload 60-second flow CSVs, with quick action links to `/detection` and `/predict`.

---

### 2.3 Visual Design System

The visual design system adheres strictly to modern cybersecurity engineering standards:

- **Color Palette:**
  - Background Body: Deep obsidian `#0a0e17`
  - Sidebar / Top-bar: Deep cyber navy `#0f172a`
  - Card Surfaces: Slate blue `#1e293b` with `#243247` hover
  - Primary Borders: `#334155` (focus: `#06b6d4`)
  - Accent / Cyan: Electric Cyan `#06b6d4` (glow: `rgba(6, 182, 212, 0.15)`)
  - Accent / Blue: Royal Blue `#3b82f6`
  - Threat High / Danger: Crimson `#ef4444` (`rgba(239, 68, 68, 0.12)`)
  - Warning / Alert: Amber `#f59e0b` (`rgba(245, 158, 11, 0.12)`)
  - Safe / Nominal: Emerald Green `#10b981` (`rgba(16, 185, 129, 0.12)`)
- **Typography:** System font stack (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto`) for high legibility, with monospace font (`ui-monospace, Consolas`) for feature names, metrics, and API paths.

---

## 3. Dynamic Backend Integration

### 3.1 Health Query Integration (`/api/health`)
The client-side dashboard engine ([frontend/static/js/dashboard.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js)) polls `GET /api/health` upon page load and every 30 seconds:

```javascript
// Dynamic update of engine readiness badges and specifications
const isDetOk = detService.status === "healthy" && detService.loaded;
detBadge.className = `status-badge ${isDetOk ? "healthy" : "degraded"}`;
detBadge.textContent = isDetOk ? "Ready (Online)" : "Unavailable";
detClasses.textContent = `${detService.num_classes} Flow Classes`;
detFeatures.textContent = `${detService.expected_features} Features`;

const isFcOk = fcService.status === "healthy" && fcService.loaded;
fcBadge.className = `status-badge ${isFcOk ? "healthy" : "degraded"}`;
fcBadge.textContent = isFcOk ? "Ready (Online)" : "Unavailable";
fcFeatures.textContent = `${fcService.expected_features} Features (Base + Lags)`;
fcThreshold.innerHTML = `&theta; = ${fcService.decision_threshold}`;
```

### 3.2 Metrics Telemetry Integration (`/api/metrics`)
The dashboard queries `GET /api/metrics` to populate session KPI counters. If `total_predictions === 0`:
- KPI counters display exact integer `0`.
- Risk level displays `NOMINAL`.
- Chart canvases remain shielded by `#attack-chart-empty` and `#trend-chart-empty` overlay elements.
- No dummy data or simulated distributions are injected into the DOM.

---

## 4. Modified & Created Files

| File Path | Nature of Change | Description |
|---|---|---|
| [src/app/routes.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/routes.py) | **Routing** | Added `@main_bp.route("/detection")` and `@main_bp.route("/about")` view handlers. |
| [frontend/templates/base.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/base.html) | **Template** | Replaced legacy navigation with responsive 5-link sidebar, mobile drawer backdrop, top-bar with engine health pill, and benchmark disclaimer footer. |
| [frontend/templates/index.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/index.html) | **Template** | Implemented Overview page with dual-engine readiness cards, 4 KPI cards, Chart.js chart wrappers with honest empty states, and activity feed. |
| [frontend/templates/detection.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/detection.html) | **Template** | Created Attack Detection page detailing 70-feature specification, 15 classes, API endpoint contract, and Phase 7.2 placeholder. |
| [frontend/templates/about.html](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/templates/about.html) | **Template** | Created About Project page documenting decoupled architecture, CICIDS2017 dataset details, and academic experimental baselines. |
| [frontend/static/css/style.css](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/css/style.css) | **Styling** | Authored full cybersecurity stylesheet: responsive layout, sidebar, drawer, engine cards, KPI cards, honest chart overlays, and mobile breakpoints. |
| [frontend/static/js/dashboard.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/dashboard.js) | **Script** | Implemented dynamic `/api/health` and `/api/metrics` consumption, Chart.js lifecycle management, and honest empty-state handling. |
| [frontend/static/js/main.js](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/frontend/static/js/main.js) | **Script** | Implemented mobile sidebar drawer toggling, outside-click backdrop handling, escape key dismissal, and active navigation highlighting. |
| [tests/test_routes.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/tests/test_routes.py) | **Automated Tests** | Added 5 test methods verifying HTTP 200 responses and required HTML layout elements across all web routes. |

---

## 5. Verification and Test Results

### 5.1 Automated Route Rendering Tests
Automated tests in `tests/test_routes.py` verify that all 5 web routes return HTTP 200 OK with `Content-Type: text/html` and render key layout elements:

1. `test_overview_page_renders`: Verified `/` renders title, dual-engine cards, sidebar, and 5 navigation links.
2. `test_detection_page_renders`: Verified `/detection` renders 70 flow statistics, 15 categories, and `/api/detect` reference.
3. `test_predict_page_renders`: Verified `/predict` renders forecasting form container.
4. `test_history_page_renders`: Verified `/history` renders historical audit log table.
5. `test_about_page_renders`: Verified `/about` renders decoupled architecture explanation and CICIDS2017 references.

### 5.2 Full Test Suite Execution
```bash
python -m unittest discover -s tests -v
```
**Outcome:** **120 tests passed / 0 failed / 0 errors (3.905 seconds).**

---

## 6. Frozen Model and Dataset Artifact Verification

All 20 model artifacts, metadata manifests, and processed dataset partitions were independently verified using SHA-256 checksums and file sizes:

| # | Artifact Description | File Path | Size (Bytes) | SHA-256 Hash | Status |
|---|---|---|---|---|---|
| 1 | Detection Model | `models/saved_models/detection/detection_random_forest.joblib` | 75,306,145 | `6dc0c53c6d76d84db87a8be69d88b166df86e1442c7d1bdb6c0f63ef7901bda2` | **FROZEN** |
| 2 | Detection Manifest | `models/saved_models/detection/detection_features.json` | 2,016 | `d05f4af4bd26f720f04e282d4df4a167e0d593f7d2d9c67f0b573ef3d66d833f` | **FROZEN** |
| 3 | Detection Label Encoder | `models/saved_models/detection/detection_label_encoder.joblib` | 699 | `32a03f904a625ba0639cb7a1e6c9d5f69d15ab5c99cc4f7e067d5543ae01e0ed` | **FROZEN** |
| 4 | Detection Imputer (Canonical) | `models/saved_models/detection/detection_imputer.joblib` | 2,615 | `1c16ac3437d1526fb6dc0d63f28f372c108c75b9456d9976e4326547add8a2dc` | **FROZEN** |
| 5 | Detection Imputer (Root Copy) | `models/saved_models/detection_imputer.joblib` | 2,615 | `1c16ac3437d1526fb6dc0d63f28f372c108c75b9456d9976e4326547add8a2dc` | **FROZEN** |
| 6 | Detection Metadata | `models/saved_models/detection/detection_model_metadata.json` | 24,175 | `044ed80a98a1b85b2e9bd65a7fd5fc09a898d71dccd10a142c91439cf5cbffd1` | **FROZEN** |
| 7 | Forecasting Model | `models/saved_models/forecasting/random_forest_balanced.joblib` | 1,599,673 | `8132cc0b3ed4c7dc865d661ffd76ec18892a07e3dd67819ca8724c9702a8b049` | **FROZEN** |
| 8 | Forecasting Best Model Copy | `models/saved_models/forecasting/best_forecasting_model.joblib` | 1,599,673 | `8132cc0b3ed4c7dc865d661ffd76ec18892a07e3dd67819ca8724c9702a8b049` | **FROZEN** |
| 9 | Forecasting Metadata | `models/saved_models/forecasting/forecasting_model_metadata.json` | 4,389 | `8a83f7405e5c85cb4620a1404281b7ff0a74957b16cb0751ea339a34f1d8a693` | **FROZEN** |
| 10 | Forecasting Test Evaluation | `models/saved_models/forecasting/final_test_evaluation.json` | 5,919 | `4ab87e03ea9c0b2dc0da89b056a3d70c2cd112e86fde499b83bfc5856798b486` | **FROZEN** |
| 11 | Forecasting X_train | `data/processed/forecasting/X_train.csv` | 368,839 | `d0dc869fae2e99989adaa9a5a65974e8894661949aa03a4c011e34c0d4d0c91d` | **FROZEN** |
| 12 | Forecasting y_train | `data/processed/forecasting/y_train.csv` | 15,858 | `1210493a2c8697ff0f2328941d4bf89bd54bc864651358c959be1ec5983fedb0` | **FROZEN** |
| 13 | Forecasting X_validation | `data/processed/forecasting/X_validation.csv` | 120,333 | `8eeb90b62893dc231b1f4147429603bd5aca3bba541062111fc6c9b647683cd2` | **FROZEN** |
| 14 | Forecasting y_validation | `data/processed/forecasting/y_validation.csv` | 6,072 | `7c97026537f95af836afe9202aabc9dbb0137f3db597ad88bfb1300a39a4d32c` | **FROZEN** |
| 15 | Forecasting X_test | `data/processed/forecasting/X_test.csv` | 118,827 | `213914ec75a10516f469c1e3f998d9afcb480279daa52458340c48ae6f2647c6` | **FROZEN** |
| 16 | Forecasting y_test | `data/processed/forecasting/y_test.csv` | 4,315 | `ac2353b6ff6645fc379e36ca5d6fafc4812d28c3873cb73b79e1156820c6d298` | **FROZEN** |
| 17 | Detection X_train | `data/processed/detection/X_train.csv` | 844,825,239 | `2f2870191f0fe31c8750289d94237fe86b4bf6ce978a7912748dea474ec77e81` | **FROZEN** |
| 18 | Detection y_train | `data/processed/detection/y_train.csv` | 20,648,621 | `76ed16f004a6873dd1b3a6db2e53b889c488f70132be259839c0ecef747d3876` | **FROZEN** |
| 19 | Detection X_test | `data/processed/detection/X_test.csv` | 211,332,388 | `17191971df7fba09a67f4122ed48045e419fd3fa9f38499457371bf22163e9e0` | **FROZEN** |
| 20 | Detection y_test | `data/processed/detection/y_test.csv` | 5,162,173 | `5b9c269201e2816932fdd098df7287c912701ced90ebc7a0f7b6aed065086f4b` | **FROZEN** |

**Forecasting Decision Threshold:** Confirmed strictly maintained at $\theta = 0.12$.

---

## 7. Compliance with Project Constraints

1. **Model Artifacts & Retraining:** Neither model was retrained, refitted, re-exported, or modified.
2. **Threshold Preservation:** Forecasting threshold remains locked at $\theta = 0.12$.
3. **No Inference in JavaScript:** All ML inference and prediction logic resides exclusively on the backend in Python; JavaScript is restricted to DOM manipulation, health queries, and Chart.js rendering.
4. **No Simulated Data:** The UI displays genuine zero-state indicators when telemetry is empty, with no fabricated attacks or synthetic charts.
5. **No Live Sniffing Claims:** The interface and About page explicitly clarify that this is an academic research prototype evaluating recorded flow telemetry, not a live PCAP packet sniffer or production firewall.
6. **Next Step:** Awaiting user review and authorization to proceed to subsequent interactive UI phases (e.g., Phase 7.2 Detection Interface).
