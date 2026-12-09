# AI-Based Network Attack Forecasting System

An academic full-stack cybersecurity platform integrating **retrospective flow attack detection**, **prospective 1-minute temporal risk forecasting**, **offline CSV/PCAP ingestion**, and **real-time Windows Wi-Fi monitoring** via Npcap.

The system cleanly decouples two frozen Random Forest engines trained on the CICIDS2017 benchmark:

- **Flow Attack Detection (Retrospective):** A 70-feature multi-class classifier categorizing finalized bidirectional IPv4 flows across 15 traffic classes (`BENIGN` plus 14 CICIDS2017 attack categories). *(Offline holdout CICIDS2017 test accuracy: 99.79% within random split; does not represent live out-of-distribution accuracy.)*
- **Temporal Attack Forecasting (Prospective Risk Prediction):** A 29-feature balanced classifier aggregating consecutive 60-second UTC traffic windows ($W_{t-2}, W_{t-1}, W_t$) to estimate whether **attack risk** will be elevated in the next chronological window ($W_{t+1}$) against frozen decision threshold **$\theta = 0.12$**. An elevated forecast is a model-generated risk prediction requiring human investigation—not a confirmed attack.

See [docs/FINAL_PROJECT_REPORT.md](docs/FINAL_PROJECT_REPORT.md) for full methodology, evaluation numbers, and real-world Wi-Fi validation findings.

---

## Project Objectives

1. Decouple per-flow intrusion classification (`70` flow features) from sequential macro-window risk forecasting (`29` lag/delta window features).
2. Support both offline evaluation (128 MiB CSV upload, `.pcap`/`.pcapng` parsing) and live Windows host Wi-Fi monitoring without writing raw packets or application payloads to disk.
3. Preserve strict 3-window temporal continuity (`WARMING_UP` → `ACTIVE`, resetting cleanly to `GAP_RESET` on packet drops or gaps) and clearly separate active vs. post-stop retained forecasts (`RETAINED (STOPPED)` / `RETAINED (ERROR)` with explicit `UTC` timestamps).
4. Persist session metrics, alerts (SHA-256 deduplicated), and cascading audit records in SQLite (`WAL` mode, `5000 ms` busy timeout, `PRAGMA foreign_keys = ON`).

---

## Architecture & Technologies

### Major Subsystems

- **Streaming Ingestion & Live Wi-Fi (`src/ingestion/`):**
  - `pcap_parser.py`: Streaming `.pcap`/`.pcapng` reader (`PcapStreamReader`) and shared zero-payload IPv4 TCP/UDP/ICMP decoder (`decode_raw_packet()`) computing in-flight Shannon entropy $H(X) \in [0, 8]$.
  - `packet_feature_extractor.py`: Bounded `O(1)` online packet-level statistical summaries via Welford accumulators (`PacketFeatureExtractor`).
  - `flow_assembler.py`: Bidirectional 5-tuple flow assembler emitting exact 70-feature `AssembledFlow` vectors with TCP teardown (`FIN` linger, close-tail ACK absorption), clock-driven `sweep_expired()`, `5.0s` activity segmentation, `120.0s` idle timeout, and `600.0s` active lifetime cap.
  - `live_window_aggregator.py`: Bounded 60-second UTC window aggregator generating exact 29 temporal forecasting features (`LiveWindowAggregator`).
  - `live_capture.py`: Windows Npcap 1.90 (`wpcap.dll`) + Windows IP Helper (`iphlpapi.dll`) `ctypes` capture reader (`NpcapLiveReader`) with Wi-Fi interface selection (`select_wifi_interface()`).
  - `live_session.py`: Producer–consumer thread coordinator (`LiveSessionCoordinator`, `4,096`-packet bounded `queue.Queue`) connecting live Wi-Fi capture to detection scoring, window forecasting, alert generation, and SQLite persistence.
- **Application & REST API (`src/app/`):** Flask factory (`create_app`), `main_bp` (`6` HTML views), `api_bp` (`21` JSON endpoints), `DetectionService`, `ForecastingService`, and `AlertService`.
- **Frozen ML Engines (`models/saved_models/`):** `DetectionPredictor` (`src/models/predict.py`) and `ForecastingPredictor` (`src/forecasting/predict.py`) running frozen Scikit-Learn `1.9.1` Random Forest `.joblib` artifacts (`xgboost` in `requirements.txt` was used strictly during offline benchmarking).
- **Database (`src/database/`):** Embedded SQLite `3.50+` (`network_forecasting.db`) with Write-Ahead Logging and dual `AFTER DELETE` alert cleanup triggers.
- **Dashboard (`frontend/`):** Responsive dark-theme HTML5/CSS3/ES6 JS frontend with Chart.js telemetry, desktop (`1440×900`) and mobile (`390×844`) support.

### Project Structure

```text
AI_Network_Attack_Forecasting/
├── data/
│   ├── processed/                      # Frozen detection & forecasting Parquet/CSV splits
│   ├── raw/                            # CICIDS2017 source CSV/ZIP location
│   ├── test_samples/                   # Sample CSV inputs (e.g. forecasting_ddos_test.csv)
│   └── README.md
├── docs/
│   ├── FINAL_PROJECT_REPORT.md         # Complete academic technical report
│   ├── API_DOCUMENTATION.md            # Historical Phase 7/8 API reference
│   ├── diagrams/                       # Architecture & workflow Mermaid diagrams
│   └── ...                             # Verification and phase reports
├── frontend/
│   ├── static/
│   │   ├── css/style.css               # Dashboard styles & responsive breakpoints
│   │   └── js/                         # alerts.js, dashboard.js, detection.js, forecasting.js, history.js, main.js
│   └── templates/                      # base.html, index.html, detection.html, predict.html, history.html, alerts.html, about.html
├── models/
│   ├── saved_models/
│   │   ├── detection/                  # Frozen 70-feature RF, imputer, label encoder, evaluation reports
│   │   └── forecasting/                # Frozen 29-feature Balanced RF (θ=0.12), metadata, evaluation reports
│   └── README.md
├── scripts/
│   └── smoke_test_live_capture.py      # Standalone Npcap Wi-Fi capture diagnostic script
├── src/
│   ├── config.py                       # Development, Testing, and strict Production SECRET_KEY config
│   ├── app/                            # Flask factory, routes, Detection/Forecasting/Alert services
│   ├── data/                           # Preprocessors & batch 13-col -> 29-feature ForecastingAggregator
│   ├── database/                       # SQLite WAL engine, triggers & session/alert repositories
│   ├── features/                       # Feature package namespace
│   ├── forecasting/                    # Forecasting training, evaluation & ForecastingPredictor
│   ├── ingestion/                      # PCAP/PCAPNG parser, PacketFeatureExtractor, FlowAssembler, live Npcap Wi-Fi & session coordinator
│   └── models/                         # Detection training, evaluation & DetectionPredictor
├── tests/                              # Python pytest/unittest suites (320 tests) + Node.js UI tests (144 tests) + hash verifier
├── requirements.txt
├── run.py                              # Flask entrypoint (--live single-process flag for Npcap)
└── README.md
```

---

## Setup & Requirements

### 1. Python Virtual Environment & Dependencies

Requires **Python 3.10+** (verified on `3.13.13`) and **Node.js 18+** (verified on `v22.23.2`, used only to run `tests/*.test.js`):

```powershell
# Navigate to project root
cd AI_Network_Attack_Forecasting

# Create virtual environment (.venv)
python -m venv .venv

# Activate virtual environment (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# Install Python dependencies
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Windows Npcap Requirement (For Live Wi-Fi Monitoring)

Offline CSV/PCAP analysis and unit tests do not require Npcap. For **real-time Wi-Fi capture** on Windows:

- Install **Npcap** on Windows (verified with **Npcap 1.90**) so `C:\Windows\System32\Npcap\wpcap.dll` is present and the Npcap kernel driver is running.
- Ensure an active Windows Wi-Fi adapter (e.g., `Wi-Fi`) operating in standard Ethernet frame mode (`DLT_EN10MB`); raw 802.11 monitor/radiotap headers are unsupported by design.
- Live capture must execute directly on the host Windows environment with adapter access permissions (restricted sandboxes only expose loopback and cannot open physical adapters).

### 3. Configuration (`SECRET_KEY`)

Via [src/config.py](src/config.py):
- **Development (Default):** Uses a local development secret automatically when running locally.
- **Production (`FLASK_ENV=production` or `ENV_NAME=production`):** Requires a non-empty, non-default `SECRET_KEY` environment variable or startup raises `ConfigurationError`.

```powershell
$env:FLASK_ENV="production"
$env:SECRET_KEY="your-strong-cryptographically-random-secret-key"
```

---

## Launching the Application

### Live Wi-Fi Capture Mode (Recommended on Windows)

Use `--live` to force single-process Flask execution (`debug=False, use_reloader=False, threaded=True`) so Werkzeug's debug reloader never spawns a duplicate process competing for `LiveSessionCoordinator` or the Npcap handle:

```powershell
.\.venv\Scripts\python.exe run.py --live
```

Optional launch flags and environment overrides in [run.py](run.py):
- `--no-reload` (or `$env:FLASK_NO_RELOAD="1"`): disables only Werkzeug auto-reloader while retaining `debug=True`.
- `--host <ip>` / `--port <port>` (defaults: `127.0.0.1:5000`).
- `$env:LIVE_CAPTURE="1"`: equivalent to passing `--live`.

### Standard Offline Development Mode

For UI/API development without live Npcap capture (preserves default Werkzeug auto-reloader):

```powershell
.\.venv\Scripts\python.exe run.py
```

### Standalone Live Wi-Fi Smoke Test

To test Npcap Wi-Fi packet decoding directly without starting Flask or touching the database:

```powershell
.\.venv\Scripts\python.exe scripts\smoke_test_live_capture.py
```

---

## Web Dashboard Views

Open `http://127.0.0.1:5000` after launching Flask:

1. **Overview & Live Wi-Fi Monitor (`GET /`):**
   - **Live Control Bar:** Start/Stop Monitoring controls, live capture state badge (`IDLE`, `RUNNING`, `STOPPING`, `STOPPED`, `ERROR`), selected Wi-Fi adapter descriptor, and 8 real-time packet/flow telemetry counters (`1.5s` adaptive polling while active; stops automatically on session stop/error).
   - **Observed Flow Detection Panel:** Displays retrospective per-flow classification (`BENIGN` or specific attack class), confidence, distribution chips, and latest 5 finalized flows.
   - **1-Minute Lookahead Forecast Panel:** Tracks 3-window 60-second continuity (`WARMING_UP`, `ACTIVE`, `GAP_RESET`, `UNAVAILABLE`), renders risk outlook vs. $\theta = 0.12$ (`ELEVATED RISK FORECAST (Investigate)` / `NORMAL TRAFFIC FORECAST (Low Risk)`) with explicit `UTC` target bounds, never fabricates scores outside `ACTIVE`, and switches ended sessions to neutral **`RETAINED (STOPPED)`** / **`RETAINED (ERROR)`** labels.
   - **KPI Summary, Charts & Recent Events:** Overview metrics, Chart.js doughnut & threat timeline charts, and recent triggered alerts.
2. **Attack Detection (`GET /detection`):** Submit manual/JSON 70-feature flow vectors or batches to `POST /api/detect`.
3. **Attack Forecasting (`GET /predict`):** Submit 29-feature vectors (`POST /api/forecast`) or upload raw flow CSVs up to **128 MiB** (`POST /api/forecast/upload`) for automated 60-second chronological aggregation.
4. **Prediction History (`GET /history`):** Searchable, paginated audit history for completed detection & forecasting sessions (including persisted live Wi-Fi sessions) with detail inspection and trigger-cascaded deletion.
5. **Alerts & Threats (`GET /alerts`):** Filterable security alert console (`unread`/`read`/`unresolved`, severity, subsystem) powered by SHA-256 deduplication in `AlertService`.
6. **About Project (`GET /about`):** Model architecture overview, frozen threshold ($\theta = 0.12$), and operational disclaimers.

---

## REST API Reference (`21` Endpoints)

Verified against Flask's registered `api_bp` routes in [src/app/routes.py](src/app/routes.py):

| Subsystem | Method & Route | Purpose |
|:---|:---|:---|
| **Core & Inference (`6`)** | `GET /api/status` | Legacy service status summary |
| | `GET /api/health` | Model readiness, feature counts (`70` / `29`), threshold (`0.12`) |
| | `GET /api/metrics` | Aggregated DB KPIs, class breakdown & temporal trend points |
| | `POST /api/detect` | Retrospective 70-feature single or batch flow classification |
| | `POST /api/forecast` | Prospective 29-feature 1-minute window risk forecasting |
| | `POST /api/forecast/upload` | Multipart CSV upload (max `128 MiB`) -> 60s aggregation & forecast |
| **Live Wi-Fi (`3`)** | `POST /api/live/start` | Start Npcap Wi-Fi capture & analysis threads (`interface`, `promiscuous`, `bpf_filter`, `persist_history`, `empty_window_policy`) |
| | `POST /api/live/stop` | Stop capture gracefully, flush remaining flows/windows & persist to SQLite |
| | `GET /api/live/status` | Current sanitized session snapshot (zero raw payloads/IPs returned), counters, diagnostics & forecasting state |
| **History (`7`)** | `GET /api/history/summary` | Combined detection & forecasting session aggregates |
| | `GET /api/history/detection` | Paginated detection sessions list |
| | `GET /api/history/forecasting` | Paginated forecasting sessions list |
| | `GET /api/history/detection/<session_id>` | Detailed detection session & flagged threat records |
| | `DELETE /api/history/detection/<session_id>` | Delete detection session (cascades child threats & matching alerts) |
| | `GET /api/history/forecasting/<session_id>` | Detailed forecasting session & evaluated 60s windows |
| | `DELETE /api/history/forecasting/<session_id>` | Delete forecasting session (cascades child windows & matching alerts) |
| **Alerts (`5`)** | `GET /api/alerts` | Paginated alerts with `status`, `severity`, and `subsystem` filters |
| | `GET /api/alerts/unread-count` | Unread alert counter for top-bar & sidebar badges |
| | `PATCH /api/alerts/<alert_id>/read` | Mark single alert as read |
| | `POST /api/alerts/mark-all-read` | Mark all unread alerts as read |
| | `DELETE /api/alerts/<alert_id>` | Delete a single alert record |

---

## Testing & Integrity Verification

Run all automated suites from the repository root:

```powershell
# 1. Full Python backend & ingestion suite via pytest (mocked Npcap + PCAP + FlowAssembler + APIs + DB)
.\.venv\Scripts\python.exe -m pytest -q
# Verified: 320 passed, 6 subtests passed

# 2. Full Python unittest discovery suite (encompassed subset of pytest above)
.\.venv\Scripts\python.exe -m unittest discover tests
# Verified: 230 / 230 passed

# 3. Full Node.js frontend unit test suite (requires Node.js 18+)
node --test tests/*.test.js
# Verified: 144 / 144 passed across 40 suites (0 failed, 0 skipped)

# 4. Frozen ML model & dataset SHA-256 verification
.\.venv\Scripts\python.exe tests\verify_frozen_hashes.py
# Verified: 20 / 20 artifacts PASS (100% byte-identical)
```

---

## Important Limitations & Disclaimers

1. **Host-Level Wi-Fi Visibility Only:** In standard Windows adapter mode, Npcap captures only packets arriving at or transmitted by the local laptop's Wi-Fi interface (plus subnet broadcast/multicast). **It does not monitor traffic between all other devices on a shared Wi-Fi network.**
2. **Offline vs. Live Model Evaluation:** CICIDS2017 offline test accuracy (`99.79%` on `504,194` randomly split flows) reflects within-dataset interpolation affected by correlated burst sessions and **must not be cited as live network accuracy**. Live detection on benign Wi-Fi traffic lacks multi-class attack ground truth beyond verified benign classification (`123/123` `BENIGN` in end-to-end testing).
3. **Forecasting Output Is Probabilistic Risk, Not Attack Proof — Benign False Alarms Observed:** Forecasting tree-vote fractions are uncalibrated (`model.predict_proba` proportions) and evaluated at frozen threshold $\theta = 0.12$. That operating point inherently incurs a **~42%–45% benign false-positive rate** (`42.05%` on untouched Friday CICIDS2017 test windows; **`2 / 5` (`40.0%`)** elevated scores during a real 6m 17s benign Windows Wi-Fi session) amplified by enterprise-to-host Wi-Fi traffic scale differences and `SYN`-packet counting sensitivity. Always treat elevated forecasts as triage cues, never confirmed attacks.
4. **Protocol, Frame & Flow-Timeout Scope:** Offline PCAP and live decoding support **IPv4 TCP, UDP, and ICMP only**. IPv6, non-IP/ARP traffic, `DLT_LINUX_SLL2`, raw 802.11 radiotap frames, and non-initial IP fragments are skipped and counted diagnostically. Live flows expire via fixed timers (`120s` idle, `600s` active, `5s` `FIN` linger), so persistent connections wait until closure or session flush.
5. **Research Prototype Constraints:** Classifies only the 15 trained CICIDS2017 categories without Deep Packet Inspection, uses embedded single-node SQLite WAL persistence, stores zero raw payloads/IPs in SQLite, and performs **no automated firewall blocking** without human operator review.
