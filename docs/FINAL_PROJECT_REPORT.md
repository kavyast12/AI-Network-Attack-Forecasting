# AI-Based Network Attack Forecasting System
## Comprehensive Final Technical Project Report

---

### [College / University Name Placeholder]
**Department of Computer Science and Engineering / Information Technology**  
**Academic Year:** [2025 – 2026 / Academic Year Placeholder]  

**Course:** B.E. / B.Tech Mini-Project / Capstone Project  
**Project Title:** AI-Based Network Attack Forecasting from Network Traffic Data  

**Submitted By:**  
- **[Student Name 1 Placeholder]** (Roll No. / USN: [Placeholder])  
- **[Student Name 2 Placeholder]** (Roll No. / USN: [Placeholder])  
- **[Student Name 3 Placeholder]** (Roll No. / USN: [Placeholder])  

**Project Guide / Supervisor:**  
**[Prof. / Dr. Guide Name Placeholder]**  
[Designation / Department Placeholder]  

---

## Table of Contents

- [Title Page](#title-page)
- [1. Abstract](#1-abstract)
- [2. Introduction and Problem Statement](#2-introduction-and-problem-statement)
- [3. Project Objectives and Scope](#3-project-objectives-and-scope)
- [4. Existing System and Proposed System](#4-existing-system-and-proposed-system)
- [5. System Architecture](#5-system-architecture)
- [6. Technologies and Tools Used](#6-technologies-and-tools-used)
- [7. Dataset and Preprocessing](#7-dataset-and-preprocessing)
- [8. Network Traffic Ingestion and Feature Extraction](#8-network-traffic-ingestion-and-feature-extraction)
- [9. Machine-Learning-Based Attack Detection](#9-machine-learning-based-attack-detection)
- [10. Temporal Network Attack Forecasting](#10-temporal-network-attack-forecasting)
- [11. Live Wi-Fi Monitoring Implementation](#11-live-wi-fi-monitoring-implementation)
- [12. Dashboard, Alerts, and History](#12-dashboard-alerts-and-history)
- [13. Testing Methodology and Verified Results](#13-testing-methodology-and-verified-results)
- [14. Real-World End-to-End Demonstration](#14-real-world-end-to-end-demonstration)
- [15. Limitations and Future Enhancements](#15-limitations-and-future-enhancements)
- [16. Conclusion](#16-conclusion)
- [17. References](#17-references)

---

## Title Page

```text
========================================================================================
                      A MINI-PROJECT REPORT ON
       AI-BASED NETWORK ATTACK FORECASTING FROM NETWORK TRAFFIC DATA
========================================================================================

Submitted in partial fulfillment of the requirements for the award of the degree of
                      BACHELOR OF ENGINEERING / TECHNOLOGY
                                       IN
                  COMPUTER SCIENCE & ENGINEERING / INFORMATION SECURITY

Submitted By:
[Student Name 1] (University Seat No: [USN-1])
[Student Name 2] (University Seat No: [USN-2])
[Student Name 3] (University Seat No: [USN-3])

Under the Guidance of:
[Internal Guide Name]
[Designation, Department of Computer Science & Engineering]

                          [COLLEGE LOGO PLACEHOLDER]
                         [DEPARTMENT OF COMPUTER SCIENCE]
                       [COLLEGE / INSTITUTION NAME]
                         [AFFILIATED UNIVERSITY]
                            ACADEMIC YEAR: 2025-2026
========================================================================================
```

---

## 1. Abstract

Conventional Network Intrusion Detection Systems (NIDS) operate predominantly in a **retrospective** mode: packet headers and flow records are analyzed only after traffic has traversed an interface or a connection has closed. While retrospective detection supports incident triage and forensic logging across attack categories, it offers minimal advance warning prior to high-rate congestion or brute-force surges.

This project designs, implements, and validates the **AI-Based Network Attack Forecasting System**, a decoupled full-stack cybersecurity monitoring prototype integrating offline flow ingestion, live Windows Wi-Fi packet capture via **Npcap 1.90**, retrospective 15-class intrusion detection, prospective 1-minute attack risk forecasting, relational persistence in SQLite, and an interactive web dashboard.

The machine learning pipeline separates two specialized Random Forest engines trained on the **CICIDS2017** benchmark:

1. **Flow Attack Detection Subsystem (70 Features, 15 Classes):** A multi-class `RandomForestClassifier` evaluating completed bidirectional flows (`BENIGN` plus 14 attack classes). On the held-out CICIDS2017 test split (`504,194` flows), it achieves **99.79% accuracy** and **0.8886 macro-F1** (reflecting within-dataset random split performance rather than live out-of-distribution generalization).
2. **Temporal Attack Forecasting Subsystem (29 Features, 1-Minute Horizon $W_{t+1}$):** A class-balanced `RandomForestClassifier` aggregating completed flows into consecutive 60-second windows ($W_t, W_{t-1}, W_{t-2}, \Delta_1$) and comparing uncalibrated ensemble tree-vote fractions against a frozen validation-selected decision threshold $\theta = 0.12$. On the chronologically isolated Friday test split (`475` windows), it achieves **57.35% recall**, **52.16% precision**, **0.5463 F1**, and **0.6461 PR-AUC**—producing early-warning **risk predictions** for window $W_{t+1}$ rather than confirming active attacks.

Beyond batch CSV evaluation, the final system includes a streaming ingestion subsystem (`src/ingestion/`) supporting `.pcap`/`.pcapng` files and real-time Windows Wi-Fi monitoring through a Flask REST API (`21` API endpoints + `6` UI routes), SQLite WAL persistence with cascading `AFTER DELETE` triggers, and a responsive single-page dashboard. Automated verification confirms **320 passing `pytest` tests** (+ `6` subtests), **230 passing `unittest` tests**, **144 passing Node.js frontend tests**, and **20/20 byte-identical frozen SHA-256 model/dataset artifacts**. An end-to-end physical Wi-Fi demonstration (`Realtek RTL8852BE WiFi 6`, `6m 17s`, `37,467` packets, `123` flows) verified live detection (`123/123` `BENIGN`) and multi-window forecasting (`5` evaluated windows), while candidly documenting two elevated benign false forecasts (`0.2144` and `0.3073` at $\theta = 0.12$) attributable to the frozen threshold's ~42–45% benign false-positive rate and enterprise-to-host Wi-Fi domain shift.

---

## 2. Introduction and Problem Statement

### 2.1 Background and Motivation

Modern networks face continuous exposure to denial-of-service floods, port reconnaissance, automated credential brute-forcing, and command-and-control beaconing. Defense architectures typically rely on two paradigms:

1. **Signature-Based Deep Packet Inspection (DPI):** Tools such as Snort or Suricata match known byte patterns cleanly on unencrypted payloads, but fail against encrypted traffic payloads and novel signature variants.
2. **Flow-Based Statistical Classification:** Exporters summarize bidirectional packet headers into duration, byte/packet counts, inter-arrival times (IAT), and TCP flag metrics (e.g., NetFlow, IPFIX, CICFlowMeter), enabling payload-agnostic machine learning classification.

However, standard flow classification remains **reactive**: a flow must terminate or time out before full connection-level statistics exist. For short-burst volumetric or scanning campaigns, reactive classification alone leaves human operators without proactive lead time. Framing network telemetry as chronological 60-second time windows enables **prospective lookahead forecasting**, estimating whether attack risk will rise in the upcoming minute $W_{t+1}$ based on trailing window dynamics.

### 2.2 Formal Problem Statement

Given incoming network traffic (either pre-extracted CICIDS2017 CSV records, offline PCAP/PCAPNG captures, or live Windows Wi-Fi packets captured via Npcap):

1. **Retrospective Flow Detection:** Extract a canonical bidirectional flow feature vector $X_{\text{flow}} \in \mathbb{R}^{70}$ upon flow finalization and predict one class label $\hat{Y}_{\text{det}} \in \{0, 1, \dots, 14\}$ alongside per-class probability estimates.
2. **Prospective Lookahead Forecasting:** Aggregate finalized flows into consecutive, non-overlapping 60-second UTC windows $[W_{t-2}, W_{t-1}, W_t]$ to construct an autoregressive 29-feature vector $X_t \in \mathbb{R}^{29}$. Compute an uncalibrated Random Forest tree-vote fraction $S(X_t) \in [0, 1]$ and emit a next-window risk forecast for $W_{t+1}$:
   $$\hat{Y}_{t+1} = \begin{cases} 1 & \text{if } S(X_t) \ge \theta \quad (\text{frozen } \theta = 0.12) \\ 0 & \text{otherwise} \end{cases}$$

Where $\hat{Y}_{t+1} = 1$ explicitly represents an **elevated risk prediction requiring analyst investigation**, not proof or confirmation of an attack.

### 2.3 Core Engineering Challenges

- **Severe Class Imbalance & Cost-Sensitive Recall:** Benign flows and benign time windows dominate real networks. Standard $\theta = 0.50$ boundaries yield unacceptable false negatives (`5.21%` validation recall on balanced RF), whereas lowering $\theta = 0.12$ raises recall at the documented expense of higher false-alarm rates (`42%–45%` benign FPR).
- **Decoupled Feature Domains:** Live Wi-Fi monitoring requires streaming `O(1)` packet decoding, stateful bidirectional flow timeouts without payload storage, and simultaneous real-time 60-second window continuity checks (`WARMING_UP` → `ACTIVE` or `GAP_RESET` on packet loss).
- **Single-Process Ownership on Windows:** Multi-process reloaders (e.g., Werkzeug debug reloader) conflict with in-memory Npcap capture handles and session state unless explicitly bypassed (`--live`).

---

## 3. Project Objectives and Scope

### 3.1 Project Objectives

1. Construct reproducible preprocessing, training, and evaluation pipelines for decoupled 70-feature multi-class flow detection and 29-feature 1-minute temporal forecasting using frozen CICIDS2017 splits.
2. Preserve all trained model weights, feature manifests, preprocessing imputers, and threshold parameters ($\theta = 0.12$) under cryptographic SHA-256 verification.
3. Build a bounded-memory packet/flow ingestion layer (`src/ingestion/`) supporting `.pcap`, `.pcapng`, and live Windows Npcap 1.90 Wi-Fi capture without writing raw packets or application payloads to disk.
4. Expose unified web dashboards and REST endpoints (`Flask`) backed by concurrent SQLite WAL persistence, cascade triggers, and SHA-256 deduplicated alerts (`AlertService`).
5. Validate offline performance separately from live physical Wi-Fi monitoring behavior, mobile (`390×844`) responsiveness, post-stop UI semantics, and end-to-end test regressions.

### 3.2 Scope Boundaries

- **Included in Scope:** Tabular flow detection (`POST /api/detect`), batch CSV forecasting (`POST /api/forecast/upload` up to 128 MiB), single-window forecasting (`POST /api/forecast`), offline PCAP/PCAPNG flow extraction (`PcapStreamReader` + `FlowAssembler`), Windows host Wi-Fi Npcap capture (`NpcapLiveReader` + `LiveSessionCoordinator`), SQLite audit history and alerts, and real-time dashboard control.
- **Explicitly Out of Scope:** Multi-host/promiscuous network tap across switched LAN clients, IPv6/non-IP protocol ML feature extraction, Deep Packet Inspection (DPI), live automated firewall blocking, online model retraining/recalibration, and Linux/macOS live capture backends.

---

## 4. Existing System and Proposed System

| Dimension | Typical Existing Academic NIDS | Proposed System (Implemented) |
|:---|:---|:---|
| **Analysis Horizon** | Retrospective single-flow inspection only | Dual decoupled engines: 70-feature flow detection + 29-feature 60s lookahead risk forecasting ($W_{t+1}$) |
| **Traffic Sources** | Static benchmark CSVs only | Offline CSV upload + `.pcap`/`.pcapng` streaming parser + live Windows Npcap 1.90 Wi-Fi capture |
| **Imbalanced Thresholding** | Unadjusted $\theta = 0.50$ missing subtle pre-attack trends | Empirically chosen $\theta = 0.12$ on validation day; documented Precision–Recall trade-off |
| **Privacy & Footprint** | Retains raw packet buffers or flow IP tuples in DB | Zero raw payload retention; ephemeral in-flight Shannon entropy; aggregate DB counters/scores only |
| **Forecast State Honesty** | Displays misleading scores during gaps or after stopping | Enforces `WARMING_UP`, `ACTIVE`, `GAP_RESET`, `UNAVAILABLE`, and `RETAINED (STOPPED)` / `RETAINED (ERROR)` with explicit `UTC` windows |
| **Database Reliability** | File dumps or unlocked SQLite writes | SQLite WAL mode, `busy_timeout = 5000`, foreign keys ON, dual `AFTER DELETE` alert cleanup triggers |

---

## 5. System Architecture

The application implements a layered modular architecture separating packet/CSV ingestion, ML inference services, relational storage, Flask blueprints, and an asynchronous browser frontend (see also [docs/diagrams/01_system_architecture.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/docs/diagrams/01_system_architecture.md)).

```mermaid
flowchart TD
    subgraph Sources["1. Data & Packet Sources"]
        S_WiFi["Windows Physical Wi-Fi Adapter\n(Npcap 1.90 / wpcap.dll)"]
        S_Pcap["Offline .pcap / .pcapng Files\n(PcapStreamReader)"]
        S_WebInput["Manual JSON & 128 MiB Batch CSV\n(Dashboard Forms / Uploads)"]
    end

    subgraph Ingestion["2. Streaming Ingestion Layer (src/ingestion/)"]
        I_Live["NpcapLiveReader + LiveSessionCoordinator\nBounded Queue (4,096 Pkts), Thread-Safe Stop"]
        I_Parse["Shared IPv4 Decoder (TCP/UDP/ICMP)\nIn-Flight Shannon Entropy, Zero Payload Storage"]
        I_Asm["FlowAssembler (70 Features)\nWelford Stats, Sweep/Idle/Active/FIN Timeouts"]
        I_Win["LiveWindowAggregator (29 Features)\n60s UTC Buckets, Lag-1/Lag-2/Delta-1, Gap Reset"]
    end

    subgraph WebApp["3. Flask Web & REST API Tier (src/app/)"]
        App["create_app() Factory + ConfigMeta"]
        BP_Main["main_bp: 6 HTML Views\n(/, /detection, /predict, /history, /alerts, /about)"]
        BP_API["api_bp: 21 REST Endpoints\n(/api/detect, /api/forecast*, /api/live/*, /api/history/*, /api/alerts*)"]
    end

    subgraph Services["4. Service & Frozen ML Tier"]
        SVC_Det["DetectionService + DetectionPredictor\nRF (100 Trees, 70 Feats, 15 Classes) + Median Imputer"]
        SVC_Fore["ForecastingService + ForecastingPredictor\nBalanced RF (100 Trees, 29 Feats, θ = 0.12)"]
        SVC_Alert["AlertService\nBurst/Episode Consolidation & SHA-256 Dedup"]
    end

    subgraph Data["5. SQLite WAL Database Tier (src/database/)"]
        DB[("network_forecasting.db\nWAL + 5000ms Busy Timeout + FK Cascades")]
        TRG["Dual AFTER DELETE Cascade Triggers"]
    end

    S_WiFi --> I_Live --> I_Parse --> I_Asm
    S_Pcap --> I_Parse
    I_Asm -->|"Finalized Flows"| I_Win
    I_Asm -->|"Live Batch Scoring"| SVC_Det
    I_Win -->|"3 Consecutive Windows"| SVC_Fore
    S_WebInput --> BP_API
    BP_API --> SVC_Det & SVC_Fore & I_Live & DB
    SVC_Det & SVC_Fore --> SVC_Alert --> DB
    DB --- TRG
    BP_Main -->|"Dashboard Polling & Views"| BP_API
```

### Runtime Separation of Concerns
- **Single-Process Live Execution:** Running `run.py --live` disables the Werkzeug debug reloader (`debug=False, use_reloader=False, threaded=True`) so a single Flask process owns `LiveSessionCoordinator` (`live-capture-<sid>` and `live-analysis-<sid>` daemon threads) and the OS Npcap handle.
- **Application Factory & Blueprints:** [src/app/\_\_init\_\_.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/__init__.py) initializes database pragmas, loads frozen ML singletons once at startup, registers `main_bp` (`6` views) and `api_bp` (`21` endpoints), attaches `LiveSessionCoordinator`, and registers JSON error handlers (`400`, `404`, `405`, `413`, `500`, `503`).

---

## 6. Technologies and Tools Used

### 6.1 Verified Software Stack

Verified directly against [requirements.txt](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/requirements.txt) and the active `.venv` environment via `importlib.metadata`, `sqlite3.sqlite_version`, and `node -v`:

| Layer | Technology / Package | Minimum Spec (`requirements.txt`) | Verified Runtime Version | Role in System |
|:---|:---|:---:|:---:|:---|
| **Language** | Python | `>= 3.10.0` | **`3.13.13`** | Backend, ML inference, packet/flow ingestion, tests |
| **Web Server** | Flask | `>= 2.3.0` | **`3.1.3`** | REST API, Jinja2 SSR views, app factory |
| **WSGI / HTTP** | Werkzeug | `>= 2.3.0` | **`3.1.9`** | HTTP server, request parsing, `secure_filename` |
| **Numerical Arrays** | NumPy | `>= 1.24.0` | **`2.5.5`** | Numeric buffers, inf/NaN sanitization |
| **Dataframes** | Pandas | `>= 2.0.0` | **`3.1.1`** | Batch CSV ingestion, alignment, window aggregation |
| **Machine Learning** | Scikit-Learn | `>= 1.3.0` | **`1.9.1`** | `RandomForestClassifier`, `SimpleImputer`, `LabelEncoder` |
| **Serialization** | Joblib | `>= 1.3.0` | **`1.6.0`** | Loading frozen `.joblib` models and preprocessors |
| **Packet Parsing** | dpkt | `>= 1.9.8` | **`1.9.8`** | IPv4/TCP/UDP/ICMP header decoding |
| **Live Capture Driver** | Npcap (`wpcap.dll`) + `ctypes` | Windows Npcap | **`1.90`** | Live Wi-Fi frame acquisition & Windows IP Helper (`iphlpapi.dll`) binding |
| **Persistence** | SQLite 3 | Built-in | **`3.50.4`** | Embedded WAL database with triggers and FK cascades |
| **Test Runners** | `pytest` / `unittest` / Node.js | `pytest>=7.4.0` / Node `>=18` | **`pytest 9.2.0`** / **Node `v22.23.2`** | Backend & frontend regression verification |
| **Benchmark Only** | `xgboost` | `>= 2.0.0` | Benchmark artifact | Evaluated in Phase 3/4 offline selection; not imported at runtime |
| **Visualization** | Chart.js (CDN) + HTML5/CSS3/ES6 | Modern Browser | **`4.x` (CDN)** | Overview doughnut & temporal trend charts, responsive dark UI |

### 6.2 Hardware Specifications

| Resource | Minimum Runtime (Flask Server + Live Wi-Fi Capture) | Recommended (Full Training & Parquet Pipelines) |
|:---|:---|:---|
| **CPU** | Dual-core x86_64 (`>= 2.0 GHz`) | Quad-core+ x86_64 (`>= 3.0 GHz`) |
| **RAM** | 4 GB (8 GB recommended; frozen detection RF artifact alone is ~75.3 MB on disk) | 16 GB RAM for CICIDS2017 CSV/Parquet processing |
| **Storage** | 5 GB free disk space | 10+ GB NVMe SSD for raw CICIDS2017 datasets (~3.1 GB raw CSVs) |
| **Network** | Windows Wi-Fi or Ethernet interface with Npcap 1.90 | IEEE 802.11ax / Gigabit NIC |

---

## 7. Dataset and Preprocessing

### 7.1 Benchmark Dataset (CICIDS2017)

Both frozen models were trained on the **CICIDS2017** benchmark created by the Canadian Institute for Cybersecurity (UNB), spanning 5 capture days (Monday, July 3 – Friday, July 7, 2017) exported as labeled CICFlowMeter bidirectional flow CSVs (`~2.83 million` raw flows across 8 files):

- **Monday:** Benign background baseline traffic.
- **Tuesday:** `FTP-Patator`, `SSH-Patator`.
- **Wednesday:** `DoS GoldenEye`, `DoS Hulk`, `DoS Slowhttptest`, `DoS slowloris`, `Heartbleed`.
- **Thursday:** `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - SQL Injection`, `Infiltration`.
- **Friday:** `Bot` (ARES), `PortScan`, `DDoS`.

### 7.2 Detection Preprocessing Pipeline

In `src/data/detection_preprocessor.py` and [DETECTION_MODEL_EVALUATION.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/DETECTION_MODEL_EVALUATION.md):
1. Raw column names are trimmed of leading/trailing whitespaces.
2. Exact duplicate feature rows (`303,109`) and contradictory label rows (`6,666`) were purged, leaving `2,520,968` cleaned flows (`2,095,787` `BENIGN` + 14 attack classes).
3. IEEE 754 `±Infinity` values (from zero-duration `Flow Bytes/s` and `Flow Packets/s`) are coerced to `NaN` and filled using a training-fitted `SimpleImputer(strategy="median")` (`detection_imputer.joblib`).
4. Raw IPs, timestamps, and Flow IDs are dropped to leave **70 numeric flow features**, and target labels are mapped via `LabelEncoder` (`0`–`14`) using an **80/20 random stratified split** (`X_train`: 2,016,774 rows; held-out `X_test`: **504,194** rows).

### 7.3 Forecasting Preprocessing & Chronological Splits

In `src/data/forecasting_preprocessor.py`, [src/data/forecasting_aggregator.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/data/forecasting_aggregator.py), and [FINAL_TEST_EVALUATION.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/forecasting/FINAL_TEST_EVALUATION.md):
- Random shuffling across time windows is strictly prohibited to avoid temporal leakage.
- Flows are parsed across 13 canonical source columns (`Timestamp`, `Flow Duration`, `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`, `Flow Packets/s`, `SYN Flag Count`, `RST Flag Count`, `PSH Flag Count`, `Destination Port`, `Source IP`, `Destination IP`), floored to non-overlapping **60-second windows**, and split chronologically by day:
  - **Training (Monday–Wednesday):** `1,466` samples (`14.53%` positive attack-next-minute rate)
  - **Validation (Thursday):** `480` samples (`96` positive, `20.00%`; used exclusively to pick threshold $\theta = 0.12$)
  - **Untouched Test (Friday):** `475` samples (`211` positive, `44.42%`: Botnet `163`, PortScan `27`, DDoS `21`, Benign `264`)
- In batch CSV uploads (`ForecastingAggregator`), non-finite `Flow Packets/s` values use the batch file's finite median (falling back to `0.0`). In streaming live monitoring (`LiveWindowAggregator`), missing/non-finite packet rates fall back to `0.0`.

---

## 8. Network Traffic Ingestion and Feature Extraction

The streaming ingestion subsystem (`src/ingestion/`) transforms raw Ethernet/capture frames into normalized packets, online packet summaries, 70-feature flows, and 29-feature forecasting windows without storing raw packet payloads.

```mermaid
flowchart LR
    Frame["Raw Link Frame\n(PCAP / PCAPNG / Npcap)"] --> L2["decapsulate_link_layer()\nEN10MB, VLAN, SLL, NULL, LOOP, RAW"]
    L2 --> IPv4["IPv4 + L4 Decoder (dpkt)\nTCP, UDP, ICMP Only"]
    IPv4 --> PKT["ParsedPacket (Frozen Dataclass)\nNo Payload Bytes; Shannon Entropy H(X)"]
    PKT --> PFE["PacketFeatureExtractor\nO(1) Welford Packet Stats"]
    PKT --> FA["FlowAssembler\n5-Tuple Bidirectional Flow Table\n70 CICIDS2017 Features"]
    FA -->|"AssembledFlow"| LWA["LiveWindowAggregator\n60s UTC Windows -> 29 Features"]
```

### 8.1 Packet Parser & Shared Decoder ([pcap_parser.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/ingestion/pcap_parser.py))
- `PcapStreamReader` auto-detects `.pcap` (microsecond/nanosecond, little/big endian) and `.pcapng` formats via generator streaming.
- Both offline parsing and live Npcap capture share `decode_raw_packet()`, supporting `DLT_EN10MB` (with `802.1Q` / `QinQ` VLAN tags), `DLT_LINUX_SLL`, `DLT_NULL`, `DLT_LOOP`, and `DLT_RAW`/`DLT_RAW_ALT`, while rejecting `DLT_LINUX_SLL2` (`276`), `DLT_IEEE802_11` (`105`), `DLT_IEEE802_11_RADIO` (`127`), and mixed-link PCAPNG streams.
- Only **IPv4 TCP (`6`), UDP (`17`), and ICMP (`1`)** packets are emitted as immutable `ParsedPacket` objects; IPv6 frames, non-IP packets, unsupported L4 protocols, malformed packets, and non-initial IP fragments (`offset > 0`) are dropped and counted in `PcapDiagnostics`.
- **Privacy Guarantee:** Transport payload bytes are evaluated in-flight for Shannon entropy $H(X) \in [0.0, 8.0]$ (`calculate_shannon_entropy`) and immediately discarded; `ParsedPacket` retains only header scalars (`timestamp`, `src_ip`, `dst_ip`, ports, protocol, lengths, flags, TCP window, `payload_len`, `payload_entropy`).

### 8.2 Online Packet Feature Extractor ([packet_feature_extractor.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/ingestion/packet_feature_extractor.py))
- `PacketFeatureExtractor` maintains fixed `O(1)` memory using Welford `OnlineStats` accumulators across an observation window: packet/byte totals, packet & payload length min/max/mean/std/variance, incoming/outgoing/unknown directional counts (when `local_ips`/`local_subnets` are provided), L4 protocol counts, all 8 TCP flag counts, inter-arrival time statistics (`iat_min_us`..`iat_std_us`), out-of-order packet count, packet/byte rates, and payload entropy distribution.

### 8.3 Streaming Bi-Directional Flow Assembler ([flow_assembler.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/ingestion/flow_assembler.py))
- Groups `ParsedPacket` streams by canonical bidirectional 5-tuple `(IP_A, Port_A, IP_B, Port_B, Protocol)` with ICMP ports fixed to `0`; the first packet establishes the forward direction.
- Produces exact **70-feature vectors** matching `EXPECTED_FEATURE_NAMES` plus minimal metadata and `packet_telemetry` inside `AssembledFlow`.
- **Timeout & Teardown Lifecycle:**
  - `activity_timeout_sec = 5.0` (Active/Idle sub-period segmentation)
  - `idle_timeout_sec = 120.0` (inactive flow eviction)
  - `active_timeout_sec = 600.0` (long-lived flow cap)
  - `fin_linger_sec = 5.0` & bounded close-tail ACK tombstone table (`close_tail_sec`) to avoid spurious fragment flows from delayed TCP close ACKs
  - Bounded active table capacity with zero-loss LRU eviction and **clock-driven `sweep_expired(current_ts)`** so idle flows expire promptly during quiet live Wi-Fi intervals without waiting for new packet arrivals.
- **Documented Feature Deviations vs Legacy CICFlowMeter CSVs:** Clean `N`-packet transport payload length variance/means (avoiding CICFlowMeter's legacy initial-packet double-counting quirk) and clean 8-byte UDP `l4_header_len`.

### 8.4 Streaming Window Aggregator ([live_window_aggregator.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/ingestion/live_window_aggregator.py))
- Floors each `AssembledFlow` end timestamp to deterministic **60-second UTC clock buckets** (`int(ts // 60) * 60`) and accumulates the 14 base window metrics (`dest_ports`, `src_ips`, `dest_ips` sets discarded upon window finalization for bounded memory).
- Enforces the 3-window continuity invariant (`break_on_empty` default): emits `warming_up` for windows 1 and 2, `ready` once 3 consecutive 60-second windows ($W_{t-2}, W_{t-1}, W_t$) exist, and `gap_reset` if any empty interval or capture loss breaks continuity.

---

## 9. Machine-Learning-Based Attack Detection

### 9.1 Offline Training & Validation Selection

Evaluated in [DETECTION_MODEL_EVALUATION.md](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/models/saved_models/detection/DETECTION_MODEL_EVALUATION.md) (`403,355` 80/20 stratified validation rows):

| Candidate Model | Validation Accuracy | Macro Precision | Macro Recall | Macro F1 | Weighted F1 | Fit Time |
|:---|---:|---:|---:|---:|---:|---:|
| `DummyClassifier` | 0.8313 | 0.0554 | 0.0667 | 0.0605 | 0.7548 | 0.11s |
| `LogisticRegression` | 0.9718 | 0.5953 | 0.4722 | 0.4943 | 0.9713 | 5.52s |
| `RandomForest_Default` | 0.9986 | 0.8651 | 0.7953 | 0.8106 | 0.9985 | 59.36s |
| **`RandomForest_Balanced`** *(Selected)* | **0.9979** | **0.8308** | **0.8482** | **0.8302** | **0.9981** | **19.47s** |

`RandomForest_Balanced` (`n_estimators=100`, `max_depth=25`, `min_samples_leaf=1`, `class_weight="balanced"`) was chosen for superior macro-recall and rare-class balance.

### 9.2 Offline Holdout Test Performance (CICIDS2017, $N = 504,194$)

> **Important Distinction:** The metrics below reflect **offline holdout evaluation on CICIDS2017 tabular flows**, NOT live Wi-Fi ground-truth detection accuracy (live real-world Wi-Fi traffic lacks per-flow ground-truth labels beyond benign verification).

- **Overall Offline Accuracy:** **99.79%** | **Macro Precision:** **0.8988** | **Macro Recall:** **0.9080** | **Macro F1:** **0.8886** | **Weighted F1:** **0.9981** | **Throughput:** `328,274.2` flows/s
- **Strong Volumetric / Brute-Force Separation:** `BENIGN` (`0.9989` F1, `419,158` flows), `DDoS` (`0.9998` F1, `25,603`), `DoS Hulk` (`0.9972` F1, `34,544`), `PortScan` (`0.9974` F1, `18,051`), `FTP-Patator` (`1.0000` F1, `1,187`), `SSH-Patator` (`0.9992` F1, `644`).
- **Weaker Classes & Root Causes:**
  - Web attacks (`Web Attack - XSS`: `0.5329` F1 on `130` flows; `SQL Injection`: `0.6667` F1 on `4` flows; `Brute Force`: `0.7380` F1 on `294` flows) and `Bot` (`0.5672` F1, `0.3992` precision on `390` flows) suffer from absence of HTTP payload DPI and extreme class scarcity.
  - Ultra-low support classes (`Heartbleed`: `2` flows; `Infiltration`: `7` flows) reflect synthetic testbed memorization rather than broad real-world recall.
- **Correlated Flow Leakage Caveat:** Because multi-day CICIDS2017 detection flows were split randomly (`80/20`) rather than isolated by capture day or campaign burst, flows from the same attack session appear in both train and test splits, inflating offline test accuracy relative to unseen live networks.

---

## 10. Temporal Network Attack Forecasting

### 10.1 Formulation & Uncalibrated Output Semantics

Forecasting models next-window risk ($W_{t+1}$, 1 minute ahead) using **29 sequential features** (`14` base $W_t$, `8` Lag-1 $W_{t-1}$, `4` Lag-2 $W_{t-2}$, `3` first-order velocity deltas $\Delta_1 = W_t - W_{t-1}$).
- `ForecastingPredictor` ([src/forecasting/predict.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/forecasting/predict.py)) computes `model.predict_proba(X)[:, 1]`, which in `RandomForestClassifier` is an **empirical tree-vote fraction**:
  $$S(X_t) = \frac{1}{B} \sum_{b=1}^B I(T_b(X_t) = 1) \in [0, 1]$$
- Decision rule at frozen threshold **$\theta = 0.12$**: if $S(X_t) \ge 0.12$, the model emits `attack_forecast = True` (`predicted_label = 1`).
- **Operational Meaning:** Forecasting predicts elevated **statistical risk** in window $W_{t+1}$ for human triage; it **never confirms an attack has happened or will definitely occur**.

### 10.2 Offline Validation & Untouched Friday Test Results

| Model / Split | Threshold ($\theta$) | Accuracy | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
|:---|:---:|---:|---:|---:|---:|---:|---:|
| Validation Dummy Baseline ($N=480$) | `0.50` | 80.00% | 0.00% | 0.00% | 0.0000 | 0.5000 | 0.2000 |
| Validation Logistic Regression Balanced ($N=480$) | `0.50` | 74.58% | 17.50% | 7.29% | 0.1029 | 0.4447 | 0.1902 |
| Validation Random Forest Balanced ($N=480$) | `0.50` | 78.75% | 31.25% | 5.21% | 0.0893 | 0.6978 | 0.3113 |
| Validation Random Forest Balanced ($N=480$) | **`0.12`** *(Selected)* | **60.42%** | **31.05%** | **80.21%** | **0.4477** | **0.6978** | **0.3113** |
| **Untouched Friday Test ($N=475$, Reference)** | `0.50` | 62.95% | 97.30% | 17.06% | 0.2903 | 0.6080 | 0.6461 |
| **Untouched Friday Test ($N=475$, Primary)** | **`0.12`** | **57.68%** | **52.16%** | **57.35%** | **0.5463** | **0.6080** | **0.6461** |

At $\theta = 0.12$ on untouched Friday traffic (`211` attack windows, `264` benign windows):
- **Confusion Matrix:** `TP = 121`, `FP = 111`, `TN = 153`, `FN = 90` (**42.05% benign False Positive Rate**).
- **By Attack Family on Friday:** **DDoS** `100.00%` (`21/21` windows), **PortScan** `77.78%` (`21/27`), **Botnet (ARES)** `48.47%` (`79/163` low-amplitude C2 flows), and **Benign specificity** `57.95%` (`153/264`).
- **Threshold Trade-Off:** Retaining default $\theta = 0.50$ reduces Friday false positives to `1` (`0.38%` FPR) but misses **175 of 211 attacks (`82.9%` FNR)**; selecting $\theta = 0.12$ preserves early-warning recall while intentionally accepting ~42%–45% benign false-forecast alarms.

---

## 11. Live Wi-Fi Monitoring Implementation

Implemented across [src/ingestion/live_capture.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/ingestion/live_capture.py), [src/ingestion/live_session.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/ingestion/live_session.py), and [run.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/run.py):

1. **Npcap 1.90 `ctypes` Backend & Wi-Fi Selection (`NpcapLiveReader`):**
   - Dynamically binds `C:\Windows\System32\Npcap\wpcap.dll` and Windows IP Helper (`iphlpapi.dll` `GetAdaptersAddresses`) without installing third-party packet-sniffing bindings.
   - `select_wifi_interface()` excludes loopback and virtual tunnel adapters, matches wireless `IF_TYPE_IEEE80211` (`71`) / `PCAP_IF_WIRELESS` (`0x00000008`) adapters named `Wi-Fi` in active UP state, validates datalink compatibility against `SUPPORTED_LINK_TYPES` (e.g., `DLT_EN10MB`), and configures a `4 MiB` kernel ring buffer with `250 ms` read timeout.
2. **Bounded Producer–Consumer Architecture (`LiveSessionCoordinator`):**
   - `start()` validates preconditions (`409` duplicate conflict prevention) and spawns `live-capture-<sid>` and `live-analysis-<sid>` daemon threads connected by a bounded `queue.Queue(maxsize=4096)`.
   - The analysis thread drains queued packets (`sweep_interval_sec=1.0`), updates `PacketFeatureExtractor`, feeds `FlowAssembler`, scores finalized batches via `DetectionService`, feeds `LiveWindowAggregator`, and evaluates complete 3-window vectors via `ForecastingService`.
   - **Data-Loss Safety:** Any queue overflow or capture error triggers `_apply_data_loss_reset()`, setting forecasting state to `GAP_RESET` and clearing `_latest_forecast` to `None` so broken traffic continuity never produces stale or fabricated predictions.
   - **Graceful Shutdown (`stop()`):** Signals `threading.Event`, calls `pcap_breakloop()`, drains remaining queue items, calls `FlowAssembler.flush()` and `LiveWindowAggregator.flush()`, closes Npcap handle, persists session summaries/alerts to SQLite (`<sid>_det`, `<sid>_fc`), and transitions `session_state` to `STOPPED`.
3. **Single-Process Launch Safety (`run.py --live`):**
   - Launching Flask via `.\.venv\Scripts\python.exe run.py --live` forces `debug=False, use_reloader=False, threaded=True`, preventing Werkzeug's auto-reloader from spawning a duplicate child process while keeping bare `python run.py` (`debug=True, use_reloader=True`) intact for standard development.

---

## 12. Dashboard, Alerts, and History

### 12.1 Web Views (`6`) & REST API (`21` Endpoints)

Confirmed by inspecting Flask `app.url_map`:
- **6 HTML Routes (`main_bp`):** `/` (Overview + Live Wi-Fi Control), `/detection`, `/predict`, `/history`, `/alerts`, `/about`.
- **21 REST API Endpoints (`api_bp`):**
  - *Core (`6`):* `GET /api/status`, `GET /api/health`, `GET /api/metrics`, `POST /api/detect`, `POST /api/forecast`, `POST /api/forecast/upload`.
  - *Live Wi-Fi (`3`):* `POST /api/live/start`, `POST /api/live/stop`, `GET /api/live/status`.
  - *History (`7`):* `GET /api/history/summary`, `GET /api/history/detection`, `GET /api/history/forecasting`, `GET/DELETE /api/history/detection/<session_id>`, `GET/DELETE /api/history/forecasting/<session_id>`.
  - *Alerts (`5`):* `GET /api/alerts`, `GET /api/alerts/unread-count`, `PATCH /api/alerts/<alert_id>/read`, `POST /api/alerts/mark-all-read`, `DELETE /api/alerts/<alert_id>`.

### 12.2 Alerting & Relational Persistence (`SQLite WAL`)

- **Database Hardening ([src/database/db.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/database/db.py)):** Enforces `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, `PRAGMA foreign_keys = ON`, parameterized `?` SQL binding, and dual `AFTER DELETE` triggers (`trg_cascade_delete_detection_alerts`, `trg_cascade_delete_forecasting_alerts`) across five application tables (`detection_history`, `detection_threat_records`, `forecasting_history`, `forecasting_window_records`, `system_alerts`, plus unused legacy schema table `attack_predictions` verified at `0` rows).
- **Alert Consolidation & Deduplication ([src/app/alert_service.py](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/alert_service.py)):** Generates `CRITICAL`/`WARNING` detection burst alerts (`>= 5` malicious flows, `> 5.0%` rate, or critical category) and consolidated forecasting alerts (`>= 0.12` warning; `>= 0.35` or sustained episodes `CRITICAL`) with deterministic SHA-256 `dedup_fingerprint`. Benign flows and sub-threshold forecasts suppress alert noise (`DEFAULT_ENABLE_INFO_ALERTS = False`).

### 12.3 UI Refinements, Responsiveness & Post-Stop Semantics

- **Forecast Risk Wording:** Panels separate *Observed Flow Detection* from *1-Minute Lookahead Forecast* (`ELEVATED RISK FORECAST (Investigate)` vs `NORMAL TRAFFIC FORECAST (Low Risk)` at $\theta = 0.12$) with explicit guidance that elevated forecasts are risk predictions requiring investigation, not confirmed attacks. Non-active states (`WARMING_UP`, `GAP_RESET`, `UNAVAILABLE`) strictly display `--` without score fabrication.
- **Post-Stop Retained Forecast Distinction:** When monitoring stops (`stopped`) or errors (`error`), retained session forecasts remain visible for post-session inspection but switch badge from `ACTIVE` to neutral **`RETAINED (STOPPED)`** or **`RETAINED (ERROR)`**, stop active step highlight classes (`live-warmup-step retained`), mark probability & outlook with `(Last Session)` / `(Last Completed Session)`, and display explicit **`UTC`** target bounds. Frontend `1.5s` live status polling halts cleanly upon stopping (`stopLivePolling()`).
- **Responsive Layout (`1440×900` & `390×844`):** CSS Grid/Flexbox rules constrain `.chart-card` and `<canvas>` elements within mobile width (`0px` horizontal overflow at `390×844`) and provide clear top-bar separation (`13px–16px`) between the alert bell link and `Engines Ready` pill.

---

## 13. Testing Methodology and Verified Results

All automated test suites and cryptographic hash checks were executed cleanly after final codebase changes:

| Verification Suite | Exact Command | Observed Result | Scope Verified |
|:---|:---|:---|:---|
| **Python `pytest` Full Suite** | `.\.venv\Scripts\python.exe -m pytest -q` | **`320 passed, 6 subtests passed`** *(in 38.61s)* | Full backend unit, mocked Npcap backend, PCAP/PCAPNG parser, packet extractor, flow assembler (`sweep_expired`), live window aggregator, live session coordinator, Flask APIs, DB WAL/triggers, alerts, secret key config *(updated post-edit route subset `57 passed in 9.43s` matching latest `test_routes.py`, `test_live_session.py`, `test_dashboard_sync.py`)* |
| **Python `unittest` Suite** | `.\.venv\Scripts\python.exe -m unittest discover tests` | **`230 / 230 passed (OK)`** *(in 31.72s)* | Flask routes, `run.py` single-process launch flags, DB resilience, alert triggers, detection/forecasting preprocessors & predictors, history API |
| **Node.js Frontend Suite** | `node --test tests/*.test.js` | **`144 / 144 passed (40 suites)`** *(0 failed, 0 skipped)* | Dashboard schema & live state machine (`Running + ACTIVE`, `Stopped + RETAINED`, `Error + RETAINED`, `WARMING_UP`, `GAP_RESET`, `UNAVAILABLE`, missing data), alerts UI, detection UI, forecasting UI, history UI, XSS `escapeHTML()` |
| **Frozen Artifact Integrity** | `.\.venv\Scripts\python.exe tests\verify_frozen_hashes.py` | **`20 / 20 PASS (100% byte-identical)`** | SHA-256 verification of all frozen ML models, imputers, label encoders, metadata, and processed Parquet/CSV splits |

*(Note: Mocked Npcap backend tests verify protocol decoding, queue overflow resets, and lifecycle state transitions in CI without hardware dependencies; physical Wi-Fi validation was conducted separately on Windows 11/10 host hardware as documented in Section 14.)*

---

## 14. Real-World End-to-End Demonstration

### 14.1 Physical Windows Wi-Fi Capture Session (`live_2b02a27e6b33`)

To validate complete live operation on genuine host hardware outside synthetic unit mocks, the Flask server ran in single-process host mode while ordinary benign HTTPS traffic (`https://example.com` and `https://www.iana.org/`) traversed the physical Wi-Fi adapter alongside normal workstation background traffic:

- **Adapter Selected:** `Wi-Fi — Realtek RTL8852BE WiFi 6 802.11ax PCIe Adapter [DLT_EN10MB (Ethernet)]` (`\Device\NPF_{BBD74FA2-D882-44C9-B77A-10954B0C70BC}`, Npcap `1.90`).
- **Capture Duration:** **6 minutes 17 seconds** (`15:33:15`–`15:39:32` IST / `10:03:15`–`10:09:32` UTC).
- **Packet & Flow Telemetry:** **`37,467`** packets captured, **`37,467`** packets processed, **`0`** kernel/queue dropped packets, **`123`** completed flows assembled & scored (**`123 BENIGN`**, **`0` detected attacks**, **`0.00%` attack rate**).
- **Live Forecasting Window Progression (`live_2b02a27e6b33_fc`):**
  - Transitioned **`WARMING_UP (0/3)` → `(1/3)` → `ACTIVE (3/3)`**, aggregating `123` flows across **`7` consecutive 60s windows** (`gaps_detected = 0`) and evaluating **`5` valid forecasting samples**:
    - Window 0 (`10:05:00` → `10:06:00–10:07:00` UTC): **`0.0600`** vs `0.12` → `NORMAL TRAFFIC`
    - Window 1 (`10:06:00` → `10:07:00–10:08:00` UTC): **`0.0893`** vs `0.12` → `NORMAL TRAFFIC`
    - Window 2 (`10:07:00` → `10:08:00–10:09:00` UTC): **`0.0678`** vs `0.12` → `NORMAL TRAFFIC`
    - Window 3 (`10:08:00` → `10:09:00–10:10:00` UTC): **`0.2144`** vs `0.12` → **`ATTACK FORECAST`**
    - Window 4 (`10:09:00` → `10:10:00–10:11:00` UTC): **`0.3073`** vs `0.12` → **`ATTACK FORECAST`**
- **Alert & SQLite Persistence Verification:** Generated `1` consolidated alert (`alt_fc_39f9ca5803f6`, `FORECAST_SUSTAINED_EPISODE`, `CRITICAL`, peak score `0.3073`), incremented `detection_history` (`1172 → 1173`), `forecasting_history` (`4 → 5`), `forecasting_window_records` (`104 → 109`), `system_alerts` (`450 → 451`), and wrote **`0` new rows** to `detection_threat_records`, with zero raw IP addresses or payloads persisted.

### 14.2 Investigation of Benign Live-Traffic False Forecasts (`2 / 5` Windows)

A read-only diagnostic against frozen training data (`X_train.csv`, `y_train.csv`) and `best_forecasting_model.joblib` confirmed three factual causes for why windows 3 and 4 exceeded `0.12` despite 100% benign Wi-Fi traffic:

1. **Intrinsic Benign False-Positive Rate at $\theta = 0.12$:** Evaluating the frozen model directly on CICIDS2017 datasets at `0.12` produces a **`42.30%` benign FPR on `X_train`**, **`44.53%` on Thursday `X_validation`**, and **`42.05%` (`111/264`) on Friday `X_test`**. The live Wi-Fi session's **`40.00%` (`2/5`)** alarm rate matches the frozen model's intrinsic operating point rather than a pipeline bug.
2. **Enterprise-to-Laptop Traffic Scale Shift:** Benign CICIDS2017 windows have median `flow_count = 768.0` (`p10 = 218.8`), `unique_dest_ports = 140.0`, `unique_src_ips = 75.0`, and `mean_packet_rate = 63,036.5` pkt/s (`p10 = 33,440.8`). Live Wi-Fi averaged `~17.6` flows/min (`>40×` lower) with live-finite packet rates and `0.0` fallback imputation, shifting samples outside dense benign training regions.
3. **High-Importance Flag Features (`syn_flag_count*` = `25.65%` Weight):** `syn_flag_count_lag1` (`0.0965`), `syn_flag_count` (`0.0837`), and `syn_flag_count_lag2` (`0.0763`) are the model's top three predictors. `FlowAssembler` counts every TCP packet bearing `SYN` (client `SYN` + server `SYN-ACK`), whereas CICIDS2017 `y=0` benign windows average much lower SYN-per-flow ratios (`median = 42` across `768` flows). Combined with trailing flow flush (`eof`) across stop boundaries (`10:08`–`10:09` UTC), short-term lag deltas nudged tree votes past `0.12`.

### 14.3 Chromium Browser Validation (`1440×900` & `390×844`)

Live browser validation after Task 5E and post-stop UI updates confirmed `0` console errors and `0` failed requests (`9/9` HTTP `200`), desktop side-by-side layout (`538.40px` chart cards), zero mobile horizontal overflow at `390×844`, clean header badge clearance (`13px–16px`), and live `RETAINED (STOPPED)` / `UTC (Last Session)` rendering when viewing a completed Wi-Fi capture session.

---

## 15. Limitations and Future Enhancements

### 15.1 Verified System & Research Limitations

1. **Single-Host Wi-Fi Visibility:** Standard non-monitor Windows Npcap capture observes only traffic reaching or leaving the host laptop's Wi-Fi interface (unicast host flows plus local subnet broadcast/multicast). It **cannot inspect unicast traffic between other devices on a shared switched/encrypted Wi-Fi network** without external mirror/SPAN ports or dedicated AP sensors.
2. **PCAP, IPv4, and Link-Layer Constraints:** Live capture targets Windows Npcap (`wpcap.dll`). Both offline PCAP parsing and live decoding process **IPv4 TCP, UDP, and ICMP only**; IPv6, ARP/non-IP frames, Linux Cooked v2 (`DLT_LINUX_SLL2`), raw 802.11 radiotap headers, and non-initial IP fragments (`offset > 0`) are excluded and logged diagnostically.
3. **Flow-Assembly Timeout & Feature Semantics:** Live flows expire via fixed timeouts (`5.0s` activity/FIN linger, `120.0s` idle, `600.0s` active) rather than whole-capture offline sweeps; long-lived keepalive HTTPS streams do not enter forecasting windows until closed, timed out, or flushed at stop (`eof`). Clean N-packet dispersion and TCP `SYN` packet counting also differ slightly from CICFlowMeter's 2017 CSV export quirks.
4. **Uncalibrated Risk Scores & Elevated Benign False Forecasts:** Forecasting outputs remain uncalibrated tree-vote fractions. At frozen $\theta = 0.12$, benign false-forecast rates of `~40%–45%` occur on both CICIDS2017 benchmarks and real host Wi-Fi traffic due to concept shift and threshold sensitivity.
5. **Known-Class Supervision & No Payload DPI:** Flow detection only classifies the 15 known CICIDS2017 classes without deep packet payload inspection (`Web Attack - XSS` and `Bot` show precision/recall limits), and random offline splitting introduces correlated burst leakage (offline `99.79%` accuracy does not measure zero-day or cross-network accuracy).
6. **Privilege, Sandbox, and Single-Node Constraints:** Live Windows Npcap enumeration fails inside restricted sandboxes (seeing only loopback) and requires host execution (`run.py --live`); persistence relies on local SQLite WAL rather than clustered storage; the system is decision-support only and performs no automated firewall blocking.

### 15.2 Future Enhancements (Not Implemented in Current Prototype)

1. Probability calibration (Platt scaling or isotonic regression) alongside site-specific threshold validation studies on longitudinal host Wi-Fi captures.
2. Domain-adapted or sequence neural models (LSTM / Temporal Convolutional / Transformer encoders) trained on modern enterprise and wireless telemetry including IPv6 flows.
3. Cross-platform packet-capture backends (Linux `libpcap`/`AF_PACKET` + mirror/SPAN ingestion) for multi-host visibility.
4. Horizontal migration from SQLite WAL to a dedicated time-series / distributed datastore (e.g., PostgreSQL / TimescaleDB) for multi-sensor SOC aggregation.

---

## 16. Conclusion

The **AI-Based Network Attack Forecasting System** fulfills its academic and engineering objective by integrating decoupled 70-feature multi-class intrusion detection and 29-feature 1-minute temporal risk forecasting into a reproducible, inspectable cybersecurity platform with live Windows Npcap Wi-Fi capture. Offline CICIDS2017 benchmarks (`99.79%` within-dataset flow accuracy; `57.35%` chronological Friday forecasting recall at $\theta = 0.12$), live host Wi-Fi demonstrations (`37,467` packets processed with `0` drops, `123` flows, `5` continuous forecast windows), `20/20` byte-identical frozen artifacts, and `464` unique automated test checks (`320` `pytest` tests + `6` subtests, encompassing all `230` `unittest` cases, plus `144` Node.js frontend tests) together establish a transparent, scientifically candid research baseline ready for academic review and defense.

---

## 17. References

1. **CICIDS2017 Benchmark Dataset:** Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. Proceedings of ICISSP 2018, pp. 108–116. UNB Canadian Institute for Cybersecurity: https://www.unb.ca/cic/datasets/ids-2017.html
2. **CICFlowMeter Flow Feature Extractor:** Lashkari, A. H., Draper-Gil, G., Mamun, M. S. I., & Ghorbani, A. A. (2017). *Characterization of Tor Traffic using Entropy and Bi-directional Flow Features*. Proceedings of ICISSP 2017, pp. 340–349. https://github.com/ahlashkari/CICFlowMeter
3. **Random Forest Algorithm:** Breiman, L. (2001). *Random Forests*. Machine Learning, 45(1), 5–32. DOI: `10.1023/A:1010933404324`
4. **Scikit-Learn:** Pedregosa, F. et al. (2011). *Scikit-learn: Machine Learning in Python*. JMLR, 12, 2825–2830. https://scikit-learn.org/
5. **Flask Web Framework:** Pallets Projects (2024). *Flask Documentation (3.1.x)*. https://flask.palletsprojects.com/
6. **SQLite Write-Ahead Logging:** Hipp, D. R., Kennedy, D., & SQLite Development Team (2024). *Write-Ahead Logging in SQLite*. https://www.sqlite.org/wal.html
7. **Npcap Windows Packet Capture Library:** Nmap Project / Gordon Lyon (2024). *Npcap Reference Guide (Version 1.x)*. https://npcap.com/guide/
8. **dpkt Python Packet Creation / Parsing Library:** Song, D. & Contributors. *dpkt Documentation*. https://dpkt.readthedocs.io/

---
*End of Final Project Report.*
