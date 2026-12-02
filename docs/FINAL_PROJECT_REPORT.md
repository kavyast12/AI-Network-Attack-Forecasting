# AI-Based Network Attack Forecasting from Network Traffic Data
## Comprehensive Academic Mini-Project Report

---

### [College / University Name Placeholder]
**Department of Computer Science and Engineering / Information Technology**
**Academic Year:** [2025 â€“ 2026 / Academic Year Placeholder]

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

1. [Title Page](#1-title-page)
2. [Abstract](#2-abstract)
3. [Introduction](#3-introduction)
4. [Problem Statement](#4-problem-statement)
5. [Objectives](#5-objectives)
6. [Existing System and Its Limitations](#6-existing-system-and-its-limitations)
7. [Proposed System](#7-proposed-system)
8. [System Requirements](#8-system-requirements)
   - 8.1 [Hardware Requirements (Minimum vs. Recommended)](#81-hardware-requirements-minimum-vs-recommended)
   - 8.2 [Software Requirements (Minimum, Recommended & Tested)](#82-software-requirements-minimum-recommended--tested)
9. [Technologies Used](#9-technologies-used)
10. [System Architecture](#10-system-architecture)
11. [Dataset Description](#11-dataset-description)
12. [Data Preprocessing](#12-data-preprocessing)
13. [Feature Engineering](#13-feature-engineering)
    - 13.1 [Flow Detection Features (70 Features)](#131-flow-detection-features-70-features)
    - 13.2 [Attack Forecasting Features (29 Features & Consecutive Window Requirement)](#132-attack-forecasting-features-29-features--consecutive-window-requirement)
14. [Machine Learning Methodology](#14-machine-learning-methodology)
    - 14.1 [Attack Detection and Multi-Class Classification](#141-attack-detection-and-multi-class-classification)
    - 14.2 [Future Attack Forecasting (Temporal Lookahead)](#142-future-attack-forecasting-temporal-lookahead)
    - 14.3 [Model Selection and Evaluation Methodology](#143-model-selection-and-evaluation-methodology)
15. [System Implementation](#15-system-implementation)
    - 15.1 [Backend Architecture & Application Factory](#151-backend-architecture--application-factory)
    - 15.2 [Frontend Architecture & UI Views](#152-frontend-architecture--ui-views)
    - 15.3 [Database Design & Integrity Controls](#153-database-design--integrity-controls)
    - 15.4 [REST API Implementation (18 Route Rules)](#154-rest-api-implementation-18-route-rules)
    - 15.5 [Alert Generation, Severity Heuristics & Lifecycle](#155-alert-generation-severity-heuristics--lifecycle)
16. [Results and Performance Evaluation](#16-results-and-performance-evaluation)
    - 16.1 [Detection Model Evaluation](#161-detection-model-evaluation)
    - 16.2 [Forecasting Model Evaluation](#162-forecasting-model-evaluation)
    - 16.3 [Scientific Candor, Flow Correlation & Generalization Analysis](#163-scientific-candor-flow-correlation--generalization-analysis)
17. [Security and Data Integrity](#17-security-and-data-integrity)
18. [Testing and Verification](#18-testing-and-verification)
19. [Limitations](#19-limitations)
20. [Proposed Future Enhancements](#20-proposed-future-enhancements)
21. [Conclusion](#21-conclusion)
22. [References](#22-references)

---

## 1. Title Page

```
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

## 2. Abstract

Modern Network Intrusion Detection Systems (NIDS) predominantly operate in a **retrospective** paradigm: they analyze packet headers and statistical flow summaries after the network transaction has transpired. While retrospective intrusion detection is critical for incident containment, forensic audit trails, and multi-class signature identification, it inherently suffers from a defensive lagâ€”security analysts are notified only after malicious packets have breached the perimeter.

This project designs, implements, and evaluates an intelligent, decoupled cybersecurity platform that combines **retrospective flow classification** with **prospective temporal lookahead forecasting**. The platform is partitioned into two specialized machine learning subsystems:
1. **Flow Attack Detection Subsystem:** A 70-feature multi-class Random Forest classifier trained on the benchmark CICIDS2017 dataset. It evaluates individual observed flow records and categorizes them across 15 distinct classes (Benign traffic plus 14 attack signatures including DoS, DDoS, PortScan, Brute Force, and Botnet activity). On a holdout test split of 504,194 samples, this model achieves **99.79% accuracy** and a **macro-averaged F1-score of 0.8886**.
2. **Temporal Attack Forecasting Subsystem:** A prospective temporal lookahead classifier that aggregates continuous network flow streams into chronological 60-second non-overlapping windows ($W_t$) and constructs 29 temporal features (14 base window metrics, 8 Lag-1 metrics, 4 Lag-2 metrics, and 3 first-order delta metrics). It forecasts whether attack activity will materialize in the **subsequent 60-second window ($W_{t+1}$)**. Using a class-balanced Random Forest classifier operating at an empirical decision threshold $\theta = 0.12$, the forecasting engine achieves **57.35% recall**, **52.16% precision**, and an **F1-score of 0.5463** on an untouched temporal test dataset (Friday traffic, 475 window samples).

The complete system is integrated into an enterprise-grade web application powered by Flask, SQLite (enforcing Write-Ahead Logging, a 5000 ms busy timeout, foreign key cascades, and dual deletion triggers), and an asynchronous JavaScript dashboard providing six specialized operational views. Comprehensive regression tests confirm that all 221 Python backend tests and 131 JavaScript unit tests pass, and all 20 canonical machine learning weights and data artifacts maintain 100% byte-identical SHA-256 integrity.

---

## 3. Introduction

The escalating frequency, sophistication, and volume of distributed cyberattacks represent one of the most pressing threats to modern networked infrastructure. Organizations face an asymmetric challenge: while attackers need only identify a single misconfiguration or zero-day vulnerability to compromise an enterprise perimeter, defenders must continuously inspect millions of network packets per second across diverse protocols and endpoints.

### 3.1 Evolution of Network Intrusion Defense
Traditional cybersecurity defense relies on two foundational technologies:
1. **Signature-Based Intrusion Detection Systems (e.g., Snort, Suricata):** Inspect packet payloads for exact byte sequences corresponding to known exploit signatures. While highly accurate with virtually zero false positives for documented exploits, signature matching completely fails against polymorphic malware, encrypted traffic payloads, and previously unseen attack variations.
2. **Statistical Flow-Based Anomaly Detection:** Extracts aggregated metadata from network flows (e.g., source/destination IP addresses, ports, protocol, flow duration, packet size distributions, inter-arrival times, TCP flag counts) using tools such as NetFlow, IPFIX, or CICFlowMeter. Machine learning models trained on these flow statistics can generalize beyond specific byte signatures to recognize behavioral patterns indicative of reconnaissance, denial of service, and exfiltration.

### 3.2 The Fundamental Gap: Detection vs. Forecasting
Despite the high classification accuracy achieved by modern machine learning flow classifiers, an intrinsic operational limitation remains: **detection is inherently retrospective**. A flow cannot be triaged until it has concluded or generated sufficient packets for feature extraction. For devastating high-volume attacks (such as SYN-flood Denial-of-Service or rapid multi-threaded PortScans), a delay of 30 to 60 seconds is sufficient for target infrastructure to experience saturation, buffer starvation, or compromise.

**Attack Forecasting** addresses this structural limitation by treating network telemetry as a multivariate continuous time series. Rather than asking *"Did this completed flow contain an attack?"*, attack forecasting asks: *"Given the statistical traffic trends, packet rates, and flag anomalies observed over the past 120 seconds, will an attack occur in the next 60 seconds?"*

By establishing a forward-looking temporal horizon, security operations centers (SOCs) gain an early warning window to dynamically adjust rate limits, alert standby engineers, or prepare mitigation protocols prior to full attack impact.

---

## 4. Problem Statement

Given continuous, statistical network traffic telemetry represented as bi-directional network flow records, the objectives are twofold:
1. **Retrospective Flow Classification:** Given a single completed network flow summary vector $X_{\text{flow}} \in \mathbb{R}^{70}$, map the input to a categorical threat label $Y \in \{0, 1, \dots, 14\}$ representing either benign behavior or one of 14 specific attack signatures from the benchmark CICIDS2017 distribution.
2. **Prospective Lookahead Forecasting:** Given a chronological sequence of non-overlapping 60-second aggregated traffic windows up to time $t$, extract an autoregressive temporal feature vector $X_t \in \mathbb{R}^{29}$ incorporating current state metrics ($W_t$), short-term historical lags ($W_{t-1}, W_{t-2}$), and velocity deltas ($\Delta_1 = W_t - W_{t-1}$). Compute an uncalibrated tree-vote decision score $S(X_t) \in [0, 1]$ and apply a cost-sensitive decision boundary $\theta = 0.12$ to forecast whether an attack will occur in the impending chronological window:
   $$\hat{Y}_{t+1} = \begin{cases} 1 & \text{if } S(X_t) \ge 0.12 \\ 0 & \text{otherwise} \end{cases}$$

### Key Challenges
- **Severe Class Imbalance:** Normal background traffic heavily dominates network streams (frequently exceeding 80â€“90% of total volume). Standard 0.50 decision thresholds result in severe false negative rates for rare attack windows.
- **Decoupled Feature Representations:** Flow detection requires deep, per-connection statistical dispersion (e.g., packet length variances, inter-arrival times), whereas forecasting requires macro-level temporal rate shifts (e.g., aggregated byte volume deltas, flag burst rates).
- **Relational Data Integrity:** Deleting audit sessions must never leave orphaned threat records or unreferenced security alerts.

---

## 5. Objectives

The primary engineering objectives of this project are:
1. **Dataset Engineering & Cleaning:** Ingest the benchmark CICIDS2017 dataset, clean missing and infinite values, encode categorical identifiers, and structure two distinct, validated feature representations: 70 flow features for detection and 29 lag features for forecasting.
2. **Decoupled Model Development:**
   - Train and validate a multi-class Random Forest classifier for 15-class network flow intrusion detection.
   - Design and evaluate an autoregressive temporal aggregation pipeline using 60-second windowing, and train a Balanced Random Forest model for prospective 1-minute lookahead forecasting.
3. **Threshold Calibration & Scientific Candor:** Empirically optimize the forecasting decision threshold ($\theta = 0.12$) on validation data to maximize threat recall while candidly documenting the resulting precision trade-off and recognizing model scores as uncalibrated tree-vote fractions.
4. **Resilient Database Layer:** Implement an embedded SQLite relational database supporting Write-Ahead Logging (WAL), a 5000 ms busy timeout, foreign key cascades, and dual SQLite `AFTER DELETE` triggers to eliminate orphaned records.
5. **Full-Stack SOC Web Dashboard:** Develop an intuitive web interface with six dedicated views (Overview, Detection, Forecasting, History, Alerts, About) and 18 REST API endpoints supporting live manual triage and 128 MiB batch CSV uploads.
6. **Rigorous Verification:** Validate complete system health through automated regression testing (221 Python tests, 131 JavaScript tests, and 20/20 frozen artifact SHA-256 verifications).

---

## 6. Existing System and Its Limitations

Most academic and open-source intrusion detection platforms exhibit the following architectural limitations:

| Dimension | Existing System | Limitations & Impact |
|:---|:---|:---|
| **Temporal Horizon** | Retrospective Only | Alerts trigger only after flow termination; defenders have zero lookahead reaction time. |
| **Model Coupling** | Monolithic Model | Attempts to predict future attacks using single-flow metrics, violating temporal continuity. |
| **Decision Thresholding** | Fixed Default ($\theta = 0.50$) | High false-negative rates on imbalanced temporal data; critical impending attacks are silently missed. |
| **Database Resilience** | Standard SQLite / File Dumps | Subject to transient "database is locked" errors under concurrent writes; lacks cascade triggers. |
| **Probability Presentation** | Misleading Probabilities | Naively presents raw ensemble vote fractions as true Bayesian probabilities without calibration notices. |
| **Secret Management** | Hardcoded Defaults | Often leaves fallback secret keys hardcoded in version-controlled configuration files. |

---

## 7. Proposed System

The proposed system addresses each limitation through a decoupled, multi-tier architecture:

```mermaid
flowchart TD
    subgraph Ingestion["1. Ingestion Layer"]
        A1["Manual Flow Input (70 Feats)"]
        A2["Batch Network CSV (128 MiB Max)"]
    end

    subgraph AppLayer["2. Application & API Layer (Flask)"]
        B1["/api/detect"]
        B2["/api/forecast & /api/forecast/upload"]
        B3["/api/history & /api/alerts"]
    end

    subgraph MLLayer["3. Decoupled Machine Learning Engines"]
        C1["Detection Engine\n(Random Forest, 70 Features, 15 Classes)"]
        C2["Temporal Aggregator\n(60s Windows, 13 Base Cols -> 29 Features)"]
        C3["Forecasting Engine\n(Balanced RF, 29 Features, Î¸ = 0.12)"]
    end

    subgraph DataLayer["4. Resilient Database (SQLite)"]
        D1["detection_history & detection_threat_records"]
        D2["forecasting_history & forecasting_window_records"]
        D3["system_alerts & Cascade Triggers"]
    end

    subgraph Presentation["5. Web Presentation Layer (SOC Dashboard)"]
        E1["Overview (KPIs & Charts)"]
        E2["Detection Form & Batch Triage"]
        E3["Forecasting & CSV Upload"]
        E4["Audit History & Alert Console"]
    end

    A1 --> B1
    A2 --> B2
    B1 --> C1
    B2 --> C2 --> C3
    C1 --> D1
    C3 --> D2
    C1 -.->|Alert Heuristics| D3
    C3 -.->|Alert Heuristics| D3
    D1 & D2 & D3 --> B3
    B3 --> Presentation
```

### Key Architectural Distinctions
1. **Decoupled ML Pipeline:** Detection operates on isolated flow vectors; Forecasting operates strictly on chronological 60-second window aggregations.
2. **Empirically Tuned Cost-Sensitive Threshold ($\theta = 0.12$):** Prioritizes attack window recall over precision to fulfill early-warning defense requirements.
3. **Engineered SQLite Persistence:** Configured with `PRAGMA journal_mode=WAL` and `PRAGMA busy_timeout=5000` to guarantee lock-free concurrent reads and reliable transactional writes.
4. **Trigger-Backed Cascading Cleanup:** SQLite engine triggers automatically delete associated `system_alerts` records whenever an audit history session is removed.

---

## 8. System Requirements

### 8.1 Hardware Requirements (Minimum vs. Recommended)

| Hardware Component | Minimum Operational Requirement (Inference & Server) | Recommended Specification (Training & Parquet Pipelines) |
|:---|:---|:---|
| **CPU Architecture** | Dual-Core x86_64 @ 2.0 GHz (Intel Core i3 / AMD Ryzen 3) | Quad-Core x86_64 @ 3.0+ GHz (Intel Core i5/i7, AMD Ryzen 5/7) |
| **System RAM** | 4 GB physical RAM (8 GB recommended to avoid swapping with the 75.3 MB model) | 16 GB DDR4/DDR5 (for memory-mapped Parquet partitions and batch windowing) |
| **Disk Storage** | 5 GB available disk space | 10 GB available high-speed NVMe SSD storage |
| **Network Interface** | Standard 10/100 Mbps Ethernet / Wi-Fi loopback adapter | Gigabit Ethernet / Wi-Fi 6 adapter |

### 8.2 Software Requirements (Minimum, Recommended & Tested)

| Software Component | Minimum Requirement (`requirements.txt`) | Recommended Environment | Tested & Verified Active Version |
|:---|:---:|:---:|:---:|
| **Python** | `>= 3.10.0` | `3.11 â€“ 3.13` | **`3.13.13`** |
| **Flask** | `>= 2.3.0` | `3.0 â€“ 3.1` | **`3.1.3`** |
| **Werkzeug** | `>= 2.3.0` | `3.0 â€“ 3.1` | **`3.1.9`** |
| **NumPy** | `>= 1.24.0` | `1.26 â€“ 2.2` | **`2.5.5`** |
| **Pandas** | `>= 2.0.0` | `2.2 â€“ 3.1` | **`3.1.1`** |
| **Scikit-Learn** | `>= 1.3.0` | `1.4 â€“ 1.9` | **`1.9.1`** |
| **Joblib** | `>= 1.3.0` | `1.4 â€“ 1.6` | **`1.6.0`** |
| **SQLite** | `>= 3.35.0` (for WAL/RETURNING) | `3.40+` | **`3.50.4`** |
| **Node.js** | `>= 18.0.0` (for `--test`) | `20.x â€“ 22.x LTS` | **`v22.23.2`** |

*Note on Benchmarked Libraries:* `xgboost>=2.0.0` is specified in `requirements.txt` because it was evaluated during Phase 3/4 offline model benchmarking. It is not imported or required by the deployed production runtime environment.

---

## 9. Technologies Used

- **Python 3.13:** Primary programming language for model training, inference pipelines, and REST backend.
- **Flask (v3.1):** Micro-web framework selected for lightweight footprint, blueprint routing modularity, and low-latency JSON serialization.
- **Scikit-Learn (v1.9):** Core machine learning framework providing `RandomForestClassifier`, median imputation, label encoders, and evaluation metrics.
- **SQLite 3 (v3.50):** Serverless, zero-configuration relational database engine embedded directly into the application process.
- **Joblib (v1.6):** High-performance serialization library for persisting trained machine learning estimators and preprocessing transformers.
- **Chart.js (v4.4):** Client-side HTML5 canvas charting library utilized for telemetry doughnuts and forecasting timelines.
- **HTML5 / CSS3 / ES6 JavaScript:** Pure client-side web stack implementing responsive layouts, dark-mode cybersecurity theming, and asynchronous `fetch` controllers.

---

## 10. System Architecture

The system follows a layered Model-View-Service architectural pattern:

```mermaid
graph TD
    subgraph Client["Presentation Tier (Browser Client)"]
        UI_Dash["Dashboard (/)"]
        UI_Det["Detection (/detection)"]
        UI_Fore["Forecasting (/predict)"]
        UI_Hist["History (/history)"]
        UI_Alert["Alerts (/alerts)"]
        UI_About["About (/about)"]
    end

    subgraph Web["Application Tier (Flask)"]
        BP_Main["main_bp (HTML Views)"]
        BP_API["api_bp (18 REST Endpoints)"]
        Err_Handler["Centralized JSON Error Handlers"]
    end

    subgraph Service["Service Tier"]
        SVC_Det["DetectionService Singleton"]
        SVC_Fore["ForecastingService Singleton"]
        SVC_Alert["AlertService Heuristics"]
        SVC_Agg["ForecastingAggregator"]
    end

    subgraph ML["Machine Learning Tier"]
        MDL_Det["Random Forest (100 Trees, 70 Feats)"]
        MDL_Fore["Balanced Random Forest (100 Trees, 29 Feats)"]
        ART_Imp["Median Imputer"]
        ART_Enc["Label Encoder (15 Classes)"]
    end

    subgraph Persistence["Persistence Tier (SQLite)"]
        DB_File[("network_forecasting.db")]
        PRAG_WAL["PRAGMA journal_mode = WAL"]
        PRAG_TO["PRAGMA busy_timeout = 5000"]
        TRG_Det["trg_cascade_delete_detection_alerts"]
        TRG_Fore["trg_cascade_delete_forecasting_alerts"]
    end

    Client <-->|HTTP / JSON| Web
    Web <--> Service
    Service <--> ML
    Service <--> Persistence
```

---

## 11. Dataset Description

The models in this project were trained and evaluated on the **CICIDS2017** benchmark dataset developed by the Canadian Institute for Cybersecurity (CIC) at the University of New Brunswick (UNB).

### 11.1 Dataset Provenance & Collection Methodology
CICIDS2017 was generated by capturing realistic background network traffic alongside orchestrated attack scenarios across a five-day duration (Monday, July 3, 2017, through Friday, July 7, 2017).
- **Background Traffic (B-Profile):** Realistic benign user behaviors were generated using an abstract behavior model producing HTTP, HTTPS, FTP, SSH, and email traffic.
- **Attack Scenarios (M-Profile):** Executed according to an orchestrated timetable:
  - *Tuesday:* FTP-Patator, SSH-Patator (Brute Force).
  - *Wednesday:* DoS GoldenEye, DoS Hulk, DoS Slowhttptest, DoS Slowloris, Heartbleed.
  - *Thursday:* Web Attacks (Brute Force, XSS, SQL Injection), Infiltration.
  - *Friday:* Botnet execution, PortScan, and high-volume DDoS.

### 11.2 Flow Extraction via CICFlowMeter
Raw packet captures were converted into bi-directional statistical network flows using the open-source **CICFlowMeter** utility. A network flow is defined by the 5-tuple:
$$\text{Flow} = (\text{Source IP}, \text{Source Port}, \text{Destination IP}, \text{Destination Port}, \text{Protocol})$$
CICFlowMeter extracts over 80 statistical metrics per flow, including forward/backward packet counts, byte volumes, inter-arrival times (IAT), flow duration, and TCP control flags.

---

## 12. Data Preprocessing

Raw network flow extracts require thorough preprocessing before machine learning inference:

```mermaid
flowchart LR
    Raw["Raw Network Flows (CICFlowMeter CSV)"] --> Clean["1. Column Sanitization & Type Conversion"]
    Clean --> Inf["2. Infinity Replacement (np.nan)"]
    Inf --> Imp["3. Median Imputation (Canonical Imputer)"]
    Imp --> Split["4. Decoupled Pipeline Partitioning"]
    Split --> DetFeat["Detection Vector (70 Features)"]
    Split --> TempFeat["Forecasting Stream (13 Raw Columns)"]
```

### 12.1 Column Cleaning & Whitespace Stripping
Raw CSV headers generated by CICFlowMeter frequently contain leading or trailing whitespaces (e.g., `' Destination Port'`, `' Flow Duration'`). All headers are standardized using regex stripping.

### 12.2 Handling Infinite Values and Missing Data
Calculations involving zero flow durations generate infinite values:
$$\text{Flow Bytes/s} = \frac{\text{Total Flow Bytes}}{\text{Flow Duration}}$$
1. All instances of $+\infty$ and $-\infty$ are replaced with IEEE 754 `NaN`.
2. Missing values are filled using a canonical `SimpleImputer(strategy='median')` fit strictly on training splits. Median imputation prevents extreme outliers from biasing flow distributions.

### 12.3 Label Encoding
Categorical string labels are transformed into contiguous zero-indexed integers using `LabelEncoder`:
`BENIGN (0)`, `Bot (1)`, `DDoS (2)`, `DoS GoldenEye (3)`, `DoS Hulk (4)`, `DoS Slowhttptest (5)`, `DoS slowloris (6)`, `FTP-Patator (7)`, `Heartbleed (8)`, `Infiltration (9)`, `PortScan (10)`, `SSH-Patator (11)`, `Web Attack - Brute Force (12)`, `Web Attack - SQL Injection (13)`, `Web Attack - XSS (14)`.

---

## 13. Feature Engineering

### 13.1 Flow Detection Features (70 Features)
To prevent model overfitting on specific lab network configurations, raw IP addresses and non-predictive identifiers were excluded. The final 70-feature set encompasses:
- **Port Metrics:** `Destination Port`
- **Volume Statistics:** `Total Fwd Packets`, `Total Backward Packets`, `Total Length of Fwd Packets`, `Total Length of Bwd Packets`
- **Packet Length Dispersion:** `Fwd Packet Length Max`, `Min`, `Mean`, `Std`, `Bwd Packet Length Max`, `Min`, `Mean`, `Std`, `Min/Max Packet Length`, `Packet Length Variance`
- **Inter-Arrival Times:** `Flow IAT Mean`, `Std`, `Max`, `Min`, `Fwd IAT Total/Mean/Std/Max/Min`, `Bwd IAT Total/Mean/Std/Max/Min`
- **TCP Control Flags:** `FIN`, `SYN`, `RST`, `PSH`, `ACK`, `URG`, `CWE`, `ECE Flag Count`
- **Subflow & Window Characteristics:** `Subflow Fwd/Bwd Packets/Bytes`, `Init_Win_bytes_forward/backward`, `min_seg_size_forward`
- **Active / Idle States:** `Active Mean/Std/Max/Min`, `Idle Mean/Std/Max/Min`

### 13.2 Attack Forecasting Features (29 Features & Consecutive Window Requirement)
Temporal attack forecasting aggregates flows over non-overlapping 60-second chronological windows. The aggregator accepts 13 base flow fields and engineers 29 sequential features:

```mermaid
flowchart TD
    RawCSV["13 Base Flow Columns (Timestamp, IP, Ports, Packets, Bytes, Flags)"] --> Group["60-Second Chronological Grouping"]
    Group --> Base["Current Window Statistics: W_t (14 Features)"]
    Group --> Lag1["Lag-1 Window Statistics: W_(t-1) (8 Features)"]
    Group --> Lag2["Lag-2 Window Statistics: W_(t-2) (4 Features)"]
    Base & Lag1 --> Delta["First-Order Velocity Deltas: Î”_1 = W_t - W_(t-1) (3 Features)"]
    Base & Lag1 & Lag2 & Delta --> Vector["Final 29-Feature Sequential Representation"]
```

1. **Current Window Statistics ($W_t$, 14 Features):**
   `flow_count`, `total_fwd_bytes`, `total_bwd_bytes`, `total_fwd_packets`, `total_bwd_packets`, `mean_flow_duration`, `max_flow_duration`, `mean_packet_rate`, `syn_flag_count`, `rst_flag_count`, `psh_flag_count`, `unique_dest_ports`, `unique_src_ips`, `unique_dest_ips`.
2. **Lag-1 Window Statistics ($W_{t-1}$, 8 Features):**
   `flow_count_lag1`, `total_fwd_bytes_lag1`, `total_bwd_bytes_lag1`, `mean_packet_rate_lag1`, `syn_flag_count_lag1`, `rst_flag_count_lag1`, `unique_dest_ports_lag1`, `unique_src_ips_lag1`.
3. **Lag-2 Window Statistics ($W_{t-2}$, 4 Features):**
   `flow_count_lag2`, `mean_packet_rate_lag2`, `syn_flag_count_lag2`, `unique_dest_ports_lag2`.
4. **First-Order Differences ($\Delta_1 = W_t - W_{t-1}$, 3 Features):**
   `flow_count_delta_1`, `packet_rate_delta_1`, `unique_ports_delta_1`.

#### Strict Consecutive Window Requirement
Because the forecasting representation strictly incorporates $W_{t-1}$ (60 seconds prior) and $W_{t-2}$ (120 seconds prior), **a minimum sequence of three consecutive, continuous 60-second windows is required** before the first valid forecasting sample can be formed. Isolated flows or fragmented traffic blocks separated by temporal gaps greater than 60 seconds reset the autoregressive pipeline.

---

## 14. Machine Learning Methodology

```mermaid
flowchart TD
    subgraph DetTrain["Attack Detection Training Pipeline"]
        D_Data["Multi-Day Flow Records"] --> D_Clean["Sanitization & Median Imputation"]
        D_Clean --> D_Split["Stratified Train/Test Split (80/20)"]
        D_Split --> D_RF["Random Forest (100 Trees, class_weight='balanced')"]
        D_RF --> D_Eval["Multi-Class Argmax & Probability Vector"]
    end

    subgraph ForeTrain["Attack Forecasting Training Pipeline"]
        F_Data["Chronological Continuous Flow Stream"] --> F_Agg["60s Temporal Window Aggregation"]
        F_Agg --> F_Split["Strict Chronological Split\n(Mon-Wed: Train | Thu: Val | Fri: Test)"]
        F_Split --> F_RF["Balanced Random Forest (100 Trees)"]
        F_RF --> F_Thresh["Empirical Validation Threshold Optimization (Î¸ = 0.12)"]
    end
```

### 14.1 Attack Detection and Multi-Class Classification
- **Algorithm:** Random Forest Classifier (`n_estimators=100`, `max_depth=25`, `min_samples_leaf=1`, `class_weight='balanced'`, `random_state=42`).
- **Mechanism:** Ensembles 100 de-correlated decision trees trained via bootstrap aggregating (bagging). At each node split, a random subset of $\sqrt{70} \approx 8$ features is evaluated.
- **Inference Rule:**
  $$\hat{Y} = \arg\max_{c \in \{0, \dots, 14\}} \frac{1}{B} \sum_{b=1}^B I(T_b(X_{\text{flow}}) = c)$$

#### Attack Detection Runtime Workflow

```mermaid
flowchart TD
    Client["Client / Analyst Request"] --> Endpoint["POST /api/detect"]
    Endpoint --> Svc["DetectionService Singleton"]
    Svc --> Valid["Validate 70 Features & Vector Order"]
    Valid --> Imp["Impute Missing Values (Median Imputer)"]
    Imp --> RF["Random Forest Inference (100 Trees)"]
    RF --> Output["Argmax Classification & 15-Class Probabilities"]
    Output --> AlertCheck{"Malicious Flow Count > 0?"}
    AlertCheck -->|Yes| Alert["AlertService: Generate Subsystem Alerts"]
    AlertCheck -->|No| Persist["Database Persistence Layer"]
    Alert --> Persist
    Persist --> DB[("detection_history &\ndetection_threat_records")]
    Persist --> Resp["HTTP 200 JSON Response"]
```

### 14.2 Future Attack Forecasting (Temporal Lookahead)
- **Algorithm:** Balanced Random Forest Classifier (`n_estimators=100`, `criterion='gini'`).
- **Temporal Horizon:** 1-minute forward lookahead ($W_{t+1}$).
- **Score Formulation:** The raw output is an empirical Random Forest tree-vote fraction:
  $$S(X_t) = \frac{1}{B} \sum_{b=1}^B I(T_b(X_t) = 1) \in [0.0, 1.0]$$
- **Decision Boundary Formulation:** Operating at $\theta = 0.12$:
  $$\hat{Y}_{t+1} = \begin{cases} 1 & \text{if } S(X_t) \ge 0.12 \\ 0 & \text{if } S(X_t) < 0.12 \end{cases}$$

#### Attack Forecasting Runtime Workflow

```mermaid
flowchart TD
    Client["Client / Batch CSV Upload"] --> Route{"Direct Features or CSV?"}
    Route -->|Direct 29 Features| EpForecast["POST /api/forecast"]
    Route -->|Raw Flows CSV| EpUpload["POST /api/forecast/upload"]
    EpUpload --> Agg["ForecastingAggregator: Parse 13 Cols -> 60s Grouping -> 29 Features"]
    Agg --> Svc["ForecastingService Singleton"]
    EpForecast --> Svc
    Svc --> Model["Balanced Random Forest (100 Trees)"]
    Model --> Score["Tree Vote Fraction: S(X_t) = (1/B) * Î£ I(T_b = 1)"]
    Score --> Decision{"S(X_t) >= 0.12?"}
    Decision -->|Yes| Attack["Forecast: ATTACK FORECAST (Y_(t+1) = 1)"]
    Decision -->|No| Normal["Forecast: NORMAL TRAFFIC (Y_(t+1) = 0)"]
    Attack & Normal --> OptIn{"save_history == true?"}
    OptIn -->|Yes| Persist["Persist to forecasting_history &\nforecasting_window_records"]
    OptIn -->|No| Resp["HTTP 200 JSON Response"]
    Persist --> Resp
```

### 14.3 Model Selection and Evaluation Methodology
During Phase 3 and Phase 4, Random Forest was benchmarked against XGBoost, Logistic Regression, and Dummy Baselines:
- While XGBoost yielded competitive F1 scores in offline benchmarks, Random Forest was selected for production deployment due to superior numerical stability on multi-threaded CPU runtimes, absence of external C++ dynamic library dependencies, and consistent handling of un-normalized ratio distributions.
- **Strict Chronological Splitting:** In forecasting, random K-Fold cross-validation was strictly prohibited to prevent temporal data leakage (peeking into future windows). Mondayâ€“Wednesday traffic was utilized for training (1,466 samples), Thursday for validation threshold selection (480 samples), and Friday for final untouched testing (475 samples).

---

## 15. System Implementation

### 15.1 Backend Architecture & Application Factory
The Flask application is structured using the modern Application Factory pattern (`create_app`) in [`src/app/__init__.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/app/__init__.py):
- **Blueprint Separation:** Routes are decoupled into `main_bp` (handling 6 HTML web views) and `api_bp` (handling 18 JSON endpoints prefixed with `/api`).
- **Singleton Services:** Detection and forecasting model weights are loaded once into memory during boot and encapsulated within `DetectionService` and `ForecastingService` singletons to ensure sub-millisecond inference latency.
- **Centralized Error Handlers:** JSON error interception handlers (400, 404, 405, 413, 500, 503) sanitize error outputs and suppress internal server tracebacks.

### 15.2 Frontend Architecture & UI Views
The presentation tier is built with responsive HTML5, CSS3, and vanilla ES6 JavaScript:
1. **Overview Dashboard (`GET /`):** Live operational KPI cards, threat distribution doughnut charts, forecasting activity timelines, and system readiness pills.
2. **Attack Detection (`GET /detection`):** Interactive flow inspector allowing manual entry of 70 flow metrics or batch JSON evaluation.
3. **Attack Forecasting (`GET /predict`):** 1-minute lookahead temporal forecasting form (29 lag/delta features) and 128 MiB CSV batch file upload with automatic 60-second window aggregation.
4. **Audit History (`GET /history`):** Searchable, paginated audit logs for detection sessions and forecasting runs, with modal drill-down inspection.
5. **Security Alerts (`GET /alerts`):** Security alert management console with multi-dimensional filtering by status, severity, and subsystem.
6. **About & Architecture (`GET /about`):** Detailed architectural overview, model threshold specifications ($\theta = 0.12$), and academic research disclaimers.

### 15.3 Database Design & Integrity Controls

```mermaid
erDiagram
    detection_history ||--o{ detection_threat_records : "1 to Many (FK Cascade)"
    forecasting_history ||--o{ forecasting_window_records : "1 to Many (FK Cascade)"
    detection_history ||--o{ system_alerts : "Triggers cascade delete"
    forecasting_history ||--o{ system_alerts : "Triggers cascade delete"

    detection_history {
        int id PK
        text session_id UK
        text filename
        timestamp created_at
        int total_flows
        int malicious_count
        text analysis_status
    }

    detection_threat_records {
        int id PK
        text session_id FK
        int flow_index
        text predicted_label
        float confidence
    }

    forecasting_history {
        int id PK
        text session_id UK
        text filename
        timestamp created_at
        int input_flows
        int windows_aggregated
        int attack_windows
    }

    forecasting_window_records {
        int id PK
        text session_id FK
        int window_index
        float model_decision_score
        int attack_forecast
    }

    system_alerts {
        int id PK
        text alert_id UK
        text session_id
        text source_subsystem
        text severity
        text title
        int is_read
        int resolved
    }
```

The SQLite database enforces:
- `PRAGMA journal_mode = WAL;` (Write-Ahead Logging for non-blocking concurrent reads).
- `PRAGMA busy_timeout = 5000;` (Wait up to 5 seconds during locked write transactions).
- `PRAGMA foreign_keys = ON;` (Referential integrity on child threat and window records).
- Dual `AFTER DELETE` triggers (`trg_cascade_delete_detection_alerts` and `trg_cascade_delete_forecasting_alerts`) ensuring that deleting history sessions automatically deletes matching alerts.

### 15.4 REST API Implementation (18 Route Rules)
Inspection of Flask's application `url_map` on `api_bp` confirms there are **exactly 18 unique API route rules (endpoints)** registered, each handling a dedicated HTTP method:

```text
========================================================================================
Verified Flask REST API Route Map (18 Endpoints, 18 Method-Handlers)
========================================================================================
Subsystem      HTTP Method  Route URL Rule                         Route Handler Function
----------------------------------------------------------------------------------------
Core (6)       GET          /api/status                            api.health_status
Core           GET          /api/health                            api.health
Core           GET          /api/metrics                           api.get_metrics
Core           POST         /api/detect                            api.detect
Core           POST         /api/forecast                          api.forecast_attack
Core           POST         /api/forecast/upload                   api.forecast_upload
----------------------------------------------------------------------------------------
History (7)    GET          /api/history/summary                   api.get_history_summary
History        GET          /api/history/detection                 api.list_detection_history
History        GET          /api/history/forecasting               api.list_forecasting_history
History        GET          /api/history/detection/<session_id>    api.get_detection_session
History        DELETE       /api/history/detection/<session_id>    api.delete_detection_session_endpoint
History        GET          /api/history/forecasting/<session_id>  api.get_forecasting_session
History        DELETE       /api/history/forecasting/<session_id>  api.delete_forecasting_session_endpoint
----------------------------------------------------------------------------------------
Alerts (5)     GET          /api/alerts                            api.list_alerts
Alerts         GET          /api/alerts/unread-count               api.get_unread_alerts_count
Alerts         PATCH        /api/alerts/<alert_id>/read            api.mark_alert_as_read
Alerts         POST         /api/alerts/mark-all-read              api.mark_all_alerts_as_read
Alerts         DELETE       /api/alerts/<alert_id>                 api.delete_alert_endpoint
========================================================================================
Total API Route Rules: 18 | Total Unique Method-Handlers: 18 | Frontend UI Routes: 6
```

### 15.5 Alert Generation, Severity Heuristics & Lifecycle
Alerts are evaluated in memory via `AlertService`:
- **Detection Burst Heuristics:** Evaluates threat counts and malicious ratios; generates `CRITICAL` alerts for attacks like DDoS and Infiltration, `WARNING` for PortScan and Brute Force, and `INFO` for benign audits.
- **Forecasting Threshold Heuristics:** Generates alerts when $S(X_t) \ge 0.12$. Scores exceeding 0.35 trigger `CRITICAL` alerts, while scores between 0.12 and 0.35 trigger `WARNING` alerts.
- **Lifecycle Management:** Alerts transition from unread (`is_read=0`) to read (`is_read=1`) via `PATCH /api/alerts/<id>/read` or bulk `POST /api/alerts/mark-all-read`.

---

## 16. Results and Performance Evaluation

### 16.1 Detection Model Evaluation
Evaluated on an untouched holdout test partition of **504,194 samples**:

```
========================================================================================
Flow Attack Detection Performance Metrics (Random Forest, 70 Features)
========================================================================================
Metric                        Measured Value   Description / Formula
----------------------------------------------------------------------------------------
Overall Test Accuracy         99.79%           (TP + TN) / (Total Test Samples)
Macro-Averaged Precision      89.88%           Unweighted arithmetic mean of class precisions
Macro-Averaged Recall         90.80%           Unweighted arithmetic mean of class recalls
Macro-Averaged F1-Score       0.8886           2 * (Macro_P * Macro_R) / (Macro_P + Macro_R)
Weighted-Averaged F1-Score    0.9981           F1-score weighted by class prevalence support
========================================================================================
```

#### Class-Wise Performance Highlights
- **High-Prevalence Classes:** `BENIGN` (F1: 0.9989, 419,158 samples), `DDoS` (F1: 0.9998, 25,603 samples), `DoS Hulk` (F1: 0.9972, 34,544 samples), `PortScan` (F1: 0.9974, 18,051 samples).
- **Extremely Rare Classes:** `Heartbleed` (F1: 1.0000, 2 samples), `Infiltration` (F1: 0.8571, 7 samples), `Web Attack - SQL Injection` (F1: 0.6667, 4 samples).

### 16.2 Forecasting Model Evaluation
Evaluated on the independent **Friday test dataset (475 chronological 60-second windows)** representing 211 attack windows and 264 benign windows:

```
========================================================================================
Temporal Attack Forecasting Performance (Friday Test Split, Î¸ = 0.12)
========================================================================================
Metric                        Measured Value   Description
----------------------------------------------------------------------------------------
Test Accuracy                 57.68%           Overall window accuracy at Î¸ = 0.12
Precision                     52.16%           True Positive Attack Windows / All Predicted Attacks
Recall                        57.35%           True Positive Attack Windows / Actual Attack Windows
F1-Score                      0.5463           Harmonic mean of precision and recall
Macro F1-Score                0.5749           Unweighted average across binary classes
Area Under ROC (ROC-AUC)      0.6080           Discrimination across all possible thresholds
Area Under PR Curve (PR-AUC)  0.6461           Precision-recall trade-off across operating points
----------------------------------------------------------------------------------------
Confusion Matrix Counts:
  True Positives (TP):        121              Attack windows correctly forecasted 60s in advance
  False Positives (FP):       111              Benign windows forecasted as attacks (false alarms)
  True Negatives (TN):        153              Benign windows correctly identified as quiet
  False Negatives (FN):       90               Attack windows that occurred without warning
========================================================================================
```

### 16.3 Scientific Candor, Flow Correlation & Generalization Analysis

#### The Critical Limitation: Flow-Level Splitting & Correlated Flow Leakage
In academic intrusion detection research, extremely high classification accuracy (e.g., 99.79%) must be scrutinized for **Correlated Flow Leakage**:
1. **Temporal and Session Correlation:** Network flows generated during automated intrusion campaigns (such as DoS Hulk or automated PortScans) share identical Source IPs, Destination IPs, subnets, and inter-packet intervals within a narrow time window.
2. **Train/Test Bleed in Random Splits:** When a multi-day flow dataset is split randomly using standard `train_test_split`, flows from the exact same attack session end up in both the training set and the test set. The classifier can achieve 99.79% accuracy by memorizing session-specific artifacts and subnet timings rather than learning generalized, invariant attack behavior.
3. **Generalization Reality:** Evaluated on real-world, out-of-distribution enterprise networks with novel attack tool variations, detection accuracy will inevitably degrade.

#### The Cost-Sensitive Trade-Off in Forecasting ($\theta = 0.12$)
At the standard decision threshold of $\theta = 0.50$, the forecasting model achieved only **5.21% recall** on validation dataâ€”missing 94.8% of impending attacks. By lowering the operating threshold to $\theta = 0.12$, the system captures **57.35% of attack windows**, accepting a higher false-alarm rate (111 false positives) in exchange for early warning capability.

---

## 17. Security and Data Integrity

The application enforces strict security controls:
1. **Dynamic Environment-Aware `SECRET_KEY` Handling:**
   [`src/config.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/config.py) utilizes a custom metaclass `ConfigMeta`. In `ProductionConfig`, startup halts immediately with a fatal `ConfigurationError` if `SECRET_KEY` is missing, empty, or set to an insecure development placeholder.
2. **SQL Injection Immunization:**
   All database operations in [`src/database/db.py`](file:///c:/Users/LENOVO/Documents/AI_Network_Attack_Forecasting/src/database/db.py) use parameterized queries (`?`). Query filters (`status`, `severity`, `subsystem`) strictly validate against static allow-lists before query construction.
3. **Cross-Site Scripting (XSS) Sanitization:**
   All dynamic strings derived from user inputs or database rows are sanitized using an `escapeHTML()` utility before innerHTML injection.
4. **Safe Upload Handling:**
   Multipart uploads are strictly capped at 128 MiB (`MAX_CONTENT_LENGTH = 134,217,728` bytes). Filenames are sanitized using `secure_filename()`, and temporary files are deleted in `finally:` blocks.

---

## 18. Testing and Verification

The system was verified using three automated suites:

1. **Python Backend Test Suite:**
   - Command: `python -m unittest discover tests`
   - **Result:** **221 / 221 Passed** (23.31s, 0 failures, 0 errors).
2. **JavaScript Frontend Test Suite:**
   - Command: `node --test tests/*.test.js`
   - **Result:** **131 / 131 Passed** across 39 suites (5.73s, 0 failures).
3. **Frozen Model Hash Verifier:**
   - Command: `python tests/verify_frozen_hashes.py`
   - **Result:** **20 / 20 Verified** (100% byte-identical SHA-256 digests).

---

## 19. Limitations

1. **Pre-Extracted Tabular Flow Input Only:** The system processes pre-extracted statistical network flow summaries (CICIDS2017 format). It **does not perform live promiscuous packet capture, raw PCAP sniffing, or socket-level interception**.
2. **Supervised Classification Scope:** Models are trained on known historical traffic signatures. They **do not guarantee zero-day attack detection or protection against unseen protocols**.
3. **Uncalibrated Model Decision Scores:** Forecasting outputs represent empirical Random Forest tree-vote fractions ($\frac{1}{B}\sum_{b=1}^B I(T_b(x)=1)$) rather than calibrated Bayesian posterior probabilities.
4. **Single-Node Embedded SQLite:** Persistence relies on SQLite Write-Ahead Logging. While resilient for single-node deployments and academic demonstration, it is not designed for distributed multi-region database clustering.
5. **No Direct Firewall Actuation:** The system is an experimental academic prototype designed for human analyst triage. It must **not be connected directly to automated firewall drop rules** without human operator oversight.

---

## 20. Proposed Future Enhancements

The following enhancements represent potential directions for future research and are not implemented in the current prototype:
1. **Live Network Tap & PCAP Ingestion:** Integrating an asynchronous live flow-extraction engine (such as Zeek or Suricata) to continuously convert promiscuous packet streams into 60-second window feature vectors.
2. **Recurrent & Transformer Neural Architectures:** Evaluating Long Short-Term Memory (LSTM) networks or Temporal Convolutional Networks (TCN) to capture higher-order sequential dependencies across temporal windows.
3. **Probability Calibration:** Implementing Platt scaling (logistic regression on tree votes) or isotonic regression to transform tree votes into true calibrated probabilities.
4. **Distributed Persistent Storage:** Migrating the persistence layer from SQLite to PostgreSQL or a time-series database (e.g., TimescaleDB) for multi-node deployments.

---

## 21. Conclusion

This project has demonstrated the design, implementation, and empirical evaluation of an **AI-Based Network Attack Forecasting** platform. By cleanly decoupling retrospective flow detection (70 features, 15 classes, 99.79% accuracy) from prospective temporal lookahead forecasting (29 features, $\theta = 0.12$, 57.35% recall), the platform bridges the critical operational gap between post-incident analysis and early-warning proactive defense.

The system is fully reproducible, architecturally consistent, validated by 352 passing unit/integration tests, and protected by resilient database concurrency and cascade triggers. It stands fully prepared for academic demonstration, defense, and submission.

---

## 22. References

1. **CICIDS2017 Benchmark Dataset:**
   Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP 2018), pages 108-116.
   Official Dataset Portal: Canadian Institute for Cybersecurity (CIC), University of New Brunswick (UNB).
   URL: https://www.unb.ca/cic/datasets/ids-2017.html

2. **CICFlowMeter Network Flow Generator:**
   Lashkari, A. H., Draper-Gil, G., Mamun, M. S. I., & Ghorbani, A. A. (2017). *Characterization of Tor Traffic using Entropy and Bi-directional Flow Features*. Proceedings of the 3rd International Conference on Information Systems Security and Privacy (ICISSP 2017), pages 340-349.
   Official Repository: https://github.com/ahlashkari/CICFlowMeter

3. **Random Forest Classification Algorithm:**
   Breiman, L. (2001). *Random Forests*. Machine Learning, 45(1), 5-32.
   DOI: 10.1023/A:1010933404324

4. **Scikit-Learn Machine Learning Framework:**
   Pedregosa, F., Varoquaux, G., Gramfort, A., Michel, V., Thirion, B., Grisel, O., Blondel, M., Prettenhofer, P., Weiss, R., Dubourg, V., Vanderplas, J., Passos, A., Cournapeau, D., Brucher, M., Perrot, M., & Duchesnay, E. (2011). *Scikit-learn: Machine Learning in Python*. Journal of Machine Learning Research (JMLR), 12, 2825-2830.
   URL: https://scikit-learn.org/

5. **Flask Web Development Framework:**
   Pallets Projects. (2024). *Flask: A Python Microframework (Version 3.1.x)*.
   URL: https://flask.palletsprojects.com/

6. **SQLite Write-Ahead Logging:**
   Hipp, D. R., Kennedy, D., & SQLite Development Team. (2024). *Write-Ahead Logging in SQLite*.
   URL: https://www.sqlite.org/wal.html

---
*End of Final Project Report.*
