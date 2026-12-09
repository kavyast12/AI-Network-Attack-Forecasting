# Diagram 2: Data Preprocessing and Model Training Pipelines

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Document:** `docs/diagrams/02_data_preprocessing_and_training.md`  
**Phase:** 8.4.2 — Academic Architecture and Workflow Diagrams  

---

## 1. Data Preprocessing and Model Training Diagram

```mermaid
flowchart TD
    %% Dataset Source
    subgraph RawData["1. Benchmark Raw Dataset (CICIDS2017)"]
        D_Raw["CICIDS2017 Captured Network Flows\n(5 Days: Monday–Friday, ~2.83 Million Flows, 83 Raw Features)\nCaptured via CICFlowMeter at UNB"]
    end

    %% Ingestion and Initial Sanitization
    subgraph DataCleaning["2. Common Ingestion & Sanitization Stage"]
        C_Strip["Header Sanitization: Regex stripping of leading/trailing whitespace\n(e.g., ' Destination Port' -> 'Destination Port')"]
        C_Inf["Infinite Value Remediation: Convert +inf, -inf to IEEE 754 NaN\n(Caused by zero-duration flow rates)"]
        C_Label["Target Label Harmonization: Strip labels, map 15 classes\n(BENIGN + 14 specific attack signatures)"]
    end

    D_Raw --> C_Strip --> C_Inf --> C_Label

    %% Decoupled Branching Point
    C_Label ==> BranchA["PIPELINE A: FLOW ATTACK DETECTION\n(Retrospective Flow Classification)"]
    C_Label ==> BranchB["PIPELINE B: TEMPORAL ATTACK FORECASTING\n(Prospective Lookahead Forecasting)"]

    %% Pipeline A: Detection
    subgraph DetPipeline["3. Detection Preprocessing & Training Pipeline"]
        A_Select["Feature Selection (70 Statistical Features)\nExclude raw IP addresses, Timestamps, and Flow IDs\nto avoid memorizing specific lab topologies"]
        A_Enc["Label Encoding (LabelEncoder)\nMap 15 strings to integers 0..14\n(Save: models/detection_label_encoder.pkl)"]
        
        A_Split["Stratified Flow-Level Partitioning\n80% Training Split | 20% Holdout Test Split\n(Test Set Size: 504,194 Flow Records)"]
        
        A_Imp["Median Imputation (SimpleImputer)\nFit strictly on 80% training set\n(Save: models/detection_imputer.pkl)"]
        
        A_Bench["Offline Model Benchmarking\nRandom Forest vs. XGBoost vs. Logistic Regression\n(Random Forest selected for stability & zero C++ deps)"]
        
        A_Train["Model Fitting (RandomForestClassifier)\n100 Trees, max_depth=25, class_weight='balanced'\n(Save: models/detection_rf_model.pkl)"]
        
        A_Eval["Final Evaluation on Holdout Test Split\nAccuracy: 99.79% | Macro-F1: 0.8886 | Weighted-F1: 0.9981\n(Save: reports/detection_evaluation_report.json)"]
    end

    BranchA --> A_Select --> A_Enc --> A_Split --> A_Imp --> A_Bench --> A_Train --> A_Eval

    %% Pipeline B: Forecasting
    subgraph ForePipeline["4. Forecasting Preprocessing & Training Pipeline"]
        B_Extract["Extract 13 Base Telemetry Columns\nTimestamp, Src/Dst IP, Src/Dst Port, Protocol, Duration,\nFwd/Bwd Packets, Fwd/Bwd Bytes, SYN/RST/PSH Flags"]
        
        B_Agg["Temporal Aggregation Engine\nGroup continuous flows into discrete 60s chronological windows (W_t)"]
        
        B_FeatEng["Autoregressive Feature Engineering (29 Features)\n- Current Window W_t (14 features)\n- Lag-1 Window W_(t-1) (8 features)\n- Lag-2 Window W_(t-2) (4 features)\n- First-Order Deltas Δ_1 = W_t - W_(t-1) (3 features)"]
        
        B_Split["Strict Chronological Partitioning (No Shuffling)\n- Train Split: Monday–Wednesday (1,466 Windows)\n- Validation Split: Thursday (480 Windows)\n- Test Split: Friday (475 Windows)"]
        
        B_Train["Model Fitting (BalancedRandomForestClassifier)\n100 Decision Trees with internal downsampling"]
        
        B_Thresh["Decision Threshold Selection on Validation Data (Thursday)\nEvaluate grid θ ∈ [0.05, 0.50] on uncalibrated tree votes\nDefault θ=0.50 gave 17.06% Recall\nSelected θ=0.12 gave 57.35% Recall on Friday Test"]
        
        B_Eval["Final Evaluation on Untouched Friday Test Split\nAccuracy: 57.68% | Recall: 57.35% | Precision: 52.16% | F1: 0.5463\n(Save: reports/forecasting_evaluation_report.json)"]
    end

    BranchB --> B_Extract --> B_Agg --> B_FeatEng --> B_Split --> B_Train --> B_Thresh --> B_Eval

    %% Frozen Artifacts
    subgraph Artifacts["5. Production Frozen Model Artifacts (models/)"]
        F1["detection_rf_model.pkl (75.3 MB)"]
        F2["detection_imputer.pkl"]
        F3["detection_label_encoder.pkl"]
        F4["forecasting_rf_model.pkl (1.2 MB)"]
        F5["forecasting_imputer.pkl"]
        F6["forecasting_scaler.pkl"]
        F7["model_metadata.json (Provenances & Hashes)"]
    end

    A_Train -.-> F1
    A_Imp -.-> F2
    A_Enc -.-> F3
    B_Train -.-> F4
    B_FeatEng -.-> F5 & F6
    A_Eval & B_Eval -.-> F7
```

---

## 2. Detailed Technical Walkthrough

### 2.1 The Common Ingestion and Sanitization Stage
Both subsystems originate from the canonical **CICIDS2017** benchmark dataset. Raw data files extracted by CICFlowMeter suffer from two common formatting issues:
1. **Header Whitespace Inconsistencies:** Many column headers contain irregular leading spaces (e.g., `' Destination Port'`, `' Flow Duration'`). An automated regular expression strips these whitespace variations into standard identifiers.
2. **Division-by-Zero Infinities:** Packets that complete with zero recorded flow duration produce $\pm\infty$ in rate calculations ($\text{Bytes/s} = \frac{\text{Bytes}}{\text{Duration}}$). These are systematically converted to standard IEEE 754 `NaN` values to allow robust imputation.

---

### 2.2 Pipeline A: Flow Attack Detection (Stratified Flow-Level Split)

- **Feature Engineering:** 70 statistical flow metrics are retained. High-cardinality metadata such as `Source IP`, `Timestamp`, and `Flow ID` are deliberately discarded. If raw IP addresses were included, the machine learning algorithm would simply memorize which specific IP addresses belonged to the attackers in the 2017 testbed rather than learning generic behavioral flow patterns.
- **Data Partitioning (Stratified Split):** An 80/20 train/test split is applied across the flow records. The split is **stratified**, meaning the relative proportion of each of the 15 classes is preserved equally in both training and testing partitions.
- **Missing Value Imputation:** A `SimpleImputer(strategy='median')` is fitted exclusively on the 80% training split. Fitting the imputer on the test split is strictly forbidden to prevent data leakage.
- **Model Selection & Architecture:** `RandomForestClassifier` with 100 de-correlated trees, maximum tree depth of 25, and `class_weight='balanced'`. Random Forest was chosen over XGBoost because it delivered equivalent classification accuracy while offering superior runtime stability and eliminating external native C++ library dependencies.
- **Evaluation Performance:** Achieves **99.79% accuracy** and **0.8886 macro-averaged F1-score** across 504,194 holdout test records.

---

### 2.3 Pipeline B: Temporal Attack Forecasting (Strict Chronological Split)

- **Input Extraction:** Pulls 13 raw flow columns required for temporal reconstruction (`Timestamp`, IP addresses, ports, protocol, packet counts, byte counts, and TCP control flags).
- **Temporal Aggregation (60-Second Epoch Windows):** Network flows are grouped into non-overlapping chronological buckets of 60 seconds ($W_t$).
- **29-Feature Sequential Representation:**
  - **14 Current Window Features ($W_t$):** Flow volume, byte rates, packet rates, SYN/RST/PSH flag sums, and distinct IP/port cardinalities.
  - **8 Lag-1 Features ($W_{t-1}$):** Traffic metrics observed 60 seconds prior.
  - **4 Lag-2 Features ($W_{t-2}$):** Traffic metrics observed 120 seconds prior.
  - **3 Velocity Deltas ($\Delta_1 = W_t - W_{t-1}$):** First-order differences measuring sudden surges in traffic volume, packet velocity, and target port scanning.
- **Strict Chronological Splitting (CRITICAL INVARIANT):**
  - Standard random shuffling cannot be used for time series forecasting. Shuffling would allow future traffic windows to leak into the training phase (temporal data leakage).
  - **Monday–Wednesday (1,466 samples):** Used exclusively for training.
  - **Thursday (480 samples):** Used as an independent validation set to tune the decision threshold.
  - **Friday (475 samples):** Used as the final, untouched holdout test set.
- **Threshold Selection on Validation Data ($\theta = 0.12$):**
  - Because attacks are rare compared to normal traffic, the default decision boundary of $\theta = 0.50$ produced only 17.06% recall on the test data.
  - Through threshold selection on Thursday validation data, the operating decision threshold on uncalibrated tree votes was set to $\theta = 0.12$, boosting attack recall to **57.35%** on Friday test data (capturing 121 out of 211 attack windows). The tree-vote scores are raw ensemble vote fractions and have not been calibrated as probabilities.

---

## 3. Engineering Viva Preparation: Key Differences to Explain

| Dimension | Pipeline A: Attack Detection | Pipeline B: Attack Forecasting |
|:---|:---|:---|
| **Core Question** | *"Did this completed flow contain an attack?"* | *"Will an attack occur in the next 60 seconds?"* |
| **Temporal Horizon** | Retrospective (Post-Incident) | Prospective (1-Minute Forward Lookahead) |
| **Input Unit** | Single flow summary vector ($X \in \mathbb{R}^{70}$) | 60-second aggregated time window ($X \in \mathbb{R}^{29}$) |
| **Data Partitioning** | Stratified Random Flow Split (80/20) | Strict Chronological Split (Mon–Wed / Thu / Fri) |
| **Target Variable** | Multi-class categorical (15 Classes) | Binary indicator ($Y_{t+1} \in \{0, 1\}$) |
| **Operating Threshold** | Argmax over 15 classes ($\max_c P(c)$, uncalibrated tree votes) | Threshold selection on validation data ($\theta = 0.12$, uncalibrated tree votes) |
| **Primary Metric** | Macro-F1 (0.8886) & Accuracy (99.79%) | Attack Window Recall (57.35%) & F1 (0.5463) |

### Important Viva Concept: Correlated Flow Leakage & Generalization
*Question:* "Why does Flow Detection achieve 99.79% accuracy, while Forecasting achieves 57.68% accuracy?"  
*Answer:* In Flow Detection, random flow-level splitting creates a risk of correlated-flow leakage, which may produce optimistic estimates of generalization to unseen network traffic. When automated attack scripts (like DoS Hulk or PortScans) generate numerous flows within a short temporal window, flows from the same attack session can appear in both training and test partitions. In contrast, Forecasting strictly separates the days (Mon–Wed train, Thursday validate, Friday test), preventing future data leakage and evaluating prospective generalization across independent days.
