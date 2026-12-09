# Diagram 4: Temporal Attack Forecasting Runtime Workflow

**Project:** AI-Based Network Attack Forecasting from Network Traffic Data  
**Document:** `docs/diagrams/04_attack_forecasting_workflow.md`  
**Phase:** 8.4.2 — Academic Architecture and Workflow Diagrams  

---

## 1. Temporal Attack Forecasting Runtime Workflow Diagram

```mermaid
flowchart TD
    %% Operational Scope Notice
    subgraph OperationalScope["OPERATIONAL INVARIANT: BATCH TELEMETRY INGESTION ONLY"]
        ScopeNotice["NOTE: This engine processes pre-extracted statistical network flow records (CSV format).\nIt DOES NOT perform live promiscuous packet capture, raw PCAP sniffing, or socket-level interception."]
    end

    %% Ingestion Layer
    subgraph Ingestion["1. Ingestion Layer"]
        InpCSV["Batch Traffic CSV File Upload\n(Up to 128 MiB via POST /api/forecast/upload)\nRequires 13 Base Telemetry Columns"]
        InpDirect["Pre-Engineered 29-Feature Payload\n(JSON Array via POST /api/forecast)"]
    end

    OperationalScope --- Ingestion

    %% Temporal Aggregation Engine
    subgraph Aggregator["2. Temporal Aggregation Engine (ForecastingAggregator)"]
        ParseTS["Timestamp Parsing & Chronological Sorting\nConvert timestamps to ISO-8601 datetimes;\nsort flow stream strictly chronologically"]
        
        Bucket60s["60-Second Epoch Window Partitioning\nGroup continuous flow records into discrete\nnon-overlapping 60s chronological intervals: [t, t + 60s)"]
        
        ExtractBase["Compute 14 Base Window Statistics for Current Window (W_t):\nflow_count, total_fwd/bwd_bytes, total_fwd/bwd_packets,\nmean/max_flow_duration, mean_packet_rate, syn/rst/psh_flag_counts,\nunique_dest_ports, unique_src_ips, unique_dest_ips"]
        
        ConsecCheck{"Consecutive Window Check:\nAre there at least 3 continuous 60s windows\nwithout temporal gaps > 60s?"}
        
        GapDetected["Temporal Gap or Insufficient Windows (< 3):\nReset lag buffer; mark sample as invalid;\ncannot construct lag-1/lag-2 features"]
        
        BuildLags["Construct Autoregressive Lags & First-Order Velocity Deltas:\n- Extract 8 Lag-1 metrics from W_(t-1)\n- Extract 4 Lag-2 metrics from W_(t-2)\n- Calculate 3 First-Order Velocity Deltas: Δ_1 = W_t - W_(t-1)\n  (flow_count_delta_1, packet_rate_delta_1, unique_ports_delta_1)"]
        
        Compile29["Compile Final 29-Feature Sequential Representation\nOrder strictly matches expected_features"]
    end

    InpCSV --> ParseTS --> Bucket60s --> ExtractBase --> ConsecCheck
    ConsecCheck -->|Temporal Gap > 60s| GapDetected
    ConsecCheck -->|Valid 3+ Windows| BuildLags --> Compile29
    InpDirect --> Compile29

    %% Machine Learning Inference
    subgraph InferenceEngine["3. Balanced Random Forest Model Inference"]
        LoadModel["ForecastingService Singleton\nModels: models/forecasting_rf_model.pkl\n(Balanced Random Forest, 100 Trees)"]
        
        ComputeScore["Compute Ensemble Decision Score (Tree-Vote Fraction):\nS(X_t) = (1/100) * Σ I(Tree_b(X_t) = 1) ∈ [0.0, 1.0]\n(Proportion of trees voting for impending attack)"]
        
        DecisionThresh{"Evaluate Cost-Sensitive Boundary:\nIs S(X_t) >= 0.12?"}
        
        ForecastAttack["Emit Positive Lookahead Forecast:\nAttack Forecast = TRUE (Y_(t+1) = 1)\nImpending threat predicted in window W_(t+1) [t+60s, t+120s)"]
        
        ForecastNormal["Emit Negative Lookahead Forecast:\nNormal Traffic = FALSE (Y_(t+1) = 0)\nBaseline traffic conditions predicted in window W_(t+1)"]
    end

    Compile29 --> LoadModel --> ComputeScore --> DecisionThresh
    DecisionThresh -->|Yes: S(X_t) >= 0.12| ForecastAttack
    DecisionThresh -->|No: S(X_t) < 0.12| ForecastNormal

    %% Alert Consolidation & Anti-Flooding
    subgraph AlertConsolidation["4. Sustained Episode Alert Consolidation (AlertService)"]
        CheckConsec{"Are positive forecast windows\nchronologically adjacent in time?"}
        
        SingleWarn["Single Isolated Positive Window:\nEmit WARNING Alert (FORECAST_SINGLE_WINDOW)\nAlert ID: alt_fc_*\nSeverity: WARNING"]
        
        SustainedCrit["Sustained Continuous Positive Windows (>= 2 Windows):\nConsolidate into ONE CRITICAL Alert (FORECAST_SUSTAINED_EPISODE)\nAnti-flooding design: groups burst windows into single episode\nSeverity: CRITICAL"]
        
        Suppressed["Sub-Threshold Windows (S(X_t) < 0.12):\nSuppressed by default to prevent alert fatigue"]
    end

    ForecastAttack --> CheckConsec
    ForecastNormal --> Suppressed
    CheckConsec -->|Single Window| SingleWarn
    CheckConsec -->|2+ Adjacent Windows| SustainedCrit

    %% Database Persistence
    subgraph Persistence["5. SQLite Audit Persistence (db.py)"]
        CheckOptIn{"Is save_history == true?"}
        
        MasterHist["Insert into forecasting_history:\n(session_id, filename, input_flows, windows_aggregated,\n attack_windows, attack_window_rate, latest_decision_score,\n applied_threshold=0.12, analysis_status='COMPLETED')"]
        
        ChildWindows["Insert into forecasting_window_records:\n(session_id, window_index, window_timestamp,\n model_decision_score, attack_forecast)\nForeign Key ON DELETE CASCADE"]
        
        StoreAlerts["Insert into system_alerts:\n(alert_id, session_id, source='FORECASTING', severity, title, is_read=0)"]
    end

    SingleWarn & SustainedCrit --> CheckOptIn
    Suppressed --> CheckOptIn
    CheckOptIn -->|Yes| MasterHist --> ChildWindows & StoreAlerts

    %% Client Presentation
    subgraph ClientUI["6. Presentation Tier (predict.html)"]
        JSONOut["Emit HTTP 200 JSON Response:\n{ status: 'success', count: N, applied_threshold: 0.12,\n  predictions: [...], alerts_generated: M }"]
        
        UIRender["Update Frontend Views:\n- Chart.js 60-Second Timeline Visualization\n- Impending Threat Countdown & Horizon Badges\n- Tree-Vote Decision Score Distribution Gauges\n- Real-Time Alert Notification Toasts"]
    end

    CheckOptIn -->|No: Skip DB| JSONOut
    ChildWindows & StoreAlerts --> JSONOut
    JSONOut --> UIRender
```

---

## 2. Step-by-Step Runtime Walkthrough

### Step 1: Batch File Ingestion & Architecture Boundary
- An analyst uploads a network telemetry CSV file through the web interface (`/predict`) or submits a pre-engineered JSON vector to `POST /api/forecast`.
- **Architectural Distinction:** The system processes batch flow records extracted by tools such as CICFlowMeter or Zeek. It does not sniff raw packets in real time from network cards.

### Step 2: 60-Second Temporal Aggregation
- The `ForecastingAggregator` parses timestamps from the CSV into standard ISO datetime formats and sorts all rows chronologically.
- Flows are partitioned into discrete, non-overlapping **60-second time windows** ($W_t$).
- For each window, 14 summary statistics are calculated (e.g., total byte volume, packet velocity, TCP flag sums, and distinct IP/port counts).

### Step 3: Strict Consecutive Window Validation
- The aggregator enforces the **consecutive window requirement**:
  - The model requires current window metrics ($W_t$), lag-1 metrics ($W_{t-1}$ from 60 seconds prior), and lag-2 metrics ($W_{t-2}$ from 120 seconds prior).
  - Therefore, **at least three continuous 60-second windows without temporal gaps are required** to form the first valid 29-feature forecasting vector.
  - If a gap of more than 60 seconds occurs between flows, the temporal buffer resets to prevent computing corrupted lag values.

### Step 4: Machine Learning Inference & Decision Threshold
- The 29-feature vector is evaluated by the frozen `forecasting_rf_model.pkl` (Balanced Random Forest with 100 decision trees).
- The model outputs an uncalibrated tree-vote fraction:
  $$S(X_t) = \frac{1}{100} \sum_{b=1}^{100} I(T_b(X_t) = 1)$$
- The system evaluates the score against the frozen decision threshold $\theta = 0.12$:
  - If $S(X_t) \ge 0.12$: The system forecasts that an **attack will occur in the impending window $W_{t+1}$** ($t+60\text{s}$ to $t+120\text{s}$).
  - If $S(X_t) < 0.12$: The system forecasts **normal background traffic**.

### Step 5: Sustained Episode Alert Consolidation (Anti-Flooding)
- In high-volume attack campaigns, multiple consecutive 60-second windows trigger positive forecasts. Generating a separate alert for every single minute would flood the security analyst with repetitive notifications.
- The `AlertService` groups consecutive positive windows into a **single consolidated episode**:
  - **Isolated Window:** Triggers one `WARNING` alert (`FORECAST_SINGLE_WINDOW`).
  - **Sustained Sequence ($\ge 2$ adjacent windows):** Consolidated into one `CRITICAL` alert (`FORECAST_SUSTAINED_EPISODE`), recording the full duration and peak tree-vote score.
  - **Normal Windows ($S(X_t) < 0.12$):** Suppressed by default.

### Step 6: History Persistence & Dashboard Visualization
- When `save_history=true` is supplied, the entire forecasting run is persisted to SQLite:
  - Parent session details go to `forecasting_history`.
  - Individual window scores and binary forecasts go to `forecasting_window_records` (`ON DELETE CASCADE`).
  - Consolidated alerts go to `system_alerts`.
- The web frontend renders a 60-second timeline chart using Chart.js, highlighting forecasted attack windows in bright red ahead of time.

---

## 3. Engineering Viva Preparation: Key Concepts

1. **Why is the decision threshold set to 0.12 instead of 0.50?**  
   *Answer:* In real network traffic, cyberattacks represent rare events compared to the massive volume of normal background traffic (severe class imbalance). At the default threshold of $\theta = 0.50$, the model produced only 17.06% recall on test data. Through threshold selection on validation data operating on uncalibrated tree votes, setting the decision threshold to $\theta = 0.12$ captures **57.35% of attack windows** on Friday test traffic, providing an actionable early-warning window.
2. **What does $W_{t+1}$ mean?**  
   *Answer:* $W_t$ represents the current 60-second window of traffic (from minute 0 to minute 1). $W_{t+1}$ represents the **next chronological 60-second window** (from minute 1 to minute 2). The model uses information from $W_t$, $W_{t-1}$, and $W_{t-2}$ to predict what will happen in $W_{t+1}$ before that minute even begins.
3. **What is an "Uncalibrated Decision Score"?**  
   *Answer:* In Random Forest, the score $S(X_t) = 0.25$ means 25 out of 100 trees voted for an attack. It does not mean there is a 25.0% mathematical probability of an attack in Bayesian terms. Acknowledging this ensures the project does not make false statistical claims.
