/**
 * AI-Based Network Attack Forecasting - Client Forecasting Controller (Phase 7.3.2)
 *
 * Provides client-side orchestration for:
 * 1. Mode navigation: Batch CSV Upload vs Single Window Vector Testbed.
 * 2. Pre-flight file validation (file type, 64 MiB limit check).
 * 3. Server-side temporal batch forecasting via POST /api/forecast/upload.
 * 4. Interactive 29-feature demonstration vector forecasting via POST /api/forecast.
 * 5. Chronological threat forecast timeline visualization (Chart.js).
 * 6. Granular paginated results table with search and status filtering.
 * 7. Enriched RFC 4180 CSV export with window ranges and tree-vote scores.
 *
 * Operational Safeguards:
 * - Operates strictly under frozen decision threshold theta = 0.12.
 * - Explicitly labels model score as "Model Decision Score (Tree Votes)".
 * - Target horizon is strictly documented as the next 60s window (W_t+1).
 */

(function () {
    "use strict";

    // =========================================================================
    // Core Engine Constants
    // =========================================================================

    const FROZEN_THRESHOLD = 0.12;
    const MAX_FILE_SIZE_BYTES = 128 * 1024 * 1024; // 128 MiB (134,217,728 bytes) max upload limit

    const MANDATORY_13_COLUMNS = [
        "Timestamp",
        "Flow Duration",
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "Flow Packets/s",
        "SYN Flag Count",
        "RST Flag Count",
        "PSH Flag Count",
        "Destination Port",
        "Source IP",
        "Destination IP"
    ];

    const EXPECTED_29_FEATURES = [
        "flow_count",
        "total_fwd_bytes",
        "total_bwd_bytes",
        "total_fwd_packets",
        "total_bwd_packets",
        "mean_flow_duration",
        "max_flow_duration",
        "mean_packet_rate",
        "syn_flag_count",
        "rst_flag_count",
        "psh_flag_count",
        "unique_dest_ports",
        "unique_src_ips",
        "unique_dest_ips",
        "flow_count_lag1",
        "total_fwd_bytes_lag1",
        "total_bwd_bytes_lag1",
        "mean_packet_rate_lag1",
        "syn_flag_count_lag1",
        "rst_flag_count_lag1",
        "unique_dest_ports_lag1",
        "unique_src_ips_lag1",
        "flow_count_lag2",
        "mean_packet_rate_lag2",
        "syn_flag_count_lag2",
        "unique_dest_ports_lag2",
        "flow_count_delta_1",
        "packet_rate_delta_1",
        "unique_ports_delta_1"
    ];

    // Demonstration Presets for Mode 2 (Interactive Testbed)
    const DEMO_PRESETS = {
        nominal_baseline: {
            name: "Nominal Baseline Traffic",
            features: {
                flow_count: 45,
                total_fwd_bytes: 18500,
                total_bwd_bytes: 42000,
                total_fwd_packets: 210,
                total_bwd_packets: 260,
                mean_flow_duration: 1520000,
                max_flow_duration: 42000000,
                mean_packet_rate: 12.5,
                syn_flag_count: 2,
                rst_flag_count: 0,
                psh_flag_count: 42,
                unique_dest_ports: 5,
                unique_src_ips: 12,
                unique_dest_ips: 8,
                flow_count_lag1: 42,
                total_fwd_bytes_lag1: 17800,
                total_bwd_bytes_lag1: 41000,
                mean_packet_rate_lag1: 11.8,
                syn_flag_count_lag1: 1,
                rst_flag_count_lag1: 0,
                unique_dest_ports_lag1: 4,
                unique_src_ips_lag1: 11,
                flow_count_lag2: 40,
                mean_packet_rate_lag2: 11.2,
                syn_flag_count_lag2: 1,
                unique_dest_ports_lag2: 5,
                flow_count_delta_1: 3,
                packet_rate_delta_1: 0.7,
                unique_ports_delta_1: 1
            }
        },
        pre_ddos_surge: {
            name: "Pre-DDoS Volumetric Surge",
            features: {
                flow_count: 1850,
                total_fwd_bytes: 12500000,
                total_bwd_bytes: 850000,
                total_fwd_packets: 45000,
                total_bwd_packets: 3200,
                mean_flow_duration: 450000,
                max_flow_duration: 12000000,
                mean_packet_rate: 850.0,
                syn_flag_count: 350,
                rst_flag_count: 120,
                psh_flag_count: 180,
                unique_dest_ports: 14,
                unique_src_ips: 650,
                unique_dest_ips: 3,
                flow_count_lag1: 920,
                total_fwd_bytes_lag1: 6200000,
                total_bwd_bytes_lag1: 420000,
                mean_packet_rate_lag1: 410.0,
                syn_flag_count_lag1: 160,
                rst_flag_count_lag1: 50,
                unique_dest_ports_lag1: 12,
                unique_src_ips_lag1: 320,
                flow_count_lag2: 210,
                mean_packet_rate_lag2: 95.0,
                syn_flag_count_lag2: 25,
                unique_dest_ports_lag2: 8,
                flow_count_delta_1: 930,
                packet_rate_delta_1: 440.0,
                unique_ports_delta_1: 2
            }
        },
        portscan_reconnaissance: {
            name: "Portscan Reconnaissance Burst",
            features: {
                flow_count: 820,
                total_fwd_bytes: 45000,
                total_bwd_bytes: 8200,
                total_fwd_packets: 950,
                total_bwd_packets: 120,
                mean_flow_duration: 85000,
                max_flow_duration: 500000,
                mean_packet_rate: 120.0,
                syn_flag_count: 480,
                rst_flag_count: 210,
                psh_flag_count: 10,
                unique_dest_ports: 320,
                unique_src_ips: 4,
                unique_dest_ips: 1,
                flow_count_lag1: 410,
                total_fwd_bytes_lag1: 22000,
                total_bwd_bytes_lag1: 4100,
                mean_packet_rate_lag1: 65.0,
                syn_flag_count_lag1: 240,
                rst_flag_count_lag1: 95,
                unique_dest_ports_lag1: 160,
                unique_src_ips_lag1: 3,
                flow_count_lag2: 85,
                mean_packet_rate_lag2: 18.0,
                syn_flag_count_lag2: 45,
                unique_dest_ports_lag2: 40,
                flow_count_delta_1: 410,
                packet_rate_delta_1: 55.0,
                unique_ports_delta_1: 160
            }
        },
        syn_flood_buildup: {
            name: "SYN Flood Buildup",
            features: {
                flow_count: 1200,
                total_fwd_bytes: 180000,
                total_bwd_bytes: 12000,
                total_fwd_packets: 2800,
                total_bwd_packets: 140,
                mean_flow_duration: 210000,
                max_flow_duration: 2500000,
                mean_packet_rate: 310.0,
                syn_flag_count: 890,
                rst_flag_count: 45,
                psh_flag_count: 20,
                unique_dest_ports: 2,
                unique_src_ips: 450,
                unique_dest_ips: 1,
                flow_count_lag1: 580,
                total_fwd_bytes_lag1: 85000,
                total_bwd_bytes_lag1: 6000,
                mean_packet_rate_lag1: 150.0,
                syn_flag_count_lag1: 420,
                rst_flag_count_lag1: 20,
                unique_dest_ports_lag1: 2,
                unique_src_ips_lag1: 220,
                flow_count_lag2: 110,
                mean_packet_rate_lag2: 35.0,
                syn_flag_count_lag2: 75,
                unique_dest_ports_lag2: 2,
                flow_count_delta_1: 620,
                packet_rate_delta_1: 160.0,
                unique_ports_delta_1: 0
            }
        }
    };

    // =========================================================================
    // Pure Helper Functions (Tested via Node.js test runner)
    // =========================================================================

    /**
     * Pre-flight file validation for Netflow CSV uploads.
     * @param {File|Object} file
     * @returns {{ valid: boolean, error?: string }}
     */
    function validateCSVFile(file) {
        if (!file) {
            return { valid: false, error: "No file selected for temporal forecasting." };
        }
        const name = file.name || "";
        if (!name.toLowerCase().endsWith(".csv")) {
            return {
                valid: false,
                error: `Invalid file format: "${name}". Only .csv files are supported.`
            };
        }
        if (typeof file.size === "number" && file.size > MAX_FILE_SIZE_BYTES) {
            const sizeMiB = (file.size / (1024 * 1024)).toFixed(2);
            return {
                valid: false,
                error: `File size exceeds the 128 MiB limit (${sizeMiB} MiB). Please upload a smaller traffic capture.`
            };
        }
        return { valid: true };
    }

    /**
     * Formats timestamp into chronological input window (W_t) and target window (W_t+1).
     * @param {string|Date} timestampStr
     * @returns {Object}
     */
    function formatWindowRange(timestampStr) {
        if (!timestampStr) {
            return {
                inputStart: "--:--:--",
                inputEnd: "--:--:--",
                targetStart: "--:--:--",
                targetEnd: "--:--:--",
                inputTimeOnly: "--:--:--",
                targetTimeOnly: "--:--:--",
                inputRangeStr: "--:--:-- - --:--:--",
                targetRangeStr: "--:--:-- - --:--:--"
            };
        }

        let d = new Date(timestampStr);
        if (isNaN(d.getTime()) && typeof timestampStr === "string") {
            // Replace space with T for ISO compatibility
            d = new Date(timestampStr.replace(" ", "T"));
        }

        if (isNaN(d.getTime())) {
            const strVal = String(timestampStr);
            return {
                inputStart: strVal,
                inputEnd: "+60s",
                targetStart: "+60s",
                targetEnd: "+120s",
                inputTimeOnly: strVal,
                targetTimeOnly: "+60s to +120s",
                inputRangeStr: `${strVal} (+60s window)`,
                targetRangeStr: `${strVal} (+60s to +120s lookahead)`
            };
        }

        const pad = (n) => String(n).padStart(2, "0");
        const fmtTime = (dateObj) => `${pad(dateObj.getHours())}:${pad(dateObj.getMinutes())}:${pad(dateObj.getSeconds())}`;
        const fmtFull = (dateObj) =>
            `${dateObj.getFullYear()}-${pad(dateObj.getMonth() + 1)}-${pad(dateObj.getDate())} ${fmtTime(dateObj)}`;

        const tInputStart = new Date(d.getTime());
        const tInputEnd = new Date(d.getTime() + 60 * 1000);
        const tTargetStart = new Date(d.getTime() + 60 * 1000);
        const tTargetEnd = new Date(d.getTime() + 120 * 1000);

        return {
            inputStart: fmtFull(tInputStart),
            inputEnd: fmtFull(tInputEnd),
            targetStart: fmtFull(tTargetStart),
            targetEnd: fmtFull(tTargetEnd),
            inputTimeOnly: `${fmtTime(tInputStart)} - ${fmtTime(tInputEnd)}`,
            targetTimeOnly: `${fmtTime(tTargetStart)} - ${fmtTime(tTargetEnd)}`,
            inputRangeStr: `${fmtFull(tInputStart)} → ${fmtTime(tInputEnd)}`,
            targetRangeStr: `${fmtFull(tTargetStart)} → ${fmtTime(tTargetEnd)}`
        };
    }

    /**
     * Evaluates a model decision score against the operating decision threshold.
     * @param {number} score
     * @param {number} [threshold=0.12]
     * @returns {Object}
     */
    function evaluateDecision(score, threshold = FROZEN_THRESHOLD) {
        const numScore = typeof score === "number" && !isNaN(score) ? score : 0.0;
        const isAttack = numScore >= threshold;
        return {
            isAttack: isAttack,
            label: isAttack ? "ATTACK FORECAST" : "NORMAL TRAFFIC",
            scoreLabel: "Model Decision Score (Tree Votes)",
            statusClass: isAttack ? "badge-attack" : "badge-benign",
            threatText: isAttack ? "ATTACK FORECAST" : "NORMAL TRAFFIC",
            scorePct: (numScore * 100).toFixed(2) + "%",
            rawScore: numScore,
            appliedThreshold: threshold
        };
    }

    /**
     * Computes summary metrics from backend diagnostics and window predictions.
     * @param {Object} diagnostics
     * @param {Array} predictions
     * @param {number} [threshold=0.12]
     * @returns {Object}
     */
    function calculateForecastingKPIs(diagnostics, predictions, threshold = FROZEN_THRESHOLD) {
        const diag = diagnostics || {};
        const preds = Array.isArray(predictions) ? predictions : [];

        const totalFlows =
            typeof diag.raw_rows === "number"
                ? diag.raw_rows
                : typeof diag.valid_rows === "number"
                ? diag.valid_rows
                : 0;

        const windowsAggregated =
            typeof diag.windows_aggregated === "number" ? diag.windows_aggregated : 0;

        const validSamples =
            typeof diag.valid_samples === "number" ? diag.valid_samples : preds.length;

        let attackWindows = 0;
        let maxScore = 0.0;

        preds.forEach((p) => {
            const prob = typeof p.attack_probability === "number" ? p.attack_probability : 0.0;
            if (prob > maxScore) {
                maxScore = prob;
            }
            if (p.attack_forecast === true || p.attack_forecast === 1 || prob >= threshold) {
                attackWindows++;
            }
        });

        const attackPct = preds.length > 0 ? (attackWindows / preds.length) * 100 : 0.0;

        return {
            totalFlows,
            windowsAggregated,
            validSamples,
            attackWindows,
            attackPct: Number(attackPct.toFixed(1)),
            maxScore: Number(maxScore.toFixed(4)),
            maxScorePct: (maxScore * 100).toFixed(2) + "%",
            appliedThreshold: threshold
        };
    }

    /**
     * Prepares data structures for Chart.js chronological timeline visualization.
     * @param {Array} predictions
     * @param {number} [threshold=0.12]
     * @returns {Object}
     */
    function prepareTimelineChartData(predictions, threshold = FROZEN_THRESHOLD) {
        const preds = Array.isArray(predictions) ? predictions : [];
        const labels = [];
        const dataPoints = [];
        const pointColors = [];
        const thresholdLine = [];

        preds.forEach((p, idx) => {
            let timeLabel = `W#${idx + 1}`;
            if (p.window_timestamp) {
                const range = formatWindowRange(p.window_timestamp);
                timeLabel = range.inputTimeOnly || `W#${idx + 1}`;
            }
            labels.push(timeLabel);

            const prob = typeof p.attack_probability === "number" ? p.attack_probability : 0.0;
            const scorePercent = Number((prob * 100).toFixed(2));
            dataPoints.push(scorePercent);

            if (prob >= threshold) {
                pointColors.push("#ef4444"); // Red for attack forecast
            } else {
                pointColors.push("#06b6d4"); // Electric Cyan for normal traffic
            }

            thresholdLine.push(Number((threshold * 100).toFixed(2)));
        });

        return {
            labels,
            dataPoints,
            pointColors,
            thresholdLine
        };
    }

    /**
     * Generates an RFC 4180 compliant CSV export containing granular window records.
     * @param {Object} diagnostics
     * @param {Array} predictions
     * @param {number} [threshold=0.12]
     * @returns {string}
     */
    function generateEnrichedForecastCSV(diagnostics, predictions, threshold = FROZEN_THRESHOLD) {
        const preds = Array.isArray(predictions) ? predictions : [];
        const headers = [
            "Window_Index",
            "Input_Window_Start",
            "Input_Window_End",
            "Target_Window_Start",
            "Target_Window_End",
            "Model_Decision_Score_Tree_Votes",
            "Operating_Threshold",
            "Attack_Forecast",
            "Predicted_Label",
            "Forecast_Horizon"
        ];

        const escapeCSV = (val) => {
            const s = String(val ?? "");
            if (s.includes(",") || s.includes('"') || s.includes("\n") || s.includes("\r")) {
                return `"${s.replace(/"/g, '""')}"`;
            }
            return s;
        };

        const rows = [headers.join(",")];

        preds.forEach((p, idx) => {
            const range = formatWindowRange(p.window_timestamp);
            const prob = typeof p.attack_probability === "number" ? p.attack_probability : 0.0;
            const isAttack = prob >= threshold || p.attack_forecast === true || p.attack_forecast === 1;

            const row = [
                idx + 1,
                range.inputStart,
                range.inputEnd,
                range.targetStart,
                range.targetEnd,
                (prob * 100).toFixed(2) + "%",
                threshold.toFixed(2),
                isAttack ? "ATTACK" : "NORMAL",
                isAttack ? 1 : 0,
                "Next 60s Window (W_t+1)"
            ];

            rows.push(row.map(escapeCSV).join(","));
        });

        return rows.join("\r\n");
    }

    // =========================================================================
    // DOM Controller & State Management (Browser Environment Only)
    // =========================================================================

    if (typeof window !== "undefined" && typeof document !== "undefined") {
        document.addEventListener("DOMContentLoaded", initForecastingApp);
    }

    function initForecastingApp() {
        // State variables
        let selectedFile = null;
        let lastForecastResponse = null;
        let timelineChartInstance = null;
        let currentFilteredPredictions = [];
        let currentPage = 1;
        let pageSize = 25;

        // Cache DOM elements
        const pageStatus = document.getElementById("fc-page-status");
        const tabBatchMode = document.getElementById("tab-fc-batch-mode");
        const tabSingleMode = document.getElementById("tab-fc-single-mode");
        const panelBatch = document.getElementById("fc-batch-section");
        const panelSingle = document.getElementById("fc-single-section");

        const dropzone = document.getElementById("forecast-dropzone");
        const fileInput = document.getElementById("forecast-file-input");
        const browseBtn = document.getElementById("forecast-browse-btn");
        const fileInfoBar = document.getElementById("forecast-file-info-bar");
        const fileNameEl = document.getElementById("forecast-file-name");
        const fileSizeEl = document.getElementById("forecast-file-size");
        const startUploadBtn = document.getElementById("forecast-start-upload-btn");
        const clearFileBtn = document.getElementById("forecast-clear-file-btn");

        const processingSection = document.getElementById("forecast-processing-section");
        const progressFill = document.getElementById("forecast-progress-fill");
        const progressPct = document.getElementById("forecast-progress-percentage");
        const progressStatus = document.getElementById("forecast-progress-status");

        const errorBanner = document.getElementById("forecast-error-banner");
        const errorTitle = document.getElementById("forecast-error-title");
        const errorMessage = document.getElementById("forecast-error-message");
        const errorDismissBtn = document.getElementById("forecast-error-dismiss-btn");

        const resultsSection = document.getElementById("forecast-results-section");

        // KPI elements
        const kpiFlows = document.getElementById("kpi-fc-flows");
        const kpiWindows = document.getElementById("kpi-fc-windows");
        const kpiSamples = document.getElementById("kpi-fc-samples");
        const kpiAttacks = document.getElementById("kpi-fc-attacks");
        const kpiAttacksPct = document.getElementById("kpi-fc-attacks-pct");
        const kpiMaxScore = document.getElementById("kpi-fc-maxscore");

        // Latest forecast elements
        const latestCard = document.getElementById("latest-forecast-card");
        const latestStatusBadge = document.getElementById("latest-status-badge");
        const latestInputWindow = document.getElementById("latest-input-window");
        const latestTargetWindow = document.getElementById("latest-target-window");
        const latestScoreDisplay = document.getElementById("latest-score-display");
        const latestAssessmentDisplay = document.getElementById("latest-assessment-display");
        const latestAssessmentSub = document.getElementById("latest-assessment-sub");
        const latestMeterFill = document.getElementById("latest-meter-fill");

        // Table elements
        const tableBody = document.getElementById("forecast-table-body");
        const tableSearch = document.getElementById("forecast-table-search");
        const tableFilter = document.getElementById("forecast-table-status-filter");
        const pageSizeSelect = document.getElementById("forecast-page-size");
        const pageInfo = document.getElementById("forecast-page-info");
        const prevBtn = document.getElementById("forecast-prev-btn");
        const nextBtn = document.getElementById("forecast-next-btn");
        const exportCsvBtn = document.getElementById("export-forecast-csv-btn");

        // Single window mode elements
        const singleForm = document.getElementById("single-forecast-form");
        const singleResultCard = document.getElementById("single-forecast-result");
        const singleStatusBadge = document.getElementById("single-status-badge");
        const singleScoreVal = document.getElementById("single-score-val");
        const singleClassificationVal = document.getElementById("single-classification-val");
        const singleResetBtn = document.getElementById("single-fc-reset-btn");
        const presetButtons = document.querySelectorAll(".preset-btn");

        // 1. Health Status Initialization
        checkForecastingHealth();

        // 2. Mode Navigation Switcher
        if (tabBatchMode && tabSingleMode) {
            tabBatchMode.addEventListener("click", () => switchMode("batch"));
            tabSingleMode.addEventListener("click", () => switchMode("single"));
        }

        function switchMode(mode) {
            if (mode === "batch") {
                tabBatchMode.classList.add("active");
                tabSingleMode.classList.remove("active");
                if (panelBatch) panelBatch.classList.add("active");
                if (panelSingle) panelSingle.classList.remove("active");
            } else {
                tabSingleMode.classList.add("active");
                tabBatchMode.classList.remove("active");
                if (panelSingle) panelSingle.classList.add("active");
                if (panelBatch) panelBatch.classList.remove("active");
            }
        }

        // 3. Dropzone & File Selection Handlers
        if (browseBtn && fileInput) {
            browseBtn.addEventListener("click", () => fileInput.click());
        }

        if (fileInput) {
            fileInput.addEventListener("change", (e) => {
                if (e.target.files && e.target.files.length > 0) {
                    handleFileSelection(e.target.files[0]);
                }
            });
        }

        if (dropzone) {
            dropzone.addEventListener("dragover", (e) => {
                e.preventDefault();
                dropzone.classList.add("dragover");
            });

            dropzone.addEventListener("dragleave", () => {
                dropzone.classList.remove("dragover");
            });

            dropzone.addEventListener("drop", (e) => {
                e.preventDefault();
                dropzone.classList.remove("dragover");
                if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
                    handleFileSelection(e.dataTransfer.files[0]);
                }
            });
        }

        function handleFileSelection(file) {
            hideError();
            const validation = validateCSVFile(file);
            if (!validation.valid) {
                showError("File Validation Error", validation.error);
                selectedFile = null;
                if (fileInput) fileInput.value = "";
                if (fileInfoBar) fileInfoBar.classList.add("hidden");
                if (dropzone) dropzone.classList.add("dropzone-error");
                return;
            }

            if (dropzone) dropzone.classList.remove("dropzone-error");
            selectedFile = file;
            if (fileNameEl) fileNameEl.textContent = file.name;
            if (fileSizeEl) fileSizeEl.textContent = formatBytes(file.size);
            if (fileInfoBar) fileInfoBar.classList.remove("hidden");
        }

        if (clearFileBtn) {
            clearFileBtn.addEventListener("click", () => {
                selectedFile = null;
                if (fileInput) fileInput.value = "";
                if (fileInfoBar) fileInfoBar.classList.add("hidden");
                hideError();
            });
        }

        // 4. Batch Upload & Temporal Inference
        if (startUploadBtn) {
            startUploadBtn.addEventListener("click", executeBatchForecasting);
        }

        function executeBatchForecasting() {
            if (!selectedFile) {
                showError("No File Selected", "Please select or drop a valid network traffic CSV file first.");
                return;
            }

            hideError();
            if (resultsSection) resultsSection.classList.add("hidden");
            if (processingSection) processingSection.classList.remove("hidden");
            updateProgress(10, "Uploading netflow capture to temporal aggregation pipeline...");

            const formData = new FormData();
            formData.append("file", selectedFile);

            const xhr = new XMLHttpRequest();
            xhr.open("POST", "/api/forecast/upload", true);

            xhr.upload.onprogress = (e) => {
                if (e.lengthComputable) {
                    const pct = Math.min(50, Math.round((e.loaded / e.total) * 50)); // 0 to 50% for network transfer
                    const loadedMB = (e.loaded / (1024 * 1024)).toFixed(1);
                    const totalMB = (e.total / (1024 * 1024)).toFixed(1);
                    updateProgress(pct, `Uploading CSV data (${loadedMB} / ${totalMB} MB)...`);
                }
            };

            xhr.upload.onload = () => {
                updateProgress(55, "Upload complete. Parsing CSV and flooring timestamps into 60s windows...");
            };

            xhr.onload = () => {
                if (xhr.status === 200) {
                    try {
                        updateProgress(85, "Constructing 29 lag features and evaluating Random Forest model...");
                        const response = JSON.parse(xhr.responseText);
                        setTimeout(() => {
                            updateProgress(100, "Forecasting completed successfully.");
                            setTimeout(() => {
                                if (processingSection) processingSection.classList.add("hidden");
                                renderForecastingResults(response);
                            }, 300);
                        }, 200);
                    } catch (parseErr) {
                        if (processingSection) processingSection.classList.add("hidden");
                        showError("Data Parsing Error", "Received malformed JSON from forecasting server.");
                    }
                } else {
                    if (processingSection) processingSection.classList.add("hidden");
                    let errMsg = "An error occurred during forecasting aggregation.";
                    try {
                        const errObj = JSON.parse(xhr.responseText);
                        errMsg = errObj.message || errMsg;
                    } catch (e) {
                        errMsg = `Server responded with HTTP ${xhr.status}`;
                    }
                    showError("Forecasting Ingestion Failed", errMsg);
                }
            };

            xhr.onerror = () => {
                if (processingSection) processingSection.classList.add("hidden");
                showError("Network Error", "Unable to connect to the backend forecasting API.");
            };

            xhr.send(formData);
        }

        function updateProgress(percent, statusText) {
            if (progressFill) progressFill.style.width = `${percent}%`;
            if (progressPct) progressPct.textContent = `${percent}%`;
            if (progressStatus) progressStatus.textContent = statusText;
        }

        // 5. Render Forecasting Results
        function renderForecastingResults(data) {
            lastForecastResponse = data;
            const diagnostics = data.diagnostics || {};
            const predictions = data.predictions || [];
            const threshold = data.applied_threshold || FROZEN_THRESHOLD;

            // Render KPIs
            const kpis = calculateForecastingKPIs(diagnostics, predictions, threshold);
            if (kpiFlows) kpiFlows.textContent = kpis.totalFlows.toLocaleString();
            if (kpiWindows) kpiWindows.textContent = kpis.windowsAggregated.toLocaleString();
            if (kpiSamples) kpiSamples.textContent = kpis.validSamples.toLocaleString();
            if (kpiAttacks) kpiAttacks.textContent = kpis.attackWindows.toLocaleString();
            if (kpiAttacksPct) kpiAttacksPct.textContent = `${kpis.attackPct}% of evaluated windows`;
            if (kpiMaxScore) kpiMaxScore.textContent = kpis.maxScorePct;

            // Render Latest Chronological Lookahead Highlight Card
            const latest = data.latest_forecast || (predictions.length > 0 ? predictions[predictions.length - 1] : null);
            if (latest && latestCard) {
                const range = formatWindowRange(latest.window_timestamp);
                const prob = typeof latest.attack_probability === "number" ? latest.attack_probability : 0.0;
                const decision = evaluateDecision(prob, threshold);

                if (latestInputWindow) latestInputWindow.textContent = range.inputRangeStr;
                if (latestTargetWindow) latestTargetWindow.textContent = range.targetRangeStr;
                if (latestScoreDisplay) latestScoreDisplay.textContent = decision.scorePct;
                if (latestAssessmentDisplay) {
                    latestAssessmentDisplay.textContent = decision.threatText;
                    latestAssessmentDisplay.className = `metric-value ${decision.isAttack ? "text-danger" : "text-success"}`;
                }
                if (latestAssessmentSub) {
                    latestAssessmentSub.textContent = decision.isAttack
                        ? `Score exceeds ${threshold} operating threshold`
                        : `Score is below ${threshold} operating threshold`;
                }
                if (latestStatusBadge) {
                    latestStatusBadge.textContent = decision.threatText;
                    latestStatusBadge.className = `status-badge ${decision.statusClass}`;
                }
                if (latestMeterFill) {
                    const widthPct = Math.min(100, Math.max(0, prob * 100));
                    latestMeterFill.style.width = `${widthPct}%`;
                    if (decision.isAttack) {
                        latestMeterFill.classList.add("above-threshold");
                        latestCard.classList.add("forecast-attack");
                    } else {
                        latestMeterFill.classList.remove("above-threshold");
                        latestCard.classList.remove("forecast-attack");
                    }
                }
            }

            // Render Timeline Chart
            renderTimelineChart(predictions, threshold);

            // Populate Results Table
            currentFilteredPredictions = [...predictions];
            currentPage = 1;
            applyTableFilters();

            if (resultsSection) resultsSection.classList.remove("hidden");
        }

        // 6. Timeline Chart Rendering (Chart.js)
        function renderTimelineChart(predictions, threshold) {
            const chartCanvas = document.getElementById("forecastTimelineChart");
            const chartEmpty = document.getElementById("forecast-chart-empty");
            if (!chartCanvas) return;

            if (typeof Chart === "undefined") {
                console.warn("Chart.js is not loaded.");
                return;
            }

            if (!predictions || predictions.length === 0) {
                if (chartEmpty) chartEmpty.classList.remove("hidden");
                chartCanvas.style.display = "none";
                return;
            }

            if (chartEmpty) chartEmpty.classList.add("hidden");
            chartCanvas.style.display = "block";

            if (timelineChartInstance) {
                timelineChartInstance.destroy();
                timelineChartInstance = null;
            }

            const chartData = prepareTimelineChartData(predictions, threshold);

            timelineChartInstance = new Chart(chartCanvas, {
                type: "line",
                data: {
                    labels: chartData.labels,
                    datasets: [
                        {
                            label: "Model Decision Score (Tree Votes)",
                            data: chartData.dataPoints,
                            borderColor: "#06b6d4",
                            backgroundColor: "rgba(6, 182, 212, 0.12)",
                            pointBackgroundColor: chartData.pointColors,
                            pointBorderColor: "#fff",
                            pointRadius: 4,
                            pointHoverRadius: 6,
                            tension: 0.2,
                            fill: true
                        },
                        {
                            label: `Operating Threshold (θ = ${threshold})`,
                            data: chartData.thresholdLine,
                            borderColor: "#ef4444",
                            borderWidth: 2,
                            borderDash: [6, 4],
                            pointRadius: 0,
                            fill: false
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    scales: {
                        y: {
                            min: 0,
                            max: 100,
                            title: {
                                display: true,
                                text: "Score (Tree Vote %)",
                                color: "#94a3b8"
                            },
                            ticks: {
                                color: "#94a3b8",
                                callback: (val) => `${val}%`
                            },
                            grid: {
                                color: "rgba(255, 255, 255, 0.06)"
                            }
                        },
                        x: {
                            title: {
                                display: true,
                                text: "Chronological Window (W_t)",
                                color: "#94a3b8"
                            },
                            ticks: {
                                color: "#94a3b8",
                                maxRotation: 45,
                                autoSkip: true,
                                maxTicksLimit: 20
                            },
                            grid: {
                                color: "rgba(255, 255, 255, 0.04)"
                            }
                        }
                    },
                    plugins: {
                        legend: {
                            position: "top",
                            labels: {
                                color: "#f8fafc",
                                font: {
                                    size: 11
                                }
                            }
                        },
                        tooltip: {
                            callbacks: {
                                label: (context) => {
                                    if (context.datasetIndex === 1) {
                                        return `Threshold: ${context.parsed.y}%`;
                                    }
                                    const score = context.parsed.y;
                                    const status = score >= threshold * 100 ? "ATTACK FORECAST" : "NORMAL TRAFFIC";
                                    return `Score: ${score.toFixed(2)}% [${status}]`;
                                }
                            }
                        }
                    }
                }
            });
        }

        // 7. Results Table Pagination & Filtering
        if (tableSearch) {
            tableSearch.addEventListener("input", () => {
                currentPage = 1;
                applyTableFilters();
            });
        }

        if (tableFilter) {
            tableFilter.addEventListener("change", () => {
                currentPage = 1;
                applyTableFilters();
            });
        }

        if (pageSizeSelect) {
            pageSizeSelect.addEventListener("change", (e) => {
                pageSize = parseInt(e.target.value, 10) || 25;
                currentPage = 1;
                renderTablePage();
            });
        }

        if (prevBtn) {
            prevBtn.addEventListener("click", () => {
                if (currentPage > 1) {
                    currentPage--;
                    renderTablePage();
                }
            });
        }

        if (nextBtn) {
            nextBtn.addEventListener("click", () => {
                const totalPages = Math.ceil(currentFilteredPredictions.length / pageSize) || 1;
                if (currentPage < totalPages) {
                    currentPage++;
                    renderTablePage();
                }
            });
        }

        function applyTableFilters() {
            if (!lastForecastResponse || !lastForecastResponse.predictions) return;

            const allPreds = lastForecastResponse.predictions;
            const threshold = lastForecastResponse.applied_threshold || FROZEN_THRESHOLD;
            const query = (tableSearch ? tableSearch.value : "").trim().toLowerCase();
            const filterVal = tableFilter ? tableFilter.value : "ALL";

            currentFilteredPredictions = allPreds.filter((p) => {
                const prob = typeof p.attack_probability === "number" ? p.attack_probability : 0.0;
                const isAttack = prob >= threshold || p.attack_forecast === true || p.attack_forecast === 1;

                if (filterVal === "ATTACK" && !isAttack) return false;
                if (filterVal === "NORMAL" && isAttack) return false;

                if (query) {
                    const timeStr = String(p.window_timestamp || "").toLowerCase();
                    const statusStr = isAttack ? "attack" : "normal";
                    if (!timeStr.includes(query) && !statusStr.includes(query)) {
                        return false;
                    }
                }
                return true;
            });

            renderTablePage();
        }

        function renderTablePage() {
            if (!tableBody) return;
            tableBody.innerHTML = "";

            const total = currentFilteredPredictions.length;
            const totalPages = Math.ceil(total / pageSize) || 1;
            if (currentPage > totalPages) currentPage = totalPages;
            if (currentPage < 1) currentPage = 1;

            const startIdx = (currentPage - 1) * pageSize;
            const endIdx = Math.min(startIdx + pageSize, total);
            const pageRecords = currentFilteredPredictions.slice(startIdx, endIdx);

            if (pageRecords.length === 0) {
                tableBody.innerHTML = `<tr><td colspan="6" class="text-center" style="padding: 2rem; color: #64748b;">No matching temporal forecast windows found.</td></tr>`;
            } else {
                const threshold = lastForecastResponse ? (lastForecastResponse.applied_threshold || FROZEN_THRESHOLD) : FROZEN_THRESHOLD;
                pageRecords.forEach((p, index) => {
                    const rowIdx = startIdx + index + 1;
                    const range = formatWindowRange(p.window_timestamp);
                    const prob = typeof p.attack_probability === "number" ? p.attack_probability : 0.0;
                    const decision = evaluateDecision(prob, threshold);

                    const tr = document.createElement("tr");
                    tr.innerHTML = `
                        <td>${rowIdx}</td>
                        <td class="font-mono">${range.inputRangeStr}</td>
                        <td class="font-mono text-cyber">${range.targetRangeStr}</td>
                        <td>
                            <strong>${decision.scorePct}</strong>
                            <div class="confidence-bar">
                                <div class="confidence-bar-fill ${decision.isAttack ? "high" : ""}" style="width: ${Math.min(100, prob * 100)}%;"></div>
                            </div>
                        </td>
                        <td>θ = ${threshold}</td>
                        <td><span class="${decision.statusClass}">${decision.threatText}</span></td>
                    `;
                    tableBody.appendChild(tr);
                });
            }

            if (pageInfo) {
                const startNum = total === 0 ? 0 : startIdx + 1;
                pageInfo.textContent = `Showing ${startNum}-${endIdx} of ${total} windows (Page ${currentPage} of ${totalPages})`;
            }

            if (prevBtn) prevBtn.disabled = currentPage <= 1;
            if (nextBtn) nextBtn.disabled = currentPage >= totalPages;
        }

        // 8. Enriched CSV Export
        if (exportCsvBtn) {
            exportCsvBtn.addEventListener("click", () => {
                if (!lastForecastResponse || !lastForecastResponse.predictions) {
                    showError("No Results Available", "There are no forecast results available to export.");
                    return;
                }

                const csvContent = generateEnrichedForecastCSV(
                    lastForecastResponse.diagnostics,
                    lastForecastResponse.predictions,
                    lastForecastResponse.applied_threshold || FROZEN_THRESHOLD
                );

                const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
                a.href = url;
                a.download = `network_attack_forecast_results_${timestamp}.csv`;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);
            });
        }

        // 9. Mode 2: Interactive Single-Window Vector Testbed
        if (presetButtons) {
            presetButtons.forEach((btn) => {
                btn.addEventListener("click", () => {
                    presetButtons.forEach((b) => b.classList.remove("active"));
                    btn.classList.add("active");
                    const presetKey = btn.getAttribute("data-preset");
                    applyPreset(presetKey);
                });
            });
        }

        function applyPreset(presetKey) {
            const preset = DEMO_PRESETS[presetKey];
            if (!preset || !preset.features) return;

            const feats = preset.features;
            Object.keys(feats).forEach((featName) => {
                const inputEl = document.getElementById(`feat-${featName}`);
                if (inputEl) {
                    inputEl.value = feats[featName];
                }
            });

            if (singleResultCard) singleResultCard.classList.add("hidden");
        }

        // Load initial nominal preset into form
        applyPreset("nominal_baseline");

        if (singleForm) {
            singleForm.addEventListener("submit", (e) => {
                e.preventDefault();
                executeSingleWindowForecast();
            });
        }

        if (singleResetBtn) {
            singleResetBtn.addEventListener("click", () => {
                applyPreset("nominal_baseline");
                if (presetButtons && presetButtons.length > 0) {
                    presetButtons.forEach((b) => b.classList.remove("active"));
                    presetButtons[0].classList.add("active");
                }
                if (singleResultCard) singleResultCard.classList.add("hidden");
            });
        }

        function executeSingleWindowForecast() {
            // Find active preset for complete 29-feature fallbacks
            let activePresetKey = "nominal_baseline";
            const activeBtn = document.querySelector(".preset-btn.active");
            if (activeBtn) {
                activePresetKey = activeBtn.getAttribute("data-preset") || "nominal_baseline";
            }
            const fallbackFeats = (DEMO_PRESETS[activePresetKey] || DEMO_PRESETS.nominal_baseline).features;

            // Assemble complete 29-feature vector
            const featureVector = {};
            EXPECTED_29_FEATURES.forEach((fName) => {
                const inputEl = document.getElementById(`feat-${fName}`);
                if (inputEl && inputEl.value !== "") {
                    featureVector[fName] = parseFloat(inputEl.value);
                } else if (fallbackFeats && typeof fallbackFeats[fName] !== "undefined") {
                    featureVector[fName] = fallbackFeats[fName];
                } else {
                    featureVector[fName] = 0.0;
                }
            });

            // Dynamically synchronize delta features if base & lag inputs were updated
            if (typeof featureVector.flow_count === "number" && typeof featureVector.flow_count_lag1 === "number") {
                featureVector.flow_count_delta_1 = featureVector.flow_count - featureVector.flow_count_lag1;
            }
            if (typeof featureVector.mean_packet_rate === "number" && typeof featureVector.mean_packet_rate_lag1 === "number") {
                featureVector.packet_rate_delta_1 = featureVector.mean_packet_rate - featureVector.mean_packet_rate_lag1;
            }
            if (typeof featureVector.unique_dest_ports === "number" && typeof featureVector.unique_dest_ports_lag1 === "number") {
                featureVector.unique_ports_delta_1 = featureVector.unique_dest_ports - featureVector.unique_dest_ports_lag1;
            }

            fetch("/api/forecast", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ windows: [featureVector] })
            })
                .then((res) => {
                    if (!res.ok) {
                        return res.json().then((errData) => {
                            throw new Error(errData.message || `Server responded with HTTP ${res.status}`);
                        });
                    }
                    return res.json();
                })
                .then((data) => {
                    const preds = data.predictions || [];
                    if (preds.length === 0) {
                        throw new Error("No predictions returned from forecasting model.");
                    }
                    const pred = preds[0];
                    const threshold = data.applied_threshold || FROZEN_THRESHOLD;
                    const prob = typeof pred.attack_probability === "number" ? pred.attack_probability : 0.0;
                    const decision = evaluateDecision(prob, threshold);

                    if (singleScoreVal) singleScoreVal.textContent = decision.scorePct;
                    if (singleStatusBadge) {
                        singleStatusBadge.textContent = decision.threatText;
                        singleStatusBadge.className = `status-badge ${decision.statusClass}`;
                    }
                    if (singleClassificationVal) {
                        singleClassificationVal.textContent = decision.threatText;
                        singleClassificationVal.className = `metric-value ${decision.isAttack ? "text-danger" : "text-success"}`;
                    }
                    if (singleResultCard) singleResultCard.classList.remove("hidden");
                })
                .catch((err) => {
                    alert(`Forecasting Error: ${err.message}`);
                });
        }

        // 10. Health Check Routine
        function checkForecastingHealth() {
            fetch("/api/health")
                .then((res) => res.json())
                .then((data) => {
                    if (pageStatus) {
                        if (data.forecasting_model_loaded) {
                            pageStatus.textContent = `Online (29 Features, θ = ${data.forecasting_threshold || 0.12})`;
                            pageStatus.className = "text-success";
                        } else {
                            pageStatus.textContent = "Forecasting Service Unavailable";
                            pageStatus.className = "text-danger";
                        }
                    }
                })
                .catch(() => {
                    if (pageStatus) {
                        pageStatus.textContent = "Service Offline";
                        pageStatus.className = "text-danger";
                    }
                });
        }

        // Helpers
        function formatBytes(bytes) {
            if (bytes === 0) return "0 Bytes";
            const k = 1024;
            const sizes = ["Bytes", "KB", "MB", "GB"];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
        }

        function showError(title, message) {
            if (errorTitle) errorTitle.textContent = title;
            if (errorMessage) errorMessage.textContent = message;
            if (errorBanner) {
                errorBanner.classList.remove("hidden");
                try {
                    errorBanner.scrollIntoView({ behavior: "smooth", block: "nearest" });
                } catch (e) {
                    // Ignore on headless environments
                }
            }
        }

        function hideError() {
            if (errorBanner) errorBanner.classList.add("hidden");
            if (dropzone) dropzone.classList.remove("dropzone-error");
        }

        if (errorDismissBtn) {
            errorDismissBtn.addEventListener("click", hideError);
        }
    }

    // =========================================================================
    // Module Export for Node.js Headless Unit Testing
    // =========================================================================

    if (typeof module !== "undefined" && module.exports) {
        module.exports = {
            FROZEN_THRESHOLD,
            MAX_FILE_SIZE_BYTES,
            MANDATORY_13_COLUMNS,
            EXPECTED_29_FEATURES,
            DEMO_PRESETS,
            validateCSVFile,
            formatWindowRange,
            evaluateDecision,
            calculateForecastingKPIs,
            prepareTimelineChartData,
            generateEnrichedForecastCSV
        };
    }
})();
