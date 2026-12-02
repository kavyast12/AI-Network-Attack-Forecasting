/**
 * ==============================================================================
 * AI-Based Network Attack Forecasting - Attack Detection Client Controller
 * Handles CSV parsing, header normalization, 70-feature validation, chunked
 * sequential transmission to POST /api/detect, telemetry rendering, and export.
 * ==============================================================================
 */

// 70 Canonical Features matching models/saved_models/detection/detection_features.json
const EXPECTED_70_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Fwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min"
];

// Illustrative Demonstration Presets (Synthetic test vectors, not production attack signatures)
const DEMO_PRESETS = {
    benign_web: {
        name: "Illustrative Sample: Benign HTTP Web Flow",
        description: "Sample demonstration vector representing standard TCP port 80 HTTP flow.",
        features: {
            "Destination Port": 80, "Flow Duration": 45000, "Total Fwd Packets": 4, "Total Backward Packets": 4,
            "Total Length of Fwd Packets": 240, "Total Length of Bwd Packets": 1200, "Fwd Packet Length Max": 60,
            "Fwd Packet Length Min": 60, "Fwd Packet Length Mean": 60, "Fwd Packet Length Std": 0,
            "Bwd Packet Length Max": 300, "Bwd Packet Length Min": 300, "Bwd Packet Length Mean": 300,
            "Bwd Packet Length Std": 0, "Flow Bytes/s": 32000, "Flow Packets/s": 177.7, "Flow IAT Mean": 6428,
            "Flow IAT Std": 2100, "Flow IAT Max": 12000, "Flow IAT Min": 100, "Fwd IAT Total": 45000,
            "Fwd IAT Mean": 15000, "Fwd IAT Std": 1200, "Fwd IAT Max": 16000, "Fwd IAT Min": 14000,
            "Bwd IAT Total": 44000, "Bwd IAT Mean": 14666, "Bwd IAT Std": 1100, "Bwd IAT Max": 15500,
            "Bwd IAT Min": 13800, "Fwd PSH Flags": 0, "Fwd URG Flags": 0, "Fwd Header Length": 128,
            "Bwd Header Length": 128, "Fwd Packets/s": 88.8, "Bwd Packets/s": 88.8, "Min Packet Length": 60,
            "Max Packet Length": 300, "Packet Length Mean": 180, "Packet Length Std": 120, "Packet Length Variance": 14400,
            "FIN Flag Count": 0, "SYN Flag Count": 1, "RST Flag Count": 0, "PSH Flag Count": 0, "ACK Flag Count": 1,
            "URG Flag Count": 0, "CWE Flag Count": 0, "ECE Flag Count": 0, "Down/Up Ratio": 1, "Average Packet Size": 202.5,
            "Avg Fwd Segment Size": 60, "Avg Bwd Segment Size": 300, "Fwd Header Length.1": 128, "Subflow Fwd Packets": 4,
            "Subflow Fwd Bytes": 240, "Subflow Bwd Packets": 4, "Subflow Bwd Bytes": 1200, "Init_Win_bytes_forward": 29200,
            "Init_Win_bytes_backward": 28960, "act_data_pkt_fwd": 4, "min_seg_size_forward": 32, "Active Mean": 0,
            "Active Std": 0, "Active Max": 0, "Active Min": 0, "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
        }
    },
    volumetric_ddos: {
        name: "Illustrative Sample: Volumetric High-Rate Flow",
        description: "Sample demonstration vector representing flood characteristics with high packet velocity.",
        features: {
            "Destination Port": 80, "Flow Duration": 1200000, "Total Fwd Packets": 24, "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 1440, "Total Length of Bwd Packets": 0, "Fwd Packet Length Max": 60,
            "Fwd Packet Length Min": 60, "Fwd Packet Length Mean": 60, "Fwd Packet Length Std": 0,
            "Bwd Packet Length Max": 0, "Bwd Packet Length Min": 0, "Bwd Packet Length Mean": 0, "Bwd Packet Length Std": 0,
            "Flow Bytes/s": 1200, "Flow Packets/s": 20.0, "Flow IAT Mean": 52173, "Flow IAT Std": 12000,
            "Flow IAT Max": 80000, "Flow IAT Min": 40000, "Fwd IAT Total": 1200000, "Fwd IAT Mean": 52173,
            "Fwd IAT Std": 12000, "Fwd IAT Max": 80000, "Fwd IAT Min": 40000, "Bwd IAT Total": 0, "Bwd IAT Mean": 0,
            "Bwd IAT Std": 0, "Bwd IAT Max": 0, "Bwd IAT Min": 0, "Fwd PSH Flags": 0, "Fwd URG Flags": 0,
            "Fwd Header Length": 480, "Bwd Header Length": 0, "Fwd Packets/s": 20.0, "Bwd Packets/s": 0.0,
            "Min Packet Length": 60, "Max Packet Length": 60, "Packet Length Mean": 60, "Packet Length Std": 0,
            "Packet Length Variance": 0, "FIN Flag Count": 0, "SYN Flag Count": 1, "RST Flag Count": 0,
            "PSH Flag Count": 0, "ACK Flag Count": 0, "URG Flag Count": 0, "CWE Flag Count": 0, "ECE Flag Count": 0,
            "Down/Up Ratio": 0, "Average Packet Size": 62.5, "Avg Fwd Segment Size": 60, "Avg Bwd Segment Size": 0,
            "Fwd Header Length.1": 480, "Subflow Fwd Packets": 24, "Subflow Fwd Bytes": 1440, "Subflow Bwd Packets": 0,
            "Subflow Bwd Bytes": 0, "Init_Win_bytes_forward": 256, "Init_Win_bytes_backward": -1, "act_data_pkt_fwd": 24,
            "min_seg_size_forward": 20, "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0,
            "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
        }
    },
    port_scan: {
        name: "Illustrative Sample: Fast Port Enumeration Flow",
        description: "Sample demonstration vector representing brief single-packet probe communication.",
        features: {
            "Destination Port": 445, "Flow Duration": 40, "Total Fwd Packets": 1, "Total Backward Packets": 1,
            "Total Length of Fwd Packets": 0, "Total Length of Bwd Packets": 0, "Fwd Packet Length Max": 0,
            "Fwd Packet Length Min": 0, "Fwd Packet Length Mean": 0, "Fwd Packet Length Std": 0,
            "Bwd Packet Length Max": 0, "Bwd Packet Length Min": 0, "Bwd Packet Length Mean": 0, "Bwd Packet Length Std": 0,
            "Flow Bytes/s": 0, "Flow Packets/s": 50000, "Flow IAT Mean": 40, "Flow IAT Std": 0, "Flow IAT Max": 40,
            "Flow IAT Min": 40, "Fwd IAT Total": 0, "Fwd IAT Mean": 0, "Fwd IAT Std": 0, "Fwd IAT Max": 0,
            "Fwd IAT Min": 0, "Bwd IAT Total": 0, "Bwd IAT Mean": 0, "Bwd IAT Std": 0, "Bwd IAT Max": 0,
            "Bwd IAT Min": 0, "Fwd PSH Flags": 0, "Fwd URG Flags": 0, "Fwd Header Length": 20, "Bwd Header Length": 20,
            "Fwd Packets/s": 25000, "Bwd Packets/s": 25000, "Min Packet Length": 0, "Max Packet Length": 0,
            "Packet Length Mean": 0, "Packet Length Std": 0, "Packet Length Variance": 0, "FIN Flag Count": 0,
            "SYN Flag Count": 1, "RST Flag Count": 1, "PSH Flag Count": 0, "ACK Flag Count": 0, "URG Flag Count": 0,
            "CWE Flag Count": 0, "ECE Flag Count": 0, "Down/Up Ratio": 1, "Average Packet Size": 0,
            "Avg Fwd Segment Size": 0, "Avg Bwd Segment Size": 0, "Fwd Header Length.1": 20, "Subflow Fwd Packets": 1,
            "Subflow Fwd Bytes": 0, "Subflow Bwd Packets": 1, "Subflow Bwd Bytes": 0, "Init_Win_bytes_forward": 1024,
            "Init_Win_bytes_backward": 0, "act_data_pkt_fwd": 0, "min_seg_size_forward": 20, "Active Mean": 0,
            "Active Std": 0, "Active Max": 0, "Active Min": 0, "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
        }
    },
    brute_force: {
        name: "Illustrative Sample: Repeated Authentication Flow",
        description: "Sample demonstration vector representing bursty bidirectional authentication attempts.",
        features: {
            "Destination Port": 22, "Flow Duration": 500000, "Total Fwd Packets": 12, "Total Backward Packets": 10,
            "Total Length of Fwd Packets": 980, "Total Length of Bwd Packets": 1400, "Fwd Packet Length Max": 120,
            "Fwd Packet Length Min": 40, "Fwd Packet Length Mean": 81.6, "Fwd Packet Length Std": 25,
            "Bwd Packet Length Max": 200, "Bwd Packet Length Min": 40, "Bwd Packet Length Mean": 140,
            "Bwd Packet Length Std": 45, "Flow Bytes/s": 4760, "Flow Packets/s": 44, "Flow IAT Mean": 23809,
            "Flow IAT Std": 15000, "Flow IAT Max": 65000, "Flow IAT Min": 12, "Fwd IAT Total": 500000,
            "Fwd IAT Mean": 45454, "Fwd IAT Std": 21000, "Fwd IAT Max": 90000, "Fwd IAT Min": 50,
            "Bwd IAT Total": 480000, "Bwd IAT Mean": 53333, "Bwd IAT Std": 22000, "Bwd IAT Max": 88000,
            "Bwd IAT Min": 100, "Fwd PSH Flags": 1, "Fwd URG Flags": 0, "Fwd Header Length": 240,
            "Bwd Header Length": 200, "Fwd Packets/s": 24, "Bwd Packets/s": 20, "Min Packet Length": 40,
            "Max Packet Length": 200, "Packet Length Mean": 108.1, "Packet Length Std": 42,
            "Packet Length Variance": 1764, "FIN Flag Count": 0, "SYN Flag Count": 1, "RST Flag Count": 0,
            "PSH Flag Count": 1, "ACK Flag Count": 1, "URG Flag Count": 0, "CWE Flag Count": 0, "ECE Flag Count": 0,
            "Down/Up Ratio": 0.83, "Average Packet Size": 113, "Avg Fwd Segment Size": 81.6, "Avg Bwd Segment Size": 140,
            "Fwd Header Length.1": 240, "Subflow Fwd Packets": 12, "Subflow Fwd Bytes": 980, "Subflow Bwd Packets": 10,
            "Subflow Bwd Bytes": 1400, "Init_Win_bytes_forward": 65535, "Init_Win_bytes_backward": 65535,
            "act_data_pkt_fwd": 10, "min_seg_size_forward": 20, "Active Mean": 0, "Active Std": 0,
            "Active Max": 0, "Active Min": 0, "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0
        }
    }
};

// ==============================================================================
// Pure Logic & Helper Functions (Exported for Testing)
// ==============================================================================

/**
 * Splits a single CSV line honoring double quotes.
 */
function splitCSVLine(line) {
    if (!line) return [];
    const values = [];
    let current = "";
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
        const char = line[i];
        if (char === '"') {
            inQuotes = !inQuotes;
        } else if (char === ',' && !inQuotes) {
            values.push(current.trim());
            current = "";
        } else {
            current += char;
        }
    }
    values.push(current.trim());
    return values;
}

/**
 * Parses raw CSV text into headers and row value arrays.
 */
function parseCSV(text) {
    if (!text || typeof text !== "string") return { headers: [], rows: [] };
    const lines = text.split(/\r\n|\n|\r/);
    if (!lines.length || !lines[0].trim()) return { headers: [], rows: [] };

    const rawHeaders = splitCSVLine(lines[0]);
    const headers = rawHeaders.map(h => h.trim());

    const rows = [];
    for (let i = 1; i < lines.length; i++) {
        const line = lines[i];
        if (!line || !line.trim()) continue; // skip trailing blanks
        rows.push(splitCSVLine(line));
    }
    return { headers, rows };
}

/**
 * Normalizes headers by trimming leading/trailing whitespace and deduplicating
 * repeated column names with pandas-compatible .1, .2, ... suffixes.
 * Handles collisions with existing literal suffixes without overwriting.
 *
 * @param {Array<string>} headers - Raw header array from CSV
 * @returns {Array<string>} Normalized and deduplicated header array
 */
function normalizeAndDeduplicateHeaders(headers) {
    if (!headers || !Array.isArray(headers)) return [];

    const assignedNames = new Set();
    const seenCounts = new Map();
    const normalized = [];

    for (let i = 0; i < headers.length; i++) {
        const raw = headers[i];
        const base = typeof raw === "string" ? raw.trim() : "";

        let finalName;
        if (!seenCounts.has(base) && !assignedNames.has(base)) {
            finalName = base;
            seenCounts.set(base, 0);
        } else {
            let count = (seenCounts.get(base) || 0) + 1;
            while (assignedNames.has(`${base}.${count}`)) {
                count++;
            }
            finalName = `${base}.${count}`;
            seenCounts.set(base, count);
        }

        assignedNames.add(finalName);
        normalized.push(finalName);
    }

    return normalized;
}

/**
 * Normalizes headers, checks for 70 features, and detects ground-truth Label column.
 */
function validateCSVHeader(headers) {
    const normalizedHeaders = normalizeAndDeduplicateHeaders(headers);
    const headerSet = new Set(normalizedHeaders);

    const missingFeatures = EXPECTED_70_FEATURES.filter(f => !headerSet.has(f));
    const labelHeader = normalizedHeaders.find(h => h.toLowerCase() === "label") || null;
    const extraColumns = normalizedHeaders.filter(h => !EXPECTED_70_FEATURES.includes(h) && h.toLowerCase() !== "label");

    return {
        isValid: missingFeatures.length === 0,
        missingFeatures,
        hasGroundTruthLabel: Boolean(labelHeader),
        labelColumnName: labelHeader,
        extraColumns,
        featureCountFound: EXPECTED_70_FEATURES.filter(f => headerSet.has(f)).length,
        normalizedHeaders
    };
}

/**
 * Slices raw CSV rows into 70-feature dictionaries, isolating any ground-truth Label.
 */
function extractFlowRecords(headers, rawRows, labelColName) {
    const normalizedHeaders = normalizeAndDeduplicateHeaders(headers);
    const colIndexMap = {};
    normalizedHeaders.forEach((h, idx) => {
        colIndexMap[h] = idx;
    });

    const labelIdx = labelColName ? colIndexMap[labelColName] : -1;
    const records = [];
    const groundTruth = [];
    const rowErrors = [];

    for (let r = 0; r < rawRows.length; r++) {
        const row = rawRows[r];
        if (!row || row.length === 0) continue;

        // Ground-truth label extraction (isolated from model inference)
        if (labelIdx >= 0 && labelIdx < row.length) {
            groundTruth.push(row[labelIdx]);
        } else {
            groundTruth.push(null);
        }

        const flowDict = {};
        let hasInvalidNumeric = false;
        let invalidCol = null;

        for (let f = 0; f < EXPECTED_70_FEATURES.length; f++) {
            const featName = EXPECTED_70_FEATURES[f];
            const cIdx = colIndexMap[featName];
            const rawVal = cIdx !== undefined && cIdx < row.length ? row[cIdx] : null;

            if (rawVal === null || rawVal === "" || rawVal === "NaN" || rawVal === "nan") {
                flowDict[featName] = null;
            } else if (rawVal === "Infinity" || rawVal === "+Infinity" || rawVal === "inf") {
                flowDict[featName] = Infinity;
            } else if (rawVal === "-Infinity" || rawVal === "-inf") {
                flowDict[featName] = -Infinity;
            } else {
                const num = Number(rawVal);
                if (Number.isNaN(num)) {
                    hasInvalidNumeric = true;
                    invalidCol = featName;
                    break;
                }
                flowDict[featName] = num;
            }
        }

        if (hasInvalidNumeric) {
            rowErrors.push({ rowIndex: r + 1, column: invalidCol, value: row[colIndexMap[invalidCol]] });
        }
        records.push(flowDict);
    }

    return { records, groundTruth, rowErrors };
}

/**
 * Partitions array into deterministic sequential chunks of exactly chunkSize.
 */
function chunkArray(array, chunkSize = 500) {
    const chunks = [];
    for (let i = 0; i < array.length; i += chunkSize) {
        chunks.push({
            chunkIndex: Math.floor(i / chunkSize),
            startIndex: i,
            records: array.slice(i, i + chunkSize)
        });
    }
    return chunks;
}

/**
 * Computes triage KPI metrics, attack distributions, and optional ground-truth comparisons.
 */
function calculateTriageKPIs(totalRows, predictions, groundTruth = []) {
    const processed = predictions ? predictions.length : 0;
    let benignCount = 0;
    let attackCount = 0;
    const classDistribution = {};
    let matchedGT = 0;
    let totalWithGT = 0;

    for (let i = 0; i < processed; i++) {
        const pred = predictions[i];
        const label = pred.predicted_label || "BENIGN";
        const isAttack = Boolean(pred.is_attack || label !== "BENIGN");

        if (isAttack) {
            attackCount++;
            classDistribution[label] = (classDistribution[label] || 0) + 1;
        } else {
            benignCount++;
        }

        if (groundTruth && i < groundTruth.length && groundTruth[i]) {
            totalWithGT++;
            const gt = String(groundTruth[i]).trim();
            // Match normalized label names
            if (gt.toLowerCase() === label.toLowerCase() || (gt.includes("Web Attack") && label.includes("Web Attack"))) {
                matchedGT++;
            }
        }
    }

    const attackRate = processed > 0 ? (attackCount / processed) * 100 : 0;
    const gtAccuracy = totalWithGT > 0 ? (matchedGT / totalWithGT) * 100 : null;

    return {
        totalRows,
        processedCount: processed,
        benignCount,
        attackCount,
        attackRate: Number(attackRate.toFixed(2)),
        classDistribution,
        groundTruthEvaluated: totalWithGT > 0,
        groundTruthAccuracy: gtAccuracy !== null ? Number(gtAccuracy.toFixed(2)) : null,
        groundTruthMatches: matchedGT,
        groundTruthTotal: totalWithGT
    };
}

/**
 * Generates enriched CSV content preserving original rows, predictions, and tree vote scores.
 */
function generateEnrichedCSV(headers, rawRows, predictions, isPartial = false) {
    const outHeaders = [...headers, "Predicted_Label", "Is_Attack", "Model_Score_Tree_Votes", "Top_Alternative_Classes"];
    const outLines = [];
    outLines.push(outHeaders.join(","));

    for (let i = 0; i < rawRows.length; i++) {
        const row = rawRows[i] ? [...rawRows[i]] : [];
        const pred = predictions && i < predictions.length ? predictions[i] : null;

        if (pred) {
            const predLabel = `"${pred.predicted_label || "UNKNOWN"}"`;
            const isAttack = pred.is_attack ? "TRUE" : "FALSE";
            const score = typeof pred.confidence === "number" ? (pred.confidence * 100).toFixed(2) + "%" : "N/A";

            let topAlts = '""';
            if (pred.class_probabilities) {
                const sorted = Object.entries(pred.class_probabilities)
                    .filter(([name]) => name !== pred.predicted_label)
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 3)
                    .map(([name, p]) => `${name} (${(p * 100).toFixed(1)}%)`);
                if (sorted.length > 0) {
                    topAlts = `"${sorted.join("; ")}"`;
                }
            }
            row.push(predLabel, isAttack, score, topAlts);
        } else {
            row.push('"UNPROCESSED"', "N/A", "N/A", '""');
        }
        outLines.push(row.join(","));
    }

    return outLines.join("\r\n");
}

// ==============================================================================
// Browser DOM Controller & Workflow Management
// ==============================================================================

let currentParsedData = null; // { headers, rows, filename, size }
let currentValidatedRecords = null; // { records, groundTruth, rowErrors }
let chunkQueue = [];
let currentChunkIndex = 0;
let accumulatedPredictions = [];
let isProcessingCancelled = false;
let detAttackChartInstance = null;

// Table pagination and filtering state
let tableCurrentPage = 1;
let tablePageSize = 25;
let tableFilteredIndices = [];

if (typeof document !== "undefined") {
    document.addEventListener("DOMContentLoaded", () => {
        initDetectionUI();
    });
}

function initDetectionUI() {
    setupModeTabs();
    setupDropzone();
    setupBatchActions();
    setupTableControls();
    setupSingleFlowDemo();
    setupModalActions();
}

/**
 * Setup navigation between Batch CSV mode and Single Flow Demonstration mode.
 */
function setupModeTabs() {
    const tabs = document.querySelectorAll(".mode-tab");
    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            tabs.forEach(t => t.classList.remove("active"));
            tab.classList.add("active");
            const targetId = tab.getAttribute("data-target");

            document.querySelectorAll(".detection-mode-panel").forEach(p => p.classList.add("hidden"));
            const targetPanel = document.getElementById(targetId);
            if (targetPanel) targetPanel.classList.remove("hidden");
        });
    });
}

/**
 * Sets up CSV Drag and Drop, file browser, and remove actions.
 */
function setupDropzone() {
    const dropzone = document.getElementById("csv-dropzone");
    const fileInput = document.getElementById("csv-file-input");
    const browseBtn = document.getElementById("browse-file-btn");
    const clearBtn = document.getElementById("clear-file-btn");

    if (!dropzone || !fileInput) return;

    browseBtn?.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
    });

    dropzone.addEventListener("click", () => {
        fileInput.click();
    });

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
            handleSelectedFile(e.dataTransfer.files[0]);
        }
    });

    fileInput.addEventListener("change", (e) => {
        if (e.target.files && e.target.files.length > 0) {
            handleSelectedFile(e.target.files[0]);
        }
    });

    clearBtn?.addEventListener("click", () => {
        resetFileSelection();
    });
}

function resetFileSelection() {
    currentParsedData = null;
    currentValidatedRecords = null;
    chunkQueue = [];
    currentChunkIndex = 0;
    accumulatedPredictions = [];

    const fileInput = document.getElementById("csv-file-input");
    if (fileInput) fileInput.value = "";

    document.getElementById("csv-dropzone")?.classList.remove("hidden");
    document.getElementById("file-info-bar")?.classList.add("hidden");
    document.getElementById("validation-box")?.classList.add("hidden");
    document.getElementById("processing-section")?.classList.add("hidden");
    document.getElementById("results-section")?.classList.add("hidden");
}

/**
 * Reads, parses, and validates the user selected CSV file.
 */
function handleSelectedFile(file) {
    if (!file || !file.name.toLowerCase().endsWith(".csv")) {
        alert("Invalid file format. Please select a .csv file.");
        return;
    }

    const reader = new FileReader();
    reader.onload = (e) => {
        const text = e.target.result;
        const parsed = parseCSV(text);
        parsed.filename = file.name;
        parsed.size = file.size;
        currentParsedData = parsed;

        displayFileInfo(parsed);
        executePreFlightValidation(parsed);
    };
    reader.readAsText(file);
}

function displayFileInfo(parsed) {
    document.getElementById("csv-dropzone")?.classList.add("hidden");
    const infoBar = document.getElementById("file-info-bar");
    if (infoBar) infoBar.classList.remove("hidden");

    const nameEl = document.getElementById("file-name-display");
    const sizeEl = document.getElementById("file-size-display");
    const rowsEl = document.getElementById("file-rows-display");
    const chunksEl = document.getElementById("file-chunks-display");

    if (nameEl) nameEl.textContent = parsed.filename;
    if (sizeEl) sizeEl.textContent = `${(parsed.size / 1024).toFixed(1)} KB`;
    if (rowsEl) rowsEl.textContent = parsed.rows.length.toLocaleString();
    if (chunksEl) chunksEl.textContent = Math.ceil(parsed.rows.length / 500).toLocaleString();
}

/**
 * Executes client-side pre-flight validation against the 70 required features.
 */
function executePreFlightValidation(parsed) {
    const valBox = document.getElementById("validation-box");
    const valIcon = document.getElementById("validation-icon");
    const valTitle = document.getElementById("validation-title");
    const valBody = document.getElementById("validation-body");
    const startBtn = document.getElementById("start-detection-btn");

    if (!valBox || !valBody) return;
    valBox.classList.remove("hidden");

    const normalizedHeaders = normalizeAndDeduplicateHeaders(parsed.headers);
    parsed.normalizedHeaders = normalizedHeaders;

    const headerVal = validateCSVHeader(normalizedHeaders);
    if (!headerVal.isValid) {
        valBox.className = "validation-box invalid";
        if (valIcon) valIcon.textContent = "❌";
        if (valTitle) valTitle.textContent = `Header Validation Failed: Missing ${headerVal.missingFeatures.length} Required Model Features`;

        let html = `<p>The uploaded CSV file is missing features required by the 70-feature detection model:</p>`;
        html += `<div class="missing-features-list">`;
        headerVal.missingFeatures.forEach(feat => {
            html += `<span class="missing-pill">${feat}</span>`;
        });
        html += `</div>`;
        html += `<p class="mt-2 text-sm text-secondary">Ensure the file is a standard CICIDS2017 MachineLearningCVE CSV export.</p>`;

        valBody.innerHTML = html;
        if (startBtn) startBtn.disabled = true;
        currentValidatedRecords = null;
        return;
    }

    // Extract records and validate numeric types using the exact same normalized headers
    const extracted = extractFlowRecords(normalizedHeaders, parsed.rows, headerVal.labelColumnName);
    currentValidatedRecords = extracted;

    if (extracted.rowErrors.length > 0) {
        valBox.className = "validation-box invalid";
        if (valIcon) valIcon.textContent = "❌";
        if (valTitle) valTitle.textContent = `Data Format Error: ${extracted.rowErrors.length} Invalid Numeric Rows Detected`;

        let html = `<p>Unparseable non-numeric text was encountered in numeric feature columns:</p>`;
        html += `<ul class="text-sm mt-2">`;
        extracted.rowErrors.slice(0, 5).forEach(err => {
            html += `<li>Row ${err.rowIndex}: Column "<strong>${err.column}</strong>" contains invalid value <code>${err.value}</code></li>`;
        });
        if (extracted.rowErrors.length > 5) {
            html += `<li>...and ${extracted.rowErrors.length - 5} more invalid rows.</li>`;
        }
        html += `</ul>`;
        valBody.innerHTML = html;
        if (startBtn) startBtn.disabled = true;
        return;
    }

    // Valid Pre-Flight Confirmation
    valBox.className = "validation-box valid";
    if (valIcon) valIcon.textContent = "✅";
    if (valTitle) valTitle.textContent = "Pre-Flight Validation Successful";

    let html = `<p><strong>${parsed.rows.length.toLocaleString()}</strong> flow records verified and ready for triage.</p>`;
    html += `<ul class="text-sm mt-2 text-secondary">`;
    html += `<li>✔ All <strong>70 required flow statistics</strong> matched successfully.</li>`;
    if (headerVal.hasGroundTruthLabel) {
        html += `<li>✔ Ground-truth <strong>'Label'</strong> column detected and safely isolated for evaluation.</li>`;
    }
    if (headerVal.extraColumns.length > 0) {
        html += `<li>✔ ${headerVal.extraColumns.length} optional/constant columns safely ignored.</li>`;
    }
    html += `</ul>`;

    valBody.innerHTML = html;
    if (startBtn) startBtn.disabled = false;
}

/**
 * Initializes batch triage submission loop across sequential 500-flow chunks.
 */
function setupBatchActions() {
    const startBtn = document.getElementById("start-detection-btn");
    const retryBtn = document.getElementById("retry-chunk-btn");
    const cancelBtn = document.getElementById("cancel-job-btn");

    startBtn?.addEventListener("click", () => {
        startBatchTriage();
    });

    retryBtn?.addEventListener("click", () => {
        document.getElementById("chunk-error-banner")?.classList.add("hidden");
        transmitNextChunk();
    });

    cancelBtn?.addEventListener("click", () => {
        isProcessingCancelled = true;
        document.getElementById("chunk-error-banner")?.classList.add("hidden");
        document.getElementById("batch-status-badge").textContent = "Cancelled";
        document.getElementById("batch-status-badge").className = "status-badge degraded";
        if (accumulatedPredictions.length > 0) {
            finalizeTriageResults(true);
        }
    });
}

function startBatchTriage() {
    if (!currentValidatedRecords || !currentValidatedRecords.records.length) return;

    chunkQueue = chunkArray(currentValidatedRecords.records, 500);
    currentChunkIndex = 0;
    accumulatedPredictions = [];
    isProcessingCancelled = false;

    // Show processing section, hide validation box
    document.getElementById("validation-box")?.classList.add("hidden");
    const procSection = document.getElementById("processing-section");
    if (procSection) procSection.classList.remove("hidden");
    document.getElementById("results-section")?.classList.add("hidden");

    transmitNextChunk();
}

/**
 * Transmits sequential 500-record chunks to POST /api/detect.
 */
async function transmitNextChunk() {
    if (isProcessingCancelled) return;

    if (currentChunkIndex >= chunkQueue.length) {
        // Complete!
        finalizeTriageResults(false);
        return;
    }

    const chunk = chunkQueue[currentChunkIndex];
    const totalRecords = currentValidatedRecords.records.length;
    const progressFill = document.getElementById("detection-progress-fill");
    const statusText = document.getElementById("progress-status-text");
    const pctText = document.getElementById("progress-percentage-text");
    const badge = document.getElementById("batch-status-badge");

    if (badge) {
        badge.className = "status-badge healthy";
        badge.textContent = "Processing...";
    }

    const pct = Math.round((chunk.startIndex / totalRecords) * 100);
    if (progressFill) progressFill.style.width = `${pct}%`;
    if (statusText) statusText.textContent = `Triaging chunk ${currentChunkIndex + 1} of ${chunkQueue.length} (${chunk.startIndex.toLocaleString()} / ${totalRecords.toLocaleString()} flows)...`;
    if (pctText) pctText.textContent = `${pct}%`;

    try {
        const response = await fetch("/api/detect", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ flows: chunk.records })
        });

        if (!response.ok) {
            const errData = await response.json().catch(() => ({}));
            throw new Error(errData.message || `Server responded with HTTP ${response.status}`);
        }

        const data = await response.json();
        const predictions = data.predictions || [];

        // Accumulate predictions preserving exact sequence
        accumulatedPredictions.push(...predictions);
        currentChunkIndex++;

        // Proceed to next sequential chunk
        transmitNextChunk();
    } catch (err) {
        console.error("Chunk transmission failure:", err);
        handleChunkFailure(err.message);
    }
}

function handleChunkFailure(errorMsg) {
    const errorBanner = document.getElementById("chunk-error-banner");
    const errorTitle = document.getElementById("chunk-error-title");
    const errorMsgEl = document.getElementById("chunk-error-message");
    const badge = document.getElementById("batch-status-badge");

    if (errorBanner) errorBanner.classList.remove("hidden");
    if (errorTitle) errorTitle.textContent = `Transmission Failed at Chunk ${currentChunkIndex + 1} of ${chunkQueue.length}`;
    if (errorMsgEl) errorMsgEl.textContent = `${errorMsg}. Processing halted to prevent silent data loss.`;
    if (badge) {
        badge.className = "status-badge degraded";
        badge.textContent = "Halted";
    }
}

/**
 * Finalizes triage state, renders KPI metrics, renders chart, and builds table.
 */
function finalizeTriageResults(isPartial = false) {
    const procSection = document.getElementById("processing-section");
    if (procSection) procSection.classList.add("hidden");

    const resSection = document.getElementById("results-section");
    if (resSection) resSection.classList.remove("hidden");

    const totalRows = currentParsedData.rows.length;
    const groundTruth = currentValidatedRecords.groundTruth || [];
    const kpis = calculateTriageKPIs(totalRows, accumulatedPredictions, groundTruth);

    // Update KPIs
    document.getElementById("kpi-det-total").textContent = kpis.totalRows.toLocaleString();
    document.getElementById("kpi-det-processed").textContent = kpis.processedCount.toLocaleString();
    document.getElementById("kpi-det-benign").textContent = kpis.benignCount.toLocaleString();
    document.getElementById("kpi-det-attacks").textContent = kpis.attackCount.toLocaleString();
    document.getElementById("kpi-det-rate").textContent = `${kpis.attackRate}%`;

    // Ground Truth Card (if available)
    const gtCard = document.getElementById("kpi-gt-card");
    const gtAcc = document.getElementById("kpi-gt-accuracy");
    const gtHint = document.getElementById("kpi-gt-hint");
    const thGT = document.getElementById("th-ground-truth");

    if (kpis.groundTruthEvaluated) {
        if (gtCard) gtCard.classList.remove("hidden");
        if (gtAcc) gtAcc.textContent = `${kpis.groundTruthAccuracy}%`;
        if (gtHint) gtHint.textContent = `${kpis.groundTruthMatches.toLocaleString()} / ${kpis.groundTruthTotal.toLocaleString()} match model`;
        if (thGT) thGT.classList.remove("hidden");
    } else {
        if (gtCard) gtCard.classList.add("hidden");
        if (thGT) thGT.classList.add("hidden");
    }

    renderDetectionChart(kpis.classDistribution);
    renderClassSummaryList(kpis.classDistribution);
    initTableData();
}

/**
 * Renders the Doughnut chart for detected attack families.
 */
function renderDetectionChart(distribution) {
    const ctx = document.getElementById("detAttackChart");
    const emptyOverlay = document.getElementById("det-chart-empty");
    if (!ctx || typeof Chart === "undefined") return;

    const labels = Object.keys(distribution);
    const counts = Object.values(distribution);

    if (labels.length === 0) {
        if (emptyOverlay) emptyOverlay.classList.remove("hidden");
        if (detAttackChartInstance) {
            detAttackChartInstance.destroy();
            detAttackChartInstance = null;
        }
        return;
    }

    if (emptyOverlay) emptyOverlay.classList.add("hidden");
    if (detAttackChartInstance) {
        detAttackChartInstance.destroy();
    }

    detAttackChartInstance = new Chart(ctx, {
        type: "doughnut",
        data: {
            labels,
            datasets: [{
                data: counts,
                backgroundColor: [
                    "#ef4444", "#f59e0b", "#06b6d4", "#8b5cf6",
                    "#ec4899", "#3b82f6", "#14b8a6", "#6366f1"
                ],
                borderWidth: 1,
                borderColor: "#1e293b"
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "bottom",
                    labels: { color: "#94a3b8", boxWidth: 12, padding: 8 }
                }
            }
        }
    });
}

function renderClassSummaryList(distribution) {
    const listEl = document.getElementById("class-summary-breakdown");
    if (!listEl) return;
    const entries = Object.entries(distribution).sort((a, b) => b[1] - a[1]);

    if (entries.length === 0) {
        listEl.innerHTML = `<span class="text-sm text-secondary">Zero malicious attack flows detected.</span>`;
        return;
    }

    let html = `<ul class="text-sm" style="list-style: none; display: flex; flex-direction: column; gap: 0.35rem;">`;
    entries.forEach(([cls, cnt]) => {
        html += `<li style="display: flex; justify-content: space-between; border-bottom: 1px dashed rgba(51,65,85,0.4); padding-bottom: 0.2rem;">
            <span><strong style="color: var(--accent-danger);">●</strong> ${cls}</span>
            <span style="font-family: var(--font-mono); font-weight: 600;">${cnt.toLocaleString()} flows</span>
        </li>`;
    });
    html += `</ul>`;
    listEl.innerHTML = html;
}

/**
 * Initializes and filters table records.
 */
function initTableData() {
    tableCurrentPage = 1;
    applyTableFilters();
}

function setupTableControls() {
    const searchInput = document.getElementById("table-search-input");
    const classFilter = document.getElementById("table-class-filter");
    const pageSizeSelect = document.getElementById("table-page-size");
    const prevBtn = document.getElementById("btn-prev-page");
    const nextBtn = document.getElementById("btn-next-page");

    searchInput?.addEventListener("input", () => {
        tableCurrentPage = 1;
        applyTableFilters();
    });

    classFilter?.addEventListener("change", () => {
        tableCurrentPage = 1;
        applyTableFilters();
    });

    pageSizeSelect?.addEventListener("change", (e) => {
        tablePageSize = parseInt(e.target.value, 10) || 25;
        tableCurrentPage = 1;
        renderTablePage();
    });

    prevBtn?.addEventListener("click", () => {
        if (tableCurrentPage > 1) {
            tableCurrentPage--;
            renderTablePage();
        }
    });

    nextBtn?.addEventListener("click", () => {
        const totalPages = Math.ceil(tableFilteredIndices.length / tablePageSize) || 1;
        if (tableCurrentPage < totalPages) {
            tableCurrentPage++;
            renderTablePage();
        }
    });
}

function applyTableFilters() {
    const searchVal = document.getElementById("table-search-input")?.value.toLowerCase().trim() || "";
    const filterVal = document.getElementById("table-class-filter")?.value || "ALL";

    tableFilteredIndices = [];
    const count = accumulatedPredictions.length;
    const groundTruth = currentValidatedRecords?.groundTruth || [];

    for (let i = 0; i < count; i++) {
        const pred = accumulatedPredictions[i];
        const label = pred.predicted_label || "BENIGN";
        const isAttack = Boolean(pred.is_attack || label !== "BENIGN");
        const gt = groundTruth[i] ? String(groundTruth[i]) : "";

        // Category filter
        if (filterVal === "ATTACK_ONLY" && !isAttack) continue;
        if (filterVal === "BENIGN" && isAttack) continue;

        // Search text filter
        if (searchVal) {
            const indexStr = String(i + 1);
            if (!label.toLowerCase().includes(searchVal) && !indexStr.includes(searchVal) && !gt.toLowerCase().includes(searchVal)) {
                continue;
            }
        }
        tableFilteredIndices.push(i);
    }

    renderTablePage();
}

function renderTablePage() {
    const tbody = document.getElementById("results-table-body");
    const recordCountText = document.getElementById("table-record-count-text");
    const pageIndicator = document.getElementById("pagination-page-indicator");
    const prevBtn = document.getElementById("btn-prev-page");
    const nextBtn = document.getElementById("btn-next-page");
    const hasGT = currentValidatedRecords?.groundTruth?.some(g => Boolean(g));

    if (!tbody) return;

    const totalFiltered = tableFilteredIndices.length;
    const totalPages = Math.ceil(totalFiltered / tablePageSize) || 1;
    if (tableCurrentPage > totalPages) tableCurrentPage = totalPages;

    const startIdx = (tableCurrentPage - 1) * tablePageSize;
    const endIdx = Math.min(startIdx + tablePageSize, totalFiltered);
    const pageSlice = tableFilteredIndices.slice(startIdx, endIdx);

    if (recordCountText) {
        recordCountText.textContent = `Showing ${pageSlice.length.toLocaleString()} of ${totalFiltered.toLocaleString()} records`;
    }
    if (pageIndicator) {
        pageIndicator.textContent = `Page ${tableCurrentPage} of ${totalPages}`;
    }
    if (prevBtn) prevBtn.disabled = tableCurrentPage <= 1;
    if (nextBtn) nextBtn.disabled = tableCurrentPage >= totalPages;

    if (pageSlice.length === 0) {
        tbody.innerHTML = `<tr><td colspan="${hasGT ? 6 : 5}" class="text-center text-secondary py-3">No matching flow records found.</td></tr>`;
        return;
    }

    let rowsHtml = "";
    pageSlice.forEach(rowIdx => {
        const pred = accumulatedPredictions[rowIdx];
        const label = pred.predicted_label || "BENIGN";
        const isAttack = Boolean(pred.is_attack || label !== "BENIGN");
        const confPct = typeof pred.confidence === "number" ? (pred.confidence * 100).toFixed(1) : "0.0";
        const gt = currentValidatedRecords.groundTruth[rowIdx];

        // Format top alternative classes
        let topAlts = "None";
        if (pred.class_probabilities) {
            const sorted = Object.entries(pred.class_probabilities)
                .filter(([name]) => name !== label)
                .sort((a, b) => b[1] - a[1])
                .slice(0, 2)
                .map(([name, p]) => `${name} (${(p * 100).toFixed(1)}%)`);
            if (sorted.length) topAlts = sorted.join(", ");
        }

        rowsHtml += `<tr>
            <td style="font-family: var(--font-mono); font-size: 0.8rem; color: var(--text-muted);">${rowIdx + 1}</td>
            <td><strong>${label}</strong></td>
            ${hasGT ? `<td>${gt ? gt : '<span class="text-muted">N/A</span>'}</td>` : ""}
            <td><span class="${isAttack ? 'badge-attack' : 'badge-benign'}">${isAttack ? 'ATTACK' : 'BENIGN'}</span></td>
            <td>
                <span style="font-family: var(--font-mono); font-weight: 600;">${confPct}%</span>
                <span class="confidence-bar">
                    <span class="confidence-bar-fill ${isAttack ? 'high' : ''}" style="width: ${confPct}%;"></span>
                </span>
            </td>
            <td class="text-secondary text-sm">${topAlts}</td>
        </tr>`;
    });

    tbody.innerHTML = rowsHtml;
}

/**
 * Sets up CSV export and partial export warning modal.
 */
function setupModalActions() {
    const exportBtn = document.getElementById("export-csv-btn");
    const modal = document.getElementById("partial-export-modal");
    const cancelModalBtn = document.getElementById("modal-cancel-export-btn");
    const confirmModalBtn = document.getElementById("modal-confirm-export-btn");

    exportBtn?.addEventListener("click", () => {
        const isPartial = accumulatedPredictions.length < currentParsedData.rows.length;
        if (isPartial) {
            document.getElementById("modal-processed-count").textContent = accumulatedPredictions.length.toLocaleString();
            document.getElementById("modal-total-count").textContent = currentParsedData.rows.length.toLocaleString();
            modal?.classList.remove("hidden");
        } else {
            downloadEnrichedCSV(false);
        }
    });

    cancelModalBtn?.addEventListener("click", () => {
        modal?.classList.add("hidden");
    });

    confirmModalBtn?.addEventListener("click", () => {
        modal?.classList.add("hidden");
        downloadEnrichedCSV(true);
    });
}

function downloadEnrichedCSV(isPartial) {
    if (!currentParsedData || !accumulatedPredictions.length) return;

    const csvContent = generateEnrichedCSV(
        currentParsedData.headers,
        currentParsedData.rows,
        accumulatedPredictions,
        isPartial
    );

    const blob = new Blob([csvContent], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    const baseName = currentParsedData.filename ? currentParsedData.filename.replace(/\.csv$/i, "") : "triage_results";
    link.setAttribute("href", url);
    link.setAttribute("download", `${baseName}_classified_${isPartial ? "PARTIAL_" : ""}predictions.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
}

/**
 * Sets up the illustrative demonstration manual form for single flow testing.
 */
function setupSingleFlowDemo() {
    const presetSelect = document.getElementById("demo-preset-select");
    const loadPresetBtn = document.getElementById("load-preset-btn");
    const formGrid = document.getElementById("single-flow-form-grid");
    const singleForm = document.getElementById("single-flow-form");
    const resetBtn = document.getElementById("single-reset-btn");

    if (!formGrid) return;

    // Prominent representative attributes for the single flow demonstration form
    const keyDemoFeatures = [
        "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Flow Bytes/s", "Flow Packets/s",
        "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count"
    ];

    let gridHtml = "";
    keyDemoFeatures.forEach(feat => {
        gridHtml += `<div class="form-group">
            <label for="demo-${feat}">${feat}</label>
            <input type="number" step="any" id="demo-${feat}" name="${feat}" placeholder="0" class="filter-select">
        </div>`;
    });
    formGrid.innerHTML = gridHtml;

    loadPresetBtn?.addEventListener("click", () => {
        const key = presetSelect?.value;
        if (!key || !DEMO_PRESETS[key]) return;
        const preset = DEMO_PRESETS[key];
        keyDemoFeatures.forEach(feat => {
            const input = document.getElementById(`demo-${feat}`);
            if (input && preset.features[feat] !== undefined) {
                input.value = preset.features[feat];
            }
        });
    });

    resetBtn?.addEventListener("click", () => {
        keyDemoFeatures.forEach(feat => {
            const input = document.getElementById(`demo-${feat}`);
            if (input) input.value = "";
        });
        document.getElementById("single-result-box")?.classList.add("hidden");
    });

    singleForm?.addEventListener("submit", async (e) => {
        e.preventDefault();

        // Build full 70-feature dictionary using standard demonstration defaults
        const fullDict = {};
        const activePresetKey = presetSelect?.value;
        const baseFeatures = (activePresetKey && DEMO_PRESETS[activePresetKey])
            ? DEMO_PRESETS[activePresetKey].features
            : {};

        EXPECTED_70_FEATURES.forEach(feat => {
            const input = document.getElementById(`demo-${feat}`);
            if (input && input.value !== "") {
                fullDict[feat] = Number(input.value);
            } else if (baseFeatures[feat] !== undefined) {
                fullDict[feat] = baseFeatures[feat];
            } else {
                fullDict[feat] = 0; // demonstration fallback
            }
        });

        try {
            const response = await fetch("/api/detect", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ flow: fullDict })
            });

            if (!response.ok) {
                throw new Error(`API error ${response.status}`);
            }

            const data = await response.json();
            const pred = data.predictions ? data.predictions[0] : null;
            if (pred) {
                displaySingleResult(pred);
            }
        } catch (err) {
            alert(`Inference failed: ${err.message}`);
        }
    });
}

function displaySingleResult(pred) {
    const box = document.getElementById("single-result-box");
    if (!box) return;
    box.classList.remove("hidden");

    const label = pred.predicted_label || "BENIGN";
    const isAttack = Boolean(pred.is_attack || label !== "BENIGN");
    const confPct = typeof pred.confidence === "number" ? (pred.confidence * 100).toFixed(2) : "0.00";

    document.getElementById("single-predicted-class").textContent = label;
    const isAttEl = document.getElementById("single-is-attack");
    isAttEl.textContent = isAttack ? "MALICIOUS ATTACK" : "NORMAL BENIGN";
    isAttEl.style.color = isAttack ? "var(--accent-danger)" : "var(--accent-success)";

    document.getElementById("single-confidence").textContent = `${confPct}%`;

    const probaGrid = document.getElementById("single-proba-grid");
    if (probaGrid && pred.class_probabilities) {
        let phtml = "";
        const sorted = Object.entries(pred.class_probabilities).sort((a, b) => b[1] - a[1]);
        sorted.forEach(([cls, p]) => {
            phtml += `<div class="proba-item">
                <span class="proba-name">${cls}</span>
                <span class="proba-val">${(p * 100).toFixed(2)}%</span>
            </div>`;
        });
        probaGrid.innerHTML = phtml;
    }
}

// Export functions for Node.js unit testing
if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        EXPECTED_70_FEATURES,
        DEMO_PRESETS,
        splitCSVLine,
        parseCSV,
        normalizeAndDeduplicateHeaders,
        validateCSVHeader,
        extractFlowRecords,
        chunkArray,
        calculateTriageKPIs,
        generateEnrichedCSV
    };
}
