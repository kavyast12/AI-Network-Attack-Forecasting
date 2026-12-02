/**
 * Unit Tests for Attack Forecasting Interface Controller (Phase 7.3.2)
 *
 * Verifies:
 * 1. Module exports and frozen constants (threshold theta = 0.12, 64 MiB limit).
 * 2. 13 mandatory Netflow CSV source columns.
 * 3. 29 temporal forecasting features and metadata ordering.
 * 4. Pre-flight file validation (format, size limits).
 * 5. 60-second window range math (input W_t to target lookahead W_t+1).
 * 6. Operating threshold decision boundary (0.1199 vs 0.12 vs 0.50).
 * 7. Score candor label: strictly "Model Decision Score (Tree Votes)".
 * 8. Summary KPI calculation and null safety.
 * 9. Timeline chart dataset formatting and threshold marker line.
 * 10. Enriched RFC 4180 CSV export generation and escaping.
 * 11. Demonstration preset completeness and numerical validity.
 *
 * Uses Node.js native test runner (node:test) and assert (node:assert).
 */

const { test, describe, beforeEach } = require("node:test");
const assert = require("node:assert");

// Minimal DOM mock for headless testing
function createMockElement(id) {
    return {
        id,
        className: "",
        textContent: "",
        innerHTML: "",
        value: "",
        disabled: false,
        classList: {
            _classes: new Set(),
            add(c) { this._classes.add(c); },
            remove(c) { this._classes.delete(c); },
            contains(c) { return this._classes.has(c); }
        },
        style: {},
        addEventListener: () => {},
        setAttribute: () => {},
        getAttribute: () => null
    };
}

let mockElements = {};

global.document = {
    addEventListener: () => {},
    getElementById(id) {
        if (!mockElements[id]) {
            mockElements[id] = createMockElement(id);
        }
        return mockElements[id];
    },
    querySelectorAll() {
        return [];
    }
};

global.window = {};

const forecasting = require("../frontend/static/js/forecasting.js");
const {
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
} = forecasting;

describe("Phase 7.3.2 Attack Forecasting Interface Unit Tests", () => {
    beforeEach(() => {
        mockElements = {};
    });

    // -------------------------------------------------------------------------
    // 1. Constants and Schema Specifications
    // -------------------------------------------------------------------------
    test("1. Frozen decision threshold is strictly 0.12", () => {
        assert.strictEqual(FROZEN_THRESHOLD, 0.12);
    });

    test("2. Max file size limit is strictly 128 MiB (134,217,728 bytes)", () => {
        assert.strictEqual(MAX_FILE_SIZE_BYTES, 128 * 1024 * 1024);
        assert.strictEqual(MAX_FILE_SIZE_BYTES, 134217728);
    });

    test("3. Exactly 13 mandatory netflow source columns are defined", () => {
        assert.strictEqual(MANDATORY_13_COLUMNS.length, 13);
        const required = [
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
        required.forEach((col) => {
            assert.ok(MANDATORY_13_COLUMNS.includes(col), `Missing column ${col}`);
        });
    });

    test("4. Exactly 29 temporal forecasting features are defined in strict order", () => {
        assert.strictEqual(EXPECTED_29_FEATURES.length, 29);
        // Verify unique feature names
        const uniqueSet = new Set(EXPECTED_29_FEATURES);
        assert.strictEqual(uniqueSet.size, 29);

        // Verify key structural features exist
        assert.strictEqual(EXPECTED_29_FEATURES[0], "flow_count");
        assert.strictEqual(EXPECTED_29_FEATURES[7], "mean_packet_rate");
        assert.strictEqual(EXPECTED_29_FEATURES[14], "flow_count_lag1");
        assert.strictEqual(EXPECTED_29_FEATURES[22], "flow_count_lag2");
        assert.strictEqual(EXPECTED_29_FEATURES[26], "flow_count_delta_1");
        assert.strictEqual(EXPECTED_29_FEATURES[27], "packet_rate_delta_1");
        assert.strictEqual(EXPECTED_29_FEATURES[28], "unique_ports_delta_1");
    });

    // -------------------------------------------------------------------------
    // 2. Pre-flight File Validation (validateCSVFile)
    // -------------------------------------------------------------------------
    test("5. validateCSVFile rejects null or undefined file", () => {
        const resNull = validateCSVFile(null);
        assert.strictEqual(resNull.valid, false);
        assert.ok(resNull.error.includes("No file selected"));

        const resUndef = validateCSVFile(undefined);
        assert.strictEqual(resUndef.valid, false);
    });

    test("6. validateCSVFile rejects non-CSV file extensions", () => {
        const badFiles = [
            { name: "capture.pcap", size: 1024 },
            { name: "traffic.json", size: 2048 },
            { name: "summary.txt", size: 512 },
            { name: "flows.csv.bak", size: 4096 }
        ];

        badFiles.forEach((file) => {
            const res = validateCSVFile(file);
            assert.strictEqual(res.valid, false, `Expected ${file.name} to fail`);
            assert.ok(res.error.includes("Only .csv files are supported"));
        });
    });

    test("7. validateCSVFile accepts valid .csv filenames (case-insensitive)", () => {
        const validFiles = [
            { name: "Wednesday-WorkingHours.pcap_ISCX.csv", size: 50000 },
            { name: "traffic_capture.CSV", size: 100000 },
            { name: "test_flow.Csv", size: 2500 }
        ];

        validFiles.forEach((file) => {
            const res = validateCSVFile(file);
            assert.strictEqual(res.valid, true, `Expected ${file.name} to pass`);
        });
    });

    test("8. validateCSVFile enforces 128 MiB limit strictly and accepts 91.65 MB file", () => {
        const fileUnder = { name: "under.csv", size: 128 * 1024 * 1024 }; // Exactly 128 MiB
        const resUnder = validateCSVFile(fileUnder);
        assert.strictEqual(resUnder.valid, true);

        const file91Mb = { name: "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv", size: 96101069 }; // 91.65 MB
        const res91Mb = validateCSVFile(file91Mb);
        assert.strictEqual(res91Mb.valid, true);

        const fileOver = { name: "over.csv", size: 128 * 1024 * 1024 + 1 }; // 128 MiB + 1 byte
        const resOver = validateCSVFile(fileOver);
        assert.strictEqual(resOver.valid, false);
        assert.ok(resOver.error.includes("exceeds the 128 MiB limit"));
    });

    // -------------------------------------------------------------------------
    // 3. Chronological Window Range Math (formatWindowRange)
    // -------------------------------------------------------------------------
    test("9. formatWindowRange handles empty or null timestamps gracefully", () => {
        const res = formatWindowRange(null);
        assert.strictEqual(res.inputStart, "--:--:--");
        assert.strictEqual(res.targetStart, "--:--:--");
    });

    test("10. formatWindowRange computes +60s input and +60s to +120s target lookahead window", () => {
        // Base timestamp: 2017-07-05 10:00:00
        const ts = "2017-07-05 10:00:00";
        const res = formatWindowRange(ts);

        // Input window W_t should be 10:00:00 to 10:01:00 (60s)
        assert.ok(res.inputStart.includes("10:00:00"));
        assert.ok(res.inputEnd.includes("10:01:00"));

        // Target lookahead window W_(t+1) should be 10:01:00 to 10:02:00
        assert.ok(res.targetStart.includes("10:01:00"));
        assert.ok(res.targetEnd.includes("10:02:00"));
        assert.strictEqual(res.targetTimeOnly, "10:01:00 - 10:02:00");
    });

    test("11. formatWindowRange handles ISO 8601 strings with T separator", () => {
        const ts = "2017-07-05T14:30:00";
        const res = formatWindowRange(ts);

        assert.ok(res.inputStart.includes("14:30:00"));
        assert.ok(res.inputEnd.includes("14:31:00"));
        assert.ok(res.targetStart.includes("14:31:00"));
        assert.ok(res.targetEnd.includes("14:32:00"));
    });

    // -------------------------------------------------------------------------
    // 4. Decision Boundary & Threshold Logic (evaluateDecision)
    // -------------------------------------------------------------------------
    test("12. evaluateDecision labels model score strictly as 'Model Decision Score (Tree Votes)'", () => {
        const evalNorm = evaluateDecision(0.05);
        assert.strictEqual(evalNorm.scoreLabel, "Model Decision Score (Tree Votes)");

        const evalAtk = evaluateDecision(0.25);
        assert.strictEqual(evalAtk.scoreLabel, "Model Decision Score (Tree Votes)");
    });

    test("13. evaluateDecision respects 0.12 decision boundary accurately", () => {
        // Score strictly below 0.12
        const below = evaluateDecision(0.1199, 0.12);
        assert.strictEqual(below.isAttack, false);
        assert.strictEqual(below.label, "NORMAL TRAFFIC");
        assert.strictEqual(below.statusClass, "badge-benign");
        assert.strictEqual(below.scorePct, "11.99%"); // 0.1199 * 100 = 11.99%

        // Score exactly at threshold 0.12
        const exact = evaluateDecision(0.12, 0.12);
        assert.strictEqual(exact.isAttack, true);
        assert.strictEqual(exact.label, "ATTACK FORECAST");
        assert.strictEqual(exact.statusClass, "badge-attack");

        // Score well above threshold
        const above = evaluateDecision(0.75, 0.12);
        assert.strictEqual(above.isAttack, true);
        assert.strictEqual(above.label, "ATTACK FORECAST");
        assert.strictEqual(above.scorePct, "75.00%");

        // Zero score
        const zero = evaluateDecision(0.0, 0.12);
        assert.strictEqual(zero.isAttack, false);
        assert.strictEqual(zero.label, "NORMAL TRAFFIC");
        assert.strictEqual(zero.scorePct, "0.00%");
    });

    test("14. evaluateDecision handles missing or NaN score safely", () => {
        const resNaN = evaluateDecision(NaN, 0.12);
        assert.strictEqual(resNaN.isAttack, false);
        assert.strictEqual(resNaN.label, "NORMAL TRAFFIC");
        assert.strictEqual(resNaN.scorePct, "0.00%");

        const resNull = evaluateDecision(null, 0.12);
        assert.strictEqual(resNull.isAttack, false);
        assert.strictEqual(resNull.label, "NORMAL TRAFFIC");
    });

    // -------------------------------------------------------------------------
    // 5. Summary KPI Engine (calculateForecastingKPIs)
    // -------------------------------------------------------------------------
    test("15. calculateForecastingKPIs extracts and computes correct summary metrics", () => {
        const diagnostics = {
            raw_rows: 15420,
            windows_aggregated: 25,
            valid_samples: 23
        };

        const predictions = [
            { attack_probability: 0.05, attack_forecast: false },
            { attack_probability: 0.15, attack_forecast: true }, // Attack >= 0.12
            { attack_probability: 0.08, attack_forecast: false },
            { attack_probability: 0.35, attack_forecast: true }  // Attack >= 0.12
        ];

        const kpis = calculateForecastingKPIs(diagnostics, predictions, 0.12);

        assert.strictEqual(kpis.totalFlows, 15420);
        assert.strictEqual(kpis.windowsAggregated, 25);
        assert.strictEqual(kpis.validSamples, 23);
        assert.strictEqual(kpis.attackWindows, 2);
        assert.strictEqual(kpis.attackPct, 50.0);
        assert.strictEqual(kpis.maxScore, 0.35);
        assert.strictEqual(kpis.maxScorePct, "35.00%");
        assert.strictEqual(kpis.appliedThreshold, 0.12);
    });

    test("16. calculateForecastingKPIs handles empty predictions without error", () => {
        const kpis = calculateForecastingKPIs({}, [], 0.12);
        assert.strictEqual(kpis.totalFlows, 0);
        assert.strictEqual(kpis.windowsAggregated, 0);
        assert.strictEqual(kpis.validSamples, 0);
        assert.strictEqual(kpis.attackWindows, 0);
        assert.strictEqual(kpis.attackPct, 0.0);
        assert.strictEqual(kpis.maxScore, 0.0);
        assert.strictEqual(kpis.maxScorePct, "0.00%");
    });

    // -------------------------------------------------------------------------
    // 6. Timeline Chart Data Preparation (prepareTimelineChartData)
    // -------------------------------------------------------------------------
    test("17. prepareTimelineChartData structures series, colors, and threshold line", () => {
        const predictions = [
            { window_timestamp: "2017-07-05 10:00:00", attack_probability: 0.04 },
            { window_timestamp: "2017-07-05 10:01:00", attack_probability: 0.22 },
            { window_timestamp: "2017-07-05 10:02:00", attack_probability: 0.09 }
        ];

        const chartData = prepareTimelineChartData(predictions, 0.12);

        assert.strictEqual(chartData.labels.length, 3);
        assert.strictEqual(chartData.dataPoints.length, 3);
        assert.deepStrictEqual(chartData.dataPoints, [4.0, 22.0, 9.0]);

        // Point colors: cyan for normal (<12%), red for attack (>=12%)
        assert.strictEqual(chartData.pointColors[0], "#06b6d4"); // 4%
        assert.strictEqual(chartData.pointColors[1], "#ef4444"); // 22%
        assert.strictEqual(chartData.pointColors[2], "#06b6d4"); // 9%

        // Constant threshold marker at 12%
        assert.deepStrictEqual(chartData.thresholdLine, [12.0, 12.0, 12.0]);
    });

    // -------------------------------------------------------------------------
    // 7. Enriched CSV Export (generateEnrichedForecastCSV)
    // -------------------------------------------------------------------------
    test("18. generateEnrichedForecastCSV produces valid RFC 4180 CSV with headers and data", () => {
        const diagnostics = { raw_rows: 500, windows_aggregated: 5, valid_samples: 3 };
        const predictions = [
            {
                window_timestamp: "2017-07-05 10:00:00",
                attack_probability: 0.05,
                attack_forecast: false
            },
            {
                window_timestamp: "2017-07-05 10:01:00",
                attack_probability: 0.25,
                attack_forecast: true
            }
        ];

        const csv = generateEnrichedForecastCSV(diagnostics, predictions, 0.12);
        assert.ok(csv.includes("Window_Index,Input_Window_Start,Input_Window_End,Target_Window_Start,Target_Window_End"));
        assert.ok(csv.includes("Model_Decision_Score_Tree_Votes,Operating_Threshold,Attack_Forecast,Predicted_Label,Forecast_Horizon"));

        const lines = csv.split("\r\n");
        assert.strictEqual(lines.length, 3); // 1 header + 2 records

        // Check record 1 (Normal)
        assert.ok(lines[1].includes("5.00%"));
        assert.ok(lines[1].includes("0.12"));
        assert.ok(lines[1].includes("NORMAL"));
        assert.ok(lines[1].includes("Next 60s Window (W_t+1)"));

        // Check record 2 (Attack)
        assert.ok(lines[2].includes("25.00%"));
        assert.ok(lines[2].includes("ATTACK"));
    });

    test("19. generateEnrichedForecastCSV properly escapes quotes and commas", () => {
        const predictions = [
            {
                window_timestamp: '2017-07-05 "Special", 10:00:00',
                attack_probability: 0.15,
                attack_forecast: true
            }
        ];

        const csv = generateEnrichedForecastCSV({}, predictions, 0.12);
        assert.ok(csv.includes('""Special""'));
    });

    // -------------------------------------------------------------------------
    // 8. Demonstration Presets Sanity Check
    // -------------------------------------------------------------------------
    test("20. All 4 demonstration presets define all 29 features with finite numeric values", () => {
        const presetKeys = [
            "nominal_baseline",
            "pre_ddos_surge",
            "portscan_reconnaissance",
            "syn_flood_buildup"
        ];

        presetKeys.forEach((key) => {
            const preset = DEMO_PRESETS[key];
            assert.ok(preset, `Preset ${key} is undefined`);
            assert.ok(preset.name, `Preset ${key} missing name`);
            assert.ok(preset.features, `Preset ${key} missing features`);

            // Verify each of the 29 features is present and finite
            EXPECTED_29_FEATURES.forEach((feat) => {
                assert.ok(
                    typeof preset.features[feat] !== "undefined",
                    `Preset ${key} missing feature ${feat}`
                );
                assert.strictEqual(
                    typeof preset.features[feat],
                    "number",
                    `Preset ${key} feature ${feat} is not a number`
                );
                assert.ok(
                    Number.isFinite(preset.features[feat]),
                    `Preset ${key} feature ${feat} is not finite`
                );
            });
        });
    });

    test("21. Presets reflect intended distinct traffic characteristics", () => {
        const nominal = DEMO_PRESETS.nominal_baseline.features;
        const ddos = DEMO_PRESETS.pre_ddos_surge.features;
        const portscan = DEMO_PRESETS.portscan_reconnaissance.features;
        const synflood = DEMO_PRESETS.syn_flood_buildup.features;

        // DDoS surge has much higher packet rate than nominal
        assert.ok(ddos.mean_packet_rate > nominal.mean_packet_rate * 10);

        // Portscan has much higher unique destination ports than nominal
        assert.ok(portscan.unique_dest_ports > nominal.unique_dest_ports * 20);

        // SYN flood buildup has much higher SYN flags than nominal
        assert.ok(synflood.syn_flag_count > nominal.syn_flag_count * 50);
    });
});
